use std::path::PathBuf;
use std::sync::Arc;

use clap::Subcommand;
use uuid::Uuid;
use vault_store::Vault;
use vault_sync::{
    SyncEngine, SyncMode, evict_synced_local_cache, load_remote_config, load_sync_preferences,
    save_remote_config, save_sync_preferences,
};

use crate::remote::RemoteArgs;

#[derive(Debug, Subcommand)]
pub enum StorageAction {
    /// Analyze vault storage by category, Trash, derivatives, and local CAS disk usage
    Analyze {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Evict cold local original chunks (preserves thumbnails and unsynced local files)
    Evict {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        budget_mb: u64,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Configure automatic Trash expiration days and purge expired items
    TrashRetention {
        vault_dir: PathBuf,
        /// Set retention window in days (0 = disabled); omit to inspect & purge with current policy
        #[arg(long)]
        set_days: Option<u32>,
        /// Immediately purge expired items using the active retention window
        #[arg(long, default_value_t = false)]
        purge: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum RemoteAction {
    /// Compact remote encrypted CRDT logs into a single meta/snapshot.enc
    Compact {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Scan or delete unreferenced orphan chunks on the remote backend
    Gc {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// View or update sync mode (full / on-demand), auto-sync interval, and cache limit
    Prefs {
        vault_dir: PathBuf,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        auto_sync_secs: Option<u32>,
        #[arg(long)]
        cache_limit_mb: Option<u32>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Download missing chunks for a cloud-only file on demand
    Hydrate {
        vault_dir: PathBuf,
        file_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub fn run_storage(action: StorageAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        StorageAction::Analyze {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let s = vault.analyze_storage()?;
            let retention = vault.trash_retention_days()?;
            println!("Storage Breakdown:");
            println!(
                "  Photos:      {:>5} files  ({} B)",
                s.photos.count, s.photos.plain_bytes
            );
            println!(
                "  Videos:      {:>5} files  ({} B)",
                s.videos.count, s.videos.plain_bytes
            );
            println!(
                "  Audio:       {:>5} files  ({} B)",
                s.audio.count, s.audio.plain_bytes
            );
            println!(
                "  Documents:   {:>5} files  ({} B)",
                s.documents.count, s.documents.plain_bytes
            );
            println!(
                "  Other:       {:>5} files  ({} B)",
                s.other.count, s.other.plain_bytes
            );
            println!(
                "  Trash:       {:>5} files  ({} B, retention={}d)",
                s.trash.count, s.trash.plain_bytes, retention
            );
            println!("  Derivatives: {} B plain", s.derivative_plain_bytes);
            println!(
                "  Local CAS:   {} chunks ({} B on disk) | {} hydrated / {} cloud-only",
                s.local_cas_chunks, s.local_cas_bytes, s.hydrated_files, s.cloud_only_files
            );
        }
        StorageAction::Evict {
            vault_dir,
            budget_mb,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let rep = evict_synced_local_cache(&vault, budget_mb * 1024 * 1024)?;
            println!(
                "Evicted {} file(s) ({} chunks, {} B freed)",
                rep.evicted_files, rep.evicted_chunks, rep.freed_bytes
            );
        }
        StorageAction::TrashRetention {
            vault_dir,
            set_days,
            purge,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if let Some(days) = set_days {
                vault.set_trash_retention_days(days)?;
                println!("Set automatic trash expiration to {days} day(s) (0 = disabled)");
            }
            let active_days = vault.trash_retention_days()?;
            println!("Active trash retention window: {active_days} day(s)");
            if purge {
                let removed = vault.purge_expired_trash(active_days)?;
                println!("Purged {removed} expired file(s) from Trash");
            }
        }
    }
    Ok(())
}

pub fn run_remote(action: RemoteAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        RemoteAction::Compact {
            vault_dir,
            password,
            remote,
        } => {
            let vault = Arc::new(Vault::open_with_password(&vault_dir, password.as_bytes())?);
            let cfg = resolve_remote_or_saved(&vault, remote)?;
            let engine = SyncEngine::from_config(vault, &cfg)?;
            let rt = tokio::runtime::Runtime::new()?;
            let rep = rt.block_on(engine.compact_remote_logs())?;
            println!(
                "Compacted remote logs: epoch={}, removed_logs={}, snapshot={} B",
                rep.snapshot_epoch, rep.compacted_logs_removed, rep.snapshot_bytes
            );
        }
        RemoteAction::Gc {
            vault_dir,
            dry_run,
            password,
            remote,
        } => {
            let vault = Arc::new(Vault::open_with_password(&vault_dir, password.as_bytes())?);
            let cfg = resolve_remote_or_saved(&vault, remote)?;
            let engine = SyncEngine::from_config(vault, &cfg)?;
            let rt = tokio::runtime::Runtime::new()?;
            let rep = rt.block_on(engine.gc_remote_orphan_chunks(dry_run))?;
            println!(
                "Remote GC (dry_run={}): scanned={}, live={}, orphans={}, deleted={}, reclaimed={} B",
                rep.dry_run,
                rep.scanned_chunks,
                rep.live_chunks,
                rep.orphan_chunks,
                rep.deleted_chunks,
                rep.reclaimed_bytes
            );
        }
        RemoteAction::Prefs {
            vault_dir,
            mode,
            auto_sync_secs,
            cache_limit_mb,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let mut prefs = load_sync_preferences(&vault)?;
            if let Some(m) = mode {
                prefs.mode = match m.to_lowercase().as_str() {
                    "full" => SyncMode::Full,
                    "on-demand" | "ondemand" | "sparse" => SyncMode::OnDemand,
                    other => {
                        return Err(
                            format!("unknown sync mode '{other}' (use full or on-demand)").into(),
                        );
                    }
                };
            }
            if let Some(secs) = auto_sync_secs {
                prefs.auto_sync_interval_secs = secs;
            }
            if let Some(mb) = cache_limit_mb {
                prefs.local_cache_limit_mb = mb;
            }
            save_sync_preferences(&vault, &prefs)?;
            println!(
                "Sync preferences: mode={:?}, auto_sync_secs={}, cache_limit_mb={}",
                prefs.mode, prefs.auto_sync_interval_secs, prefs.local_cache_limit_mb
            );
        }
        RemoteAction::Hydrate {
            vault_dir,
            file_id,
            password,
        } => {
            let vault = Arc::new(Vault::open_with_password(&vault_dir, password.as_bytes())?);
            let cfg = load_remote_config(&vault)?
                .ok_or("no remote sync configuration saved in this vault")?;
            let engine = SyncEngine::from_config(vault, &cfg)?;
            let rt = tokio::runtime::Runtime::new()?;
            let chunks = rt.block_on(engine.hydrate_file(file_id))?;
            println!("Hydrated {file_id} ({chunks} chunk(s) downloaded & verified)");
        }
    }
    Ok(())
}

fn resolve_remote_or_saved(
    vault: &Vault,
    remote: RemoteArgs,
) -> Result<vault_sync::RemoteConfig, Box<dyn std::error::Error>> {
    if let Ok(cfg) = remote.into_remote_config() {
        save_remote_config(vault, &cfg)?;
        return Ok(cfg);
    }
    load_remote_config(vault)?
        .ok_or_else(|| "specify remote flags or configure a remote via `sync` first".into())
}
