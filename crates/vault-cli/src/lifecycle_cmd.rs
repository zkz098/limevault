use std::path::PathBuf;
use std::sync::{Arc, atomic::AtomicBool};

use clap::Subcommand;
use uuid::Uuid;
use vault_store::Vault;
use vault_sync::{
    SyncEngine, SyncMode, evict_synced_local_cache, load_remote_config, load_sync_preferences,
    save_remote_config, save_sync_preferences,
};

use crate::remote::RemoteArgs;
use crate::remote_multi_cmd::{
    ProfileAction, run_oauth_login, run_policy, run_profile, run_sync_all,
};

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
    /// Run incremental bit-rot integrity scrubbing or configure background scrub interval
    Scrub {
        vault_dir: PathBuf,
        /// Number of hydrated files to verify in this batch
        #[arg(long, default_value_t = 16)]
        batch: usize,
        /// Continue running batches until the current full scrub cycle finishes
        #[arg(long, default_value_t = false)]
        full: bool,
        /// Update persisted background scrub interval in seconds (0 = disabled)
        #[arg(long)]
        interval_secs: Option<u32>,
        /// Reset the scrub cursor to start a fresh cycle
        #[arg(long, default_value_t = false)]
        reset: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Scan visually similar photos using perceptual hashes (dHash + pHash)
    Dedupe {
        vault_dir: PathBuf,
        /// Maximum 64-bit dHash Hamming distance (default: 6)
        #[arg(long, default_value_t = vault_store::DEFAULT_MAX_DHASH_DISTANCE)]
        max_dhash: u32,
        /// Maximum 64-bit pHash Hamming distance (default: 8)
        #[arg(long, default_value_t = vault_store::DEFAULT_MAX_PHASH_DISTANCE)]
        max_phash: u32,
        /// Move non-best duplicate photos in each group to Trash (soft-delete)
        #[arg(long, default_value_t = false)]
        trash_duplicates: bool,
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
    /// Interactive OAuth2 PKCE loopback login for Google Drive, OneDrive, or Dropbox
    OauthLogin {
        vault_dir: PathBuf,
        /// Cloud provider: gdrive, onedrive, or dropbox
        #[arg(long)]
        provider: String,
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        client_secret: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// Role in 3-2-1 topology: primary or backup
        #[arg(long, default_value = "primary")]
        role: String,
        #[arg(long, default_value = "/PrivateVault")]
        remote_root: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Manage multi-remote (3-2-1 backup) profiles
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Run 3-2-1 synchronization across all enabled remote profiles
    SyncAll {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        metered: bool,
        #[arg(long, default_value_t = false)]
        on_battery: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// View or update bandwidth throttling and network/power transfer policy
    Policy {
        vault_dir: PathBuf,
        #[arg(long)]
        max_upload_kbps: Option<u32>,
        #[arg(long)]
        max_download_kbps: Option<u32>,
        #[arg(long)]
        wifi_only: Option<bool>,
        #[arg(long)]
        charging_only: Option<bool>,
        #[arg(long)]
        concurrency: Option<u8>,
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
        StorageAction::Scrub {
            vault_dir,
            batch,
            full,
            interval_secs,
            reset,
            password,
        } => {
            run_storage_scrub(&vault_dir, batch, full, interval_secs, reset, &password)?;
        }
        StorageAction::Dedupe {
            vault_dir,
            max_dhash,
            max_phash,
            trash_duplicates,
            password,
        } => {
            run_storage_dedupe(
                &vault_dir,
                max_dhash,
                max_phash,
                trash_duplicates,
                &password,
            )?;
        }
    }
    Ok(())
}

fn run_storage_dedupe(
    vault_dir: &PathBuf,
    max_dhash: u32,
    max_phash: u32,
    trash_duplicates: bool,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let report = vault_media::scan_similar_photos(&vault, max_dhash, max_phash)?;
    println!(
        "Scanned {} photo(s) ({} newly hashed): {} similar group(s), {} duplicate(s), {} B reclaimable",
        report.scanned_images,
        report.newly_hashed,
        report.groups.len(),
        report.duplicate_file_count(),
        report.reclaimable_bytes
    );
    let mut dup_ids = Vec::new();
    for (idx, g) in report.groups.iter().enumerate() {
        println!(
            "  Group #{}: keep {} | {} duplicate(s) (max dHash={}, pHash={})",
            idx + 1,
            g.best_file_id,
            g.duplicate_ids().len(),
            g.max_dhash_distance,
            g.max_phash_distance
        );
        if trash_duplicates {
            dup_ids.extend_from_slice(g.duplicate_ids());
        }
    }
    if trash_duplicates {
        let trashed = vault.batch_trash_files(&dup_ids)?;
        println!("Moved {trashed} duplicate photo(s) to Trash.");
    }
    Ok(())
}

fn run_storage_scrub(
    vault_dir: &PathBuf,
    batch: usize,
    full: bool,
    interval_secs: Option<u32>,
    reset: bool,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    if let Some(secs) = interval_secs {
        let mut prefs = vault.load_scrub_preferences()?;
        prefs.interval_secs = secs;
        vault.save_scrub_preferences(&prefs)?;
        println!("Set background scrub interval to {secs}s (0 = disabled)");
    }
    if reset {
        vault.reset_scrub_state()?;
        println!("Reset integrity scrub cursor to beginning of cycle");
    }

    let cancel = AtomicBool::new(false);
    let mut total_files = 0u64;
    let mut total_chunks = 0u64;
    let mut total_skipped = 0u64;
    let mut total_failures = 0usize;

    loop {
        let rep = vault.scrub_batch(batch.max(1), &cancel)?;
        total_files += rep.files_checked;
        total_chunks += rep.chunks_checked;
        total_skipped += rep.skipped_cloud_only;
        for f in &rep.failures {
            total_failures += 1;
            eprintln!("  CORRUPT {} ({}): {}", f.uuid(), f.virtual_path, f.reason);
        }
        if !full || rep.cycle_completed || rep.total_files_in_vault == 0 {
            println!(
                "Scrub step done: checked={} files ({} chunks), skipped_cloud={}, failures={}, cycle_completed={}, total_cycles={}",
                total_files,
                total_chunks,
                total_skipped,
                total_failures,
                rep.cycle_completed,
                rep.state.total_cycles_completed
            );
            break;
        }
    }

    if total_failures > 0 {
        return Err(format!("integrity scrub detected {total_failures} corrupted file(s)").into());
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
        RemoteAction::OauthLogin {
            vault_dir,
            provider,
            client_id,
            client_secret,
            name,
            role,
            remote_root,
            port,
            timeout_secs,
            password,
        } => {
            run_oauth_login(
                &vault_dir,
                &provider,
                client_id,
                client_secret,
                name,
                &role,
                remote_root,
                port,
                timeout_secs,
                &password,
            )?;
        }
        RemoteAction::Profile { action } => {
            run_profile(action)?;
        }
        RemoteAction::SyncAll {
            vault_dir,
            metered,
            on_battery,
            password,
        } => {
            run_sync_all(&vault_dir, metered, on_battery, &password)?;
        }
        RemoteAction::Policy {
            vault_dir,
            max_upload_kbps,
            max_download_kbps,
            wifi_only,
            charging_only,
            concurrency,
            password,
        } => {
            run_policy(
                &vault_dir,
                max_upload_kbps,
                max_download_kbps,
                wifi_only,
                charging_only,
                concurrency,
                &password,
            )?;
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
