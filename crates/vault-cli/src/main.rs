#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod autofill_host;
mod autofill_reg;
mod lifecycle_cmd;
mod mount_cmd;
mod organize_cmd;
mod p2p_cmd;
mod remote;
mod remote_multi_cmd;
mod secrets_cmd;
mod security_cmd;
mod update_cmd;

use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use uuid::Uuid;
use vault_crypto::{Argon2Params, RecoveryKey};
use vault_store::Vault;
use vault_sync::{SyncEngine, clone_from_remote, save_remote_config};

use crate::{
    autofill_host::{AutofillAction, run_autofill},
    lifecycle_cmd::{RemoteAction, StorageAction, run_remote, run_storage},
    mount_cmd::{
        AuditAction, BruteforceAction, Fido2Action, run_audit, run_bruteforce, run_fido2, run_mount,
    },
    organize_cmd::{AlbumAction, TagAction, run_album, run_tag},
    p2p_cmd::{P2pAction, run_p2p},
    remote::RemoteArgs,
    secrets_cmd::{PassAction, run_pass},
    security_cmd::{
        DuressAction, KeyfileAction, SharesAction, TrashAction, run_duress, run_keyfile, run_note,
        run_rename, run_rotate_recovery, run_shares, run_trash,
    },
    update_cmd::{UpdateAction, run_update},
};

#[derive(Debug, Parser)]
#[command(
    name = "limevault-cli",
    about = "LimeVault CLI (pure-Rust crypto, encrypted redb, media pipeline & sync)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize a new encrypted vault directory
    Init {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[arg(long, default_value_t = false)]
        fast_kdf: bool,
    },
    /// Import a local file (auto-generates EXIF/ThumbHash/thumbnails for photos)
    Import {
        vault_dir: PathBuf,
        source: PathBuf,
        #[arg(long)]
        virtual_path: Option<String>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// List stored files in the vault
    Ls {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Decrypt and export a file by UUID
    Export {
        vault_dir: PathBuf,
        file_id: Uuid,
        dest: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Delete a file by UUID and garbage-collect unreferenced chunks
    Delete {
        vault_dir: PathBuf,
        file_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Cryptographically verify all chunks and plaintext digests in the vault
    Verify {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Change master password (using current password or recovery key)
    Passwd {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: Option<String>,
        #[arg(long)]
        recovery_key: Option<String>,
        #[arg(long)]
        new_password: String,
        #[arg(long, default_value_t = false)]
        fast_kdf: bool,
    },
    /// Synchronize local vault with a zero-knowledge OpenDAL remote
    Sync {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Bootstrap a new local device replica directly from a remote vault
    CloneRemote {
        dest_vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Manage virtual albums
    Album {
        #[command(subcommand)]
        action: AlbumAction,
    },
    /// Manage file tags
    Tag {
        #[command(subcommand)]
        action: TagAction,
    },
    /// Mark or unmark a file as favorite
    Fav {
        vault_dir: PathBuf,
        file_id: Uuid,
        #[arg(long, default_value_t = false)]
        unset: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Manage Trash (soft-delete, restore, empty)
    Trash {
        #[command(subcommand)]
        action: TrashAction,
    },
    /// Manage v2 keyfile unlock slots
    Keyfile {
        #[command(subcommand)]
        action: KeyfileAction,
    },
    /// Rotate the vault recovery key (invalidates the previous recovery key)
    RotateRecovery {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Rename a file inside the vault
    Rename {
        vault_dir: PathBuf,
        file_id: Uuid,
        new_name: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// View or update the encrypted note attached to a file
    Note {
        vault_dir: PathBuf,
        file_id: Uuid,
        #[arg(long)]
        set: Option<String>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Configure or remove a duress password & isolated decoy space
    Duress {
        #[command(subcommand)]
        action: DuressAction,
    },
    /// Split or reconstruct a recovery key using M-of-N Shamir threshold shares
    Shares {
        #[command(subcommand)]
        action: SharesAction,
    },
    /// Analyze local storage usage, evict cold cache, or manage Trash expiration
    Storage {
        #[command(subcommand)]
        action: StorageAction,
    },
    /// Compact remote CRDT logs, GC remote orphan chunks, or manage sparse sync
    Remote {
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Mount the unlocked vault as a zero-disk-plaintext loopback WebDAV virtual drive
    Mount {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, default_value_t = false)]
        read_write: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Manage FIDO2 hardware security keys (hmac-secret)
    Fido2 {
        #[command(subcommand)]
        action: Fido2Action,
    },
    /// Inspect or clear encrypted security audit logs
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Inspect or configure brute-force lockout protection
    Bruteforce {
        #[command(subcommand)]
        action: BruteforceAction,
    },
    /// LAN mDNS discovery and QUIC end-to-end encrypted P2P sync
    P2p {
        #[command(subcommand)]
        action: P2pAction,
    },
    /// Password manager and MFA (TOTP/HOTP) authenticator
    Pass {
        #[command(subcommand)]
        action: PassAction,
    },
    /// Browser autofill Native Messaging Host and registration
    Autofill {
        #[command(subcommand)]
        action: AutofillAction,
    },
    /// Check for or apply post-quantum signed updates (`sigilup`)
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
}

fn is_native_messaging_launch() -> bool {
    std::env::args().nth(1).is_some_and(|arg| {
        arg.starts_with("chrome-extension://")
            || arg.ends_with("com.limevault.autofill.json")
            || arg.ends_with("com.limevault.autofill.firefox.json")
    })
}

fn main() -> ExitCode {
    if is_native_messaging_launch() {
        let vault_dir = std::env::var_os("VAULT_DIR").map(PathBuf::from);
        return match run_autofill(AutofillAction::Host { vault_dir }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Init {
            vault_dir,
            password,
            fast_kdf,
        } => cmd_init(&vault_dir, &password, fast_kdf),
        Command::Import {
            vault_dir,
            source,
            virtual_path,
            password,
        } => cmd_import(&vault_dir, &source, virtual_path.as_deref(), &password),
        Command::Ls {
            vault_dir,
            password,
        } => cmd_ls(&vault_dir, &password),
        Command::Export {
            vault_dir,
            file_id,
            dest,
            password,
        } => cmd_export(&vault_dir, file_id, &dest, &password),
        Command::Delete {
            vault_dir,
            file_id,
            password,
        } => cmd_delete(&vault_dir, file_id, &password),
        Command::Verify {
            vault_dir,
            password,
        } => cmd_verify(&vault_dir, &password),
        Command::Passwd {
            vault_dir,
            password,
            recovery_key,
            new_password,
            fast_kdf,
        } => cmd_passwd(
            &vault_dir,
            password.as_deref(),
            recovery_key.as_deref(),
            &new_password,
            fast_kdf,
        ),
        Command::Sync {
            vault_dir,
            password,
            remote,
        } => cmd_sync(&vault_dir, &password, remote),
        Command::CloneRemote {
            dest_vault_dir,
            password,
            remote,
        } => cmd_clone_remote(&dest_vault_dir, &password, remote),
        Command::Album { action } => run_album(action),
        Command::Tag { action } => run_tag(action),
        Command::Fav {
            vault_dir,
            file_id,
            unset,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            vault.set_favorite(file_id, !unset)?;
            println!(
                "{} favorite on {file_id}",
                if unset { "Removed" } else { "Set" }
            );
            Ok(())
        }
        Command::Trash { action } => run_trash(action),
        Command::Keyfile { action } => run_keyfile(action),
        Command::RotateRecovery {
            vault_dir,
            password,
        } => run_rotate_recovery(&vault_dir, &password),
        Command::Rename {
            vault_dir,
            file_id,
            new_name,
            password,
        } => run_rename(&vault_dir, file_id, &new_name, &password),
        Command::Note {
            vault_dir,
            file_id,
            set,
            password,
        } => run_note(&vault_dir, file_id, set.as_deref(), &password),
        Command::Duress { action } => run_duress(action),
        Command::Shares { action } => run_shares(action),
        Command::Storage { action } => run_storage(action),
        Command::Remote { action } => run_remote(action),
        Command::Mount {
            vault_dir,
            port,
            read_write,
            password,
        } => run_mount(&vault_dir, &password, port, read_write),
        Command::Fido2 { action } => run_fido2(action),
        Command::Audit { action } => run_audit(action),
        Command::Bruteforce { action } => run_bruteforce(action),
        Command::P2p { action } => run_p2p(action),
        Command::Pass { action } => run_pass(action),
        Command::Autofill { action } => run_autofill(action),
        Command::Update { action } => run_update(action),
    }
}

fn cmd_init(
    vault_dir: &PathBuf,
    password: &str,
    fast_kdf: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let params = if fast_kdf {
        Argon2Params::fast_for_tests()
    } else {
        Argon2Params::default()
    };
    let (_vault, recovery) = Vault::init(vault_dir, password.as_bytes(), params)?;
    println!("Initialized vault at {}", vault_dir.display());
    println!("SAVE YOUR RECOVERY KEY (shown once):");
    println!("  {}", recovery.to_display_string());
    Ok(())
}

fn cmd_import(
    vault_dir: &PathBuf,
    source: &PathBuf,
    virtual_path: Option<&str>,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let rec = vault_media::import_media_file(&vault, source, virtual_path)?;
    let media_info = rec
        .media
        .as_ref()
        .map(|m| {
            format!(
                ", {}x{}, thumb={}",
                m.width,
                m.height,
                m.thumbnail.is_some()
            )
        })
        .unwrap_or_default();
    println!(
        "Imported {} -> {} (id={}, size={} B, chunks={}{})",
        source.display(),
        rec.virtual_path,
        rec.uuid(),
        rec.plain_size,
        rec.chunks.len(),
        media_info
    );
    Ok(())
}

fn cmd_ls(vault_dir: &PathBuf, password: &str) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let files = vault.list_files()?;
    let unique_chunks = vault.unique_chunk_count()?;
    let total_plain_bytes: u64 = files.iter().map(|f| f.plain_size).sum();
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    writeln!(
        out,
        "Vault files: {} | total plain size: {} B | unique chunks: {}",
        files.len(),
        total_plain_bytes,
        unique_chunks
    )?;
    for f in files {
        writeln!(
            out,
            "  {}  {:>10} B  {:<24}  {}",
            f.uuid(),
            f.plain_size,
            f.mime_type,
            f.virtual_path
        )?;
    }
    out.flush()?;
    Ok(())
}

fn cmd_export(
    vault_dir: &PathBuf,
    file_id: Uuid,
    dest: &PathBuf,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let written = vault.export_file(file_id, dest)?;
    println!(
        "Exported {} -> {} ({} B, BLAKE3 verified)",
        file_id,
        dest.display(),
        written
    );
    Ok(())
}

fn cmd_delete(
    vault_dir: &PathBuf,
    file_id: Uuid,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    if vault.delete_file(file_id)? {
        println!("Deleted file {file_id}");
        Ok(())
    } else {
        Err(format!("file not found: {file_id}").into())
    }
}

fn cmd_verify(vault_dir: &PathBuf, password: &str) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let report = vault.verify_all()?;
    println!(
        "Verified {} files ({} chunks): {}",
        report.files_checked,
        report.chunks_checked,
        if report.is_ok() { "OK" } else { "FAILED" }
    );
    for fail in &report.failures {
        eprintln!(
            "  FAIL {} ({}): {}",
            fail.file_id, fail.virtual_path, fail.reason
        );
    }
    if !report.is_ok() {
        return Err("vault integrity check failed".into());
    }
    Ok(())
}

fn cmd_passwd(
    vault_dir: &PathBuf,
    password: Option<&str>,
    recovery_key: Option<&str>,
    new_password: &str,
    fast_kdf: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut vault = match (password, recovery_key) {
        (Some(pw), _) => Vault::open_with_password(vault_dir, pw.as_bytes())?,
        (None, Some(rk)) => {
            let parsed = RecoveryKey::from_display_string(rk)?;
            Vault::open_with_recovery_key(vault_dir, &parsed)?
        }
        (None, None) => return Err("provide either --password or --recovery-key".into()),
    };
    let params = if fast_kdf {
        Argon2Params::fast_for_tests()
    } else {
        Argon2Params::default()
    };
    vault.change_password(new_password.as_bytes(), params)?;
    println!("Password updated successfully (vault data was not re-encrypted).");
    Ok(())
}

fn cmd_sync(
    vault_dir: &PathBuf,
    password: &str,
    remote: RemoteArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = remote.into_remote_config()?;
    let vault = Arc::new(Vault::open_with_password(vault_dir, password.as_bytes())?);
    save_remote_config(&vault, &cfg)?;
    let engine = SyncEngine::from_config(vault, &cfg)?;

    let rt = tokio::runtime::Runtime::new()?;
    let report = rt.block_on(engine.sync())?;
    println!(
        "Sync complete ({}): pushed_logs={}, pulled_logs={}, uploaded_chunks={}, downloaded_chunks={}, upserted_files={}, deleted_files={}",
        cfg.display_summary(),
        report.pushed_logs,
        report.pulled_logs,
        report.uploaded_chunks,
        report.downloaded_chunks,
        report.upserted_files,
        report.deleted_files
    );
    Ok(())
}

fn cmd_clone_remote(
    dest_vault_dir: &PathBuf,
    password: &str,
    remote: RemoteArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = remote.into_remote_config()?;
    let rt = tokio::runtime::Runtime::new()?;
    let (_vault, report) =
        rt.block_on(clone_from_remote(dest_vault_dir, password.as_bytes(), &cfg))?;
    println!(
        "Cloned remote ({}) -> {}: pulled_logs={}, downloaded_chunks={}, upserted_files={}",
        cfg.display_summary(),
        dest_vault_dir.display(),
        report.pulled_logs,
        report.downloaded_chunks,
        report.upserted_files
    );
    Ok(())
}
