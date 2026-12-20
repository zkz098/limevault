//! CLI handlers for virtual encrypted drive mounting, FIDO2 keys, audit logs, and brute-force policy.

use std::path::PathBuf;
use std::sync::Arc;

use clap::Subcommand;
use vault_mount::{MountConfig, VaultMountServer};
use vault_store::{BruteForcePolicy, Fido2Driver, Libfido2CliDriver, Vault, encode_hex};

#[derive(Debug, Subcommand)]
pub enum Fido2Action {
    /// List connected FIDO2 hardware security keys
    Devices,
    /// Enroll a connected FIDO2 hardware key (hmac-secret) into vault.header
    Enroll {
        vault_dir: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long, default_value = "Hardware Key")]
        label: String,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// List enrolled FIDO2 hardware key slots in vault.header (no unlock required)
    List { vault_dir: PathBuf },
    /// Remove an enrolled FIDO2 slot by its 32-hex slot ID
    Remove {
        vault_dir: PathBuf,
        slot_id_hex: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Test unlocking the vault using a connected FIDO2 hardware key
    UnlockTest {
        vault_dir: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long)]
        pin: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// List encrypted security audit log entries
    List {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Clear existing audit log entries
    Clear {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum BruteforceAction {
    /// Show current brute-force lockout status and policy (no unlock required)
    Status { vault_dir: PathBuf },
    /// Configure brute-force protection policy
    Configure {
        vault_dir: PathBuf,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        max_attempts: Option<u32>,
        #[arg(long)]
        base_backoff: Option<u64>,
        #[arg(long)]
        max_backoff: Option<u64>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub fn run_mount(
    vault_dir: &PathBuf,
    password: &str,
    port: u16,
    read_write: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Arc::new(Vault::open_with_password(vault_dir, password.as_bytes())?);
    let mut cfg = MountConfig::random_ephemeral(!read_write);
    cfg.port = port;
    let handle = VaultMountServer::start(vault, cfg)?;
    println!("Mounted virtual encrypted drive (zero-disk-plaintext WebDAV)");
    println!("  URL:      {}", handle.url());
    println!(
        "  Mode:     {}",
        if handle.read_only() {
            "read-only"
        } else {
            "read-write"
        }
    );
    println!("  Username: {}", handle.username());
    println!("  Password: {}", handle.password());
    println!("  Hint:     {}", handle.mount_command_hint());
    println!("Press Ctrl+D / EOF (or Ctrl+C) to unmount and stop.");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(wait_for_stop_signal());
    handle.unmount();
    Ok(())
}

pub(crate) async fn wait_for_stop_signal() {
    let stdin_eof = tokio::task::spawn_blocking(|| {
        use std::io::Read;
        let mut buf = [0u8; 16];
        while std::io::stdin().read(&mut buf).unwrap_or(0) > 0 {}
    });
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = stdin_eof => {}
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = stdin_eof => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
}

pub fn run_fido2(action: Fido2Action) -> Result<(), Box<dyn std::error::Error>> {
    let driver = Libfido2CliDriver;
    match action {
        Fido2Action::Devices => {
            let devs = driver.list_devices()?;
            println!("Detected FIDO2 devices: {}", devs.len());
            for d in devs {
                println!("  {}  ({})", d.path, d.description);
            }
        }
        Fido2Action::Enroll {
            vault_dir,
            device,
            label,
            pin,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let slot_id =
                vault.enroll_fido2_with_driver(&driver, &device, &label, pin.as_deref())?;
            println!("Enrolled FIDO2 slot {} ({label})", encode_hex(&slot_id));
        }
        Fido2Action::List { vault_dir } => {
            let slots = Vault::peek_fido2_slots(&vault_dir)?;
            println!("Enrolled FIDO2 slots: {}", slots.len());
            for s in slots {
                println!(
                    "  {}  rp_id={}  {}",
                    encode_hex(&s.slot_id),
                    s.rp_id,
                    s.label
                );
            }
        }
        Fido2Action::Remove {
            vault_dir,
            slot_id_hex,
            password,
        } => {
            let slot_id = parse_hex_16(&slot_id_hex)?;
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if vault.remove_extra_slot(&slot_id)? {
                println!("Removed FIDO2 slot {slot_id_hex}");
            } else {
                println!("Slot not found: {slot_id_hex}");
            }
        }
        Fido2Action::UnlockTest {
            vault_dir,
            device,
            pin,
        } => {
            let vault =
                Vault::open_with_fido2_driver(&vault_dir, &driver, &device, pin.as_deref())?;
            let stats = vault.stats()?;
            println!(
                "FIDO2 unlock succeeded (vault_id={}, files={})",
                encode_hex(&vault.vault_id()),
                stats.file_count
            );
        }
    }
    Ok(())
}

pub fn run_audit(action: AuditAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        AuditAction::List {
            vault_dir,
            limit,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let entries = vault.list_audit_logs(limit)?;
            println!("Audit log entries: {}", entries.len());
            for e in entries {
                println!(
                    "  #{}  {}  [{}] ({}) {}",
                    e.seq,
                    e.timestamp_unix,
                    e.event.as_str(),
                    e.actor,
                    e.detail
                );
            }
        }
        AuditAction::Clear {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let removed = vault.clear_audit_logs()?;
            println!("Cleared {removed} audit log entries");
        }
    }
    Ok(())
}

pub fn run_bruteforce(action: BruteforceAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        BruteforceAction::Status { vault_dir } => {
            let st = Vault::peek_lockout_status(&vault_dir);
            println!(
                "Brute-force protection: enabled={} max_attempts={} base_backoff={}s max_backoff={}s",
                st.policy.enabled,
                st.policy.max_attempts,
                st.policy.base_backoff_secs,
                st.policy.max_backoff_secs
            );
            println!(
                "Current state: failed_attempts={} locked_remaining={}s total_lockouts={}",
                st.failed_attempts, st.locked_remaining_secs, st.total_lockouts
            );
        }
        BruteforceAction::Configure {
            vault_dir,
            enabled,
            max_attempts,
            base_backoff,
            max_backoff,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let cur = vault.brute_force_policy()?;
            let next = BruteForcePolicy {
                enabled: enabled.unwrap_or(cur.enabled),
                max_attempts: max_attempts.unwrap_or(cur.max_attempts),
                base_backoff_secs: base_backoff.unwrap_or(cur.base_backoff_secs),
                max_backoff_secs: max_backoff.unwrap_or(cur.max_backoff_secs),
            };
            vault.set_brute_force_policy(next)?;
            println!(
                "Updated brute-force policy: enabled={} max_attempts={} base={}s max={}s",
                next.enabled, next.max_attempts, next.base_backoff_secs, next.max_backoff_secs
            );
        }
    }
    Ok(())
}

fn parse_hex_16(hex: &str) -> Result<[u8; 16], Box<dyn std::error::Error>> {
    let trimmed = hex.trim();
    if trimmed.len() != 32 {
        return Err("slot ID must be 32 hex characters".into());
    }
    let mut out = [0u8; 16];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)?;
        out[i] = u8::from_str_radix(s, 16)?;
    }
    Ok(out)
}
