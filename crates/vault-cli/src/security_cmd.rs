use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use uuid::Uuid;
use vault_crypto::{
    Argon2Params, ExtraSlotKind, RecoveryKey, RecoveryShare, combine_recovery_shares,
    generate_keyfile_bytes, split_recovery_key,
};
use vault_store::{Vault, encode_hex};

pub fn run_passwd(
    vault_dir: &Path,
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

#[derive(Debug, Subcommand)]
pub enum TrashAction {
    /// Move a file to Trash (soft-delete)
    Put {
        vault_dir: PathBuf,
        file_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Restore a file from Trash back to the active library
    Restore {
        vault_dir: PathBuf,
        file_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// List files currently in Trash
    Ls {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Permanently delete all files in Trash and GC chunks
    Empty {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub(crate) fn resolve_cli_secret(
    raw: String,
    from_stdin: bool,
) -> Result<zeroize::Zeroizing<String>, Box<dyn std::error::Error>> {
    if from_stdin || raw == "-" {
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        if line.is_empty() {
            return Err("empty password read from stdin".into());
        }
        return Ok(line);
    }
    Ok(zeroize::Zeroizing::new(raw))
}

#[derive(Debug, Subcommand)]
pub enum KeyfileAction {
    /// Generate a new 64-byte random keyfile and enroll it into vault.header (v2)
    Generate {
        vault_dir: PathBuf,
        output_path: PathBuf,
        #[arg(long, default_value = "Keyfile")]
        label: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Enroll an existing file on disk as a keyfile unlock slot
    Add {
        vault_dir: PathBuf,
        keyfile_path: PathBuf,
        #[arg(long, default_value = "Keyfile")]
        label: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// List all enrolled v2 extra key slots
    Ls {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Revoke an extra key slot by its hex slot ID
    Rm {
        vault_dir: PathBuf,
        slot_id_hex: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub fn run_trash(action: TrashAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        TrashAction::Put {
            vault_dir,
            file_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if vault.trash_file(file_id)? {
                println!("Moved {file_id} to Trash");
            } else {
                return Err(format!("file not found or already in Trash: {file_id}").into());
            }
        }
        TrashAction::Restore {
            vault_dir,
            file_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if vault.restore_file(file_id)? {
                println!("Restored {file_id} from Trash");
            } else {
                return Err(format!("file not in Trash: {file_id}").into());
            }
        }
        TrashAction::Ls {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let items = vault.list_trashed_files()?;
            println!("Trash items: {}", items.len());
            for (rec, ts) in items {
                println!("  {}  trashed_at={}  {}", rec.uuid(), ts, rec.virtual_path);
            }
        }
        TrashAction::Empty {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let removed = vault.empty_trash()?;
            println!("Permanently deleted {removed} file(s) from Trash");
        }
    }
    Ok(())
}

pub fn run_keyfile(action: KeyfileAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        KeyfileAction::Generate {
            vault_dir,
            output_path,
            label,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let bytes = zeroize::Zeroizing::new(generate_keyfile_bytes());
            vault_store::write_private_file(&output_path, &*bytes)?;
            let slot_id = match vault.add_keyfile_slot(label, &*bytes) {
                Ok(id) => id,
                Err(e) => {
                    let _ = fs::remove_file(&output_path);
                    return Err(e.into());
                }
            };
            println!(
                "Generated keyfile at {} and enrolled slot {} (header v{})",
                output_path.display(),
                encode_hex(&slot_id),
                vault.header_version()
            );
        }
        KeyfileAction::Add {
            vault_dir,
            keyfile_path,
            label,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let bytes = fs::read(&keyfile_path)?;
            let slot_id = vault.add_keyfile_slot(label, &bytes)?;
            println!(
                "Enrolled keyfile {} as slot {} (header v{})",
                keyfile_path.display(),
                encode_hex(&slot_id),
                vault.header_version()
            );
        }
        KeyfileAction::Ls {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let slots = vault.list_extra_slots();
            println!(
                "Header v{} | extra slots: {}",
                vault.header_version(),
                slots.len()
            );
            for slot in slots {
                let kind = match slot.kind {
                    ExtraSlotKind::Keyfile { .. } => "keyfile",
                    ExtraSlotKind::Password { .. } => "password",
                    ExtraSlotKind::Fido2HmacSecret { .. } => "fido2",
                };
                println!(
                    "  {}  [{kind:<8}]  {}",
                    encode_hex(&slot.slot_id),
                    slot.label
                );
            }
        }
        KeyfileAction::Rm {
            vault_dir,
            slot_id_hex,
            password,
        } => {
            let slot_id = parse_hex_16(&slot_id_hex)?;
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if vault.remove_extra_slot(&slot_id)? {
                println!("Removed key slot {slot_id_hex}");
            } else {
                return Err(format!("key slot not found: {slot_id_hex}").into());
            }
        }
    }
    Ok(())
}

pub fn run_rotate_recovery(
    vault_dir: &PathBuf,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let new_key = vault.rotate_recovery_key_verified(password.as_bytes())?;
    println!("Rotated recovery key (previous recovery key is now invalid):");
    println!("  {}", new_key.to_display_string());
    Ok(())
}

pub fn run_rename(
    vault_dir: &PathBuf,
    file_id: Uuid,
    new_name: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    match vault.rename_file(file_id, new_name)? {
        Some(rec) => {
            println!("Renamed {file_id} -> {}", rec.virtual_path);
            Ok(())
        }
        None => Err(format!("file not found: {file_id}").into()),
    }
}

pub fn run_note(
    vault_dir: &PathBuf,
    file_id: Uuid,
    note: Option<&str>,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    if let Some(text) = note {
        let ann = vault.set_note(file_id, text)?;
        println!("Updated note for {file_id}: {:?}", ann.note);
    } else {
        let ann = vault.get_annotation(file_id)?;
        println!("{}", ann.note);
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

#[derive(Debug, Subcommand)]
pub enum DuressAction {
    /// Configure or replace the duress password & isolated decoy space
    Set {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[arg(long)]
        duress_password: String,
        #[arg(long, default_value_t = false)]
        fast_kdf: bool,
    },
    /// Show whether a duress decoy space is configured
    Status {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Remove the duress password slot and delete the decoy database
    Clear {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SharesAction {
    /// Split a recovery key into M-of-N Shamir threshold shares
    Split {
        #[arg(long)]
        recovery_key: String,
        #[arg(long, default_value_t = 2)]
        threshold: u8,
        #[arg(long, default_value_t = 3)]
        total: u8,
    },
    /// Reconstruct a recovery key from M Shamir shares
    Combine {
        #[arg(required = true)]
        shares: Vec<String>,
    },
}

pub fn run_duress(action: DuressAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        DuressAction::Set {
            vault_dir,
            password,
            duress_password,
            fast_kdf,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let params = if fast_kdf {
                Argon2Params::fast_for_tests()
            } else {
                Argon2Params::default()
            };
            vault.set_duress_password(password.as_bytes(), duress_password.as_bytes(), params)?;
            println!("Configured duress password & isolated decoy space.");
        }
        DuressAction::Status {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            println!(
                "Duress decoy space: {}",
                if vault.has_duress_space() {
                    "configured"
                } else {
                    "not configured"
                }
            );
        }
        DuressAction::Clear {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if vault.clear_duress_password()? {
                println!("Removed duress password and deleted decoy space.");
            } else {
                println!("No duress space was configured.");
            }
        }
    }
    Ok(())
}

pub fn run_shares(action: SharesAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        SharesAction::Split {
            recovery_key,
            threshold,
            total,
        } => {
            let key = RecoveryKey::from_display_string(&recovery_key)?;
            let shares = split_recovery_key(&key, threshold, total)?;
            println!("Generated {total} shares (any {threshold} required to reconstruct):");
            for s in shares {
                println!("  {}", s.to_display_string());
            }
        }
        SharesAction::Combine { shares } => {
            let parsed: Vec<RecoveryShare> = shares
                .iter()
                .map(|s| RecoveryShare::from_display_string(s))
                .collect::<Result<_, _>>()?;
            let key = combine_recovery_shares(&parsed)?;
            println!("Reconstructed recovery key:");
            println!("  {}", key.to_display_string());
        }
    }
    Ok(())
}
