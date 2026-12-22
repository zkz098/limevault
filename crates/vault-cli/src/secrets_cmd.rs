//! CLI subcommands for Password Manager & MFA (TOTP/HOTP/Recovery Codes) management.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use uuid::Uuid;
use vault_crypto::{
    OtpConfig, PasswordGenOptions, build_otpauth_uri, estimate_password_strength,
    generate_passphrase, generate_password, generate_totp_now,
};
use vault_store::{SecretEntry, SecretKind, Vault};

#[derive(Debug, Subcommand)]
pub enum PassAction {
    /// List passwords and MFA entries
    List {
        vault_dir: PathBuf,
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = false)]
        mfa_only: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Add a new login or standalone MFA entry
    Add {
        vault_dir: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long, default_value_t = false)]
        generate: bool,
        #[arg(long)]
        url: Option<String>,
        /// Either an `otpauth://...` URI or a Base32 TOTP secret
        #[arg(long)]
        totp: Option<String>,
        /// Optional path to a QR code image (PNG/JPG/WebP) containing an `otpauth://` URI
        #[arg(long)]
        totp_qr: Option<PathBuf>,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Scan a TOTP/HOTP QR code image (PNG/JPG/WebP) and save it directly as an MFA entry
    ScanQr {
        vault_dir: PathBuf,
        image: PathBuf,
        #[arg(long)]
        title: Option<String>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Show details for a secret entry by UUID or title prefix
    Show {
        vault_dir: PathBuf,
        target: String,
        #[arg(long, default_value_t = false)]
        reveal: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Generate the current live TOTP/HOTP code for an entry
    Totp {
        vault_dir: PathBuf,
        target: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Generate a cryptographically random password or Diceware passphrase
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long, default_value_t = false)]
        passphrase: bool,
        #[arg(long, default_value_t = 5)]
        words: usize,
    },
    /// Run a local security hygiene audit (weak, reused, missing MFA)
    Audit {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Permanently delete a secret entry by UUID
    Delete {
        vault_dir: PathBuf,
        secret_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Export secrets to portable JSON or CSV
    Export {
        vault_dir: PathBuf,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Import secrets from native/Bitwarden JSON or CSV
    Import {
        vault_dir: PathBuf,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Export a printable A4 Emergency Recovery Kit and/or MFA & Recovery Codes backup PDF
    ExportPdf {
        vault_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Optional Base32 Recovery Key to include as Page 1 (Emergency Recovery Kit)
        #[arg(long)]
        recovery_key: Option<String>,
        /// Include MFA TOTP QR codes and Recovery Codes appendix from the vault
        #[arg(long, default_value_t = true)]
        include_mfa: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: Option<String>,
    },
    /// Export a printable A4 Shamir M-of-N Threshold Share Pack PDF (1 page per share)
    ExportSharesPdf {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        threshold: u8,
        /// Shamir shares (`PVS1-...`), repeat `--share` for each share
        #[arg(long = "share", required = true)]
        shares: Vec<String>,
        #[arg(long, default_value = "LimeVault")]
        label: String,
    },
}

pub fn run_pass(action: PassAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        PassAction::List {
            vault_dir,
            query,
            mfa_only,
            password,
        } => cmd_list(&vault_dir, query.as_deref(), mfa_only, &password),
        PassAction::Add {
            vault_dir,
            title,
            username,
            secret,
            generate,
            url,
            totp,
            totp_qr,
            notes,
            password,
        } => {
            let resolved_totp = match (totp, totp_qr) {
                (Some(t), _) => Some(t),
                (None, Some(img_path)) => {
                    let bytes = fs::read(&img_path)?;
                    let (uri, _) = vault_media::decode_otpauth_from_image_bytes(&bytes)?;
                    Some(uri)
                }
                (None, None) => None,
            };
            cmd_add(
                &vault_dir,
                title,
                username,
                secret,
                generate,
                url,
                resolved_totp,
                notes,
                &password,
            )
        }
        PassAction::ScanQr {
            vault_dir,
            image,
            title,
            password,
        } => cmd_scan_qr(&vault_dir, &image, title, &password),
        PassAction::Show {
            vault_dir,
            target,
            reveal,
            password,
        } => cmd_show(&vault_dir, &target, reveal, &password),
        PassAction::Totp {
            vault_dir,
            target,
            password,
        } => cmd_totp(&vault_dir, &target, &password),
        PassAction::Generate {
            length,
            passphrase,
            words,
        } => cmd_generate(length, passphrase, words),
        PassAction::Audit {
            vault_dir,
            password,
        } => cmd_audit(&vault_dir, &password),
        PassAction::Delete {
            vault_dir,
            secret_id,
            password,
        } => cmd_delete(&vault_dir, secret_id, &password),
        PassAction::Export {
            vault_dir,
            format,
            out,
            password,
        } => cmd_export(&vault_dir, &format, &out, &password),
        PassAction::Import {
            vault_dir,
            format,
            file,
            password,
        } => cmd_import(&vault_dir, &format, &file, &password),
        PassAction::ExportPdf {
            vault_dir,
            out,
            recovery_key,
            include_mfa,
            password,
        } => cmd_export_pdf(
            &vault_dir,
            &out,
            recovery_key,
            include_mfa,
            password.as_deref(),
        ),
        PassAction::ExportSharesPdf {
            out,
            threshold,
            shares,
            label,
        } => cmd_export_shares_pdf(&out, threshold, &shares, &label),
    }
}

fn cmd_list(
    vault_dir: &PathBuf,
    query: Option<&str>,
    mfa_only: bool,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let entries = match query {
        Some(q) => vault.search_secrets(q)?,
        None => vault.list_secrets(false)?,
    };
    for e in entries {
        if mfa_only && e.totp.is_none() {
            continue;
        }
        let mfa_tag = e
            .totp
            .as_ref()
            .map(|otp| match generate_totp_now(otp) {
                Ok(c) => format!(" [MFA {} ({}s)]", c.code, c.remaining_secs),
                Err(_) => " [MFA]".into(),
            })
            .unwrap_or_default();
        println!(
            "{}  [{}]  {}  ({}){}",
            e.id(),
            e.kind.as_str(),
            e.title,
            e.username,
            mfa_tag
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_add(
    vault_dir: &PathBuf,
    title: String,
    username: String,
    secret: Option<String>,
    generate: bool,
    url: Option<String>,
    totp: Option<String>,
    notes: String,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let login_pw = if generate {
        generate_password(&PasswordGenOptions::default())
    } else {
        secret.unwrap_or_default()
    };
    let mut entry = SecretEntry::new_login(title, username, login_pw);
    if let Some(u) = url.filter(|s| !s.trim().is_empty()) {
        entry.urls.push(u);
    }
    if let Some(raw_otp) = totp.filter(|s| !s.trim().is_empty()) {
        let otp = OtpConfig::from_uri_or_secret(&raw_otp, &entry.title, &entry.username)?;
        if entry.password.is_empty() {
            entry.kind = SecretKind::TotpOnly;
        }
        entry.totp = Some(otp);
    }
    entry.notes = notes;
    let saved = vault.upsert_secret(entry)?;
    println!("Saved secret {} ({})", saved.title, saved.id());
    Ok(())
}

fn cmd_show(
    vault_dir: &PathBuf,
    target: &str,
    reveal: bool,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let entry = resolve_secret(&vault, target)?;
    println!("ID:       {}", entry.id());
    println!("Title:    {}", entry.title);
    println!("Kind:     {}", entry.kind.as_str());
    println!("Username: {}", entry.username);
    println!(
        "Password: {}",
        if reveal {
            &entry.password
        } else {
            "••••••••"
        }
    );
    if !entry.urls.is_empty() {
        println!("URLs:     {}", entry.urls.join(", "));
    }
    if let Some(otp) = &entry.totp {
        let code = generate_totp_now(otp)?;
        println!(
            "TOTP:     {} ({}s remaining)",
            code.code, code.remaining_secs
        );
        if reveal {
            println!("OTP URI:  {}", build_otpauth_uri(otp));
        }
    }
    if !entry.notes.is_empty() {
        println!("Notes:    {}", entry.notes);
    }
    Ok(())
}

fn cmd_totp(
    vault_dir: &PathBuf,
    target: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let entry = resolve_secret(&vault, target)?;
    let otp = entry
        .totp
        .as_ref()
        .ok_or("entry does not have MFA/TOTP configured")?;
    let code = generate_totp_now(otp)?;
    println!("{} ({}s remaining)", code.code, code.remaining_secs);
    Ok(())
}

fn cmd_generate(
    length: usize,
    passphrase: bool,
    words: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let pw = if passphrase {
        generate_passphrase(words, "-")
    } else {
        generate_password(&PasswordGenOptions {
            length,
            ..Default::default()
        })
    };
    let (score, tier) = estimate_password_strength(&pw);
    println!("{pw}  (strength: {tier:?}, {score}/100)");
    Ok(())
}

fn cmd_audit(vault_dir: &PathBuf, password: &str) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let audit = vault.audit_secrets()?;
    println!(
        "Secrets: {} total ({} logins, {} with MFA)",
        audit.total_entries, audit.total_logins, audit.total_mfa
    );
    println!("Weak passwords:   {}", audit.weak_ids.len());
    println!("Reused groups:    {}", audit.reused_groups.len());
    println!("Logins w/o MFA:   {}", audit.missing_mfa_ids.len());
    Ok(())
}

fn cmd_delete(
    vault_dir: &PathBuf,
    secret_id: Uuid,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    if vault.delete_secret_permanently(secret_id)? {
        println!("Deleted secret {secret_id}");
    } else {
        println!("Secret not found: {secret_id}");
    }
    Ok(())
}

fn cmd_export(
    vault_dir: &Path,
    format: &str,
    out: &Path,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let data = match format.to_ascii_lowercase().as_str() {
        "csv" => vault.export_secrets_csv()?,
        _ => vault.export_secrets_json()?,
    };
    vault_store::write_private_file(out, data.as_bytes())?;
    println!("Exported secrets to {}", out.display());
    Ok(())
}

fn cmd_import(
    vault_dir: &PathBuf,
    format: &str,
    file: &PathBuf,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let raw = fs::read_to_string(file)?;
    let count = match format.to_ascii_lowercase().as_str() {
        "csv" => vault.import_secrets_csv(&raw)?,
        _ => vault.import_secrets_json(&raw)?,
    };
    println!("Imported {count} secret(s) from {}", file.display());
    Ok(())
}

fn cmd_scan_qr(
    vault_dir: &PathBuf,
    image: &PathBuf,
    title_override: Option<String>,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = fs::read(image)?;
    let (_uri, otp) = vault_media::decode_otpauth_from_image_bytes(&bytes)?;
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let title = title_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!otp.issuer.is_empty()).then(|| otp.issuer.clone()))
        .or_else(|| (!otp.account_name.is_empty()).then(|| otp.account_name.clone()))
        .unwrap_or_else(|| "MFA Account".into());
    let mut entry = SecretEntry::new_login(title, otp.account_name.clone(), String::new());
    entry.kind = SecretKind::TotpOnly;
    let code = generate_totp_now(&otp)?;
    entry.totp = Some(otp);
    let saved = vault.upsert_secret(entry)?;
    println!(
        "Imported TOTP QR '{}' ({}) — live code: {} ({}s remaining)",
        saved.title,
        saved.id(),
        code.code,
        code.remaining_secs
    );
    Ok(())
}

fn cmd_export_pdf(
    vault_dir: &Path,
    out: &Path,
    recovery_key: Option<String>,
    include_mfa: bool,
    password: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let label = vault_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("LimeVault")
        .to_string();
    let date = iso_today();
    let mfa_items = if include_mfa {
        if let Some(pw) = password {
            let vault = Vault::open_with_password(vault_dir, pw.as_bytes())?;
            let entries = vault.list_secrets(false)?;
            vault_media::mfa_backup_items_from_secrets(&entries)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let pdf_bytes = if let Some(rk) = recovery_key.filter(|s| !s.trim().is_empty()) {
        let opts = vault_media::RecoveryKitPdfOptions {
            vault_label: label,
            created_date: date,
            recovery_key: rk,
        };
        vault_media::generate_recovery_kit_pdf(&opts, &mfa_items)?
    } else {
        if mfa_items.is_empty() {
            return Err(
                "provide --recovery-key or unlock with --password to export MFA items".into(),
            );
        }
        vault_media::generate_mfa_backup_pdf(&label, &date, &mfa_items)?
    };
    vault_store::write_private_file(out, &pdf_bytes)?;
    println!(
        "Exported printable backup PDF to {} ({} MFA item(s))",
        out.display(),
        mfa_items.len()
    );
    Ok(())
}

fn cmd_export_shares_pdf(
    out: &Path,
    threshold: u8,
    shares: &[String],
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let pdf_bytes =
        vault_media::generate_shamir_shares_pdf(label, &iso_today(), threshold, shares)?;
    vault_store::write_private_file(out, &pdf_bytes)?;
    println!(
        "Exported {}-of-{} Shamir recovery share PDF to {}",
        threshold,
        shares.len(),
        out.display()
    );
    Ok(())
}

fn iso_today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn resolve_secret(vault: &Vault, target: &str) -> Result<SecretEntry, Box<dyn std::error::Error>> {
    if let Ok(uuid) = Uuid::parse_str(target.trim())
        && let Some(e) = vault.get_secret(uuid)?
    {
        return Ok(e);
    }
    let matches = vault.search_secrets(target)?;
    matches
        .into_iter()
        .next()
        .ok_or_else(|| format!("secret not found: {target}").into())
}
