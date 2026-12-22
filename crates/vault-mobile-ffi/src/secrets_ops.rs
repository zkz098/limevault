//! UniFFI mobile APIs for Password Manager & MFA (TOTP/HOTP/Recovery Codes).

use uuid::Uuid;
use vault_crypto::{
    OtpConfig, PasswordGenOptions, build_otpauth_uri, estimate_password_strength,
    generate_passphrase, generate_password, generate_totp_now,
};
use vault_store::{SecretEntry, SecretKind};

use crate::{error::MobileError, session::VaultSession};

/// Password / MFA entry DTO for mobile clients.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretEntryDto {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    /// `otpauth://...` URI if MFA is configured, or `None`.
    pub totp_uri: Option<String>,
    pub recovery_codes: Vec<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub strength_score: u8,
    pub updated_at: i64,
}

impl SecretEntryDto {
    pub fn from_entry(e: &SecretEntry) -> Self {
        let (strength_score, _) = estimate_password_strength(&e.password);
        Self {
            id: e.id().to_string(),
            kind: e.kind.as_str().to_string(),
            title: e.title.clone(),
            username: e.username.clone(),
            password: e.password.clone(),
            urls: e.urls.clone(),
            totp_uri: e.totp.as_ref().map(build_otpauth_uri),
            recovery_codes: e.recovery_codes.clone(),
            notes: e.notes.clone(),
            tags: e.tags.clone(),
            favorite: e.favorite,
            strength_score,
            updated_at: e.updated_at,
        }
    }
}

/// Live TOTP/HOTP code DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TotpCodeDto {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
}

/// Password & MFA security hygiene audit summary DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretAuditDto {
    pub total_entries: u32,
    pub total_logins: u32,
    pub total_mfa: u32,
    pub weak_ids: Vec<String>,
    pub reused_count: u32,
    pub missing_mfa_ids: Vec<String>,
}

#[uniffi::export]
impl VaultSession {
    pub fn list_secrets(&self) -> Result<Vec<SecretEntryDto>, MobileError> {
        self.ensure_open()?;
        let entries = self.vault_ref().list_secrets(false)?;
        Ok(entries.iter().map(SecretEntryDto::from_entry).collect())
    }

    pub fn search_secrets(&self, query: String) -> Result<Vec<SecretEntryDto>, MobileError> {
        self.ensure_open()?;
        let entries = self.vault_ref().search_secrets(&query)?;
        Ok(entries.iter().map(SecretEntryDto::from_entry).collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_secret(
        &self,
        id: Option<String>,
        kind: String,
        title: String,
        username: String,
        password: String,
        urls: Vec<String>,
        totp_input: Option<String>,
        recovery_codes: Vec<String>,
        notes: String,
        tags: Vec<String>,
        favorite: bool,
    ) -> Result<SecretEntryDto, MobileError> {
        self.ensure_open()?;
        let mut entry = SecretEntry::new_login(title, username, password);
        entry.kind = SecretKind::parse(&kind);
        if let Some(raw_id) = id.filter(|s| !s.trim().is_empty()) {
            let uuid =
                Uuid::parse_str(raw_id.trim()).map_err(|_| MobileError::InvalidArgument {
                    reason: format!("invalid secret UUID: {raw_id}"),
                })?;
            entry.secret_id = *uuid.as_bytes();
        }
        entry.urls = urls;
        entry.recovery_codes = recovery_codes;
        entry.notes = notes;
        entry.tags = tags;
        entry.favorite = favorite;
        if let Some(raw_otp) = totp_input.filter(|s| !s.trim().is_empty()) {
            let otp = OtpConfig::from_uri_or_secret(&raw_otp, &entry.title, &entry.username)
                .map_err(|e| MobileError::InvalidArgument {
                    reason: e.to_string(),
                })?;
            entry.totp = Some(otp);
        }
        let saved = self.vault_ref().upsert_secret(entry)?;
        Ok(SecretEntryDto::from_entry(&saved))
    }

    pub fn delete_secret(&self, secret_id: String) -> Result<bool, MobileError> {
        self.ensure_open()?;
        let uuid = Uuid::parse_str(secret_id.trim()).map_err(|_| MobileError::InvalidArgument {
            reason: format!("invalid secret UUID: {secret_id}"),
        })?;
        Ok(self.vault_ref().delete_secret_permanently(uuid)?)
    }

    pub fn generate_totp_for_secret(&self, secret_id: String) -> Result<TotpCodeDto, MobileError> {
        self.ensure_open()?;
        let uuid = Uuid::parse_str(secret_id.trim()).map_err(|_| MobileError::InvalidArgument {
            reason: format!("invalid secret UUID: {secret_id}"),
        })?;
        let Some(entry) = self.vault_ref().get_secret(uuid)? else {
            return Err(MobileError::NotFound { reason: secret_id });
        };
        let otp = entry.totp.as_ref().ok_or_else(|| MobileError::NotFound {
            reason: "totp".into(),
        })?;
        let code = generate_totp_now(otp).map_err(|e| MobileError::InvalidArgument {
            reason: e.to_string(),
        })?;
        Ok(TotpCodeDto {
            code: code.code,
            remaining_secs: code.remaining_secs,
            period: code.period,
        })
    }

    pub fn generate_random_password(&self, length: u32, symbols: bool) -> String {
        generate_password(&PasswordGenOptions {
            length: length as usize,
            symbols,
            ..Default::default()
        })
    }

    pub fn generate_random_passphrase(&self, words: u32) -> String {
        generate_passphrase(words as usize, "-")
    }

    pub fn audit_secrets(&self) -> Result<SecretAuditDto, MobileError> {
        let a = self.vault_ref().audit_secrets()?;
        Ok(SecretAuditDto {
            total_entries: a.total_entries as u32,
            total_logins: a.total_logins as u32,
            total_mfa: a.total_mfa as u32,
            weak_ids: a.weak_ids.into_iter().map(|u| u.to_string()).collect(),
            reused_count: a.reused_groups.len() as u32,
            missing_mfa_ids: a
                .missing_mfa_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
        })
    }

    pub fn export_secrets_json(&self) -> Result<String, MobileError> {
        self.ensure_open()?;
        Ok(self.vault_ref().export_secrets_json()?)
    }

    pub fn import_secrets_json(&self, json: String) -> Result<u32, MobileError> {
        self.ensure_open()?;
        Ok(self.vault_ref().import_secrets_json(&json)? as u32)
    }

    pub fn export_secrets_csv(&self) -> Result<String, MobileError> {
        self.ensure_open()?;
        Ok(self.vault_ref().export_secrets_csv()?)
    }

    pub fn import_secrets_csv(&self, csv: String) -> Result<u32, MobileError> {
        self.ensure_open()?;
        Ok(self.vault_ref().import_secrets_csv(&csv)? as u32)
    }

    pub fn find_secrets_for_origin(
        &self,
        origin: String,
    ) -> Result<Vec<SecretEntryDto>, MobileError> {
        self.ensure_open()?;
        let entries = self.vault_ref().find_secrets_for_origin(&origin)?;
        Ok(entries.iter().map(SecretEntryDto::from_entry).collect())
    }

    pub fn match_android_autofill(
        &self,
        package_name: String,
        web_domain: Option<String>,
    ) -> Result<Vec<SecretEntryDto>, MobileError> {
        self.ensure_open()?;
        let entries = self
            .vault_ref()
            .match_autofill_secrets(web_domain.as_deref(), Some(package_name.as_str()))?;
        Ok(entries.iter().map(SecretEntryDto::from_entry).collect())
    }

    /// Decode an `otpauth://` TOTP/HOTP URI from a QR code image (PNG/JPEG/WebP).
    pub fn decode_otpauth_qr_image(&self, image_bytes: Vec<u8>) -> Result<String, MobileError> {
        let (uri, _cfg) =
            vault_media::decode_otpauth_from_image_bytes(&image_bytes).map_err(|e| {
                MobileError::InvalidArgument {
                    reason: e.to_string(),
                }
            })?;
        Ok(uri)
    }

    /// Render the `otpauth://` QR code of a secret as PNG bytes for easy device transfer.
    pub fn render_otpauth_qr_png(&self, secret_id: String) -> Result<Vec<u8>, MobileError> {
        let uuid = Uuid::parse_str(secret_id.trim()).map_err(|_| MobileError::InvalidArgument {
            reason: format!("invalid secret UUID: {secret_id}"),
        })?;
        let Some(entry) = self.vault_ref().get_secret(uuid)? else {
            return Err(MobileError::NotFound { reason: secret_id });
        };
        let otp = entry.totp.as_ref().ok_or_else(|| MobileError::NotFound {
            reason: "totp".into(),
        })?;
        let uri = build_otpauth_uri(otp);
        vault_media::render_qr_png(&uri, 6).map_err(|e| MobileError::InvalidArgument {
            reason: e.to_string(),
        })
    }

    /// Generate a printable A4 Emergency Recovery Kit PDF (optionally including the MFA & Recovery Codes appendix).
    pub fn export_recovery_kit_pdf(
        &self,
        recovery_key: String,
        include_mfa: bool,
    ) -> Result<Vec<u8>, MobileError> {
        let mfa_items = if include_mfa {
            let entries = self.vault_ref().list_secrets(false)?;
            vault_media::mfa_backup_items_from_secrets(&entries)
        } else {
            Vec::new()
        };
        let opts = vault_media::RecoveryKitPdfOptions {
            vault_label: self.vault_ref().root().display().to_string(),
            created_date: today_iso_date(),
            recovery_key,
        };
        vault_media::generate_recovery_kit_pdf(&opts, &mfa_items).map_err(|e| {
            MobileError::InvalidArgument {
                reason: e.to_string(),
            }
        })
    }

    /// Generate a printable A4 Shamir M-of-N Threshold Share Pack PDF (1 page per share).
    pub fn export_shamir_shares_pdf(
        &self,
        threshold: u8,
        shares: Vec<String>,
    ) -> Result<Vec<u8>, MobileError> {
        let label = self.vault_ref().root().display().to_string();
        vault_media::generate_shamir_shares_pdf(&label, &today_iso_date(), threshold, &shares)
            .map_err(|e| MobileError::InvalidArgument {
                reason: e.to_string(),
            })
    }

    /// Generate a standalone printable A4 MFA & Recovery Codes backup PDF.
    pub fn export_mfa_backup_pdf(&self) -> Result<Vec<u8>, MobileError> {
        let entries = self.vault_ref().list_secrets(false)?;
        let items = vault_media::mfa_backup_items_from_secrets(&entries);
        let label = self.vault_ref().root().display().to_string();
        vault_media::generate_mfa_backup_pdf(&label, &today_iso_date(), &items).map_err(|e| {
            MobileError::InvalidArgument {
                reason: e.to_string(),
            }
        })
    }
}

fn today_iso_date() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    // Civil date from Unix epoch days (Howard Hinnant's algorithm)
    let z = days as i64 + 719_468;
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
