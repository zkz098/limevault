//! Encrypted Password Manager & MFA (TOTP/HOTP/Recovery Codes) storage in `vault-store`.
//!
//! All entries live inside the page-level AEAD-encrypted `redb` database (`SECRETS_TABLE`)
//! and automatically inherit Duress decoy isolation, audit logging, and Loro CRDT sync.

use foldhash::{HashMap, HashMapExt};
use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_crypto::{
    OtpConfig, OtpKind, PasswordStrength, estimate_password_strength, generate_totp_now,
};

use crate::{
    audit::{AuditEvent, record_audit_in_db},
    error::StoreError,
    tables::SECRETS_TABLE,
    util::unix_now,
    vault::Vault,
};

const MAX_PASSWORD_HISTORY: usize = 10;

/// Category of a stored secret entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SecretKind {
    #[default]
    Login,
    TotpOnly,
    SecureNote,
    Card,
}

impl SecretKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::TotpOnly => "totp",
            Self::SecureNote => "note",
            Self::Card => "card",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "totp" | "mfa" | "otp" | "totp_only" => Self::TotpOnly,
            "note" | "secure_note" => Self::SecureNote,
            "card" | "payment" => Self::Card,
            _ => Self::Login,
        }
    }
}

/// Historical password entry retained when a login's password is rotated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: i64,
}

/// User-defined key/value field attached to a secret entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub label: String,
    pub value: String,
    pub hidden: bool,
}

/// Persisted encrypted password / MFA / secure-note entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntry {
    pub secret_id: [u8; 16],
    pub kind: SecretKind,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub totp: Option<OtpConfig>,
    pub recovery_codes: Vec<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub custom_fields: Vec<CustomField>,
    pub favorite: bool,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub created_at: i64,
    pub updated_at: i64,
    pub trashed_at: Option<i64>,
}

impl SecretEntry {
    /// Create a new login entry with a fresh UUIDv7 identifier.
    pub fn new_login(
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        let now = unix_now();
        Self {
            secret_id: *Uuid::now_v7().as_bytes(),
            kind: SecretKind::Login,
            title: title.into(),
            username: username.into(),
            password: password.into(),
            urls: Vec::new(),
            totp: None,
            recovery_codes: Vec::new(),
            notes: String::new(),
            tags: Vec::new(),
            custom_fields: Vec::new(),
            favorite: false,
            password_history: Vec::new(),
            created_at: now,
            updated_at: now,
            trashed_at: None,
        }
    }

    /// Create a standalone MFA (TOTP/HOTP) authenticator entry.
    pub fn new_totp_only(title: impl Into<String>, otp: OtpConfig) -> Self {
        let now = unix_now();
        let account = otp.account_name.clone();
        Self {
            secret_id: *Uuid::now_v7().as_bytes(),
            kind: SecretKind::TotpOnly,
            title: title.into(),
            username: account,
            password: String::new(),
            urls: Vec::new(),
            totp: Some(otp),
            recovery_codes: Vec::new(),
            notes: String::new(),
            tags: Vec::new(),
            custom_fields: Vec::new(),
            favorite: false,
            password_history: Vec::new(),
            created_at: now,
            updated_at: now,
            trashed_at: None,
        }
    }

    pub fn id(&self) -> Uuid {
        Uuid::from_bytes(self.secret_id)
    }

    pub fn is_trashed(&self) -> bool {
        self.trashed_at.is_some()
    }

    pub fn matches_query(&self, needle_lower: &str) -> bool {
        if needle_lower.is_empty() {
            return true;
        }
        if self.title.to_lowercase().contains(needle_lower)
            || self.username.to_lowercase().contains(needle_lower)
            || self.notes.to_lowercase().contains(needle_lower)
        {
            return true;
        }
        if self
            .urls
            .iter()
            .any(|u| u.to_lowercase().contains(needle_lower))
        {
            return true;
        }
        if self
            .tags
            .iter()
            .any(|t| t.to_lowercase().contains(needle_lower))
        {
            return true;
        }
        if let Some(otp) = &self.totp
            && (otp.issuer.to_lowercase().contains(needle_lower)
                || otp.account_name.to_lowercase().contains(needle_lower))
        {
            return true;
        }
        false
    }
}

/// Password & MFA security hygiene audit summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretAuditSummary {
    pub total_entries: usize,
    pub total_logins: usize,
    pub total_mfa: usize,
    pub weak_ids: Vec<Uuid>,
    pub reused_groups: Vec<Vec<Uuid>>,
    pub missing_mfa_ids: Vec<Uuid>,
}

impl Vault {
    /// Insert or update a secret entry, recording password history on rotation.
    pub fn upsert_secret(&self, mut entry: SecretEntry) -> Result<SecretEntry, StoreError> {
        if entry.title.trim().is_empty() {
            return Err(StoreError::InvalidArgument(
                "secret title cannot be empty".into(),
            ));
        }
        if let Some(otp) = &entry.totp {
            otp.validate()?;
        }
        let now = unix_now();
        let existing = self.get_secret(entry.id())?;
        let is_new = existing.is_none();

        if let Some(prev) = existing {
            entry.created_at = prev.created_at;
            if entry.password_history.is_empty() {
                entry.password_history = prev.password_history;
            }
            if !prev.password.is_empty() && prev.password != entry.password {
                entry.password_history.insert(
                    0,
                    PasswordHistoryEntry {
                        password: prev.password,
                        changed_at: now,
                    },
                );
                entry.password_history.truncate(MAX_PASSWORD_HISTORY);
            }
        } else if entry.created_at == 0 {
            entry.created_at = now;
        }
        entry.updated_at = now;

        let encoded =
            postcard::to_allocvec(&entry).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(SECRETS_TABLE)?;
            table.insert(&entry.secret_id, encoded.as_slice())?;
        }
        write_txn.commit()?;

        let event = if is_new {
            AuditEvent::SecretCreated
        } else {
            AuditEvent::SecretUpdated
        };
        let _ = record_audit_in_db(&self.db, event, "vault", entry.title.clone());
        Ok(entry)
    }

    /// Fetch a single secret entry by UUID.
    pub fn get_secret(&self, id: Uuid) -> Result<Option<SecretEntry>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SECRETS_TABLE)?;
        let Some(bytes) = table.get(id.as_bytes())? else {
            return Ok(None);
        };
        let entry: SecretEntry = postcard::from_bytes(bytes.value())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(Some(entry))
    }

    /// List secret entries sorted with favorites first, then most recently updated.
    pub fn list_secrets(&self, include_trashed: bool) -> Result<Vec<SecretEntry>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SECRETS_TABLE)?;
        let mut out = Vec::new();
        for res in table.iter()? {
            let (_, val) = res?;
            let entry: SecretEntry = postcard::from_bytes(val.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            if include_trashed || !entry.is_trashed() {
                out.push(entry);
            }
        }
        out.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.title.cmp(&b.title))
        });
        Ok(out)
    }

    /// Search active (non-trashed) secrets by title, username, URL, tags, notes, or OTP issuer.
    pub fn search_secrets(&self, query: &str) -> Result<Vec<SecretEntry>, StoreError> {
        let needle = query.trim().to_lowercase();
        let all = self.list_secrets(false)?;
        Ok(all
            .into_iter()
            .filter(|e| e.matches_query(&needle))
            .collect())
    }

    /// Soft-delete a secret entry (moves to Trash).
    pub fn trash_secret(&self, id: Uuid) -> Result<bool, StoreError> {
        let Some(mut entry) = self.get_secret(id)? else {
            return Ok(false);
        };
        entry.trashed_at = Some(unix_now());
        self.upsert_secret(entry)?;
        Ok(true)
    }

    /// Restore a soft-deleted secret entry from Trash.
    pub fn restore_secret(&self, id: Uuid) -> Result<bool, StoreError> {
        let Some(mut entry) = self.get_secret(id)? else {
            return Ok(false);
        };
        entry.trashed_at = None;
        self.upsert_secret(entry)?;
        Ok(true)
    }

    /// Permanently delete a secret entry from the encrypted database.
    pub fn delete_secret_permanently(&self, id: Uuid) -> Result<bool, StoreError> {
        let existing_title = self.get_secret(id)?.map(|e| e.title);
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut table = write_txn.open_table(SECRETS_TABLE)?;
            table.remove(id.as_bytes())?.is_some()
        };
        write_txn.commit()?;
        if removed {
            let _ = record_audit_in_db(
                &self.db,
                AuditEvent::SecretDeleted,
                "vault",
                existing_title.unwrap_or_else(|| id.to_string()),
            );
        }
        Ok(removed)
    }

    /// Advance the counter for an HOTP entry, persist it, and return the newly generated code.
    pub fn increment_hotp_counter(&self, id: Uuid) -> Result<Option<String>, StoreError> {
        let Some(mut entry) = self.get_secret(id)? else {
            return Ok(None);
        };
        let Some(otp) = entry.totp.as_mut() else {
            return Ok(None);
        };
        if otp.kind != OtpKind::Hotp {
            let code = generate_totp_now(otp)?.code;
            return Ok(Some(code));
        }
        otp.counter = otp.counter.saturating_add(1);
        let code = generate_totp_now(otp)?.code;
        self.upsert_secret(entry)?;
        Ok(Some(code))
    }

    /// Audit active secrets for weak passwords, reused passwords (via BLAKE3 hash grouping),
    /// and logins without MFA configured.
    pub fn audit_secrets(&self) -> Result<SecretAuditSummary, StoreError> {
        let entries = self.list_secrets(false)?;
        let mut summary = SecretAuditSummary {
            total_entries: entries.len(),
            ..Default::default()
        };
        let mut pw_groups: HashMap<[u8; 32], Vec<Uuid>> = HashMap::new();

        for entry in &entries {
            if entry.totp.is_some() {
                summary.total_mfa += 1;
            }
            if entry.kind == SecretKind::Login {
                summary.total_logins += 1;
                if entry.totp.is_none() {
                    summary.missing_mfa_ids.push(entry.id());
                }
                if !entry.password.is_empty() {
                    let (_, tier) = estimate_password_strength(&entry.password);
                    if matches!(tier, PasswordStrength::Weak | PasswordStrength::Fair) {
                        summary.weak_ids.push(entry.id());
                    }
                    let digest = *blake3::hash(entry.password.as_bytes()).as_bytes();
                    pw_groups.entry(digest).or_default().push(entry.id());
                }
            }
        }
        for (_, group) in pw_groups {
            if group.len() > 1 {
                summary.reused_groups.push(group);
            }
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::{Argon2Params, OtpConfig};

    use super::*;

    #[test]
    fn secrets_crud_history_and_audit_work() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"master-pass", Argon2Params::fast_for_tests()).unwrap();

        let mut e1 = SecretEntry::new_login("GitHub", "alice@example.com", "weak123");
        e1.urls.push("https://github.com".into());
        e1.totp = Some(OtpConfig::new_totp("JBSWY3DPEHPK3PXP", "GitHub", "alice").unwrap());
        let saved1 = vault.upsert_secret(e1).unwrap();

        let mut updated1 = saved1.clone();
        updated1.password = "reused-pass-99".into();
        let saved1b = vault.upsert_secret(updated1).unwrap();
        assert_eq!(saved1b.password_history.len(), 1);
        assert_eq!(saved1b.password_history[0].password, "weak123");

        let e2 = SecretEntry::new_login("GitLab", "alice", "reused-pass-99");
        vault.upsert_secret(e2).unwrap();

        let found = vault.search_secrets("github").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id(), saved1.id());

        let audit = vault.audit_secrets().unwrap();
        assert_eq!(audit.total_logins, 2);
        assert_eq!(audit.total_mfa, 1);
        assert_eq!(audit.reused_groups.len(), 1);
        assert_eq!(audit.reused_groups[0].len(), 2);
        assert_eq!(audit.missing_mfa_ids.len(), 1);

        assert!(vault.trash_secret(saved1.id()).unwrap());
        assert_eq!(vault.list_secrets(false).unwrap().len(), 1);
        assert!(vault.restore_secret(saved1.id()).unwrap());
        assert_eq!(vault.list_secrets(false).unwrap().len(), 2);
        assert!(vault.delete_secret_permanently(saved1.id()).unwrap());
        assert_eq!(vault.list_secrets(true).unwrap().len(), 1);
    }
}
