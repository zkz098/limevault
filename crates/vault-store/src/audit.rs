//! Encrypted local security audit log stored inside `redb`.

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use serde::{Deserialize, Serialize};

use crate::{error::StoreError, tables::AUDIT_LOG_TABLE, util::unix_now};

const MAX_AUDIT_ENTRIES: usize = 1000;

/// Security-relevant events recorded in the encrypted `audit_log` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEvent {
    VaultCreated,
    UnlockedPassword,
    UnlockedRecovery,
    UnlockedKeyfile,
    UnlockedHardwareKey,
    UnlockedBiometric,
    UnlockFailed,
    PasswordChanged,
    RecoveryRotated,
    KeySlotAdded,
    KeySlotRemoved,
    DuressConfigured,
    DuressCleared,
    MountStarted,
    MountStopped,
    BruteForceLockout,
    AuditCleared,
    SecretCreated,
    SecretUpdated,
    SecretDeleted,
}

impl AuditEvent {
    /// Stable short identifier for UI/CLI rendering and serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VaultCreated => "vault_created",
            Self::UnlockedPassword => "unlocked_password",
            Self::UnlockedRecovery => "unlocked_recovery",
            Self::UnlockedKeyfile => "unlocked_keyfile",
            Self::UnlockedHardwareKey => "unlocked_hardware_key",
            Self::UnlockedBiometric => "unlocked_biometric",
            Self::UnlockFailed => "unlock_failed",
            Self::PasswordChanged => "password_changed",
            Self::RecoveryRotated => "recovery_rotated",
            Self::KeySlotAdded => "key_slot_added",
            Self::KeySlotRemoved => "key_slot_removed",
            Self::DuressConfigured => "duress_configured",
            Self::DuressCleared => "duress_cleared",
            Self::MountStarted => "mount_started",
            Self::MountStopped => "mount_stopped",
            Self::BruteForceLockout => "brute_force_lockout",
            Self::AuditCleared => "audit_cleared",
            Self::SecretCreated => "secret_created",
            Self::SecretUpdated => "secret_updated",
            Self::SecretDeleted => "secret_deleted",
        }
    }
}

/// Single persisted audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix: i64,
    pub event: AuditEvent,
    pub actor: String,
    pub detail: String,
}

pub(crate) fn record_audit_in_db(
    db: &Database,
    event: AuditEvent,
    actor: impl Into<String>,
    detail: impl Into<String>,
) -> Result<(), StoreError> {
    let write_txn = db.begin_write()?;
    {
        let mut table = write_txn.open_table(AUDIT_LOG_TABLE)?;
        let next_seq = table
            .iter()?
            .next_back()
            .transpose()?
            .map(|(k, _)| k.value().saturating_add(1))
            .unwrap_or(1);
        let entry = AuditEntry {
            seq: next_seq,
            timestamp_unix: unix_now(),
            event,
            actor: actor.into(),
            detail: detail.into(),
        };
        let bytes =
            postcard::to_allocvec(&entry).map_err(|e| StoreError::Serialization(e.to_string()))?;
        table.insert(next_seq, bytes.as_slice())?;

        let count = table.len()? as usize;
        if count > MAX_AUDIT_ENTRIES {
            let excess = count - MAX_AUDIT_ENTRIES;
            let old_keys: Vec<u64> = table
                .iter()?
                .take(excess)
                .map(|res| res.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()?;
            for k in old_keys {
                table.remove(k)?;
            }
        }
    }
    write_txn.commit()?;
    Ok(())
}

pub(crate) fn list_audit_logs_in_db(
    db: &Database,
    limit: usize,
) -> Result<Vec<AuditEntry>, StoreError> {
    let read_txn = db.begin_read()?;
    let table = read_txn.open_table(AUDIT_LOG_TABLE)?;
    let cap = if limit == 0 { usize::MAX } else { limit };
    let mut out = Vec::new();
    for res in table.iter()?.rev() {
        if out.len() >= cap {
            break;
        }
        let (_, val) = res?;
        let entry: AuditEntry = postcard::from_bytes(val.value())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        out.push(entry);
    }
    Ok(out)
}

pub(crate) fn clear_audit_logs_in_db(db: &Database) -> Result<u64, StoreError> {
    let removed = {
        let write_txn = db.begin_write()?;
        let count = {
            let mut table = write_txn.open_table(AUDIT_LOG_TABLE)?;
            let keys: Vec<u64> = table
                .iter()?
                .map(|res| res.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()?;
            let count = keys.len() as u64;
            for k in keys {
                table.remove(k)?;
            }
            count
        };
        write_txn.commit()?;
        count
    };
    record_audit_in_db(
        db,
        AuditEvent::AuditCleared,
        "user",
        format!("Cleared {removed} previous audit entries"),
    )?;
    Ok(removed)
}
