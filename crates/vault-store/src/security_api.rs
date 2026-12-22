//! Public `Vault` methods for encrypted security audit logs and brute-force lockout policy.

use std::path::Path;

use crate::{
    audit::{
        AuditEntry, AuditEvent, clear_audit_logs_in_db, list_audit_logs_in_db, record_audit_in_db,
    },
    bruteforce::{
        BRUTE_FORCE_META_KEY, BruteForcePolicy, BruteForceStatus, load_state_policy,
        peek_lockout_status, sync_policy_to_state,
    },
    error::StoreError,
    vault::Vault,
};

impl Vault {
    /// Append an encrypted audit log entry, pruning the oldest records beyond the retention cap.
    pub fn record_audit(
        &self,
        event: AuditEvent,
        actor: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<(), StoreError> {
        record_audit_in_db(&self.db, event, actor, detail)
    }

    /// List audit log entries in descending chronological (`seq`) order.
    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        list_audit_logs_in_db(&self.db, limit)
    }

    /// Remove all existing audit log entries and record an `AuditCleared` marker.
    pub fn clear_audit_logs(&self) -> Result<u64, StoreError> {
        clear_audit_logs_in_db(&self.db)
    }

    /// Inspect current brute-force lockout status for a vault directory without unlocking.
    pub fn peek_lockout_status(root: impl AsRef<Path>) -> BruteForceStatus {
        peek_lockout_status(root.as_ref())
    }

    /// Read the brute-force protection policy stored inside the encrypted database.
    pub fn brute_force_policy(&self) -> Result<BruteForcePolicy, StoreError> {
        let Some(bytes) = self.load_sync_meta_blob(BRUTE_FORCE_META_KEY)? else {
            return Ok(load_state_policy(&self.root));
        };
        let policy: BruteForcePolicy =
            postcard::from_bytes(&bytes).map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(policy.normalized())
    }

    /// Update the brute-force protection policy (persisted in encrypted DB and `.lockout.state`).
    pub fn set_brute_force_policy(&self, policy: BruteForcePolicy) -> Result<(), StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let normalized = policy.normalized();
        let bytes = postcard::to_allocvec(&normalized)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        self.save_sync_meta_blob(BRUTE_FORCE_META_KEY, &bytes)?;
        sync_policy_to_state(&self.root, normalized);
        Ok(())
    }
}
