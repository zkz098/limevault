//! UniFFI security, duress, keyfile, audit log, and brute-force exports on `VaultSession`.

use vault_crypto::{Argon2Params, ExtraSlotKind};
use vault_store::{BruteForcePolicy, Vault, encode_hex};
use zeroize::Zeroizing;

use crate::error::MobileError;
use crate::session::VaultSession;
use crate::types::{AuditLogItem, BruteForcePolicyDto, KeySlotInfo, VerifyReportDto};

#[uniffi::export]
impl VaultSession {
    pub fn is_decoy(&self) -> bool {
        self.vault.is_decoy()
    }

    pub fn has_duress_space(&self) -> bool {
        self.vault.has_duress_space()
    }

    pub fn set_duress_password(
        &self,
        current_real_password: String,
        duress_password: String,
    ) -> Result<(), MobileError> {
        self.ensure_open()?;
        let real_pw = Zeroizing::new(current_real_password);
        let duress_pw = Zeroizing::new(duress_password);
        self.vault.set_duress_password(
            real_pw.as_bytes(),
            duress_pw.as_bytes(),
            Argon2Params::default(),
        )?;
        Ok(())
    }

    pub fn clear_duress_password(&self) -> Result<bool, MobileError> {
        self.ensure_open()?;
        Ok(self.vault.clear_duress_password()?)
    }

    pub fn rotate_recovery_key(&self, current_password: String) -> Result<String, MobileError> {
        self.ensure_open()?;
        let pw = Zeroizing::new(current_password);
        let new_key = self.vault.rotate_recovery_key_verified(pw.as_bytes())?;
        Ok(new_key.to_display_string())
    }

    pub fn list_extra_slots(&self) -> Vec<KeySlotInfo> {
        self.vault
            .list_extra_slots()
            .into_iter()
            .map(|slot| {
                let kind = match slot.kind {
                    ExtraSlotKind::Keyfile { .. } => "keyfile",
                    ExtraSlotKind::Password { .. } => "password",
                    ExtraSlotKind::Fido2HmacSecret { .. } => "fido2",
                };
                KeySlotInfo {
                    slot_id_hex: encode_hex(&slot.slot_id),
                    label: slot.label,
                    kind: kind.to_string(),
                }
            })
            .collect()
    }

    pub fn add_keyfile_slot(
        &self,
        label: String,
        keyfile_bytes: Vec<u8>,
    ) -> Result<String, MobileError> {
        self.ensure_open()?;
        let kf = Zeroizing::new(keyfile_bytes);
        let slot_id = self.vault.add_keyfile_slot(label, &kf)?;
        Ok(encode_hex(&slot_id))
    }

    pub fn remove_extra_slot(&self, slot_id_hex: String) -> Result<bool, MobileError> {
        self.ensure_open()?;
        let slot_id = parse_hex_16(&slot_id_hex)?;
        Ok(self.vault.remove_extra_slot(&slot_id)?)
    }

    pub fn list_audit_logs(&self, limit: u32) -> Result<Vec<AuditLogItem>, MobileError> {
        let entries = self.vault.list_audit_logs(limit as usize)?;
        Ok(entries
            .into_iter()
            .map(|e| AuditLogItem {
                seq: e.seq,
                timestamp_unix: e.timestamp_unix,
                event: e.event.as_str().to_string(),
                actor: e.actor,
                detail: e.detail,
            })
            .collect())
    }

    pub fn clear_audit_logs(&self) -> Result<u64, MobileError> {
        Ok(self.vault.clear_audit_logs()?)
    }

    pub fn get_brute_force_policy(&self) -> Result<BruteForcePolicyDto, MobileError> {
        let p = self.vault.brute_force_policy()?;
        Ok(BruteForcePolicyDto {
            enabled: p.enabled,
            max_attempts: p.max_attempts,
            base_backoff_secs: p.base_backoff_secs,
            max_backoff_secs: p.max_backoff_secs,
        })
    }

    pub fn set_brute_force_policy(&self, policy: BruteForcePolicyDto) -> Result<(), MobileError> {
        self.vault.set_brute_force_policy(BruteForcePolicy {
            enabled: policy.enabled,
            max_attempts: policy.max_attempts,
            base_backoff_secs: policy.base_backoff_secs,
            max_backoff_secs: policy.max_backoff_secs,
        })?;
        Ok(())
    }

    /// Cryptographically verify every file and derivative chunk in the vault.
    pub fn verify_all_integrity(&self) -> Result<VerifyReportDto, MobileError> {
        let report = self.vault.verify_all()?;
        let failed_count = report.failures.len() as u64;
        let failure_samples = report
            .failures
            .into_iter()
            .take(10)
            .map(|f| format!("{}: {}", f.virtual_path, f.reason))
            .collect();
        Ok(VerifyReportDto {
            files_checked: report.files_checked,
            chunks_checked: report.chunks_checked,
            failed_count,
            failure_samples,
        })
    }
}

pub(crate) fn parse_hex_16(hex: &str) -> Result<[u8; 16], MobileError> {
    let trimmed = hex.trim();
    if trimmed.len() != 32 {
        return Err(MobileError::InvalidArgument {
            reason: "slot ID must be 32 hex chars".into(),
        });
    }
    let mut out = [0u8; 16];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| MobileError::InvalidArgument {
            reason: "invalid hex".into(),
        })?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| MobileError::InvalidArgument {
            reason: "invalid hex".into(),
        })?;
    }
    Ok(out)
}

pub(crate) fn build_lockout_dto(vault_dir: &str) -> crate::types::LockoutStatusDto {
    let st = Vault::peek_lockout_status(vault_dir);
    crate::types::LockoutStatusDto {
        failed_attempts: st.failed_attempts,
        locked_remaining_secs: st.locked_remaining_secs,
        total_lockouts: st.total_lockouts,
        policy: BruteForcePolicyDto {
            enabled: st.policy.enabled,
            max_attempts: st.policy.max_attempts,
            base_backoff_secs: st.policy.base_backoff_secs,
            max_backoff_secs: st.policy.max_backoff_secs,
        },
    }
}
