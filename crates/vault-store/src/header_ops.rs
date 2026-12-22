//! `vault.header` v2 operations: keyfile unlock, dynamic extra key slots, and recovery key rotation.

use std::fs;
use std::path::Path;

use vault_crypto::{Argon2Params, ExtraKeySlot, RecoveryKey, VaultHeader};

use crate::{
    audit::{AuditEvent, record_audit_in_db},
    bruteforce::{check_lockout, record_failed_attempt},
    error::StoreError,
    util::write_atomic,
    vault::{HEADER_FILENAME, Vault, load_header},
};

impl Vault {
    /// Open and unlock an existing vault using an enrolled keyfile on disk.
    pub fn open_with_keyfile(
        root: impl AsRef<Path>,
        keyfile_path: impl AsRef<Path>,
    ) -> Result<Self, StoreError> {
        let keyfile_bytes = fs::read(keyfile_path.as_ref())?;
        Self::open_with_keyfile_bytes(root, &keyfile_bytes)
    }

    /// Open and unlock an existing vault using raw keyfile bytes.
    pub fn open_with_keyfile_bytes(
        root: impl AsRef<Path>,
        keyfile_bytes: &[u8],
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        check_lockout(&root)?;
        let header = load_header(&root)?;
        let keys = match header.unlock_with_keyfile_bytes(keyfile_bytes) {
            Ok(k) => k,
            Err(err) => {
                if matches!(err, vault_crypto::CryptoError::AuthenticationFailed) {
                    let _ = record_failed_attempt(&root);
                }
                return Err(err.into());
            }
        };
        Self::finish_open_with_audit(root, header, keys, AuditEvent::UnlockedKeyfile, "keyfile")
    }

    /// Inspect `vault.header` without unlocking to check if any keyfile slot is enrolled.
    pub fn peek_has_keyfile_slots(root: impl AsRef<Path>) -> Result<bool, StoreError> {
        let header = load_header(root.as_ref())?;
        Ok(header.has_keyfile_slots())
    }

    pub(crate) fn current_header(&self) -> Result<VaultHeader, StoreError> {
        self.header
            .read()
            .map(|g| g.clone())
            .map_err(|_| StoreError::Serialization("header lock poisoned".into()))
    }

    pub(crate) fn update_header<F, R>(&self, mutate: F) -> Result<R, StoreError>
    where
        F: FnOnce(&mut VaultHeader) -> Result<R, StoreError>,
    {
        let mut guard = self
            .header
            .write()
            .map_err(|_| StoreError::Serialization("header lock poisoned".into()))?;
        let mut updated = guard.clone();
        let res = mutate(&mut updated)?;
        let bytes = updated.to_bytes()?;
        write_atomic(&self.root.join(HEADER_FILENAME), &bytes)?;
        *guard = updated;
        Ok(res)
    }

    /// Return the current `vault.header` format version (`1` or `2`).
    pub fn header_version(&self) -> u16 {
        self.header.read().map(|g| g.version).unwrap_or(1)
    }

    /// Return all enrolled v2 extra key slots (keyfiles and extra password slots).
    /// Hidden duress slots are filtered out, and decoy sessions see no slots.
    pub fn list_extra_slots(&self) -> Vec<ExtraKeySlot> {
        if self.is_decoy {
            return Vec::new();
        }
        let hidden = self.duress_slot_id();
        self.header
            .read()
            .map(|g| {
                g.extra_slots
                    .iter()
                    .filter(|s| hidden.as_ref() != Some(&s.slot_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Rotate the vault's recovery key immediately (the previous recovery key becomes invalid).
    pub fn rotate_recovery_key(&self) -> Result<RecoveryKey, StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let new_recovery =
            self.update_header(|header| Ok(header.rotate_recovery_key(self.keys.vmk())?))?;
        let _ = self.record_audit(AuditEvent::RecoveryRotated, "user", "Recovery key rotated");
        Ok(new_recovery)
    }

    /// Verify `current_password` before rotating the recovery key.
    pub fn rotate_recovery_key_verified(
        &self,
        current_password: &[u8],
    ) -> Result<RecoveryKey, StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let new_recovery = self.update_header(|header| {
            let verified = header.unlock_with_password(current_password)?;
            if verified.vmk().as_bytes() != self.keys.vmk().as_bytes() {
                return Err(StoreError::Crypto(
                    vault_crypto::CryptoError::AuthenticationFailed,
                ));
            }
            Ok(header.rotate_recovery_key(self.keys.vmk())?)
        })?;
        let _ = self.record_audit(AuditEvent::RecoveryRotated, "user", "Recovery key rotated");
        Ok(new_recovery)
    }

    /// Enroll a keyfile as an additional unlock slot (automatically upgrades a v1 header to v2).
    pub fn add_keyfile_slot(
        &self,
        label: impl Into<String>,
        keyfile_bytes: &[u8],
    ) -> Result<[u8; 16], StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let label = label.into();
        let slot_id = self.update_header(|header| {
            Ok(header.add_keyfile_slot(self.keys.vmk(), &label, keyfile_bytes)?)
        })?;
        let _ = self.record_audit(
            AuditEvent::KeySlotAdded,
            "user",
            format!("Enrolled keyfile slot: {label}"),
        );
        Ok(slot_id)
    }

    /// Enroll an additional password slot (automatically upgrades a v1 header to v2).
    pub fn add_password_slot(
        &self,
        label: impl Into<String>,
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<[u8; 16], StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let label = label.into();
        let slot_id = self.update_header(|header| {
            Ok(header.add_password_slot(self.keys.vmk(), &label, password, argon2)?)
        })?;
        let _ = self.record_audit(
            AuditEvent::KeySlotAdded,
            "user",
            format!("Enrolled extra password slot: {label}"),
        );
        Ok(slot_id)
    }

    /// Revoke an enrolled v2 extra key slot by its `slot_id`.
    pub fn remove_extra_slot(&self, slot_id: &[u8; 16]) -> Result<bool, StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let removed = self.update_header(|header| Ok(header.remove_extra_slot(slot_id)))?;
        if !removed {
            return Ok(false);
        }
        let _ = record_audit_in_db(
            &self.db,
            AuditEvent::KeySlotRemoved,
            "user",
            format!("Removed key slot {}", crate::cas::encode_hex(&slot_id[..4])),
        );
        Ok(true)
    }

    /// Change the vault master password without re-encrypting stored files or the database.
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        new_argon2: Argon2Params,
    ) -> Result<(), StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        self.update_header(|header| {
            header.rewrap_password(self.keys.vmk(), new_password, new_argon2)?;
            Ok(())
        })?;
        let _ = record_audit_in_db(
            &self.db,
            AuditEvent::PasswordChanged,
            "user",
            "Master password rotated",
        );
        Ok(())
    }

    /// Verify `current_password` against the on-disk `vault.header`, then atomically
    /// re-wrap the Vault Master Key with `new_password` (safe on `&self` / `Arc<Vault>`).
    pub fn change_password_verified(
        &self,
        current_password: &[u8],
        new_password: &[u8],
        new_argon2: Argon2Params,
    ) -> Result<(), StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        self.update_header(|header| {
            let verified = header.unlock_with_password(current_password)?;
            if verified.vmk().as_bytes() != self.keys.vmk().as_bytes() {
                return Err(StoreError::Crypto(
                    vault_crypto::CryptoError::AuthenticationFailed,
                ));
            }
            header.rewrap_password(self.keys.vmk(), new_password, new_argon2)?;
            Ok(())
        })?;
        let _ = record_audit_in_db(
            &self.db,
            AuditEvent::PasswordChanged,
            "user",
            "Master password rotated",
        );
        Ok(())
    }
}
