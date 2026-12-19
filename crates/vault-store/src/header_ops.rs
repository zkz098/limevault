//! `vault.header` v2 operations: keyfile unlock, dynamic extra key slots, and recovery key rotation.

use std::fs;
use std::path::Path;

use vault_crypto::{Argon2Params, ExtraKeySlot, RecoveryKey, VaultHeader};

use crate::{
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
        let header = load_header(&root)?;
        let keys = header.unlock_with_keyfile_bytes(keyfile_bytes)?;
        Self::finish_open(root, header, keys)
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

    pub(crate) fn persist_header(&self, updated: VaultHeader) -> Result<(), StoreError> {
        let bytes = updated.to_bytes()?;
        write_atomic(&self.root.join(HEADER_FILENAME), &bytes)?;
        if let Ok(mut guard) = self.header.write() {
            *guard = updated;
        }
        Ok(())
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
        let mut header = self.current_header()?;
        let new_recovery = header.rotate_recovery_key(self.keys.vmk())?;
        self.persist_header(header)?;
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
        let mut header = load_header(&self.root)?;
        let _ = header.unlock_with_password(current_password)?;
        let new_recovery = header.rotate_recovery_key(self.keys.vmk())?;
        self.persist_header(header)?;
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
        let mut header = self.current_header()?;
        let slot_id = header.add_keyfile_slot(self.keys.vmk(), label, keyfile_bytes)?;
        self.persist_header(header)?;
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
        let mut header = self.current_header()?;
        let slot_id = header.add_password_slot(self.keys.vmk(), label, password, argon2)?;
        self.persist_header(header)?;
        Ok(slot_id)
    }

    /// Revoke an enrolled v2 extra key slot by its `slot_id`.
    pub fn remove_extra_slot(&self, slot_id: &[u8; 16]) -> Result<bool, StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let mut header = self.current_header()?;
        if !header.remove_extra_slot(slot_id) {
            return Ok(false);
        }
        self.persist_header(header)?;
        Ok(true)
    }
}
