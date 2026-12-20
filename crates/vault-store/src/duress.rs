//! Plausible-deniability Duress Password & isolated Decoy Vault space.
//!
//! Cryptographic design:
//! - The duress password is stored in `vault.header` v2 as an ordinary `ExtraSlotKind::Password`
//!   slot (indistinguishable from any backup password slot) wrapping an independent random
//!   `DecoyVMK`.
//! - Both the real vault and the decoy vault share the same opaque `chunks/` CAS directory;
//!   because each VMK derives an independent `ChunkIdKey`, their chunk IDs are cryptographically
//!   disjoint and indistinguishable on disk.
//! - The decoy index lives in its own page-AEAD-encrypted `redb` file whose filename is
//!   deterministically derived from the decoy's `LocalDbKey` (`cache_<12hex>.redb.enc`).
//! - Only the real vault's encrypted database records `duress_config_v1` (`slot_id` +
//!   `db_filename`). When unlocked with the duress password, `is_decoy()` is `true` internally
//!   and no decoy-management metadata or real-vault credentials are exposed.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vault_crypto::{Argon2Params, CryptoError, VaultKeys, VaultMasterKey};

use crate::{
    audit::AuditEvent,
    error::StoreError,
    tables::init_all_tables,
    vault::{Vault, derive_decoy_db_filename, open_encrypted_db},
};

const DURESS_META_KEY: &str = "duress_config_v1";
const INNOCUOUS_SLOT_LABEL: &str = "Backup Password";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DuressMeta {
    slot_id: [u8; 16],
    db_filename: String,
}

impl Vault {
    /// Returns `true` if this session was unlocked into the isolated decoy space.
    pub fn is_decoy(&self) -> bool {
        self.is_decoy
    }

    /// Returns `true` if a duress password / decoy space is configured on this vault.
    /// Always returns `false` inside a decoy session to preserve plausible deniability.
    pub fn has_duress_space(&self) -> bool {
        if self.is_decoy {
            return false;
        }
        self.load_duress_meta().ok().flatten().is_some()
    }

    /// Internal helper: returns the `slot_id` of the hidden decoy slot (real vault only).
    pub(crate) fn duress_slot_id(&self) -> Option<[u8; 16]> {
        if self.is_decoy {
            return None;
        }
        self.load_duress_meta().ok().flatten().map(|m| m.slot_id)
    }

    /// Configure (or replace) a duress password and isolated decoy vault space.
    ///
    /// Requires verifying `current_real_password`. Rejects if called from a decoy session
    /// or if `duress_password` is empty or collides with an existing real password.
    pub fn set_duress_password(
        &self,
        current_real_password: &[u8],
        duress_password: &[u8],
        argon2: Argon2Params,
    ) -> Result<(), StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(CryptoError::AuthenticationFailed));
        }
        if duress_password.is_empty() {
            return Err(StoreError::Crypto(CryptoError::InvalidHeader(
                "duress password cannot be empty".into(),
            )));
        }

        // Generate an independent DecoyVMK and initialize its encrypted DB
        let decoy_vmk = VaultMasterKey::generate();
        let decoy_keys = VaultKeys::derive_from_vmk(decoy_vmk.clone());
        let db_filename = derive_decoy_db_filename(decoy_keys.local_db_key());
        let decoy_db_path: PathBuf = self.root.join(&db_filename);
        let decoy_db = open_encrypted_db(decoy_db_path.clone(), decoy_keys.local_db_key().clone())?;
        init_all_tables(&decoy_db)?;
        drop(decoy_db);

        let old_meta = self.load_duress_meta()?;
        let slot_id = match self.update_header(|header| {
            let verified = header.unlock_with_password(current_real_password)?;
            if verified.vmk().as_bytes() != self.keys.vmk().as_bytes() {
                return Err(StoreError::Crypto(CryptoError::AuthenticationFailed));
            }
            if let Some(old) = &old_meta {
                header.remove_extra_slot(&old.slot_id);
            }
            // Reject if duress_password already unlocks the real vault
            if header.unlock_with_password(duress_password).is_ok() {
                return Err(StoreError::Crypto(CryptoError::InvalidHeader(
                    "duress password must differ from existing vault passwords".into(),
                )));
            }
            Ok(header.add_password_slot(
                &decoy_vmk,
                INNOCUOUS_SLOT_LABEL,
                duress_password,
                argon2,
            )?)
        }) {
            Ok(id) => id,
            Err(e) => {
                let _ = fs::remove_file(&decoy_db_path);
                return Err(e);
            }
        };

        if let Some(old) = old_meta {
            let old_path = self.root.join(&old.db_filename);
            if old_path.exists() {
                let _ = fs::remove_file(old_path);
            }
        }

        let meta = DuressMeta {
            slot_id,
            db_filename,
        };
        let bytes =
            postcard::to_allocvec(&meta).map_err(|e| StoreError::Serialization(e.to_string()))?;
        self.save_sync_meta_blob(DURESS_META_KEY, &bytes)?;
        let _ = self.record_audit(
            AuditEvent::DuressConfigured,
            "user",
            "Configured duress password & isolated decoy space",
        );
        Ok(())
    }

    /// Remove the configured duress password slot and delete the decoy database file.
    pub fn clear_duress_password(&self) -> Result<bool, StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(CryptoError::AuthenticationFailed));
        }
        let Some(meta) = self.load_duress_meta()? else {
            return Ok(false);
        };

        self.update_header(|header| {
            header.remove_extra_slot(&meta.slot_id);
            Ok(())
        })?;

        let decoy_path = self.root.join(&meta.db_filename);
        if decoy_path.exists() {
            let _ = fs::remove_file(decoy_path);
        }
        self.delete_sync_meta_blob(DURESS_META_KEY)?;
        let _ = self.record_audit(
            AuditEvent::DuressCleared,
            "user",
            "Removed duress password & decoy space",
        );
        Ok(true)
    }

    fn load_duress_meta(&self) -> Result<Option<DuressMeta>, StoreError> {
        let Some(bytes) = self.load_sync_meta_blob(DURESS_META_KEY)? else {
            return Ok(None);
        };
        let meta =
            postcard::from_bytes(&bytes).map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(Some(meta))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use crate::Vault;

    #[test]
    fn duress_password_opens_isolated_decoy_space_and_preserves_real_vault() {
        let dir = tempdir().unwrap();
        let (real, _) = Vault::init(
            dir.path(),
            b"real-secret-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let real_rec = real
            .import_reader("/secrets/passport.txt", "text/plain", &b"REAL PASSPORT"[..])
            .unwrap();
        assert!(!real.is_decoy());
        assert!(!real.has_duress_space());

        // Rejects identical password
        assert!(
            real.set_duress_password(
                b"real-secret-pw",
                b"real-secret-pw",
                Argon2Params::fast_for_tests()
            )
            .is_err()
        );

        // Configure duress password
        real.set_duress_password(
            b"real-secret-pw",
            b"duress-decoy-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        assert!(real.has_duress_space());
        // Hidden decoy slot is filtered from ordinary extra slots list
        assert!(real.list_extra_slots().is_empty());
        drop(real);

        // Unlocking with duress password opens isolated decoy vault with zero real files
        let decoy = Vault::open_with_password(dir.path(), b"duress-decoy-pw").unwrap();
        assert!(decoy.is_decoy());
        assert!(!decoy.has_duress_space());
        assert!(decoy.list_files().unwrap().is_empty());

        // Import an innocuous decoy file and verify decoy integrity
        let decoy_rec = decoy
            .import_reader("/notes/groceries.txt", "text/plain", &b"milk, eggs"[..])
            .unwrap();
        assert_eq!(decoy.list_files().unwrap().len(), 1);
        assert!(decoy.verify_all().unwrap().is_ok());

        // Decoy session cannot mutate real vault header
        assert!(
            decoy
                .change_password_verified(
                    b"duress-decoy-pw",
                    b"hacked",
                    Argon2Params::fast_for_tests()
                )
                .is_err()
        );
        assert!(decoy.clear_duress_password().is_err());
        drop(decoy);

        // Re-unlock real vault: real data intact, decoy file invisible
        let real2 = Vault::open_with_password(dir.path(), b"real-secret-pw").unwrap();
        assert!(!real2.is_decoy());
        assert!(real2.has_duress_space());
        let real_files = real2.list_files().unwrap();
        assert_eq!(real_files.len(), 1);
        assert_eq!(real_files[0].uuid(), real_rec.uuid());
        assert!(real2.get_file(decoy_rec.uuid()).unwrap().is_none());
        assert!(real2.verify_all().unwrap().is_ok());

        // Clearing duress space invalidates duress password
        assert!(real2.clear_duress_password().unwrap());
        assert!(!real2.has_duress_space());
        drop(real2);
        assert!(Vault::open_with_password(dir.path(), b"duress-decoy-pw").is_err());
    }
}
