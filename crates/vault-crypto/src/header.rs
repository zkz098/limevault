use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    header_aead::{
        HEADER_MAGIC_V1, HEADER_MAGIC_V2, derive_fido2_kek, derive_keyfile_kek, sanitize_label,
        unwrap_extra_vmk, unwrap_primary_vmk, wrap_extra_vmk, wrap_primary_vmk,
    },
    keys::{
        KeyEncryptionKey, RecoveryKey, VaultKeys, VaultMasterKey, random_bytes_16, random_bytes_32,
    },
};

pub use crate::header_aead::{
    HEADER_VERSION_V1, HEADER_VERSION_V2, KeySlot, generate_keyfile_bytes,
};

const SLOT_PASSWORD: u8 = 1;
const SLOT_RECOVERY: u8 = 2;
const SLOT_KEYFILE: u8 = 3;
const SLOT_EXTRA_PASSWORD: u8 = 4;
const SLOT_FIDO2_HMAC: u8 = 5;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_EXTRA_SLOTS: usize = 32;

/// Argon2id parameters persisted inside `vault.header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB (default: 65536 = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost (iterations, default: 3).
    pub t_cost: u32,
    /// Parallelism lanes (default: 4).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl Argon2Params {
    /// Lightweight parameters strictly for automated unit tests.
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 4 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn derive_kek(
        &self,
        password: &[u8],
        salt: &[u8; 32],
    ) -> Result<KeyEncryptionKey, CryptoError> {
        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(password, salt, &mut *out)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        Ok(KeyEncryptionKey::from_bytes(*out))
    }
}

/// Type and KDF parameters of a v2 dynamic key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExtraSlotKind {
    /// Unlock using an arbitrary keyfile (its BLAKE3 digest combined with a 32-byte random salt).
    Keyfile { salt: [u8; 32] },
    /// Additional password slot with independent salt and Argon2id parameters.
    Password {
        salt: [u8; 32],
        argon2: Argon2Params,
    },
    /// Hardware security key (FIDO2 / WebAuthn `hmac-secret` extension).
    Fido2HmacSecret {
        rp_id: String,
        credential_id: Vec<u8>,
        salt: [u8; 32],
    },
}

/// A v2 dynamic key slot wrapping the same Vault Master Key (`VMK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraKeySlot {
    pub slot_id: [u8; 16],
    pub label: String,
    pub kind: ExtraSlotKind,
    pub wrapped: KeySlot,
}

impl ExtraKeySlot {
    pub fn is_keyfile(&self) -> bool {
        matches!(self.kind, ExtraSlotKind::Keyfile { .. })
    }

    pub fn is_fido2(&self) -> bool {
        matches!(self.kind, ExtraSlotKind::Fido2HmacSecret { .. })
    }
}

#[derive(Serialize, Deserialize)]
struct VaultHeaderV1Wire {
    version: u16,
    vault_id: [u8; 16],
    kdf_salt: [u8; 32],
    argon2: Argon2Params,
    password_slot: KeySlot,
    recovery_slot: KeySlot,
}

#[derive(Serialize, Deserialize)]
struct VaultHeaderV2Wire {
    version: u16,
    vault_id: [u8; 16],
    kdf_salt: [u8; 32],
    argon2: Argon2Params,
    password_slot: KeySlot,
    recovery_slot: KeySlot,
    extra_slots: Vec<ExtraKeySlot>,
}

/// Persistent header stored in `<vault-root>/vault.header`.
///
/// Supports reading legacy v1 (`PVLT\x00\x01`) headers losslessly and creating/upgrading
/// to v2 (`PVLT\x00\x02`) headers with dynamic multi-slot authentication (Keyfile / extra passwords).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub kdf_salt: [u8; 32],
    pub argon2: Argon2Params,
    pub password_slot: KeySlot,
    pub recovery_slot: KeySlot,
    pub extra_slots: Vec<ExtraKeySlot>,
}

impl VaultHeader {
    /// Create a brand-new v2 vault header, generating fresh `vault_id`, `VMK`, and `RecoveryKey`.
    pub fn create(
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<(Self, VaultKeys, RecoveryKey), CryptoError> {
        Self::create_with_version(HEADER_VERSION_V2, password, argon2)
    }

    /// Create a legacy v1 vault header (primarily for backward-compatibility testing).
    pub fn create_v1(
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<(Self, VaultKeys, RecoveryKey), CryptoError> {
        Self::create_with_version(HEADER_VERSION_V1, password, argon2)
    }

    fn create_with_version(
        version: u16,
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<(Self, VaultKeys, RecoveryKey), CryptoError> {
        let vault_id = random_bytes_16();
        let kdf_salt = random_bytes_32();
        let vmk = VaultMasterKey::generate();
        let recovery_key = RecoveryKey::generate();

        let password_kek = argon2.derive_kek(password, &kdf_salt)?;
        let recovery_kek = recovery_key.derive_kek();

        let password_slot = wrap_primary_vmk(&password_kek, &vmk, &vault_id, SLOT_PASSWORD)?;
        let recovery_slot = wrap_primary_vmk(&recovery_kek, &vmk, &vault_id, SLOT_RECOVERY)?;

        let header = Self {
            version,
            vault_id,
            kdf_salt,
            argon2,
            password_slot,
            recovery_slot,
            extra_slots: Vec::new(),
        };
        let keys = VaultKeys::derive_from_vmk(vmk);
        Ok((header, keys, recovery_key))
    }

    /// Unlock the vault using the primary master password (or any enrolled extra password slot).
    pub fn unlock_with_password(&self, password: &[u8]) -> Result<VaultKeys, CryptoError> {
        let kek = self.argon2.derive_kek(password, &self.kdf_salt)?;
        if let Ok(vmk) =
            unwrap_primary_vmk(&kek, &self.password_slot, &self.vault_id, SLOT_PASSWORD)
        {
            return Ok(VaultKeys::derive_from_vmk(vmk));
        }

        for slot in &self.extra_slots {
            if let ExtraSlotKind::Password { salt, argon2 } = &slot.kind
                && let Ok(extra_kek) = argon2.derive_kek(password, salt)
                && let Ok(vmk) = unwrap_extra_vmk(
                    &extra_kek,
                    &slot.wrapped,
                    &self.vault_id,
                    SLOT_EXTRA_PASSWORD,
                    &slot.slot_id,
                )
            {
                return Ok(VaultKeys::derive_from_vmk(vmk));
            }
        }

        Err(CryptoError::AuthenticationFailed)
    }

    /// Unlock the vault using the high-entropy recovery key.
    pub fn unlock_with_recovery_key(
        &self,
        recovery_key: &RecoveryKey,
    ) -> Result<VaultKeys, CryptoError> {
        let kek = recovery_key.derive_kek();
        let vmk = unwrap_primary_vmk(&kek, &self.recovery_slot, &self.vault_id, SLOT_RECOVERY)?;
        Ok(VaultKeys::derive_from_vmk(vmk))
    }

    /// Unlock the vault using raw bytes read from an enrolled keyfile.
    pub fn unlock_with_keyfile_bytes(
        &self,
        keyfile_bytes: &[u8],
    ) -> Result<VaultKeys, CryptoError> {
        if keyfile_bytes.is_empty() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let digest = blake3::hash(keyfile_bytes);
        for slot in &self.extra_slots {
            if let ExtraSlotKind::Keyfile { salt } = &slot.kind {
                let kek = derive_keyfile_kek(salt, digest.as_bytes());
                if let Ok(vmk) = unwrap_extra_vmk(
                    &kek,
                    &slot.wrapped,
                    &self.vault_id,
                    SLOT_KEYFILE,
                    &slot.slot_id,
                ) {
                    return Ok(VaultKeys::derive_from_vmk(vmk));
                }
            }
        }
        Err(CryptoError::AuthenticationFailed)
    }

    /// Unlock the vault using a 32-byte `hmac-secret` assertion output from a FIDO2 hardware key.
    pub fn unlock_with_fido2_secret(
        &self,
        credential_id: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<VaultKeys, CryptoError> {
        if credential_id.is_empty() {
            return Err(CryptoError::AuthenticationFailed);
        }
        for slot in &self.extra_slots {
            if let ExtraSlotKind::Fido2HmacSecret {
                credential_id: slot_cred,
                salt,
                ..
            } = &slot.kind
                && slot_cred.as_slice() == credential_id
            {
                let kek = derive_fido2_kek(salt, hmac_secret);
                if let Ok(vmk) = unwrap_extra_vmk(
                    &kek,
                    &slot.wrapped,
                    &self.vault_id,
                    SLOT_FIDO2_HMAC,
                    &slot.slot_id,
                ) {
                    return Ok(VaultKeys::derive_from_vmk(vmk));
                }
            }
        }
        Err(CryptoError::AuthenticationFailed)
    }

    /// Change the primary master password by re-wrapping the existing VMK with a fresh salt and nonce.
    /// Does not require re-encrypting any stored files or database pages.
    pub fn rewrap_password(
        &mut self,
        vmk: &VaultMasterKey,
        new_password: &[u8],
        new_argon2: Argon2Params,
    ) -> Result<(), CryptoError> {
        let new_salt = random_bytes_32();
        let new_kek = new_argon2.derive_kek(new_password, &new_salt)?;
        let new_slot = wrap_primary_vmk(&new_kek, vmk, &self.vault_id, SLOT_PASSWORD)?;
        self.kdf_salt = new_salt;
        self.argon2 = new_argon2;
        self.password_slot = new_slot;
        Ok(())
    }

    /// Rotate the recovery key, replacing `recovery_slot` with a freshly generated high-entropy key.
    /// The previous recovery key immediately becomes invalid.
    pub fn rotate_recovery_key(
        &mut self,
        vmk: &VaultMasterKey,
    ) -> Result<RecoveryKey, CryptoError> {
        let new_recovery = RecoveryKey::generate();
        let recovery_kek = new_recovery.derive_kek();
        let new_slot = wrap_primary_vmk(&recovery_kek, vmk, &self.vault_id, SLOT_RECOVERY)?;
        self.recovery_slot = new_slot;
        Ok(new_recovery)
    }

    /// Enroll a keyfile as an additional unlock slot (automatically upgrades a v1 header to v2).
    pub fn add_keyfile_slot(
        &mut self,
        vmk: &VaultMasterKey,
        label: impl Into<String>,
        keyfile_bytes: &[u8],
    ) -> Result<[u8; 16], CryptoError> {
        if keyfile_bytes.is_empty() {
            return Err(CryptoError::InvalidHeader("keyfile cannot be empty".into()));
        }
        self.ensure_slot_capacity()?;
        let slot_id = random_bytes_16();
        let salt = random_bytes_32();
        let digest = blake3::hash(keyfile_bytes);
        let kek = derive_keyfile_kek(&salt, digest.as_bytes());
        let wrapped = wrap_extra_vmk(&kek, vmk, &self.vault_id, SLOT_KEYFILE, &slot_id)?;

        self.version = HEADER_VERSION_V2;
        self.extra_slots.push(ExtraKeySlot {
            slot_id,
            label: sanitize_label(label.into(), "Keyfile"),
            kind: ExtraSlotKind::Keyfile { salt },
            wrapped,
        });
        Ok(slot_id)
    }

    /// Enroll an additional password slot (automatically upgrades a v1 header to v2).
    pub fn add_password_slot(
        &mut self,
        vmk: &VaultMasterKey,
        label: impl Into<String>,
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<[u8; 16], CryptoError> {
        if password.is_empty() {
            return Err(CryptoError::InvalidHeader(
                "slot password cannot be empty".into(),
            ));
        }
        self.ensure_slot_capacity()?;
        let slot_id = random_bytes_16();
        let salt = random_bytes_32();
        let kek = argon2.derive_kek(password, &salt)?;
        let wrapped = wrap_extra_vmk(&kek, vmk, &self.vault_id, SLOT_EXTRA_PASSWORD, &slot_id)?;

        self.version = HEADER_VERSION_V2;
        self.extra_slots.push(ExtraKeySlot {
            slot_id,
            label: sanitize_label(label.into(), "Password"),
            kind: ExtraSlotKind::Password { salt, argon2 },
            wrapped,
        });
        Ok(slot_id)
    }

    /// Enroll a FIDO2 `hmac-secret` hardware security key slot (upgrades v1 header to v2).
    pub fn add_fido2_slot(
        &mut self,
        vmk: &VaultMasterKey,
        label: impl Into<String>,
        rp_id: impl Into<String>,
        credential_id: Vec<u8>,
        salt: [u8; 32],
        hmac_secret: &[u8; 32],
    ) -> Result<[u8; 16], CryptoError> {
        if credential_id.is_empty() {
            return Err(CryptoError::InvalidHeader(
                "FIDO2 credential_id cannot be empty".into(),
            ));
        }
        let rp_id = sanitize_label(rp_id.into(), "private-vault.local");
        self.ensure_slot_capacity()?;
        let slot_id = random_bytes_16();
        let kek = derive_fido2_kek(&salt, hmac_secret);
        let wrapped = wrap_extra_vmk(&kek, vmk, &self.vault_id, SLOT_FIDO2_HMAC, &slot_id)?;

        self.version = HEADER_VERSION_V2;
        self.extra_slots.push(ExtraKeySlot {
            slot_id,
            label: sanitize_label(label.into(), "Hardware Key"),
            kind: ExtraSlotKind::Fido2HmacSecret {
                rp_id,
                credential_id,
                salt,
            },
            wrapped,
        });
        Ok(slot_id)
    }

    /// Remove a dynamic key slot by `slot_id`. Returns `true` if a slot was removed.
    pub fn remove_extra_slot(&mut self, slot_id: &[u8; 16]) -> bool {
        let before = self.extra_slots.len();
        self.extra_slots.retain(|s| &s.slot_id != slot_id);
        self.extra_slots.len() != before
    }

    /// Returns `true` if at least one keyfile slot is enrolled.
    pub fn has_keyfile_slots(&self) -> bool {
        self.extra_slots.iter().any(ExtraKeySlot::is_keyfile)
    }

    /// Returns `true` if at least one FIDO2 hardware key slot is enrolled.
    pub fn has_fido2_slots(&self) -> bool {
        self.extra_slots.iter().any(ExtraKeySlot::is_fido2)
    }

    fn ensure_slot_capacity(&self) -> Result<(), CryptoError> {
        if self.extra_slots.len() >= MAX_EXTRA_SLOTS {
            return Err(CryptoError::InvalidHeader(format!(
                "maximum extra key slots ({MAX_EXTRA_SLOTS}) reached"
            )));
        }
        Ok(())
    }

    /// Serialize to binary format prefixed with version-specific magic bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let (magic, body) = match self.version {
            HEADER_VERSION_V1 => {
                if !self.extra_slots.is_empty() {
                    return Err(CryptoError::InvalidHeader(
                        "v1 header cannot contain extra key slots".into(),
                    ));
                }
                let wire = VaultHeaderV1Wire {
                    version: self.version,
                    vault_id: self.vault_id,
                    kdf_salt: self.kdf_salt,
                    argon2: self.argon2,
                    password_slot: self.password_slot.clone(),
                    recovery_slot: self.recovery_slot.clone(),
                };
                let body = postcard::to_allocvec(&wire)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?;
                (HEADER_MAGIC_V1, body)
            }
            HEADER_VERSION_V2 => {
                if self.extra_slots.len() > MAX_EXTRA_SLOTS {
                    return Err(CryptoError::InvalidHeader(
                        "header exceeds maximum allowed extra key slots".into(),
                    ));
                }
                let wire = VaultHeaderV2Wire {
                    version: self.version,
                    vault_id: self.vault_id,
                    kdf_salt: self.kdf_salt,
                    argon2: self.argon2,
                    password_slot: self.password_slot.clone(),
                    recovery_slot: self.recovery_slot.clone(),
                    extra_slots: self.extra_slots.clone(),
                };
                let body = postcard::to_allocvec(&wire)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?;
                (HEADER_MAGIC_V2, body)
            }
            v => {
                return Err(CryptoError::InvalidHeader(format!(
                    "unsupported vault header version: {v}"
                )));
            }
        };

        let total_len = magic.len() + body.len();
        if total_len > MAX_HEADER_BYTES {
            return Err(CryptoError::InvalidHeader(
                "serialized header exceeds maximum allowed size".into(),
            ));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(magic);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Deserialize and validate magic bytes and version (supports both v1 and v2 headers).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(CryptoError::InvalidHeader(
                "header exceeds maximum allowed size".into(),
            ));
        }
        if bytes.len() < HEADER_MAGIC_V1.len() {
            return Err(CryptoError::InvalidHeader(
                "missing or invalid magic bytes".into(),
            ));
        }

        let magic = &bytes[..HEADER_MAGIC_V1.len()];
        let body = &bytes[HEADER_MAGIC_V1.len()..];

        if magic == HEADER_MAGIC_V1 {
            let wire: VaultHeaderV1Wire = postcard::from_bytes(body)
                .map_err(|e| CryptoError::InvalidHeader(e.to_string()))?;
            if wire.version != HEADER_VERSION_V1 {
                return Err(CryptoError::InvalidHeader(format!(
                    "header version mismatch for v1 magic: {}",
                    wire.version
                )));
            }
            return Ok(Self {
                version: wire.version,
                vault_id: wire.vault_id,
                kdf_salt: wire.kdf_salt,
                argon2: wire.argon2,
                password_slot: wire.password_slot,
                recovery_slot: wire.recovery_slot,
                extra_slots: Vec::new(),
            });
        }

        if magic == HEADER_MAGIC_V2 {
            let wire: VaultHeaderV2Wire = postcard::from_bytes(body)
                .map_err(|e| CryptoError::InvalidHeader(e.to_string()))?;
            if wire.version != HEADER_VERSION_V2 {
                return Err(CryptoError::InvalidHeader(format!(
                    "header version mismatch for v2 magic: {}",
                    wire.version
                )));
            }
            if wire.extra_slots.len() > MAX_EXTRA_SLOTS {
                return Err(CryptoError::InvalidHeader(
                    "header exceeds maximum allowed extra key slots".into(),
                ));
            }
            return Ok(Self {
                version: wire.version,
                vault_id: wire.vault_id,
                kdf_salt: wire.kdf_salt,
                argon2: wire.argon2,
                password_slot: wire.password_slot,
                recovery_slot: wire.recovery_slot,
                extra_slots: wire.extra_slots,
            });
        }

        Err(CryptoError::InvalidHeader(
            "missing or invalid magic bytes".into(),
        ))
    }
}
