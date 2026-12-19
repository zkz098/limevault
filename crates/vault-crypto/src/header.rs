use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    keys::{
        KeyEncryptionKey, RecoveryKey, VaultKeys, VaultMasterKey, random_bytes_16, random_bytes_32,
        random_nonce_24,
    },
};

const HEADER_MAGIC: &[u8; 6] = b"PVLT\x00\x01";
const HEADER_VERSION: u16 = 1;
const SLOT_PASSWORD: u8 = 1;
const SLOT_RECOVERY: u8 = 2;
const MAX_HEADER_BYTES: usize = 16 * 1024;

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

/// An AEAD-wrapped Vault Master Key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlot {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Persistent header stored in `<vault-root>/vault.header`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub kdf_salt: [u8; 32],
    pub argon2: Argon2Params,
    pub password_slot: KeySlot,
    pub recovery_slot: KeySlot,
}

impl VaultHeader {
    /// Create a brand-new vault header, generating fresh `vault_id`, `VMK`, and `RecoveryKey`.
    pub fn create(
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<(Self, VaultKeys, RecoveryKey), CryptoError> {
        let vault_id = random_bytes_16();
        let kdf_salt = random_bytes_32();
        let vmk = VaultMasterKey::generate();
        let recovery_key = RecoveryKey::generate();

        let password_kek = argon2.derive_kek(password, &kdf_salt)?;
        let recovery_kek = recovery_key.derive_kek();

        let password_slot = wrap_vmk(&password_kek, &vmk, &vault_id, SLOT_PASSWORD)?;
        let recovery_slot = wrap_vmk(&recovery_kek, &vmk, &vault_id, SLOT_RECOVERY)?;

        let header = Self {
            version: HEADER_VERSION,
            vault_id,
            kdf_salt,
            argon2,
            password_slot,
            recovery_slot,
        };
        let keys = VaultKeys::derive_from_vmk(vmk);
        Ok((header, keys, recovery_key))
    }

    /// Unlock the vault using the user's master password.
    pub fn unlock_with_password(&self, password: &[u8]) -> Result<VaultKeys, CryptoError> {
        let kek = self.argon2.derive_kek(password, &self.kdf_salt)?;
        let vmk = unwrap_vmk(&kek, &self.password_slot, &self.vault_id, SLOT_PASSWORD)?;
        Ok(VaultKeys::derive_from_vmk(vmk))
    }

    /// Unlock the vault using the high-entropy recovery key.
    pub fn unlock_with_recovery_key(
        &self,
        recovery_key: &RecoveryKey,
    ) -> Result<VaultKeys, CryptoError> {
        let kek = recovery_key.derive_kek();
        let vmk = unwrap_vmk(&kek, &self.recovery_slot, &self.vault_id, SLOT_RECOVERY)?;
        Ok(VaultKeys::derive_from_vmk(vmk))
    }

    /// Change the master password by re-wrapping the existing VMK with a fresh salt and nonce.
    /// Does not require re-encrypting any stored files or database pages.
    pub fn rewrap_password(
        &mut self,
        vmk: &VaultMasterKey,
        new_password: &[u8],
        new_argon2: Argon2Params,
    ) -> Result<(), CryptoError> {
        let new_salt = random_bytes_32();
        let new_kek = new_argon2.derive_kek(new_password, &new_salt)?;
        let new_slot = wrap_vmk(&new_kek, vmk, &self.vault_id, SLOT_PASSWORD)?;
        self.kdf_salt = new_salt;
        self.argon2 = new_argon2;
        self.password_slot = new_slot;
        Ok(())
    }

    /// Serialize to binary format prefixed with magic bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let body =
            postcard::to_allocvec(self).map_err(|e| CryptoError::Serialization(e.to_string()))?;
        let mut out = Vec::with_capacity(HEADER_MAGIC.len() + body.len());
        out.extend_from_slice(HEADER_MAGIC);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Deserialize and validate magic bytes and version.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(CryptoError::InvalidHeader(
                "header exceeds maximum allowed size".into(),
            ));
        }
        if bytes.len() < HEADER_MAGIC.len() || &bytes[..HEADER_MAGIC.len()] != HEADER_MAGIC {
            return Err(CryptoError::InvalidHeader(
                "missing or invalid magic bytes".into(),
            ));
        }
        let header: Self = postcard::from_bytes(&bytes[HEADER_MAGIC.len()..])
            .map_err(|e| CryptoError::InvalidHeader(e.to_string()))?;
        if header.version != HEADER_VERSION {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported vault header version: {}",
                header.version
            )));
        }
        Ok(header)
    }
}

fn slot_aad(vault_id: &[u8; 16], slot_type: u8) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[0..6].copy_from_slice(HEADER_MAGIC);
    aad[6..8].copy_from_slice(&HEADER_VERSION.to_be_bytes());
    aad[8..24].copy_from_slice(vault_id);
    aad[24] = slot_type;
    aad
}

fn wrap_vmk(
    kek: &KeyEncryptionKey,
    vmk: &VaultMasterKey,
    vault_id: &[u8; 16],
    slot_type: u8,
) -> Result<KeySlot, CryptoError> {
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let nonce = random_nonce_24();
    let aad = slot_aad(vault_id, slot_type);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: vmk.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(KeySlot { nonce, ciphertext })
}

fn unwrap_vmk(
    kek: &KeyEncryptionKey,
    slot: &KeySlot,
    vault_id: &[u8; 16],
    slot_type: u8,
) -> Result<VaultMasterKey, CryptoError> {
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let aad = slot_aad(vault_id, slot_type);
    let mut plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&slot.nonce),
                Payload {
                    msg: &slot.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    let bytes: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidHeader("wrapped VMK has invalid length".into()))?;
    plain.clear();
    Ok(VaultMasterKey::from_bytes(bytes))
}
