use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    keys::{KeyEncryptionKey, VaultMasterKey, random_bytes_32, random_nonce_24},
};

pub const HEADER_VERSION_V1: u16 = 1;
pub const HEADER_VERSION_V2: u16 = 2;

pub const MIN_ARGON2_M_COST_KIB: u32 = 4 * 1024;
pub const MAX_ARGON2_M_COST_KIB: u32 = 1024 * 1024;
pub const MIN_ARGON2_T_COST: u32 = 1;
pub const MAX_ARGON2_T_COST: u32 = 16;
pub const MIN_ARGON2_P_COST: u32 = 1;
pub const MAX_ARGON2_P_COST: u32 = 16;
const MAX_FIDO2_RP_ID_LEN: usize = 255;
const MAX_FIDO2_CRED_ID_LEN: usize = 1024;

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

    /// Validate Argon2id cost parameters against minimum security and maximum OOM bounds.
    pub fn validate(&self) -> Result<(), CryptoError> {
        validate_argon2_params(self.m_cost_kib, self.t_cost, self.p_cost)
    }

    pub(crate) fn derive_kek(
        &self,
        password: &[u8],
        salt: &[u8; 32],
    ) -> Result<KeyEncryptionKey, CryptoError> {
        self.validate()?;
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

pub(crate) fn validate_extra_slots(slots: &[ExtraKeySlot]) -> Result<(), CryptoError> {
    for slot in slots {
        match &slot.kind {
            ExtraSlotKind::Keyfile { .. } => {}
            ExtraSlotKind::Password { argon2, .. } => argon2.validate()?,
            ExtraSlotKind::Fido2HmacSecret {
                rp_id,
                credential_id,
                ..
            } => {
                validate_fido2_fields(rp_id, credential_id)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_argon2_params(
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<(), CryptoError> {
    if !(MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB).contains(&m_cost_kib) {
        return Err(CryptoError::Kdf(format!(
            "Argon2 m_cost_kib out of allowed range [{MIN_ARGON2_M_COST_KIB}..={MAX_ARGON2_M_COST_KIB}]: {m_cost_kib}"
        )));
    }
    if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&t_cost) {
        return Err(CryptoError::Kdf(format!(
            "Argon2 t_cost out of allowed range [{MIN_ARGON2_T_COST}..={MAX_ARGON2_T_COST}]: {t_cost}"
        )));
    }
    if !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&p_cost) {
        return Err(CryptoError::Kdf(format!(
            "Argon2 p_cost out of allowed range [{MIN_ARGON2_P_COST}..={MAX_ARGON2_P_COST}]: {p_cost}"
        )));
    }
    if m_cost_kib < p_cost.saturating_mul(8) {
        return Err(CryptoError::Kdf(
            "Argon2 m_cost_kib must be at least 8 * p_cost".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_fido2_fields(rp_id: &str, credential_id: &[u8]) -> Result<(), CryptoError> {
    if rp_id.is_empty()
        || rp_id.len() > MAX_FIDO2_RP_ID_LEN
        || rp_id.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(CryptoError::InvalidHeader(
            "invalid FIDO2 rp_id in header".into(),
        ));
    }
    if credential_id.is_empty() || credential_id.len() > MAX_FIDO2_CRED_ID_LEN {
        return Err(CryptoError::InvalidHeader(
            "invalid FIDO2 credential_id length in header".into(),
        ));
    }
    Ok(())
}

pub(crate) const HEADER_MAGIC_V1: &[u8; 6] = b"LVLT\x00\x01";
pub(crate) const HEADER_MAGIC_V2: &[u8; 6] = b"LVLT\x00\x02";

/// An AEAD-wrapped Vault Master Key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlot {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

const MAX_SLOT_LABEL_LEN: usize = 64;
const CTX_KEYFILE_KEK: &str = "limevault.v2.keyfile-kek";
const CTX_FIDO2_KEK: &str = "limevault.v2.fido2-hmac-kek";

/// Generate 64 cryptographically random bytes suitable for saving as a new keyfile.
pub fn generate_keyfile_bytes() -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&random_bytes_32());
    out[32..].copy_from_slice(&random_bytes_32());
    out
}

pub(crate) fn sanitize_label(raw: String, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .take(MAX_SLOT_LABEL_LEN)
        .collect();
    if cleaned.trim().is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(crate) fn derive_keyfile_kek(salt: &[u8; 32], keyfile_digest: &[u8; 32]) -> KeyEncryptionKey {
    let mut material = Zeroizing::new([0u8; 64]);
    material[..32].copy_from_slice(salt);
    material[32..].copy_from_slice(keyfile_digest);
    KeyEncryptionKey::from_bytes(blake3::derive_key(CTX_KEYFILE_KEK, &*material))
}

pub(crate) fn derive_fido2_kek(salt: &[u8; 32], hmac_secret: &[u8; 32]) -> KeyEncryptionKey {
    let mut material = Zeroizing::new([0u8; 64]);
    material[..32].copy_from_slice(salt);
    material[32..].copy_from_slice(hmac_secret);
    KeyEncryptionKey::from_bytes(blake3::derive_key(CTX_FIDO2_KEK, &*material))
}

fn primary_slot_aad(vault_id: &[u8; 16], slot_type: u8) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[0..6].copy_from_slice(HEADER_MAGIC_V1);
    aad[6..8].copy_from_slice(&HEADER_VERSION_V1.to_be_bytes());
    aad[8..24].copy_from_slice(vault_id);
    aad[24] = slot_type;
    aad
}

fn extra_slot_aad(vault_id: &[u8; 16], slot_type: u8, slot_id: &[u8; 16]) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[0..6].copy_from_slice(HEADER_MAGIC_V2);
    aad[6..8].copy_from_slice(&HEADER_VERSION_V2.to_be_bytes());
    aad[8..24].copy_from_slice(vault_id);
    aad[24] = slot_type;
    aad[25..41].copy_from_slice(slot_id);
    aad
}

pub(crate) fn wrap_primary_vmk(
    kek: &KeyEncryptionKey,
    vmk: &VaultMasterKey,
    vault_id: &[u8; 16],
    slot_type: u8,
) -> Result<KeySlot, CryptoError> {
    let aad = primary_slot_aad(vault_id, slot_type);
    wrap_vmk_with_aad(kek, vmk, &aad)
}

pub(crate) fn unwrap_primary_vmk(
    kek: &KeyEncryptionKey,
    slot: &KeySlot,
    vault_id: &[u8; 16],
    slot_type: u8,
) -> Result<VaultMasterKey, CryptoError> {
    let aad = primary_slot_aad(vault_id, slot_type);
    unwrap_vmk_with_aad(kek, slot, &aad)
}

pub(crate) fn wrap_extra_vmk(
    kek: &KeyEncryptionKey,
    vmk: &VaultMasterKey,
    vault_id: &[u8; 16],
    slot_type: u8,
    slot_id: &[u8; 16],
) -> Result<KeySlot, CryptoError> {
    let aad = extra_slot_aad(vault_id, slot_type, slot_id);
    wrap_vmk_with_aad(kek, vmk, &aad)
}

pub(crate) fn unwrap_extra_vmk(
    kek: &KeyEncryptionKey,
    slot: &KeySlot,
    vault_id: &[u8; 16],
    slot_type: u8,
    slot_id: &[u8; 16],
) -> Result<VaultMasterKey, CryptoError> {
    let aad = extra_slot_aad(vault_id, slot_type, slot_id);
    unwrap_vmk_with_aad(kek, slot, &aad)
}

fn wrap_vmk_with_aad(
    kek: &KeyEncryptionKey,
    vmk: &VaultMasterKey,
    aad: &[u8],
) -> Result<KeySlot, CryptoError> {
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let nonce = random_nonce_24();
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: vmk.as_bytes(),
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(KeySlot { nonce, ciphertext })
}

fn unwrap_vmk_with_aad(
    kek: &KeyEncryptionKey,
    slot: &KeySlot,
    aad: &[u8],
) -> Result<VaultMasterKey, CryptoError> {
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let mut plain = Zeroizing::new(
        cipher
            .decrypt(
                (&slot.nonce).into(),
                Payload {
                    msg: &slot.ciphertext,
                    aad,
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
