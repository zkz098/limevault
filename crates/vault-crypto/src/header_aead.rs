use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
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

pub(crate) const HEADER_MAGIC_V1: &[u8; 6] = b"PVLT\x00\x01";
pub(crate) const HEADER_MAGIC_V2: &[u8; 6] = b"PVLT\x00\x02";

/// An AEAD-wrapped Vault Master Key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlot {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

const MAX_SLOT_LABEL_LEN: usize = 64;
const CTX_KEYFILE_KEK: &str = "private-vault.v2.keyfile-kek";
const CTX_FIDO2_KEK: &str = "private-vault.v2.fido2-hmac-kek";

/// Generate 64 cryptographically random bytes suitable for saving as a new keyfile.
pub fn generate_keyfile_bytes() -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&random_bytes_32());
    out[32..].copy_from_slice(&random_bytes_32());
    out
}

pub(crate) fn sanitize_label(raw: String, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    trimmed.chars().take(MAX_SLOT_LABEL_LEN).collect()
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
            XNonce::from_slice(&nonce),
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
                XNonce::from_slice(&slot.nonce),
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
