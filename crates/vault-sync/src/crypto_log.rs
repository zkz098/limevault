use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use vault_crypto::{CryptoError, MetaLogKey, random_nonce_24};

const LOG_MAGIC: &[u8; 5] = b"PVLG\x01";
const NONCE_LEN: usize = 24;

/// Encrypt a CRDT OpLog delta with `MetaLogKey` and AAD binding `(vault_id, device_id, seq)`.
pub fn encrypt_log_blob(
    key: &MetaLogKey,
    vault_id: &[u8; 16],
    device_id: &[u8; 16],
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = random_nonce_24();
    let aad = build_log_aad(vault_id, device_id, seq);

    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(LOG_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(LOG_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and authenticate a CRDT OpLog delta, verifying `(vault_id, device_id, seq)`.
pub fn decrypt_log_blob(
    key: &MetaLogKey,
    vault_id: &[u8; 16],
    device_id: &[u8; 16],
    seq: u64,
    blob: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let header_len = LOG_MAGIC.len() + NONCE_LEN;
    if blob.len() <= header_len || &blob[..LOG_MAGIC.len()] != LOG_MAGIC {
        return Err(CryptoError::AuthenticationFailed);
    }

    let nonce = &blob[LOG_MAGIC.len()..header_len];
    let ciphertext = &blob[header_len..];
    let aad = build_log_aad(vault_id, device_id, seq);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn build_log_aad(vault_id: &[u8; 16], device_id: &[u8; 16], seq: u64) -> [u8; 45] {
    let mut aad = [0u8; 45];
    aad[0..5].copy_from_slice(LOG_MAGIC);
    aad[5..21].copy_from_slice(vault_id);
    aad[21..37].copy_from_slice(device_id);
    aad[37..45].copy_from_slice(&seq.to_be_bytes());
    aad
}
