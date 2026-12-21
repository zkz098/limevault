use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use vault_crypto::{CryptoError, MetaLogKey, random_nonce_24};

const LOG_MAGIC: &[u8; 5] = b"PVLG\x01";
const SNAP_MAGIC: &[u8; 5] = b"PVSN\x01";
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
            (&nonce).into(),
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

    let nonce = XNonce::try_from(&blob[LOG_MAGIC.len()..header_len])
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let ciphertext = &blob[header_len..];
    let aad = build_log_aad(vault_id, device_id, seq);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            &nonce,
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

/// Encrypt a compacted remote CRDT snapshot with `MetaLogKey` and AAD binding `(vault_id, epoch)`.
pub fn encrypt_snapshot_blob(
    key: &MetaLogKey,
    vault_id: &[u8; 16],
    epoch: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = random_nonce_24();
    let aad = build_snapshot_aad(vault_id, epoch);

    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(SNAP_MAGIC.len() + 8 + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(SNAP_MAGIC);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and authenticate a compacted remote CRDT snapshot, returning `(epoch, plaintext)`.
pub fn decrypt_snapshot_blob(
    key: &MetaLogKey,
    vault_id: &[u8; 16],
    blob: &[u8],
) -> Result<(u64, Vec<u8>), CryptoError> {
    let header_len = SNAP_MAGIC.len() + 8 + NONCE_LEN;
    if blob.len() <= header_len || &blob[..SNAP_MAGIC.len()] != SNAP_MAGIC {
        return Err(CryptoError::AuthenticationFailed);
    }
    let epoch_bytes: [u8; 8] = blob[SNAP_MAGIC.len()..SNAP_MAGIC.len() + 8]
        .try_into()
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let epoch = u64::from_be_bytes(epoch_bytes);
    let nonce = XNonce::try_from(&blob[SNAP_MAGIC.len() + 8..header_len])
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let ciphertext = &blob[header_len..];
    let aad = build_snapshot_aad(vault_id, epoch);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok((epoch, plain))
}

fn build_snapshot_aad(vault_id: &[u8; 16], epoch: u64) -> [u8; 29] {
    let mut aad = [0u8; 29];
    aad[0..5].copy_from_slice(SNAP_MAGIC);
    aad[5..21].copy_from_slice(vault_id);
    aad[21..29].copy_from_slice(&epoch.to_be_bytes());
    aad
}
