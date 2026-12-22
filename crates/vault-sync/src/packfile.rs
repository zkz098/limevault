//! Immutable zero-knowledge remote Packfile format (`.lvpack` / `LVPK\x01`) for small chunks.
//!
//! Bundles small encrypted chunks (`<= 512 KiB`) into Hot Packs (`packs/hot/`) for thumbnails
//! and Cold Packs (`packs/cold/`) for small originals/previews/documents, drastically reducing
//! object-store PUT/GET/LIST overhead while supporting exact HTTP Range hydration.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use vault_crypto::{PackIndexKey, VaultKeys};
use vault_store::encode_hex;

use crate::error::SyncError;

pub(crate) const REMOTE_PACKS_PREFIX: &str = "packs/";
pub(crate) const PACK_MAGIC: &[u8; 5] = b"LVPK\x01";
pub(crate) const PACK_MAX_CHUNK_BYTES: usize = 512 * 1024;
pub(crate) const HOT_PACK_MIN_CHUNKS: usize = 4;
pub(crate) const COLD_PACK_MIN_CHUNKS: usize = 8;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const TARGET_PACK_BYTES: usize = 4 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const TARGET_PACK_BYTES: usize = 8 * 1024 * 1024;

pub(crate) const MAX_REMOTE_PACK_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACK_FOOTER_BYTES: usize = 4 * 1024 * 1024;
const CTX_PACK_ID: &str = "limevault.v1.pack-id";
const CTX_PACK_FOOTER_NONCE: &str = "limevault.v1.pack-footer-nonce";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PackKind {
    Hot,
    Cold,
}

impl PackKind {
    pub fn as_dir(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Cold => "cold",
        }
    }

    pub fn tag_byte(self) -> u8 {
        match self {
            Self::Hot => 1,
            Self::Cold => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackChunkEntry {
    pub chunk_id: [u8; 32],
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
    pub pack_id: [u8; 32],
    pub kind: PackKind,
    pub payload_bytes: u64,
    pub total_bytes: u64,
    pub entries: Vec<PackChunkEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PackFooterPayload {
    kind: PackKind,
    entries: Vec<PackChunkEntry>,
}

pub(crate) fn remote_pack_path(kind: PackKind, pack_id: &[u8; 32]) -> String {
    let hex = encode_hex(pack_id);
    format!(
        "{REMOTE_PACKS_PREFIX}{}/{}/{hex}",
        kind.as_dir(),
        &hex[0..2]
    )
}

pub(crate) fn parse_remote_pack_path(path: &str) -> Option<(PackKind, [u8; 32])> {
    let trimmed = path.trim_start_matches('/');
    let rel = trimmed.strip_prefix(REMOTE_PACKS_PREFIX)?;
    let (kind_str, rest) = rel.split_once('/')?;
    let kind = match kind_str {
        "hot" => PackKind::Hot,
        "cold" => PackKind::Cold,
        _ => return None,
    };
    let (_bucket, hex) = rest.split_once('/')?;
    let pack_id = decode_hex_32(hex)?;
    Some((kind, pack_id))
}

pub(crate) fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn compute_pack_id(
    key: &PackIndexKey,
    kind: PackKind,
    sorted_ids: &[[u8; 32]],
) -> [u8; 32] {
    let derived = blake3::derive_key(CTX_PACK_ID, key.as_bytes());
    let mut h = blake3::Hasher::new_keyed(&derived);
    h.update(&[kind.tag_byte()]);
    for cid in sorted_ids {
        h.update(cid);
    }
    *h.finalize().as_bytes()
}

pub(crate) fn derive_pack_footer_nonce(key: &PackIndexKey, pack_id: &[u8; 32]) -> [u8; 24] {
    let mut h = blake3::Hasher::new_derive_key(CTX_PACK_FOOTER_NONCE);
    h.update(key.as_bytes());
    h.update(pack_id);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&h.finalize().as_bytes()[..24]);
    nonce
}

fn build_pack_aad(vault_id: &[u8; 16], kind: PackKind, pack_id: &[u8; 32]) -> [u8; 54] {
    let mut aad = [0u8; 54];
    aad[0..5].copy_from_slice(PACK_MAGIC);
    aad[5..21].copy_from_slice(vault_id);
    aad[21] = kind.tag_byte();
    aad[22..54].copy_from_slice(pack_id);
    aad
}

/// Build an immutable encrypted `.lvpack` blob from `(chunk_id, ciphertext)` pairs.
/// Sorts chunks deterministically so rebuilding from the same set produces identical bytes.
pub(crate) fn build_pack_blob(
    keys: &VaultKeys,
    vault_id: &[u8; 16],
    kind: PackKind,
    chunks: &mut [([u8; 32], Vec<u8>)],
) -> Result<(PackManifest, Vec<u8>), SyncError> {
    if chunks.is_empty() {
        return Err(SyncError::Config("cannot build an empty packfile".into()));
    }
    chunks.sort_by_key(|a| a.0);

    let mut payload_bytes = 0u64;
    let mut sorted_ids = Vec::with_capacity(chunks.len());
    let mut entries = Vec::with_capacity(chunks.len());
    for (cid, data) in chunks.iter() {
        let len = u32::try_from(data.len())
            .map_err(|_| SyncError::Integrity("chunk exceeds u32 pack entry limit".into()))?;
        entries.push(PackChunkEntry {
            chunk_id: *cid,
            offset: payload_bytes,
            len,
        });
        payload_bytes = payload_bytes
            .checked_add(u64::from(len))
            .ok_or_else(|| SyncError::Integrity("pack payload size overflow".into()))?;
        sorted_ids.push(*cid);
    }

    let pack_id = compute_pack_id(keys.pack_index_key(), kind, &sorted_ids);
    let footer_plain = postcard::to_allocvec(&PackFooterPayload {
        kind,
        entries: entries.clone(),
    })
    .map_err(|e| SyncError::Serialization(e.to_string()))?;

    let nonce = derive_pack_footer_nonce(keys.pack_index_key(), &pack_id);
    let aad = build_pack_aad(vault_id, kind, &pack_id);
    let cipher = XChaCha20Poly1305::new(keys.pack_index_key().as_bytes().into());
    let enc_footer = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &footer_plain,
                aad: &aad,
            },
        )
        .map_err(|_| SyncError::Integrity("pack footer encryption failed".into()))?;

    let footer_len = u32::try_from(enc_footer.len())
        .map_err(|_| SyncError::Integrity("pack footer exceeds u32 length".into()))?;
    let total_size = usize::try_from(payload_bytes)
        .ok()
        .and_then(|p| p.checked_add(enc_footer.len() + 4 + PACK_MAGIC.len()))
        .ok_or_else(|| SyncError::Integrity("pack total size overflow".into()))?;

    let mut out = Vec::with_capacity(total_size);
    for (_, data) in chunks.iter() {
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&enc_footer);
    out.extend_from_slice(&footer_len.to_le_bytes());
    out.extend_from_slice(PACK_MAGIC);

    let manifest = PackManifest {
        pack_id,
        kind,
        payload_bytes,
        total_bytes: out.len() as u64,
        entries,
    };
    Ok((manifest, out))
}

/// Verify magic, trailer length, AEAD footer, and entry byte bounds of a downloaded pack blob.
pub(crate) fn verify_and_parse_pack_footer(
    keys: &VaultKeys,
    vault_id: &[u8; 16],
    expected_kind: PackKind,
    expected_pack_id: &[u8; 32],
    blob: &[u8],
) -> Result<Vec<PackChunkEntry>, SyncError> {
    let min_trailer = 4 + PACK_MAGIC.len();
    if blob.len() < min_trailer {
        return Err(SyncError::Integrity("truncated packfile trailer".into()));
    }
    let magic_start = blob.len() - PACK_MAGIC.len();
    if &blob[magic_start..] != PACK_MAGIC {
        return Err(SyncError::Integrity("invalid packfile magic".into()));
    }
    let len_start = magic_start - 4;
    let footer_len = u32::from_le_bytes([
        blob[len_start],
        blob[len_start + 1],
        blob[len_start + 2],
        blob[len_start + 3],
    ]) as usize;
    if footer_len == 0 || footer_len > MAX_PACK_FOOTER_BYTES || footer_len > len_start {
        return Err(SyncError::Integrity(format!(
            "invalid packfile footer length: {footer_len}"
        )));
    }
    let footer_start = len_start - footer_len;
    let enc_footer = &blob[footer_start..len_start];

    let nonce = derive_pack_footer_nonce(keys.pack_index_key(), expected_pack_id);
    let aad = build_pack_aad(vault_id, expected_kind, expected_pack_id);
    let nonce = XNonce::try_from(&nonce[..])
        .map_err(|_| SyncError::Integrity("invalid pack nonce length".into()))?;
    let cipher = XChaCha20Poly1305::new(keys.pack_index_key().as_bytes().into());
    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: enc_footer,
                aad: &aad,
            },
        )
        .map_err(|_| SyncError::Integrity("packfile footer failed AEAD authentication".into()))?;

    let footer: PackFooterPayload =
        postcard::from_bytes(&plain).map_err(|e| SyncError::Serialization(e.to_string()))?;
    if footer.kind != expected_kind {
        return Err(SyncError::Integrity("packfile kind mismatch".into()));
    }
    for entry in &footer.entries {
        let end = entry
            .offset
            .checked_add(u64::from(entry.len))
            .ok_or_else(|| SyncError::Integrity("pack entry offset overflow".into()))?;
        if end > footer_start as u64 {
            return Err(SyncError::Integrity(
                "pack entry extends past payload boundary".into(),
            ));
        }
    }
    Ok(footer.entries)
}

#[cfg(test)]
mod tests {
    use vault_crypto::{VaultKeys, VaultMasterKey};

    use super::*;

    #[test]
    fn packfile_roundtrip_is_deterministic_and_rejects_tampering() {
        let keys = VaultKeys::derive_from_vmk(VaultMasterKey::from_bytes([0x11; 32]));
        let vault_id = [0x22; 16];
        let c1 = keys.compute_chunk_id(b"chunk-alpha");
        let c2 = keys.compute_chunk_id(b"chunk-beta");

        let mut items_a = vec![(c2, b"chunk-beta".to_vec()), (c1, b"chunk-alpha".to_vec())];
        let mut items_b = vec![(c1, b"chunk-alpha".to_vec()), (c2, b"chunk-beta".to_vec())];

        let (m_a, blob_a) = build_pack_blob(&keys, &vault_id, PackKind::Hot, &mut items_a).unwrap();
        let (m_b, blob_b) = build_pack_blob(&keys, &vault_id, PackKind::Hot, &mut items_b).unwrap();
        assert_eq!(m_a, m_b);
        assert_eq!(blob_a, blob_b);

        let entries =
            verify_and_parse_pack_footer(&keys, &vault_id, PackKind::Hot, &m_a.pack_id, &blob_a)
                .unwrap();
        assert_eq!(entries, m_a.entries);

        // Wrong kind or pack_id must fail AEAD check
        assert!(
            verify_and_parse_pack_footer(&keys, &vault_id, PackKind::Cold, &m_a.pack_id, &blob_a)
                .is_err()
        );
        let mut wrong_id = m_a.pack_id;
        wrong_id[0] ^= 1;
        assert!(
            verify_and_parse_pack_footer(&keys, &vault_id, PackKind::Hot, &wrong_id, &blob_a)
                .is_err()
        );

        // Corrupted magic or footer must fail
        let mut bad_magic = blob_a.clone();
        *bad_magic.last_mut().unwrap() ^= 0xff;
        assert!(
            verify_and_parse_pack_footer(&keys, &vault_id, PackKind::Hot, &m_a.pack_id, &bad_magic)
                .is_err()
        );

        let mut bad_footer = blob_a;
        let idx = bad_footer.len() - PACK_MAGIC.len() - 6;
        bad_footer[idx] ^= 0x01;
        assert!(
            verify_and_parse_pack_footer(
                &keys,
                &vault_id,
                PackKind::Hot,
                &m_a.pack_id,
                &bad_footer
            )
            .is_err()
        );
    }

    #[test]
    fn remote_pack_path_roundtrips() {
        let id = [0xAB; 32];
        let p = remote_pack_path(PackKind::Cold, &id);
        assert_eq!(parse_remote_pack_path(&p), Some((PackKind::Cold, id)));
        assert_eq!(parse_remote_pack_path("chunks/ab/cd"), None);
    }
}
