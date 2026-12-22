//! Streaming decryption and verified export helpers for [`Vault`].

use std::fs::{self};
use std::io::{Read, Write};
use std::path::Path;

use uuid::Uuid;
use vault_crypto::{
    AEAD_TAG_LEN, EncryptedChunkStream, FileChunkCipher, FileCryptoContext, FileDek,
    random_bytes_16, select_chunk_size,
};
use zeroize::Zeroizing;

use crate::{
    cas::{CasFileChunkSource, encode_hex},
    error::StoreError,
    model::{DerivativeInput, EncryptedAssetRef, FileRecord},
    util::{create_private_file, read_chunk_into, sync_dir},
    vault::Vault,
};

pub(crate) struct EncryptedBlobMeta {
    pub(crate) dek: FileDek,
    pub(crate) nonce_prefix: [u8; 16],
    pub(crate) chunk_size: u32,
    pub(crate) plain_size: u64,
    pub(crate) plain_blake3: [u8; 32],
    pub(crate) chunks: Vec<[u8; 32]>,
}

impl Vault {
    /// Open a memory-only, seekable decrypting stream (`Read + Seek`) for a stored file.
    /// Zero plaintext is written to disk.
    pub fn open_stream(
        &self,
        file_id: Uuid,
    ) -> Result<EncryptedChunkStream<CasFileChunkSource>, StoreError> {
        let record = self
            .get_file(file_id)?
            .ok_or_else(|| StoreError::FileNotFound(file_id.to_string()))?;
        self.open_stream_for_record(&record)
    }

    /// Open a decrypting stream directly from an already-loaded [`FileRecord`] without touching `redb`.
    pub fn open_stream_for_record(
        &self,
        record: &FileRecord,
    ) -> Result<EncryptedChunkStream<CasFileChunkSource>, StoreError> {
        let ctx = record.crypto_context(self.vault_id());
        let source = CasFileChunkSource::new(
            self.chunks.clone(),
            self.keys.clone(),
            record.chunks.clone(),
        );
        Ok(EncryptedChunkStream::new(ctx, source)?)
    }

    /// Decrypt an entire stored file into a zeroizing memory buffer (for viewing original images).
    pub fn read_file_bytes(&self, file_id: Uuid) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let mut stream = self.open_stream(file_id)?;
        let cap = usize::try_from(stream.plain_size()).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        stream.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Decrypt an entire stored file directly from an already-loaded [`FileRecord`] without hitting `redb`.
    pub fn read_file_bytes_for_record(
        &self,
        record: &FileRecord,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let mut stream = self.open_stream_for_record(record)?;
        let cap = usize::try_from(stream.plain_size()).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        stream.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Decrypt an encrypted derivative asset (thumbnail or preview) directly into memory.
    pub fn read_asset_bytes(
        &self,
        asset: &EncryptedAssetRef,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let ctx = asset.crypto_context(self.vault_id());
        let source =
            CasFileChunkSource::new(self.chunks.clone(), self.keys.clone(), asset.chunks.clone());
        let mut stream = EncryptedChunkStream::new(ctx, source)?;
        let cap = usize::try_from(asset.plain_size).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        stream.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Decrypt and export a file to `dest_path`, verifying end-to-end plaintext BLAKE3 hash.
    pub fn export_file(
        &self,
        file_id: Uuid,
        dest_path: impl AsRef<Path>,
    ) -> Result<u64, StoreError> {
        let record = self
            .get_file(file_id)?
            .ok_or_else(|| StoreError::FileNotFound(file_id.to_string()))?;
        let mut stream = self.open_stream_for_record(&record)?;

        let dest = dest_path.as_ref();
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let tmp_suffix = encode_hex(&random_bytes_16());
        let tmp_path = dest.with_extension(format!("tmp.{tmp_suffix}"));

        let write_result = (|| -> Result<u64, StoreError> {
            let mut out = create_private_file(&tmp_path)?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
            let mut total = 0u64;

            loop {
                let n = stream.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                total += n as u64;
            }
            out.sync_all()?;

            if total != record.plain_size || hasher.finalize().as_bytes() != &record.plain_blake3 {
                return Err(StoreError::Integrity(format!(
                    "exported file {} failed plaintext BLAKE3 verification",
                    record.uuid()
                )));
            }
            Ok(total)
        })();

        let total = match write_result {
            Ok(n) => n,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        if let Err(err) = fs::rename(&tmp_path, dest) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        if let Some(parent) = dest.parent() {
            sync_dir(parent)?;
        }
        Ok(total)
    }

    pub(crate) fn encrypt_stream_to_cas<R: Read>(
        &self,
        object_id: [u8; 16],
        mut reader: R,
        chunk_size: u32,
        size_hint: Option<u64>,
        sync_chunks: bool,
    ) -> Result<EncryptedBlobMeta, StoreError> {
        let dek = FileDek::generate();
        let nonce_prefix = random_bytes_16();
        let max_chunk = chunk_size.max(1) as usize;
        let initial_cap = size_hint
            .map(|s| usize::try_from(s).unwrap_or(max_chunk).min(max_chunk))
            .unwrap_or(64 * 1024)
            .min(max_chunk);

        let cipher = FileChunkCipher::new(FileCryptoContext {
            vault_id: self.vault_id,
            file_id: object_id,
            dek: dek.clone(),
            nonce_prefix,
            chunk_size,
            plain_size: 0,
        });

        let mut plain_hasher = blake3::Hasher::new();
        let mut chunk_ids: Vec<[u8; 32]> = Vec::new();
        let mut total_plain = 0u64;

        let mut current = Zeroizing::new(Vec::with_capacity(initial_cap));
        let mut next = Zeroizing::new(Vec::new());
        let mut ciphertext = Vec::with_capacity(initial_cap + AEAD_TAG_LEN);

        read_chunk_into(&mut reader, &mut current, max_chunk)?;
        let mut chunk_index = 0u64;

        while !current.is_empty() {
            read_chunk_into(&mut reader, &mut next, max_chunk)?;
            let is_final = next.is_empty();

            plain_hasher.update(&current);
            total_plain += current.len() as u64;

            cipher.encrypt_into(chunk_index, is_final, &current, &mut ciphertext)?;
            let chunk_id = self.keys.compute_chunk_id(&ciphertext);
            self.chunks
                .put_chunk_with_sync(&chunk_id, &ciphertext, sync_chunks)?;
            chunk_ids.push(chunk_id);

            std::mem::swap(&mut current, &mut next);
            chunk_index += 1;
        }

        let plain_blake3 = *plain_hasher.finalize().as_bytes();
        Ok(EncryptedBlobMeta {
            dek,
            nonce_prefix,
            chunk_size,
            plain_size: total_plain,
            plain_blake3,
            chunks: chunk_ids,
        })
    }

    pub(crate) fn encrypt_derivative_to_cas(
        &self,
        deriv: DerivativeInput,
        sync_chunks: bool,
    ) -> Result<EncryptedAssetRef, StoreError> {
        let asset_id = *Uuid::now_v7().as_bytes();
        let size_hint = Some(deriv.bytes.len() as u64);
        let chunk_size = select_chunk_size(size_hint, &deriv.mime_type);
        let blob = self.encrypt_stream_to_cas(
            asset_id,
            deriv.bytes.as_slice(),
            chunk_size,
            size_hint,
            sync_chunks,
        )?;
        Ok(EncryptedAssetRef {
            asset_id,
            mime_type: deriv.mime_type,
            width: deriv.width,
            height: deriv.height,
            plain_size: blob.plain_size,
            plain_blake3: blob.plain_blake3,
            chunk_size: blob.chunk_size,
            dek: *blob.dek.as_bytes(),
            nonce_prefix: blob.nonce_prefix,
            chunks: blob.chunks,
        })
    }
}
