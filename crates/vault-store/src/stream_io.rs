//! Streaming decryption and verified export helpers for [`Vault`].

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use uuid::Uuid;
use vault_crypto::{EncryptedChunkStream, random_bytes_16};
use zeroize::Zeroizing;

use crate::{
    cas::{CasFileChunkSource, encode_hex},
    error::StoreError,
    model::{EncryptedAssetRef, FileRecord},
    util::sync_dir,
    vault::Vault,
};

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
            let mut out = File::create(&tmp_path)?;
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
}
