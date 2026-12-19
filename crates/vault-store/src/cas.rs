use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use vault_crypto::{ChunkSource, CryptoError, VaultKeys, random_bytes_16};

use crate::error::StoreError;

/// Local content-addressed storage for immutable encrypted chunks.
///
/// Layout: `<chunks_dir>/<first_byte_hex>/<chunk_id_hex>`
#[derive(Debug, Clone)]
pub struct ChunkStore {
    root: PathBuf,
    bucket_ready: Arc<[AtomicBool; 256]>,
}

impl ChunkStore {
    pub fn new(chunks_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = chunks_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            bucket_ready: Arc::new(std::array::from_fn(|_| AtomicBool::new(false))),
        })
    }

    pub fn chunk_path(&self, chunk_id: &[u8; 32]) -> PathBuf {
        let hex = encode_hex(chunk_id);
        let bucket = &hex[0..2];
        self.root.join(bucket).join(hex)
    }

    fn ensure_bucket(&self, bucket_byte: u8, parent: &Path) -> Result<(), StoreError> {
        let flag = &self.bucket_ready[bucket_byte as usize];
        if !flag.load(Ordering::Relaxed) {
            fs::create_dir_all(parent)?;
            flag.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Atomically write an encrypted chunk with `sync_all`. Returns `true` if newly stored.
    pub fn put_chunk(&self, chunk_id: &[u8; 32], ciphertext: &[u8]) -> Result<bool, StoreError> {
        self.put_chunk_with_sync(chunk_id, ciphertext, true)
    }

    /// Atomically write an encrypted chunk, optionally skipping per-chunk `fsync` for high-throughput
    /// batch imports where the subsequent `redb` commit enforces the durability barrier.
    pub fn put_chunk_with_sync(
        &self,
        chunk_id: &[u8; 32],
        ciphertext: &[u8],
        sync_file: bool,
    ) -> Result<bool, StoreError> {
        let dst = self.chunk_path(chunk_id);
        if dst.exists() {
            return Ok(false);
        }
        if let Some(parent) = dst.parent() {
            self.ensure_bucket(chunk_id[0], parent)?;
        }

        let tmp_suffix = encode_hex(&random_bytes_16());
        let tmp_path = dst.with_extension(format!("tmp.{tmp_suffix}"));
        {
            let mut file = match File::create(&tmp_path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    File::create(&tmp_path)?
                }
                Err(e) => return Err(e.into()),
            };
            file.write_all(ciphertext)?;
            if sync_file {
                file.sync_all()?;
            }
        }
        if let Err(err) = fs::rename(&tmp_path, &dst) {
            let _ = fs::remove_file(&tmp_path);
            if dst.exists() {
                return Ok(false);
            }
            return Err(err.into());
        }
        Ok(true)
    }

    /// Read raw ciphertext bytes for `chunk_id`.
    pub fn get_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, StoreError> {
        let path = self.chunk_path(chunk_id);
        Ok(fs::read(path)?)
    }

    pub fn has_chunk(&self, chunk_id: &[u8; 32]) -> bool {
        self.chunk_path(chunk_id).exists()
    }

    /// Return the encrypted on-disk byte size of a chunk, or `0` if absent locally.
    pub fn chunk_size_bytes(&self, chunk_id: &[u8; 32]) -> u64 {
        fs::metadata(self.chunk_path(chunk_id))
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Scan local CAS buckets and return `(chunk_file_count, total_encrypted_bytes)`.
    pub fn disk_usage(&self) -> Result<(u64, u64), StoreError> {
        let mut count = 0u64;
        let mut total_bytes = 0u64;
        let entries = match fs::read_dir(&self.root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(StoreError::Io(e)),
        };
        for bucket in entries {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for item in fs::read_dir(bucket.path())? {
                let item = item?;
                if item.file_type()?.is_file() {
                    let name = item.file_name();
                    if name.to_string_lossy().contains(".tmp.") {
                        continue;
                    }
                    count += 1;
                    total_bytes = total_bytes.saturating_add(item.metadata()?.len());
                }
            }
        }
        Ok((count, total_bytes))
    }

    pub fn delete_chunk(&self, chunk_id: &[u8; 32]) -> Result<(), StoreError> {
        let path = self.chunk_path(chunk_id);
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StoreError::Io(e)),
        }
    }
}

/// Bridges a file's ordered chunk ID list in `ChunkStore` to `vault_crypto::EncryptedChunkStream`.
pub struct CasFileChunkSource {
    store: ChunkStore,
    keys: VaultKeys,
    chunk_ids: Vec<[u8; 32]>,
}

impl CasFileChunkSource {
    pub fn new(store: ChunkStore, keys: VaultKeys, chunk_ids: Vec<[u8; 32]>) -> Self {
        Self {
            store,
            keys,
            chunk_ids,
        }
    }
}

impl ChunkSource for CasFileChunkSource {
    fn read_ciphertext_chunk(&self, chunk_index: u64) -> Result<Vec<u8>, CryptoError> {
        let expected_id =
            self.chunk_ids
                .get(chunk_index as usize)
                .ok_or_else(|| CryptoError::ChunkSource {
                    chunk_index,
                    reason: "chunk index out of range".into(),
                })?;

        let ciphertext =
            self.store
                .get_chunk(expected_id)
                .map_err(|e| CryptoError::ChunkSource {
                    chunk_index,
                    reason: e.to_string(),
                })?;

        let actual_id = self.keys.compute_chunk_id(&ciphertext);
        if &actual_id != expected_id {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(ciphertext)
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
