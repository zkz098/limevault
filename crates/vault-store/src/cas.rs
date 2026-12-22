use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use foldhash::{HashSet, HashSetExt};
use vault_crypto::{ChunkSource, CryptoError, VaultKeys, random_bytes_16};

pub use crate::util::encode_hex;
use crate::{error::StoreError, util::sync_dir};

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
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = [0u8; 64];
        for (i, &b) in chunk_id.iter().enumerate() {
            hex[i * 2] = HEX[(b >> 4) as usize];
            hex[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        }
        let hex_str = std::str::from_utf8(&hex).expect("ascii hex");
        let mut path = self.root.clone();
        path.push(&hex_str[..2]);
        path.push(hex_str);
        path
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
            if let Err(err) = file
                .write_all(ciphertext)
                .and_then(|()| if sync_file { file.sync_all() } else { Ok(()) })
            {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(err.into());
            }
        }
        if let Err(err) = fs::rename(&tmp_path, &dst) {
            let _ = fs::remove_file(&tmp_path);
            if dst.exists() {
                return Ok(false);
            }
            return Err(err.into());
        }
        if sync_file && let Some(parent) = dst.parent() {
            sync_dir(parent)?;
        }
        Ok(true)
    }

    /// Ensure all specified CAS chunks and their bucket directories are synced to disk
    /// before an index commit references them.
    pub fn sync_chunks(&self, chunk_ids: &[[u8; 32]]) -> Result<(), StoreError> {
        if chunk_ids.is_empty() {
            return Ok(());
        }
        let mut seen = HashSet::with_capacity(chunk_ids.len());
        let mut unique = Vec::with_capacity(chunk_ids.len());
        for cid in chunk_ids {
            if seen.insert(*cid) {
                unique.push(*cid);
            }
        }
        let touched_buckets = if unique.len() <= 8 {
            self.sync_chunk_slice(&unique)?
        } else {
            self.sync_chunks_parallel(&unique)?
        };
        let dirs: Vec<PathBuf> = touched_buckets
            .iter()
            .enumerate()
            .filter(|&(_, touched)| *touched)
            .map(|(b, _)| self.root.join(format!("{b:02x}")))
            .filter(|dir| dir.exists())
            .collect();
        sync_dirs_batch(&dirs)?;
        Ok(())
    }

    fn sync_chunk_slice(&self, chunk_ids: &[[u8; 32]]) -> Result<[bool; 256], std::io::Error> {
        let mut touched = [false; 256];
        for cid in chunk_ids {
            let path = self.chunk_path(cid);
            if sync_chunk_file(&path)? {
                touched[cid[0] as usize] = true;
            }
        }
        Ok(touched)
    }

    fn sync_chunks_parallel(&self, unique: &[[u8; 32]]) -> Result<[bool; 256], std::io::Error> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let max_workers = 4usize;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let max_workers = 8usize;

        let avail = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let workers = avail.clamp(2, max_workers).min(unique.len());
        let step = unique.len().div_ceil(workers);

        let results: Vec<Result<[bool; 256], std::io::Error>> = std::thread::scope(|s| {
            let handles: Vec<_> = unique
                .chunks(step)
                .map(|slice| s.spawn(move || self.sync_chunk_slice(slice)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("chunk sync worker panicked"))
                .collect()
        });

        let mut merged = [false; 256];
        for res in results {
            let part = res?;
            for (dst, src) in merged.iter_mut().zip(part.iter()) {
                *dst |= *src;
            }
        }
        Ok(merged)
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
        self.chunk_size_if_present(chunk_id).unwrap_or(0)
    }

    /// Return `Some(len)` if the chunk exists locally (single `stat` syscall), else `None`.
    pub fn chunk_size_if_present(&self, chunk_id: &[u8; 32]) -> Option<u64> {
        fs::metadata(self.chunk_path(chunk_id))
            .ok()
            .map(|m| m.len())
    }

    /// Scan local CAS buckets and return `(chunk_file_count, total_encrypted_bytes)`.
    pub fn disk_usage(&self) -> Result<(u64, u64), StoreError> {
        let (ids, total_bytes) = self.local_chunk_inventory()?;
        Ok((ids.len() as u64, total_bytes))
    }

    /// Scan local CAS buckets once, returning `(present_chunk_ids, total_encrypted_bytes)`.
    pub fn local_chunk_inventory(&self) -> Result<(HashSet<[u8; 32]>, u64), StoreError> {
        let mut ids = HashSet::new();
        let mut total_bytes = 0u64;
        let entries = match fs::read_dir(&self.root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((ids, 0)),
            Err(e) => return Err(StoreError::Io(e)),
        };
        for bucket in entries {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for item in fs::read_dir(bucket.path())? {
                let item = item?;
                if !item.file_type()?.is_file() {
                    continue;
                }
                let name = item.file_name();
                let name_str = name.to_string_lossy();
                if name_str.contains(".tmp.") {
                    continue;
                }
                if let Some(cid) = decode_hex_32(&name_str) {
                    ids.insert(cid);
                }
                total_bytes = total_bytes.saturating_add(item.metadata()?.len());
            }
        }
        Ok((ids, total_bytes))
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

fn sync_dirs_batch(dirs: &[PathBuf]) -> Result<(), StoreError> {
    if dirs.len() <= 4 {
        for dir in dirs {
            sync_dir(dir)?;
        }
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 4)
        .min(dirs.len());
    let step = dirs.len().div_ceil(workers);
    let results: Vec<Result<(), StoreError>> = std::thread::scope(|s| {
        let handles: Vec<_> = dirs
            .chunks(step)
            .map(|slice| {
                s.spawn(move || {
                    for dir in slice {
                        sync_dir(dir)?;
                    }
                    Ok(())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("dir sync worker panicked"))
            .collect()
    });
    for res in results {
        res?;
    }
    Ok(())
}

fn sync_chunk_file(path: &Path) -> std::io::Result<bool> {
    #[cfg(windows)]
    {
        match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => {
                f.sync_all()?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && fs::metadata(path)
                        .map(|m| m.permissions().readonly())
                        .unwrap_or(false) =>
            {
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(windows))]
    {
        match File::open(path) {
            Ok(f) => {
                f.sync_all()?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
