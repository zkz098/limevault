use std::collections::VecDeque;
use std::io::{self, Read, Seek, SeekFrom};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, AeadInOut, Payload},
};
use zeroize::Zeroizing;

use crate::{error::CryptoError, keys::FileDek};

/// Default plaintext chunk size (256 KiB), optimized for random Seek and small/unknown-length streams.
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;
/// Medium plaintext chunk size (1 MiB) for medium files and seek-sensitive media.
pub const MEDIUM_CHUNK_SIZE: u32 = 1024 * 1024;
/// Large plaintext chunk size (2 MiB) for larger files and seek-sensitive videos.
pub const LARGE_CHUNK_SIZE: u32 = 2 * 1024 * 1024;
/// Maximum dynamic plaintext chunk size (4 MiB) for large files and S3 throughput optimization.
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// XChaCha20-Poly1305 authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Default maximum number of decrypted chunks retained in memory for read-ahead/seek locality.
pub const DEFAULT_STREAM_CACHE_CHUNKS: usize = 4;
/// Default byte budget (4 MiB) for [`EncryptedChunkStream`] decrypted-chunk LRU caching.
pub const DEFAULT_STREAM_CACHE_BYTES: usize = 4 * 1024 * 1024;

/// Select an adaptive plaintext chunk size from an optional byte-length hint and MIME type.
///
/// Unknown-length streams (`None`) stay at 256 KiB to avoid speculative multi-MiB buffering,
/// while known-size payloads scale up to 1–4 MiB to reduce S3 request overhead and metadata bloat.
pub fn select_chunk_size(size_hint: Option<u64>, mime_type: &str) -> u32 {
    let Some(size) = size_hint else {
        return DEFAULT_CHUNK_SIZE;
    };
    let seek_sensitive = mime_type.starts_with("video/")
        || mime_type.starts_with("audio/")
        || mime_type == "application/pdf";

    if size <= u64::from(DEFAULT_CHUNK_SIZE) {
        DEFAULT_CHUNK_SIZE
    } else if size <= u64::from(MEDIUM_CHUNK_SIZE) {
        MEDIUM_CHUNK_SIZE
    } else if size <= 16 * 1024 * 1024 {
        if seek_sensitive {
            MEDIUM_CHUNK_SIZE
        } else {
            LARGE_CHUNK_SIZE
        }
    } else if size <= 128 * 1024 * 1024 {
        if seek_sensitive {
            LARGE_CHUNK_SIZE
        } else {
            MAX_CHUNK_SIZE
        }
    } else {
        MAX_CHUNK_SIZE
    }
}

/// Compute how many chunks of `chunk_size` fit inside `budget_bytes`, clamped to `[min_chunks, max_chunks]`.
pub fn cache_chunks_for_budget(
    chunk_size: u32,
    budget_bytes: usize,
    min_chunks: usize,
    max_chunks: usize,
) -> usize {
    let cs = (chunk_size as usize).max(1);
    let min = min_chunks.max(1);
    let max = max_chunks.max(min);
    (budget_bytes / cs).clamp(min, max)
}

/// Cryptographic binding parameters for a single encrypted file.
#[derive(Debug, Clone)]
pub struct FileCryptoContext {
    pub vault_id: [u8; 16],
    pub file_id: [u8; 16],
    pub dek: FileDek,
    pub nonce_prefix: [u8; 16],
    pub chunk_size: u32,
    pub plain_size: u64,
}

impl FileCryptoContext {
    /// Total number of chunks expected for `plain_size`. Empty files have 0 chunks.
    pub fn chunk_count(&self) -> Result<u64, CryptoError> {
        if self.chunk_size == 0 {
            return Err(CryptoError::InvalidChunk("chunk_size must be > 0".into()));
        }
        if self.plain_size == 0 {
            return Ok(0);
        }
        Ok(self.plain_size.div_ceil(self.chunk_size as u64))
    }

    /// Expected plaintext byte length of a given `chunk_index`.
    pub fn expected_chunk_plain_len(&self, chunk_index: u64) -> Result<usize, CryptoError> {
        let count = self.chunk_count()?;
        if chunk_index >= count {
            return Err(CryptoError::InvalidChunk(format!(
                "chunk index {chunk_index} out of bounds (count {count})"
            )));
        }
        let start = chunk_index * (self.chunk_size as u64);
        let remaining = self.plain_size - start;
        Ok(remaining.min(self.chunk_size as u64) as usize)
    }

    fn chunk_nonce(&self, chunk_index: u64) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[0..16].copy_from_slice(&self.nonce_prefix);
        nonce[16..24].copy_from_slice(&chunk_index.to_be_bytes());
        nonce
    }

    fn chunk_aad(&self, chunk_index: u64, is_final: bool) -> [u8; 41] {
        let mut aad = [0u8; 41];
        aad[0..16].copy_from_slice(&self.vault_id);
        aad[16..32].copy_from_slice(&self.file_id);
        aad[32..40].copy_from_slice(&chunk_index.to_be_bytes());
        aad[40] = u8::from(is_final);
        aad
    }
}

/// Reusable AEAD cipher bound to a single [`FileCryptoContext`].
///
/// Avoids re-expanding key state on every chunk and supports in-place encryption/decryption
/// to eliminate redundant 256 KiB heap allocations during streaming import/playback/verify.
pub struct FileChunkCipher {
    ctx: FileCryptoContext,
    cipher: XChaCha20Poly1305,
}

impl FileChunkCipher {
    pub fn new(ctx: FileCryptoContext) -> Self {
        let cipher = XChaCha20Poly1305::new(ctx.dek.as_bytes().into());
        Self { ctx, cipher }
    }

    pub fn context(&self) -> &FileCryptoContext {
        &self.ctx
    }

    /// Encrypt `plaintext` into reusable `out` buffer (`plaintext.len() + AEAD_TAG_LEN`).
    pub fn encrypt_into(
        &self,
        chunk_index: u64,
        is_final: bool,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if self.ctx.chunk_size == 0 {
            return Err(CryptoError::InvalidChunk("chunk_size must be > 0".into()));
        }
        if plaintext.len() > self.ctx.chunk_size as usize {
            return Err(CryptoError::InvalidChunk(format!(
                "plaintext chunk len {} exceeds chunk_size {}",
                plaintext.len(),
                self.ctx.chunk_size
            )));
        }
        out.clear();
        out.reserve(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);

        let nonce = self.ctx.chunk_nonce(chunk_index);
        let aad = self.ctx.chunk_aad(chunk_index, is_final);
        let tag = self
            .cipher
            .encrypt_inout_detached((&nonce).into(), &aad, out.as_mut_slice().into())
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Authenticate and decrypt an owned ciphertext buffer in place, returning zeroizing plaintext.
    pub fn decrypt_in_place(
        &self,
        chunk_index: u64,
        is_final: bool,
        ciphertext: Vec<u8>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }
        let plain_len = ciphertext.len() - AEAD_TAG_LEN;
        let mut tag_bytes = [0u8; AEAD_TAG_LEN];
        tag_bytes.copy_from_slice(&ciphertext[plain_len..]);

        let mut buf = Zeroizing::new(ciphertext);
        buf.truncate(plain_len);

        let nonce = self.ctx.chunk_nonce(chunk_index);
        let aad = self.ctx.chunk_aad(chunk_index, is_final);
        self.cipher
            .decrypt_inout_detached(
                (&nonce).into(),
                &aad,
                buf.as_mut_slice().into(),
                (&tag_bytes).into(),
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(buf)
    }
}

/// Encrypt a single plaintext chunk with XChaCha20-Poly1305 and STREAM-style AAD binding.
pub fn encrypt_chunk(
    ctx: &FileCryptoContext,
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ctx.chunk_size == 0 {
        return Err(CryptoError::InvalidChunk("chunk_size must be > 0".into()));
    }
    if plaintext.len() > ctx.chunk_size as usize {
        return Err(CryptoError::InvalidChunk(format!(
            "plaintext chunk len {} exceeds chunk_size {}",
            plaintext.len(),
            ctx.chunk_size
        )));
    }
    let cipher = XChaCha20Poly1305::new(ctx.dek.as_bytes().into());
    let nonce = ctx.chunk_nonce(chunk_index);
    let aad = ctx.chunk_aad(chunk_index, is_final);
    cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Decrypt and authenticate a single ciphertext chunk.
pub fn decrypt_chunk(
    ctx: &FileCryptoContext,
    chunk_index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let cipher = XChaCha20Poly1305::new(ctx.dek.as_bytes().into());
    let nonce = ctx.chunk_nonce(chunk_index);
    let aad = ctx.chunk_aad(chunk_index, is_final);
    let plain = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plain))
}

/// Abstraction over where raw ciphertext chunks live (local CAS disk, cloud storage, memory).
pub trait ChunkSource {
    fn read_ciphertext_chunk(&self, chunk_index: u64) -> Result<Vec<u8>, CryptoError>;
}

struct CachedChunk {
    index: u64,
    plaintext: Zeroizing<Vec<u8>>,
}

/// Memory-only, seekable decrypting stream over chunked AEAD ciphertext.
///
/// Decrypted chunks are kept in a small bounded LRU cache and wiped with `zeroize`
/// upon eviction or drop. No plaintext ever touches disk.
pub struct EncryptedChunkStream<S: ChunkSource> {
    cipher: FileChunkCipher,
    source: S,
    pos: u64,
    chunk_count: u64,
    cache_capacity: usize,
    cache: VecDeque<CachedChunk>,
}

impl<S: ChunkSource> EncryptedChunkStream<S> {
    pub fn new(ctx: FileCryptoContext, source: S) -> Result<Self, CryptoError> {
        let cap = cache_chunks_for_budget(
            ctx.chunk_size,
            DEFAULT_STREAM_CACHE_BYTES,
            1,
            DEFAULT_STREAM_CACHE_CHUNKS,
        );
        Self::with_cache_capacity(ctx, source, cap)
    }

    pub fn with_byte_budget(
        ctx: FileCryptoContext,
        source: S,
        budget_bytes: usize,
    ) -> Result<Self, CryptoError> {
        let cap = cache_chunks_for_budget(ctx.chunk_size, budget_bytes, 1, usize::MAX);
        Self::with_cache_capacity(ctx, source, cap)
    }

    pub fn with_cache_capacity(
        ctx: FileCryptoContext,
        source: S,
        cache_capacity: usize,
    ) -> Result<Self, CryptoError> {
        let chunk_count = ctx.chunk_count()?;
        Ok(Self {
            cipher: FileChunkCipher::new(ctx),
            source,
            pos: 0,
            chunk_count,
            cache_capacity: cache_capacity.max(1),
            cache: VecDeque::new(),
        })
    }

    pub fn cache_capacity(&self) -> usize {
        self.cache_capacity
    }

    pub fn plain_size(&self) -> u64 {
        self.cipher.context().plain_size
    }

    pub fn position(&self) -> u64 {
        self.pos
    }

    fn get_or_load_chunk(&mut self, chunk_index: u64) -> Result<&[u8], CryptoError> {
        if let Some(pos_in_cache) = self.cache.iter().position(|c| c.index == chunk_index) {
            // Move to back (most recently used)
            if pos_in_cache + 1 != self.cache.len()
                && let Some(entry) = self.cache.remove(pos_in_cache)
            {
                self.cache.push_back(entry);
            }
            return Ok(&self.cache.back().expect("cache non-empty").plaintext);
        }

        let ciphertext = self.source.read_ciphertext_chunk(chunk_index)?;
        let is_final = chunk_index + 1 == self.chunk_count;
        let plaintext = self
            .cipher
            .decrypt_in_place(chunk_index, is_final, ciphertext)?;

        let expected_len = self
            .cipher
            .context()
            .expected_chunk_plain_len(chunk_index)?;
        if plaintext.len() != expected_len {
            return Err(CryptoError::AuthenticationFailed);
        }

        if self.cache.len() >= self.cache_capacity {
            // Evicting drops Zeroizing<Vec<u8>>, wiping plaintext bytes immediately.
            self.cache.pop_front();
        }
        self.cache.push_back(CachedChunk {
            index: chunk_index,
            plaintext,
        });
        Ok(&self.cache.back().expect("cache non-empty").plaintext)
    }
}

impl<S: ChunkSource> Read for EncryptedChunkStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.cipher.context().plain_size {
            return Ok(0);
        }

        let chunk_size = self.cipher.context().chunk_size as u64;
        let chunk_index = self.pos / chunk_size;
        let offset_in_chunk = (self.pos % chunk_size) as usize;

        let chunk = self
            .get_or_load_chunk(chunk_index)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let available = &chunk[offset_in_chunk..];
        let to_copy = buf.len().min(available.len());
        buf[..to_copy].copy_from_slice(&available[..to_copy]);
        self.pos += to_copy as u64;
        Ok(to_copy)
    }
}

impl<S: ChunkSource> Seek for EncryptedChunkStream<S> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(offset) => offset as i128,
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
            SeekFrom::End(delta) => (self.cipher.context().plain_size as i128) + (delta as i128),
        };

        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        let new_pos = u64::try_from(target).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "seek position overflowed u64")
        })?;
        self.pos = new_pos;
        Ok(self.pos)
    }
}
