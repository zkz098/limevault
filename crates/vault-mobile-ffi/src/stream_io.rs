use std::io::{Read, Seek, SeekFrom};
use std::sync::Mutex;

use uuid::Uuid;
use vault_crypto::EncryptedChunkStream;
use vault_store::{CasFileChunkSource, Vault};

use crate::error::MobileError;

/// Stateful, chunk-cached random-access decrypting reader for Android Media3 `DataSource`
/// and `PdfRenderer` `ProxyFileDescriptorCallback`.
///
/// Keeps the underlying `EncryptedChunkStream` (and its zeroizing chunk LRU cache) alive across
/// sequential/seeking reads without opening any local loopback TCP port or writing plaintext to disk.
#[derive(uniffi::Object)]
pub struct FileStreamReader {
    plain_size: u64,
    stream: Mutex<EncryptedChunkStream<CasFileChunkSource>>,
}

impl FileStreamReader {
    pub(crate) fn open(vault: &Vault, file_id: Uuid) -> Result<Self, MobileError> {
        let stream = vault.open_stream(file_id)?;
        let plain_size = stream.plain_size();
        Ok(Self {
            plain_size,
            stream: Mutex::new(stream),
        })
    }
}

#[uniffi::export]
impl FileStreamReader {
    pub fn plain_size(&self) -> u64 {
        self.plain_size
    }

    pub fn read_at(&self, offset: u64, length: u32) -> Result<Vec<u8>, MobileError> {
        if offset >= self.plain_size || length == 0 {
            return Ok(Vec::new());
        }
        let mut guard = self.stream.lock().map_err(|_| MobileError::Internal {
            reason: "file stream reader mutex poisoned".into(),
        })?;
        guard.seek(SeekFrom::Start(offset))?;
        const MAX_STREAM_READ_BYTES: u64 = 8 * 1024 * 1024;
        let remaining = self.plain_size.saturating_sub(offset);
        let to_read = (length as u64).min(remaining).min(MAX_STREAM_READ_BYTES) as usize;
        let mut buf = vec![0u8; to_read];
        let mut filled = 0usize;
        while filled < to_read {
            let n = guard.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(buf)
    }
}
