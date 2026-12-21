use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_crypto::{FileCryptoContext, FileDek};

/// Virtual album record stored inside the page-encrypted `redb` database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlbumRecord {
    pub album_id: [u8; 16],
    pub name: String,
    pub description: String,
    pub cover_file_id: Option<[u8; 16]>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl AlbumRecord {
    pub fn uuid(&self) -> Uuid {
        Uuid::from_bytes(self.album_id)
    }
}

/// Per-file user annotations (favorite star, encrypted note, normalized -> display tags).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAnnotation {
    pub favorite: bool,
    pub note: String,
    pub tags: BTreeMap<String, String>,
}

impl FileAnnotation {
    pub fn is_empty(&self) -> bool {
        !self.favorite && self.note.is_empty() && self.tags.is_empty()
    }
}

/// Aggregated tag summary for sidebar display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagSummary {
    pub normalized: String,
    pub display_name: String,
    pub file_count: u64,
}

/// Reference to an encrypted derivative media blob (e.g., 320px thumbnail or 1600px preview)
/// stored in the same content-addressed `ChunkStore` with its own isolated DEK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedAssetRef {
    pub asset_id: [u8; 16],
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    pub plain_size: u64,
    pub plain_blake3: [u8; 32],
    pub chunk_size: u32,
    pub dek: [u8; 32],
    pub nonce_prefix: [u8; 16],
    pub chunks: Vec<[u8; 32]>,
}

impl EncryptedAssetRef {
    pub fn crypto_context(&self, vault_id: [u8; 16]) -> FileCryptoContext {
        FileCryptoContext {
            vault_id,
            file_id: self.asset_id,
            dek: FileDek::from_bytes(self.dek),
            nonce_prefix: self.nonce_prefix,
            chunk_size: self.chunk_size,
            plain_size: self.plain_size,
        }
    }
}

/// Optional photo/video metadata embedded inside an encrypted `FileRecord`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMeta {
    pub width: u32,
    pub height: u32,
    /// Duration in milliseconds for video/audio files (`None` for still photos).
    pub duration_ms: Option<u64>,
    /// Compact ~25-byte ThumbHash for instant zero-I/O placeholder rendering.
    pub thumbhash: Option<Vec<u8>>,
    /// Encrypted ~320px thumbnail blob.
    pub thumbnail: Option<EncryptedAssetRef>,
    /// Encrypted ~1600px display preview blob (for high-res originals).
    pub preview: Option<EncryptedAssetRef>,
}

/// Plaintext derivative asset passed at import time.
#[derive(Debug, Clone)]
pub struct DerivativeInput {
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    pub bytes: Vec<u8>,
}

/// Optional metadata and pre-generated derivatives attached during import.
#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    pub captured_at_unix: Option<i64>,
    pub media_dimensions: Option<(u32, u32)>,
    pub duration_ms: Option<u64>,
    pub thumbhash: Option<Vec<u8>>,
    pub thumbnail: Option<DerivativeInput>,
    pub preview: Option<DerivativeInput>,
    /// Optional expected plaintext byte size for dynamic chunk-size selection.
    pub size_hint: Option<u64>,
    /// Optional explicit plaintext chunk size override (clamped to valid bounds).
    pub chunk_size_override: Option<u32>,
}

/// Encrypted metadata record stored inside the page-encrypted `redb` database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub file_id: [u8; 16],
    pub name: String,
    pub virtual_path: String,
    pub mime_type: String,
    pub plain_size: u64,
    pub plain_blake3: [u8; 32],
    pub chunk_size: u32,
    pub dek: [u8; 32],
    pub nonce_prefix: [u8; 16],
    pub chunks: Vec<[u8; 32]>,
    pub created_at_unix: i64,
    pub captured_at_unix: Option<i64>,
    pub media: Option<MediaMeta>,
}

impl FileRecord {
    pub fn uuid(&self) -> Uuid {
        Uuid::from_bytes(self.file_id)
    }

    pub fn sort_timestamp(&self) -> i64 {
        self.captured_at_unix.unwrap_or(self.created_at_unix)
    }

    pub fn is_image(&self) -> bool {
        self.mime_type.starts_with("image/")
    }

    pub fn is_video(&self) -> bool {
        self.mime_type.starts_with("video/")
    }

    pub fn is_audio(&self) -> bool {
        self.mime_type.starts_with("audio/")
    }

    pub fn is_pdf(&self) -> bool {
        self.mime_type == "application/pdf"
    }

    pub fn is_text(&self) -> bool {
        self.mime_type.starts_with("text/")
            || matches!(
                self.mime_type.as_str(),
                "application/json" | "application/toml" | "application/xml"
            )
    }

    pub fn crypto_context(&self, vault_id: [u8; 16]) -> FileCryptoContext {
        FileCryptoContext {
            vault_id,
            file_id: self.file_id,
            dek: FileDek::from_bytes(self.dek),
            nonce_prefix: self.nonce_prefix,
            chunk_size: self.chunk_size,
            plain_size: self.plain_size,
        }
    }

    /// Collect all CAS chunk IDs referenced by this record (original + thumbnail + preview).
    pub fn all_chunk_ids(&self) -> Vec<[u8; 32]> {
        let mut all = self.chunks.clone();
        if let Some(media) = &self.media {
            if let Some(thumb) = &media.thumbnail {
                all.extend_from_slice(&thumb.chunks);
            }
            if let Some(prev) = &media.preview {
                all.extend_from_slice(&prev.chunks);
            }
        }
        all
    }
}

/// Summary statistics for an open vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultStats {
    pub file_count: u64,
    pub total_plain_bytes: u64,
    pub unique_chunk_count: u64,
}

/// Failure details for a single file during `Vault::verify_all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub file_id: Uuid,
    pub virtual_path: String,
    pub reason: String,
}

/// Result of full end-to-end cryptographic verification across all stored files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub files_checked: u64,
    pub chunks_checked: u64,
    pub failures: Vec<VerifyFailure>,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}
