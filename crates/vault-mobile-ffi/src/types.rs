use vault_store::{AlbumRecord, FileAnnotation, FileRecord};

/// High-level summary metrics for the open vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultSummary {
    pub vault_id: String,
    pub file_count: u64,
    pub trashed_count: u64,
    pub total_plain_bytes: u64,
    pub unique_chunk_count: u64,
}

/// Filter presets for listing gallery items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GalleryFilter {
    All,
    Favorites,
    Images,
    Videos,
    Audio,
    Documents,
    Trash,
}

/// Lightweight file metadata DTO transferred to Kotlin UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileItem {
    pub id: String,
    pub name: String,
    pub virtual_path: String,
    pub mime_type: String,
    pub plain_size: u64,
    pub created_at_unix: i64,
    pub captured_at_unix: Option<i64>,
    pub sort_timestamp: i64,
    pub width: u32,
    pub height: u32,
    pub duration_ms: Option<u64>,
    pub thumbhash: Option<Vec<u8>>,
    pub has_thumbnail: bool,
    pub has_preview: bool,
    pub favorite: bool,
    pub note: String,
    pub tags: Vec<String>,
    pub is_image: bool,
    pub is_video: bool,
    pub is_audio: bool,
    pub is_pdf: bool,
    pub is_text: bool,
}

impl FileItem {
    pub fn from_record(rec: &FileRecord, ann: &FileAnnotation) -> Self {
        let (width, height, duration_ms, thumbhash, has_thumbnail, has_preview) = match &rec.media {
            Some(m) => (
                m.width,
                m.height,
                m.duration_ms,
                m.thumbhash.clone(),
                m.thumbnail.is_some(),
                m.preview.is_some(),
            ),
            None => (0, 0, None, None, false, false),
        };
        Self {
            id: rec.uuid().to_string(),
            name: rec.name.clone(),
            virtual_path: rec.virtual_path.clone(),
            mime_type: rec.mime_type.clone(),
            plain_size: rec.plain_size,
            created_at_unix: rec.created_at_unix,
            captured_at_unix: rec.captured_at_unix,
            sort_timestamp: rec.sort_timestamp(),
            width,
            height,
            duration_ms,
            thumbhash,
            has_thumbnail,
            has_preview,
            favorite: ann.favorite,
            note: ann.note.clone(),
            tags: ann.tags.values().cloned().collect(),
            is_image: rec.is_image(),
            is_video: rec.is_video(),
            is_audio: rec.is_audio(),
            is_pdf: rec.is_pdf(),
            is_text: rec.is_text(),
        }
    }
}

/// Virtual album DTO for Android UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AlbumItem {
    pub id: String,
    pub name: String,
    pub description: String,
    pub cover_file_id: Option<String>,
    pub item_count: u64,
}

impl AlbumItem {
    pub fn from_record(rec: &AlbumRecord, item_count: u64) -> Self {
        Self {
            id: rec.uuid().to_string(),
            name: rec.name.clone(),
            description: rec.description.clone(),
            cover_file_id: rec
                .cover_file_id
                .map(|b| uuid::Uuid::from_bytes(b).to_string()),
            item_count,
        }
    }
}

/// Optional Android-extracted media metadata supplied during import (e.g. from MediaMetadataRetriever).
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct MediaImportMeta {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub captured_at_unix: Option<i64>,
    pub poster_jpeg: Option<Vec<u8>>,
}

/// Supported remote sync backend configurations.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum RemoteSyncConfig {
    Fs {
        root: String,
    },
    WebDav {
        endpoint: String,
        username: String,
        password: String,
        root: String,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        root: String,
    },
}

/// Summary returned after a sync or remote clone cycle.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncResult {
    pub pushed_logs: u64,
    pub pulled_logs: u64,
    pub uploaded_chunks: u64,
    pub downloaded_chunks: u64,
    pub upserted_files: u64,
    pub deleted_files: u64,
}
