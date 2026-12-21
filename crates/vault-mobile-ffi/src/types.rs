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
    GDrive {
        access_token: String,
        root: String,
    },
    OneDrive {
        access_token: String,
        root: String,
    },
    Dropbox {
        access_token: String,
        root: String,
    },
    B2 {
        application_key_id: String,
        application_key: String,
        bucket: String,
        bucket_id: String,
        root: String,
    },
    Oss {
        endpoint: String,
        bucket: String,
        access_key_id: String,
        access_key_secret: String,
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

/// Coarse stage of an active sync cycle exported to mobile UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncPhaseDto {
    Preparing,
    Uploading,
    PullingLogs,
    Downloading,
    Applying,
    Done,
}

impl From<vault_sync::SyncPhase> for SyncPhaseDto {
    fn from(value: vault_sync::SyncPhase) -> Self {
        match value {
            vault_sync::SyncPhase::Preparing => Self::Preparing,
            vault_sync::SyncPhase::Uploading => Self::Uploading,
            vault_sync::SyncPhase::PullingLogs => Self::PullingLogs,
            vault_sync::SyncPhase::Downloading => Self::Downloading,
            vault_sync::SyncPhase::Applying => Self::Applying,
            vault_sync::SyncPhase::Done => Self::Done,
        }
    }
}

/// Real-time progress snapshot emitted during mobile sync operations.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncProgressDto {
    pub profile_name: Option<String>,
    pub phase: SyncPhaseDto,
    pub done: u64,
    pub total: u64,
    pub bytes_transferred: u64,
    pub ratio: f32,
}

impl SyncProgressDto {
    pub fn from_progress(profile_name: Option<String>, p: vault_sync::SyncProgress) -> Self {
        Self {
            profile_name,
            phase: p.phase.into(),
            done: p.done,
            total: p.total,
            bytes_transferred: p.bytes_transferred,
            ratio: p.ratio(),
        }
    }
}

/// Foreign callback interface implemented by Kotlin to receive real-time sync progress.
#[uniffi::export(foreign)]
pub trait SyncProgressListener: Send + Sync {
    fn on_progress(&self, progress: SyncProgressDto);
}

/// Brute-force protection policy DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BruteForcePolicyDto {
    pub enabled: bool,
    pub max_attempts: u32,
    pub base_backoff_secs: u64,
    pub max_backoff_secs: u64,
}

/// Pre-unlock brute-force lockout status snapshot.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LockoutStatusDto {
    pub failed_attempts: u32,
    pub locked_remaining_secs: u64,
    pub total_lockouts: u32,
    pub policy: BruteForcePolicyDto,
}

/// Encrypted security audit log entry DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AuditLogItem {
    pub seq: u64,
    pub timestamp_unix: i64,
    pub event: String,
    pub actor: String,
    pub detail: String,
}

/// Enrolled v2 key slot summary DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeySlotInfo {
    pub slot_id_hex: String,
    pub label: String,
    pub kind: String,
}

/// Tag summary DTO for filtering & tag management.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TagSummaryItem {
    pub normalized: String,
    pub display_name: String,
    pub file_count: u64,
}

/// Sync preferences DTO (Full vs OnDemand sparse sync, auto-sync, local cache cap).
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncPrefsDto {
    pub on_demand: bool,
    pub auto_sync_interval_secs: u32,
    pub local_cache_limit_mb: u32,
}

/// Discovered same-vault LAN peer advertised over mDNS.
#[derive(Debug, Clone, uniffi::Record)]
pub struct P2pPeerInfo {
    pub device_id_hex: String,
    pub addr: String,
    pub instance_name: String,
}

/// Bandwidth throttling and network/power transfer policy DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransferPolicyDto {
    pub max_upload_kbps: u32,
    pub max_download_kbps: u32,
    pub wifi_only: bool,
    pub charging_only: bool,
    pub max_concurrency: u8,
}

/// Mobile runtime network/power conditions passed into sync policy checks.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncRuntimeEnvDto {
    pub on_metered_network: bool,
    pub is_charging: bool,
}

/// Named remote backend profile DTO for 3-2-1 multi-remote synchronization.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RemoteProfileDto {
    pub id: String,
    pub name: String,
    pub is_primary: bool,
    pub enabled: bool,
    pub summary: String,
    pub has_oauth_refresh: bool,
    pub last_sync_unix: Option<i64>,
    pub last_error: Option<String>,
    pub config: RemoteSyncConfig,
}

/// Per-remote outcome from a 3-2-1 multi-remote sync run.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RemoteSyncOutcomeDto {
    pub profile_id: String,
    pub profile_name: String,
    pub is_primary: bool,
    pub token_refreshed: bool,
    pub ok: bool,
    pub error: Option<String>,
    pub result: Option<SyncResult>,
}

/// Aggregated multi-remote 3-2-1 sync report.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MultiSyncResultDto {
    pub outcomes: Vec<RemoteSyncOutcomeDto>,
    pub succeeded_count: u32,
    pub failed_count: u32,
}

/// PKCE parameters returned when initiating a mobile OAuth2 browser/Custom-Tab login.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OAuthStartDto {
    pub authorize_url: String,
    pub code_verifier: String,
    pub state: String,
}

/// Full-vault cryptographic integrity verification report DTO.
#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifyReportDto {
    pub files_checked: u64,
    pub chunks_checked: u64,
    pub failed_count: u64,
    pub failure_samples: Vec<String>,
}

/// Structured EXIF & GPS metadata extracted from an image file.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ExifDetailsDto {
    pub camera: Option<String>,
    pub lens: Option<String>,
    pub exposure: Option<String>,
    pub captured_at: Option<String>,
    pub software: Option<String>,
    pub orientation: u32,
    pub gps_coords: Option<String>,
    pub has_details: bool,
}

/// Decoded RGBA bitmap buffer for a ThumbHash placeholder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ThumbHashRgbaDto {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}
