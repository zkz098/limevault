//! Pure-Rust encrypted storage engine for LimeVault.
//!
//! Combines a page-level AEAD-encrypted `redb` database (`EncryptedPageBackend`)
//! with an immutable content-addressed encrypted chunk store (`ChunkStore`).

pub mod audit;
pub mod batch_ops;
pub mod bruteforce;
pub mod cas;
pub mod duress;
pub mod encrypted_backend;
mod encrypted_backend_io;
pub mod error;
pub mod fido2;
pub mod header_ops;
pub mod model;
pub mod organize;
pub mod perceptual;
mod psl;
pub mod scrub;
pub mod secrets;
pub mod secrets_io;
pub mod secrets_match;
pub mod security_api;
pub mod storage_analysis;
pub mod stream_io;
mod sync_projection;
pub mod sync_support;
pub mod tables;
pub mod trash;
pub mod util;
pub mod vault;
pub mod verify;

pub use audit::{AuditEntry, AuditEvent};
pub use batch_ops::{BatchCommitEntry, SyncProjectionCounts, SyncedProjection};
pub use bruteforce::{BruteForcePolicy, BruteForceStatus};
pub use cas::{CasFileChunkSource, ChunkStore, encode_hex};
pub use encrypted_backend::EncryptedPageBackend;
pub use error::StoreError;
pub use fido2::{
    DEFAULT_FIDO2_RP_ID, Fido2DeviceInfo, Fido2Driver, Fido2SlotInfo, Libfido2CliDriver,
    MockFido2Driver,
};
pub use model::{
    AlbumRecord, DerivativeInput, EncryptedAssetRef, FileAnnotation, FileRecord, ImportOptions,
    MediaMeta, TagSummary, VaultStats, VerifyFailure, VerifyReport,
};
pub use organize::normalize_tag;
pub use perceptual::{
    DEFAULT_MAX_DHASH_DISTANCE, DEFAULT_MAX_PHASH_DISTANCE, PerceptualHash, SimilarPhotoGroup,
    cluster_similar_hashes,
};
pub use scrub::{ScrubBatchReport, ScrubFailureRecord, ScrubPreferences, ScrubState};
pub use secrets::{CustomField, PasswordHistoryEntry, SecretAuditSummary, SecretEntry, SecretKind};
pub use storage_analysis::{CategoryStorage, EvictReport, StorageBreakdown};
pub use trash::sanitize_filename;
pub use util::{create_private_file, guess_mime, resolve_trusted_executable, write_private_file};
pub use vault::Vault;
