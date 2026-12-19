use thiserror::Error;
use vault_crypto::CryptoError;
use vault_media::MediaError;
use vault_store::StoreError;
use vault_sync::SyncError;

/// Unified error type surfaced across the UniFFI boundary to Android / Kotlin.
#[derive(Debug, Error, uniffi::Error)]
pub enum MobileError {
    #[error("authentication failed: {reason}")]
    Auth { reason: String },

    #[error("not found: {reason}")]
    NotFound { reason: String },

    #[error("invalid argument: {reason}")]
    InvalidArgument { reason: String },

    #[error("storage error: {reason}")]
    Storage { reason: String },

    #[error("media error: {reason}")]
    Media { reason: String },

    #[error("sync error: {reason}")]
    Sync { reason: String },

    #[error("internal error: {reason}")]
    Internal { reason: String },
}

impl From<CryptoError> for MobileError {
    fn from(err: CryptoError) -> Self {
        match err {
            CryptoError::AuthenticationFailed => Self::Auth {
                reason: err.to_string(),
            },
            other => Self::Storage {
                reason: other.to_string(),
            },
        }
    }
}

impl From<StoreError> for MobileError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Crypto(CryptoError::AuthenticationFailed) => Self::Auth {
                reason: "invalid password or key".into(),
            },
            StoreError::FileNotFound(id) => Self::NotFound {
                reason: format!("file not found: {id}"),
            },
            other => Self::Storage {
                reason: other.to_string(),
            },
        }
    }
}

impl From<MediaError> for MobileError {
    fn from(err: MediaError) -> Self {
        Self::Media {
            reason: err.to_string(),
        }
    }
}

impl From<SyncError> for MobileError {
    fn from(err: SyncError) -> Self {
        Self::Sync {
            reason: err.to_string(),
        }
    }
}

impl From<std::io::Error> for MobileError {
    fn from(err: std::io::Error) -> Self {
        Self::Storage {
            reason: err.to_string(),
        }
    }
}
