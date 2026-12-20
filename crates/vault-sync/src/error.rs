use thiserror::Error;
use vault_crypto::CryptoError;
use vault_store::StoreError;

/// Errors returned by cross-device synchronization operations.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("store error: {0}")]
    Store(Box<StoreError>),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("remote storage error: {0}")]
    Remote(Box<opendal::Error>),

    #[error("CRDT error: {0}")]
    Crdt(String),

    #[error("remote vault ID does not match local vault")]
    VaultMismatch,

    #[error("invalid remote configuration: {0}")]
    Config(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("remote integrity error: {0}")]
    Integrity(String),

    #[error("OAuth2 error: {0}")]
    OAuth(String),

    #[error("sync deferred by transfer policy: {0}")]
    PolicyDeferred(String),

    #[error("sync cancelled")]
    Cancelled,
}

impl From<StoreError> for SyncError {
    fn from(e: StoreError) -> Self {
        Self::Store(Box::new(e))
    }
}

impl From<opendal::Error> for SyncError {
    fn from(e: opendal::Error) -> Self {
        Self::Remote(Box::new(e))
    }
}
