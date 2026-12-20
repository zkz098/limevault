use thiserror::Error;

/// Errors returned by cryptographic operations in `vault-crypto`.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("authentication failed (wrong key, wrong password, or corrupted/tampered data)")]
    AuthenticationFailed,

    #[error("invalid vault header: {0}")]
    InvalidHeader(String),

    #[error("invalid recovery key format")]
    InvalidRecoveryKey,

    #[error("invalid recovery share: {0}")]
    InvalidRecoveryShare(String),

    #[error("invalid chunk parameters: {0}")]
    InvalidChunk(String),

    #[error("chunk {chunk_index} not found or unreadable: {reason}")]
    ChunkSource { chunk_index: u64, reason: String },

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid OTP configuration: {0}")]
    InvalidOtp(String),
}
