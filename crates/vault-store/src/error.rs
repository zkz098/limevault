use std::io;
use thiserror::Error;
use vault_crypto::CryptoError;

/// Errors returned by `vault-store` operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("database error: {0}")]
    Database(Box<redb::DatabaseError>),

    #[error("database transaction error: {0}")]
    Transaction(Box<redb::TransactionError>),

    #[error("database table error: {0}")]
    Table(Box<redb::TableError>),

    #[error("database storage error: {0}")]
    Storage(Box<redb::StorageError>),

    #[error("database commit error: {0}")]
    Commit(Box<redb::CommitError>),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("vault already exists at {0}")]
    VaultAlreadyExists(String),

    #[error("vault not found at {0}")]
    VaultNotFound(String),

    #[error("file not found: {0}")]
    FileNotFound(String),

    #[error("integrity verification failed: {0}")]
    Integrity(String),

    #[error("vault locked out for {remaining_secs}s after {failed_attempts} failed attempts")]
    LockedOut {
        remaining_secs: u64,
        failed_attempts: u32,
    },

    #[error("hardware security key error: {0}")]
    HardwareKey(String),

    #[error("vault is already open in another process: {0}")]
    VaultLocked(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl From<redb::DatabaseError> for StoreError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Database(Box::new(e))
    }
}

impl From<redb::TransactionError> for StoreError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Transaction(Box::new(e))
    }
}

impl From<redb::TableError> for StoreError {
    fn from(e: redb::TableError) -> Self {
        Self::Table(Box::new(e))
    }
}

impl From<redb::StorageError> for StoreError {
    fn from(e: redb::StorageError) -> Self {
        Self::Storage(Box::new(e))
    }
}

impl From<redb::CommitError> for StoreError {
    fn from(e: redb::CommitError) -> Self {
        Self::Commit(Box::new(e))
    }
}
