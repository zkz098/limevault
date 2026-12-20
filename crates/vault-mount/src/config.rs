//! Configuration and errors for loopback virtual encrypted drive mounting.

use thiserror::Error;
use vault_crypto::random_bytes_16;
use vault_store::encode_hex;

/// Errors returned by virtual encrypted drive mounting and WebDAV operations.
#[derive(Debug, Error)]
pub enum MountError {
    #[error("store error: {0}")]
    Store(#[from] vault_store::StoreError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("mount configuration error: {0}")]
    Config(String),
}

/// Configuration for [`crate::VaultMountServer`].
#[derive(Debug, Clone)]
pub struct MountConfig {
    /// Loopback TCP port (`0` selects an available OS ephemeral port).
    pub port: u16,
    /// When `true` (default), blocks `PUT`, `DELETE`, `MKCOL`, and `MOVE` mutations.
    pub read_only: bool,
    /// HTTP Basic auth username required for all WebDAV requests.
    pub username: String,
    /// HTTP Basic auth password required for all WebDAV requests.
    pub password: String,
}

impl MountConfig {
    /// Generate a loopback mount config on an ephemeral port with fresh 128-bit random credentials.
    pub fn random_ephemeral(read_only: bool) -> Self {
        let user_bytes = random_bytes_16();
        let pass_bytes = random_bytes_16();
        Self {
            port: 0,
            read_only,
            username: format!("vault_{}", encode_hex(&user_bytes[..4])),
            password: encode_hex(&pass_bytes),
        }
    }
}
