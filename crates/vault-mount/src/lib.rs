//! Loopback WebDAV virtual encrypted drive mounting for Private Vault.
//!
//! 100% pure Rust, zero `unsafe`, zero plaintext written to disk.

pub mod config;
mod http_io;
pub mod server;
pub mod vfs;
pub mod webdav_xml;

pub use config::{MountConfig, MountError};
pub use server::{MountHandle, VaultMountServer};
