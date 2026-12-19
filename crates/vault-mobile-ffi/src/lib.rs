//! UniFFI mobile bridge for Private Vault (Android / Kotlin).
//!
//! Exposes a safe, zero-`unsafe` FFI surface over `vault-crypto`, `vault-store`,
//! `vault-media`, and `vault-sync` for native Jetpack Compose clients.

pub mod error;
pub mod import;
pub mod session;
pub mod stream_io;
pub mod sync_ops;
pub mod types;

use std::path::Path;
use std::sync::Arc;

use vault_crypto::{Argon2Params, RecoveryKey, VaultMasterKey};
use vault_store::Vault;

pub use crate::error::MobileError;
pub use crate::import::ImportStreamWriter;
pub use crate::session::{RangeStreamHandle, VaultSession};
pub use crate::stream_io::FileStreamReader;
pub use crate::sync_ops::clone_remote_vault;
pub use crate::types::{
    AlbumItem, FileItem, GalleryFilter, MediaImportMeta, RemoteSyncConfig, SyncResult, VaultSummary,
};

/// Result returned when initializing a brand-new vault.
#[derive(uniffi::Record)]
pub struct CreatedVault {
    pub session: Arc<VaultSession>,
    pub recovery_key: String,
    pub vault_id: String,
}

uniffi::setup_scaffolding!();

/// Return `true` if a vault header already exists at `vault_dir`.
#[uniffi::export]
pub fn vault_exists(vault_dir: String) -> bool {
    Path::new(&vault_dir).join("vault.header").is_file()
}

/// Initialize a new encrypted vault at `vault_dir` and return its open session + recovery key.
#[uniffi::export]
pub fn create_vault(vault_dir: String, password: String) -> Result<CreatedVault, MobileError> {
    create_vault_with_params(vault_dir, password, Argon2Params::default())
}

fn create_vault_with_params(
    vault_dir: String,
    password: String,
    params: Argon2Params,
) -> Result<CreatedVault, MobileError> {
    if password.is_empty() {
        return Err(MobileError::InvalidArgument {
            reason: "password cannot be empty".into(),
        });
    }
    let (vault, recovery) = Vault::init(&vault_dir, password.as_bytes(), params)?;
    let session = Arc::new(VaultSession::new(Arc::new(vault))?);
    let vault_id = session.vault_id();
    Ok(CreatedVault {
        session,
        recovery_key: recovery.to_display_string(),
        vault_id,
    })
}

/// Unlock an existing vault using the master password.
#[uniffi::export]
pub fn open_vault(vault_dir: String, password: String) -> Result<Arc<VaultSession>, MobileError> {
    let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
    Ok(Arc::new(VaultSession::new(Arc::new(vault))?))
}

/// Unlock an existing vault using the 32-byte Base32 recovery key.
#[uniffi::export]
pub fn open_vault_with_recovery(
    vault_dir: String,
    recovery_key: String,
) -> Result<Arc<VaultSession>, MobileError> {
    let parsed = RecoveryKey::from_display_string(&recovery_key)?;
    let vault = Vault::open_with_recovery_key(&vault_dir, &parsed)?;
    Ok(Arc::new(VaultSession::new(Arc::new(vault))?))
}

/// Unlock an existing vault directly using a 32-byte VMK unwrapped by Android Keystore biometrics.
#[uniffi::export]
pub fn open_vault_with_vmk(
    vault_dir: String,
    vmk_bytes: Vec<u8>,
) -> Result<Arc<VaultSession>, MobileError> {
    let arr: [u8; 32] = vmk_bytes
        .try_into()
        .map_err(|_| MobileError::InvalidArgument {
            reason: "VMK must be exactly 32 bytes".into(),
        })?;
    let vault = Vault::open_with_vmk(&vault_dir, VaultMasterKey::from_bytes(arr))?;
    Ok(Arc::new(VaultSession::new(Arc::new(vault))?))
}

/// Clone an existing vault from WebDAV / S3 / FS remote storage into `local_dir`.
#[uniffi::export]
pub fn clone_vault_from_remote(
    local_dir: String,
    password: String,
    config: RemoteSyncConfig,
) -> Result<Arc<VaultSession>, MobileError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| MobileError::Internal {
            reason: format!("failed to create tokio runtime: {e}"),
        })?;
    let (vault, _report) = rt.block_on(clone_remote_vault(&local_dir, &password, config))?;
    Ok(Arc::new(VaultSession::new(vault)?))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn mobile_ffi_end_to_end_lifecycle() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_string_lossy().into_owned();
        assert!(!vault_exists(path.clone()));

        let created = create_vault_with_params(
            path.clone(),
            "mobile-pass".into(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        assert!(vault_exists(path.clone()));

        // Import, read range, annotate, album, trash/restore
        let payload = b"hello private vault on android!".to_vec();
        let item = created
            .session
            .import_bytes(
                "note.txt".into(),
                Some("text/plain".into()),
                payload.clone(),
                None,
            )
            .unwrap();
        assert_eq!(item.plain_size, payload.len() as u64);

        let slice = created
            .session
            .read_file_range(item.id.clone(), 6, 7)
            .unwrap();
        assert_eq!(slice, b"private");

        created.session.set_favorite(item.id.clone(), true).unwrap();
        created
            .session
            .set_note(item.id.clone(), "android test".into())
            .unwrap();
        let favs = created
            .session
            .list_files(GalleryFilter::Favorites, None, Some("android".into()))
            .unwrap();
        assert_eq!(favs.len(), 1);

        let vmk = created.session.export_vmk_bytes();
        drop(created.session);

        // Re-open with VMK (simulating Android Keystore biometric unlock)
        let reopened = open_vault_with_vmk(path.clone(), vmk).unwrap();
        assert_eq!(reopened.summary().unwrap().file_count, 1);

        // Re-open with recovery key
        drop(reopened);
        let recovered = open_vault_with_recovery(path, created.recovery_key).unwrap();
        assert_eq!(recovered.summary().unwrap().file_count, 1);
    }

    #[test]
    fn streaming_import_and_stateful_reader_work_across_chunks() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_string_lossy().into_owned();
        let created =
            create_vault_with_params(path, "stream-pass".into(), Argon2Params::fast_for_tests())
                .unwrap();

        // Stream ~700 KiB across multiple 256 KiB chunks
        let writer = created
            .session
            .begin_stream_import("movie.mp4".into(), Some("video/mp4".into()), None)
            .unwrap();
        let full: Vec<u8> = (0..(700 * 1024u32))
            .map(|i| (i.wrapping_mul(73).wrapping_add(19) & 0xff) as u8)
            .collect();
        for piece in full.chunks(128 * 1024) {
            writer.write_chunk(piece.to_vec()).unwrap();
        }
        let item = writer.finish().unwrap();
        assert_eq!(item.plain_size, full.len() as u64);

        // Random-access read via stateful FileStreamReader (Media3 DataSource / PdfRenderer path)
        let reader = created.session.open_file_reader(item.id).unwrap();
        assert_eq!(reader.plain_size(), full.len() as u64);
        let mid = reader.read_at(300_000, 4096).unwrap();
        assert_eq!(mid, &full[300_000..304_096]);
        let tail = reader.read_at((full.len() - 1024) as u64, 4096).unwrap();
        assert_eq!(tail, &full[full.len() - 1024..]);

        // Aborted stream must not commit any file record
        let aborted = created
            .session
            .begin_stream_import("cancelled.mp4".into(), Some("video/mp4".into()), None)
            .unwrap();
        aborted.write_chunk(vec![1, 2, 3, 4]).unwrap();
        aborted.abort();
        assert_eq!(created.session.summary().unwrap().file_count, 1);
    }
}
