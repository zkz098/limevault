//! UniFFI mobile bridge for LimeVault (Android / Kotlin).
//!
//! Exposes a safe, zero-`unsafe` FFI surface over `vault-crypto`, `vault-store`,
//! `vault-media`, and `vault-sync` for native Jetpack Compose clients.

#[cfg(target_os = "android")]
pub mod android_tls;
pub mod error;
pub mod import;
pub mod lan_drop_client;
pub mod media_ops;
pub mod remote_ops;
pub mod secrets_ops;
pub mod security_ops;
pub mod session;
pub mod stream_io;
pub mod sync_ops;
pub mod types;
pub mod update_ops;

use std::path::Path;
use std::sync::Arc;

use vault_crypto::{
    Argon2Params, RecoveryKey, RecoveryShare, VaultMasterKey, combine_recovery_shares,
    split_recovery_key,
};
use vault_store::Vault;
use zeroize::Zeroizing;

pub use crate::error::MobileError;
pub use crate::import::ImportStreamWriter;
pub use crate::media_ops::{decode_qr_from_image, decode_thumbhash};
pub use crate::secrets_ops::{SecretAuditDto, SecretEntryDto, TotpCodeDto};
pub use crate::session::{RangeStreamHandle, VaultSession};
pub use crate::stream_io::FileStreamReader;
pub use crate::sync_ops::clone_remote_vault;
pub use crate::types::{
    AlbumItem, AuditLogItem, BruteForcePolicyDto, ExifDetailsDto, FileItem, GalleryFilter,
    KeySlotInfo, LockoutStatusDto, MediaImportMeta, MultiSyncResultDto, OAuthStartDto, P2pPeerInfo,
    RemoteProfileDto, RemoteSyncConfig, RemoteSyncOutcomeDto, SyncPhaseDto, SyncPrefsDto,
    SyncProgressDto, SyncProgressListener, SyncResult, SyncRuntimeEnvDto, TagSummaryItem,
    ThumbHashRgbaDto, TransferPolicyDto, VaultSummary, VerifyReportDto,
};
pub use crate::update_ops::{AppUpdateDto, check_app_update, download_verified_apk_update};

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
    let pw = Zeroizing::new(password);
    if pw.is_empty() {
        return Err(MobileError::InvalidArgument {
            reason: "password cannot be empty".into(),
        });
    }
    let (vault, recovery) = Vault::init(&vault_dir, pw.as_bytes(), params)?;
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
    let pw = Zeroizing::new(password);
    let vault = Vault::open_with_password(&vault_dir, pw.as_bytes())?;
    Ok(Arc::new(VaultSession::new(Arc::new(vault))?))
}

/// Unlock an existing vault using the 32-byte Base32 recovery key.
#[uniffi::export]
pub fn open_vault_with_recovery(
    vault_dir: String,
    recovery_key: String,
) -> Result<Arc<VaultSession>, MobileError> {
    let rk = Zeroizing::new(recovery_key);
    let parsed = RecoveryKey::from_display_string(&rk)?;
    let vault = Vault::open_with_recovery_key(&vault_dir, &parsed)?;
    Ok(Arc::new(VaultSession::new(Arc::new(vault))?))
}

/// Unlock an existing vault directly using a 32-byte VMK unwrapped by Android Keystore biometrics.
#[uniffi::export]
pub fn open_vault_with_vmk(
    vault_dir: String,
    vmk_bytes: Vec<u8>,
) -> Result<Arc<VaultSession>, MobileError> {
    let vmk = Zeroizing::new(vmk_bytes);
    let arr: [u8; 32] = vmk
        .as_slice()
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
    let pw = Zeroizing::new(password);
    let rt = sync_ops::shared_runtime()?;
    let (vault, _report) = rt.block_on(clone_remote_vault(&local_dir, &pw, config))?;
    Ok(Arc::new(VaultSession::new(vault)?))
}

#[uniffi::export]
pub fn peek_lockout_status(vault_dir: String) -> LockoutStatusDto {
    security_ops::build_lockout_dto(&vault_dir)
}

#[uniffi::export]
pub fn peek_has_keyfile_slots(vault_dir: String) -> bool {
    Vault::peek_has_keyfile_slots(&vault_dir).unwrap_or(false)
}

#[uniffi::export]
pub fn open_vault_with_keyfile_bytes(
    vault_dir: String,
    keyfile_bytes: Vec<u8>,
) -> Result<Arc<VaultSession>, MobileError> {
    let kf = Zeroizing::new(keyfile_bytes);
    let vault = Vault::open_with_keyfile_bytes(&vault_dir, &kf)?;
    Ok(Arc::new(VaultSession::new(Arc::new(vault))?))
}

#[uniffi::export]
pub fn generate_keyfile_bytes() -> Vec<u8> {
    vault_crypto::generate_keyfile_bytes().to_vec()
}

#[uniffi::export]
pub fn split_recovery_key_shares(
    recovery_key: String,
    threshold: u8,
    total: u8,
) -> Result<Vec<String>, MobileError> {
    let parsed = RecoveryKey::from_display_string(&recovery_key)?;
    let shares = split_recovery_key(&parsed, threshold, total)?;
    Ok(shares.into_iter().map(|s| s.to_display_string()).collect())
}

#[uniffi::export]
pub fn combine_shamir_shares(shares: Vec<String>) -> Result<String, MobileError> {
    let parsed: Vec<RecoveryShare> = shares
        .iter()
        .map(|s| RecoveryShare::from_display_string(s))
        .collect::<Result<_, _>>()?;
    let key = combine_recovery_shares(&parsed)?;
    Ok(key.to_display_string())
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
        let payload = b"hello LimeVault on android!".to_vec();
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
            .read_file_range(item.id.clone(), 6, 9)
            .unwrap();
        assert_eq!(slice, b"LimeVault");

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

    #[test]
    fn mobile_ffi_security_tags_shamir_and_sync_prefs_parity() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_string_lossy().into_owned();
        let created = create_vault_with_params(
            path.clone(),
            "sec-pass".into(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();

        // Shamir split & combine roundtrip
        let shares = split_recovery_key_shares(created.recovery_key.clone(), 2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        let recombined = combine_shamir_shares(vec![shares[0].clone(), shares[2].clone()]).unwrap();
        assert_eq!(recombined, created.recovery_key);

        // Keyfile enroll + unlock
        let kf = generate_keyfile_bytes();
        let slot_hex = created
            .session
            .add_keyfile_slot("Android Key".into(), kf.clone())
            .unwrap();
        assert!(peek_has_keyfile_slots(path.clone()));
        assert_eq!(created.session.list_extra_slots().len(), 1);

        // Tags & albums & sync prefs
        let item = created
            .session
            .import_bytes(
                "pic.jpg".into(),
                Some("image/jpeg".into()),
                vec![1, 2, 3],
                None,
            )
            .unwrap();
        created
            .session
            .add_tag(item.id.clone(), "Travel".into())
            .unwrap();
        assert_eq!(created.session.list_tags().unwrap().len(), 1);
        assert_eq!(
            created
                .session
                .list_files_for_tag("travel".into())
                .unwrap()
                .len(),
            1
        );
        created
            .session
            .set_sync_preferences(SyncPrefsDto {
                on_demand: true,
                auto_sync_interval_secs: 300,
                local_cache_limit_mb: 512,
            })
            .unwrap();
        assert!(created.session.get_sync_preferences().unwrap().on_demand);

        // Brute-force policy & audit log
        created
            .session
            .set_brute_force_policy(BruteForcePolicyDto {
                enabled: true,
                max_attempts: 3,
                base_backoff_secs: 15,
                max_backoff_secs: 300,
            })
            .unwrap();
        assert!(!created.session.list_audit_logs(10).unwrap().is_empty());

        // Keyfile unlock
        drop(created.session);
        let kf_session = open_vault_with_keyfile_bytes(path.clone(), kf).unwrap();
        assert!(kf_session.remove_extra_slot(slot_hex).unwrap());
        assert!(!peek_has_keyfile_slots(path));
    }

    #[test]
    fn mobile_ffi_p2p_decoy_and_extended_cloud_configs() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_string_lossy().into_owned();
        let created = create_vault_with_params(
            path.clone(),
            "real-pw".into(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();

        // Invalid peer address rejected cleanly
        assert!(
            created
                .session
                .sync_with_p2p_peer("not-an-ip".into())
                .is_err()
        );

        // Save and reload extended cloud configs
        let configs = vec![
            RemoteSyncConfig::GDrive {
                access_token: "gd-tok".into(),
                root: "/vault".into(),
            },
            RemoteSyncConfig::OneDrive {
                access_token: "od-tok".into(),
                root: "/vault".into(),
            },
            RemoteSyncConfig::Dropbox {
                access_token: "db-tok".into(),
                root: "/vault".into(),
            },
            RemoteSyncConfig::B2 {
                application_key_id: "kid".into(),
                application_key: "ksec".into(),
                bucket: "bkt".into(),
                bucket_id: "bid".into(),
                root: "/".into(),
            },
            RemoteSyncConfig::Oss {
                endpoint: "https://oss-cn-hangzhou.aliyuncs.com".into(),
                bucket: "oss-bkt".into(),
                access_key_id: "ak".into(),
                access_key_secret: "sk".into(),
                root: "/".into(),
            },
        ];
        for cfg in configs {
            created.session.save_remote_config(cfg.clone()).unwrap();
            let loaded = created.session.get_remote_config().unwrap().unwrap();
            assert_eq!(format!("{cfg:?}"), format!("{loaded:?}"));
        }

        // Malformed LAN Drop URLs rejected
        let f = created
            .session
            .import_bytes("x.bin".into(), None, vec![9, 8, 7], None)
            .unwrap();
        assert!(
            created
                .session
                .send_to_lan_drop(f.id.clone(), "ftp://127.0.0.1/?s=00#aa".into())
                .is_err()
        );
        assert!(
            created
                .session
                .send_to_lan_drop(f.id, "http://127.0.0.1/?s=00".into())
                .is_err()
        );

        // Duress decoy session rejects LAN P2P
        created
            .session
            .set_duress_password("real-pw".into(), "decoy-pw".into())
            .unwrap();
        drop(created.session);
        let decoy = open_vault(path, "decoy-pw".into()).unwrap();
        assert!(decoy.is_decoy());
        assert!(decoy.discover_p2p_peers(1).is_err());
        assert!(decoy.sync_with_p2p_peer("127.0.0.1:9000".into()).is_err());
    }

    #[test]
    fn sync_now_with_progress_emits_phase_snapshots() {
        use std::sync::Mutex;

        struct RecordingListener {
            events: Mutex<Vec<SyncProgressDto>>,
        }

        impl SyncProgressListener for RecordingListener {
            fn on_progress(&self, progress: SyncProgressDto) {
                self.events.lock().unwrap().push(progress);
            }
        }

        let vault_dir = tempdir().unwrap();
        let remote_dir = tempdir().unwrap();
        let created = create_vault_with_params(
            vault_dir.path().to_string_lossy().into_owned(),
            "sync-prog-pw".into(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();

        created
            .session
            .import_bytes(
                "doc.txt".into(),
                Some("text/plain".into()),
                b"hello sync progress".to_vec(),
                None,
            )
            .unwrap();
        created
            .session
            .save_remote_config(RemoteSyncConfig::Fs {
                root: remote_dir.path().to_string_lossy().into_owned(),
            })
            .unwrap();

        let listener = Arc::new(RecordingListener {
            events: Mutex::new(Vec::new()),
        });
        let report = created
            .session
            .sync_now_with_progress(listener.clone())
            .unwrap();
        assert!(report.uploaded_chunks >= 1);

        let events = listener.events.lock().unwrap();
        assert!(events.iter().any(|e| e.phase == SyncPhaseDto::Preparing));
        assert!(events.iter().any(|e| e.phase == SyncPhaseDto::Uploading));
        let last = events.last().unwrap();
        assert_eq!(last.phase, SyncPhaseDto::Done);
        assert!((last.ratio - 1.0).abs() < f32::EPSILON);
    }
}
