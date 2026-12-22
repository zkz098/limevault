//! Pure-Rust zero-knowledge cross-device sync engine for LimeVault.
//!
//! Combines Apache OpenDAL (Local/NAS FS, WebDAV, S3-compatible object storage) with
//! Loro CRDT Append-Only encrypted metadata logs (`meta/logs/<device_id>/<seq>.enc`)
//! and content-addressed immutable encrypted chunk transfer.

pub mod config;
pub mod crdt;
pub mod crdt_organize;
pub mod crypto_log;
pub mod engine;
mod engine_ops;
pub mod error;
mod http_client;
pub mod maintenance;
pub mod oauth;
mod oauth_http;
pub mod p2p_auth;
pub mod p2p_discovery;
pub mod p2p_protocol;
pub mod p2p_sync;
mod p2p_transfer;
mod pack_download;
mod pack_upload;
pub mod packfile;
pub mod policy;
pub mod progress;
mod remote_cache;
pub mod remotes;
pub mod transfer;
pub mod updater;

pub use config::{
    RemoteConfig, SyncMode, SyncPreferences, load_remote_config, load_sync_preferences,
    save_remote_config, save_sync_preferences,
};
pub use engine::{SyncEngine, SyncReport, clone_from_remote};
pub use error::SyncError;
pub use maintenance::{CompactionReport, DEFAULT_GC_MIN_AGE, RemoteGcReport};
pub use oauth::{
    DEFAULT_REFRESH_LEEWAY_SECS, OAuthPkcePending, OAuthProvider, OAuthTokenBundle, PkceChallenge,
    build_authorize_url, complete_pkce_loopback_flow, exchange_authorization_code,
    refresh_access_token, start_pkce_loopback_flow,
};
pub use p2p_auth::compute_blind_vault_tag;
pub use p2p_discovery::{DiscoveredPeer, MDNS_SERVICE_TYPE, P2pAdvertiser, discover_lan_peers};
pub use p2p_sync::{P2pServerHandle, sync_with_p2p_peer};
pub use policy::{
    BandwidthLimiter, SyncRuntimeEnv, TransferPolicy, load_transfer_policy, save_transfer_policy,
};
pub use progress::{SyncPhase, SyncProgress};
pub use remotes::{
    MultiSyncReport, RemoteProfile, RemoteRole, RemoteSyncOutcome, ensure_fresh_profile_token,
    load_remote_profiles, remove_remote_profile, save_remote_profiles, set_primary_remote,
    sync_all_remotes, sync_profile, upsert_remote_profile,
};
pub use transfer::evict_synced_local_cache;
pub use updater::{
    ApplyUpdateOutcome, DEFAULT_ALLOWED_URL_PREFIXES, DEFAULT_MANIFEST_URL, EMBEDDED_PINS_JSON,
    UpdateChannel, UpdateCheckResult, UpdateConfig, UpdateError, UpdateInfo, apply_verified_update,
    check_for_update, default_epoch_store_path, download_and_verify_update,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;
    use std::sync::Arc;

    use tempfile::tempdir;
    use vault_crypto::Argon2Params;
    use vault_store::Vault;

    use super::*;

    #[tokio::test]
    async fn multi_device_offline_concurrent_edits_converge_without_conflict() {
        let tmp = tempdir().unwrap();
        let remote_dir = tmp.path().join("remote-cloud");
        let dev_a_dir = tmp.path().join("device-a");
        let dev_b_dir = tmp.path().join("device-b");
        let remote_cfg = RemoteConfig::Fs {
            root: remote_dir.clone(),
        };

        // 1. Device A creates vault, imports File 1, and pushes to remote
        let (vault_a, _) =
            Vault::init(&dev_a_dir, b"sync-pass", Argon2Params::fast_for_tests()).unwrap();
        let vault_a = Arc::new(vault_a);
        let f1 = vault_a
            .import_reader("/photos/one.jpg", "image/jpeg", &b"photo-one-bytes"[..])
            .unwrap();

        let engine_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
        let rep_a1 = engine_a.sync().await.unwrap();
        assert_eq!(rep_a1.pushed_logs, 1);
        assert_eq!(rep_a1.uploaded_chunks, 1);

        // 2. Device B clones from remote and receives File 1
        let (vault_b, rep_b1) = clone_from_remote(&dev_b_dir, b"sync-pass", &remote_cfg)
            .await
            .unwrap();
        assert_eq!(rep_b1.pulled_logs, 1);
        assert_eq!(rep_b1.downloaded_chunks, 1);
        assert_eq!(rep_b1.upserted_files, 1);
        assert!(vault_b.verify_all().unwrap().is_ok());

        let mut b_bytes = Vec::new();
        vault_b
            .open_stream(f1.uuid())
            .unwrap()
            .read_to_end(&mut b_bytes)
            .unwrap();
        assert_eq!(b_bytes, b"photo-one-bytes");

        // 3. Offline concurrent changes:
        //    - Device A adds File 2
        //    - Device B deletes File 1 AND adds File 3
        let f2 = vault_a
            .import_reader("/photos/two.jpg", "image/jpeg", &b"photo-two-bytes"[..])
            .unwrap();
        assert!(vault_b.delete_file(f1.uuid()).unwrap());
        let f3 = vault_b
            .import_reader("/photos/three.jpg", "image/jpeg", &b"photo-three-bytes"[..])
            .unwrap();

        let engine_b = SyncEngine::from_config(Arc::clone(&vault_b), &remote_cfg).unwrap();

        // Sync A -> Sync B -> Sync A
        let _ = engine_a.sync().await.unwrap();
        let rep_b2 = engine_b.sync().await.unwrap();
        assert_eq!(rep_b2.pushed_logs, 1);
        assert_eq!(rep_b2.pulled_logs, 1);

        let rep_a2 = engine_a.sync().await.unwrap();
        assert_eq!(rep_a2.pulled_logs, 1);
        assert_eq!(rep_a2.upserted_files, 1); // received File 3
        assert_eq!(rep_a2.deleted_files, 1); // File 1 deleted by B

        // Both devices converge to exact same set {File 2, File 3} and pass verify_all()
        let ids_a: Vec<_> = vault_a
            .list_files()
            .unwrap()
            .iter()
            .map(|r| r.uuid())
            .collect();
        let ids_b: Vec<_> = vault_b
            .list_files()
            .unwrap()
            .iter()
            .map(|r| r.uuid())
            .collect();
        assert_eq!(ids_a.len(), 2);
        assert_eq!(ids_b.len(), 2);
        assert!(ids_a.contains(&f2.uuid()) && ids_a.contains(&f3.uuid()));
        assert!(ids_b.contains(&f2.uuid()) && ids_b.contains(&f3.uuid()));
        assert!(!ids_a.contains(&f1.uuid()));
        assert!(vault_a.verify_all().unwrap().is_ok());
        assert!(vault_b.verify_all().unwrap().is_ok());

        // Subsequent sync is a clean no-op
        assert!(engine_a.sync().await.unwrap().is_noop());
        assert!(engine_b.sync().await.unwrap().is_noop());
    }

    #[tokio::test]
    async fn sync_rejects_mismatched_vault_and_tampered_remote_log() {
        let tmp = tempdir().unwrap();
        let remote_cfg = RemoteConfig::Fs {
            root: tmp.path().join("remote"),
        };

        let (vault1, _) = Vault::init(
            tmp.path().join("v1"),
            b"pass",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let vault1 = Arc::new(vault1);
        vault1
            .import_reader("/secret.txt", "text/plain", &b"hello"[..])
            .unwrap();
        SyncEngine::from_config(Arc::clone(&vault1), &remote_cfg)
            .unwrap()
            .sync()
            .await
            .unwrap();

        // A completely unrelated vault must be rejected by vault_id mismatch
        let (vault_other, _) = Vault::init(
            tmp.path().join("v_other"),
            b"pass",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let err = SyncEngine::from_config(Arc::new(vault_other), &remote_cfg)
            .unwrap()
            .sync()
            .await
            .unwrap_err();
        assert!(matches!(err, SyncError::VaultMismatch));

        // Tampering with a remote encrypted log must fail AEAD authentication on a peer
        let logs_dir = tmp.path().join("remote/meta/logs");
        let dev_dir = fs::read_dir(&logs_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let log_file = fs::read_dir(&dev_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut bytes = fs::read(&log_file).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&log_file, &bytes).unwrap();

        let err = clone_from_remote(tmp.path().join("v_peer"), b"pass", &remote_cfg)
            .await
            .unwrap_err();
        assert!(matches!(err, SyncError::Crypto(_)));
    }

    #[tokio::test]
    async fn concurrent_offline_tags_favorites_and_albums_merge_cleanly() {
        let tmp = tempdir().unwrap();
        let remote_cfg = RemoteConfig::Fs {
            root: tmp.path().join("remote-org"),
        };

        // Device A initializes with P1 and album "Trip"
        let (vault_a, _) = Vault::init(
            tmp.path().join("dev-a"),
            b"org-sync-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let vault_a = Arc::new(vault_a);
        let p1 = vault_a
            .import_reader("/p1.jpg", "image/jpeg", &b"p1"[..])
            .unwrap();
        let album = vault_a.create_album("Trip", "").unwrap();
        vault_a.add_file_to_album(album.uuid(), p1.uuid()).unwrap();

        let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
        eng_a.sync().await.unwrap();

        // Device B clones
        let (vault_b, _) = clone_from_remote(tmp.path().join("dev-b"), b"org-sync-pw", &remote_cfg)
            .await
            .unwrap();
        let eng_b = SyncEngine::from_config(Arc::clone(&vault_b), &remote_cfg).unwrap();

        // Offline concurrent edits on BOTH devices to the SAME photo & album:
        // - Device A adds tag "Night", renames album to "Japan 2026", adds P2 to album
        vault_a.add_tag(p1.uuid(), "Night").unwrap();
        vault_a.rename_album(album.uuid(), "Japan 2026").unwrap();
        let p2 = vault_a
            .import_reader("/p2.jpg", "image/jpeg", &b"p2"[..])
            .unwrap();
        vault_a.add_file_to_album(album.uuid(), p2.uuid()).unwrap();

        // - Device B adds tag "City", marks P1 favorite, adds P3 to album
        vault_b.add_tag(p1.uuid(), "City").unwrap();
        vault_b.set_favorite(p1.uuid(), true).unwrap();
        let p3 = vault_b
            .import_reader("/p3.jpg", "image/jpeg", &b"p3"[..])
            .unwrap();
        vault_b.add_file_to_album(album.uuid(), p3.uuid()).unwrap();

        // Sync A -> B -> A
        eng_a.sync().await.unwrap();
        eng_b.sync().await.unwrap();
        eng_a.sync().await.unwrap();

        // Both devices must have BOTH tags {"night", "city"}, favorite == true,
        // renamed album "Japan 2026", and ALL 3 album members {p1, p2, p3}!
        for v in [&vault_a, &vault_b] {
            let ann = v.get_annotation(p1.uuid()).unwrap();
            assert!(ann.favorite);
            assert!(ann.tags.contains_key("night"), "missing tag 'night'");
            assert!(ann.tags.contains_key("city"), "missing tag 'city'");

            let alb = v.get_album(album.uuid()).unwrap().expect("album exists");
            assert_eq!(alb.name, "Japan 2026");
            let members = v.list_album_file_ids(album.uuid()).unwrap();
            assert_eq!(members.len(), 3);
            assert!(members.contains(&p1.uuid()));
            assert!(members.contains(&p2.uuid()));
            assert!(members.contains(&p3.uuid()));
        }
    }

    #[tokio::test]
    async fn trash_restore_rename_note_and_album_cover_sync_across_devices() {
        let tmp = tempdir().unwrap();
        let remote_cfg = RemoteConfig::Fs {
            root: tmp.path().join("remote-trash"),
        };

        let (vault_a, _) = Vault::init(
            tmp.path().join("dev-a"),
            b"trash-sync-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let vault_a = Arc::new(vault_a);
        let f1 = vault_a
            .import_reader("/docs/old.txt", "text/plain", &b"secret doc"[..])
            .unwrap();
        let alb = vault_a.create_album("Docs", "Initial").unwrap();
        vault_a.add_file_to_album(alb.uuid(), f1.uuid()).unwrap();

        let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
        eng_a.sync().await.unwrap();

        let (vault_b, _) =
            clone_from_remote(tmp.path().join("dev-b"), b"trash-sync-pw", &remote_cfg)
                .await
                .unwrap();
        let eng_b = SyncEngine::from_config(Arc::clone(&vault_b), &remote_cfg).unwrap();

        // Device A renames file, adds note, updates album cover/desc; Device B trashes file
        vault_a.rename_file(f1.uuid(), "renamed.txt").unwrap();
        vault_a.set_note(f1.uuid(), "Important note").unwrap();
        vault_a
            .update_album(alb.uuid(), "Work Docs", "Encrypted archive")
            .unwrap();
        vault_a
            .set_album_cover(alb.uuid(), Some(f1.uuid()))
            .unwrap();
        vault_b.trash_file(f1.uuid()).unwrap();

        eng_a.sync().await.unwrap();
        eng_b.sync().await.unwrap();
        eng_a.sync().await.unwrap();

        // Both devices converge: file is trashed, renamed, annotated, and album cover/desc synced
        for v in [&vault_a, &vault_b] {
            assert!(v.list_files().unwrap().is_empty());
            assert_eq!(v.trashed_count().unwrap(), 1);
            let rec = v.get_file(f1.uuid()).unwrap().expect("record preserved");
            assert_eq!(rec.name, "renamed.txt");
            assert_eq!(v.get_annotation(f1.uuid()).unwrap().note, "Important note");
            let a = v.get_album(alb.uuid()).unwrap().unwrap();
            assert_eq!(a.name, "Work Docs");
            assert_eq!(a.description, "Encrypted archive");
            assert_eq!(a.cover_file_id, Some(f1.file_id));
        }

        // Device A restores file -> Device B sees it active again
        vault_a.restore_file(f1.uuid()).unwrap();
        eng_a.sync().await.unwrap();
        eng_b.sync().await.unwrap();
        assert_eq!(vault_b.list_files().unwrap().len(), 1);
        assert_eq!(vault_b.trashed_count().unwrap(), 0);
        assert!(vault_b.verify_all().unwrap().is_ok());
    }
}
