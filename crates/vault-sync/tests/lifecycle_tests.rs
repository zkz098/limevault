use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_store::{DerivativeInput, ImportOptions, Vault};
use vault_sync::{
    RemoteConfig, SyncEngine, SyncError, SyncMode, SyncPhase, SyncPreferences, clone_from_remote,
    evict_synced_local_cache, save_sync_preferences,
};

#[tokio::test]
async fn remote_log_compaction_and_orphan_chunk_gc_preserve_live_data() {
    let tmp = tempdir().unwrap();
    let remote_cfg = RemoteConfig::Fs {
        root: tmp.path().join("remote-maint"),
    };

    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"maint-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();

    // Generate multiple incremental log entries and then delete one file to leave an orphan chunk
    let f1 = vault_a
        .import_reader("/one.jpg", "image/jpeg", &b"live-file-payload"[..])
        .unwrap();
    eng_a.sync().await.unwrap();

    let f2 = vault_a
        .import_reader("/two.jpg", "image/jpeg", &b"orphan-to-be-deleted"[..])
        .unwrap();
    eng_a.sync().await.unwrap();

    assert!(vault_a.delete_file(f2.uuid()).unwrap());
    eng_a.sync().await.unwrap();

    // Compact logs into meta/snapshot.enc
    let compact = eng_a.compact_remote_logs().await.unwrap();
    assert_eq!(compact.snapshot_epoch, 1);
    assert_eq!(compact.compacted_logs_removed, 3);
    assert!(compact.snapshot_bytes > 0);
    assert!(tmp.path().join("remote-maint/meta/snapshot.enc").exists());

    // Default grace-window GC protects fresh chunks (< 24h old)
    let gc_guarded = eng_a.gc_remote_orphan_chunks(false).await.unwrap();
    assert_eq!(gc_guarded.scanned_chunks, 2);
    assert_eq!(gc_guarded.live_chunks, 1);
    assert_eq!(gc_guarded.orphan_chunks, 0);
    assert_eq!(gc_guarded.deleted_chunks, 0);

    // Dry-run GC with zero min_age detects exactly 1 orphan chunk without deleting it
    let gc_dry = eng_a
        .gc_remote_orphan_chunks_with_min_age(true, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(gc_dry.scanned_chunks, 2);
    assert_eq!(gc_dry.live_chunks, 1);
    assert_eq!(gc_dry.orphan_chunks, 1);
    assert_eq!(gc_dry.deleted_chunks, 0);

    // Real GC with zero min_age removes the 1 orphan chunk and preserves f1's chunk
    let gc_real = eng_a
        .gc_remote_orphan_chunks_with_min_age(false, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(gc_real.orphan_chunks, 1);
    assert_eq!(gc_real.deleted_chunks, 1);
    assert!(gc_real.reclaimed_bytes > 0);

    // Brand-new Device B clones directly from compacted snapshot.enc + remaining live chunk!
    let (vault_b, rep_b) = clone_from_remote(tmp.path().join("dev-b"), b"maint-pw", &remote_cfg)
        .await
        .unwrap();
    assert_eq!(rep_b.upserted_files, 1);
    assert_eq!(vault_b.list_files().unwrap().len(), 1);
    assert_eq!(
        &*vault_b.read_file_bytes(f1.uuid()).unwrap(),
        b"live-file-payload"
    );
    assert!(vault_b.verify_all().unwrap().is_ok());
}

#[tokio::test]
async fn on_demand_sparse_mode_hydrates_and_evicts_safely() {
    let tmp = tempdir().unwrap();
    let remote_cfg = RemoteConfig::Fs {
        root: tmp.path().join("remote-sparse"),
    };

    // Device A imports a photo with a thumbnail and pushes
    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"sparse-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let f1 = vault_a
        .import_reader_with_options(
            "/photos/big.jpg",
            "image/jpeg",
            &vec![0xABu8; 32_768][..],
            ImportOptions {
                thumbnail: Some(DerivativeInput {
                    mime_type: "image/jpeg".into(),
                    width: 320,
                    height: 240,
                    bytes: b"tiny-thumb-bytes".to_vec(),
                }),
                ..ImportOptions::default()
            },
        )
        .unwrap();
    let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
    eng_a.sync().await.unwrap();

    // Device B bootstraps from header, enables OnDemand mode BEFORE first sync
    let header_bytes = std::fs::read(tmp.path().join("remote-sparse/vault.header")).unwrap();
    let vault_b = Arc::new(
        Vault::open_from_remote_header(tmp.path().join("dev-b"), &header_bytes, b"sparse-pw")
            .unwrap(),
    );
    save_sync_preferences(
        &vault_b,
        &SyncPreferences {
            mode: SyncMode::OnDemand,
            auto_sync_interval_secs: 60,
            local_cache_limit_mb: 128,
        },
    )
    .unwrap();

    let eng_b = SyncEngine::from_config(Arc::clone(&vault_b), &remote_cfg).unwrap();
    let rep = eng_b.sync().await.unwrap();
    assert_eq!(rep.upserted_files, 1);
    assert_eq!(rep.downloaded_chunks, 1); // thumbnail ONLY!

    let rec_b = vault_b.get_file(f1.uuid()).unwrap().unwrap();
    assert!(!vault_b.is_record_hydrated(&rec_b));
    let thumb = rec_b.media.as_ref().unwrap().thumbnail.as_ref().unwrap();
    assert_eq!(
        &*vault_b.read_asset_bytes(thumb).unwrap(),
        b"tiny-thumb-bytes"
    );

    // Metadata edits on a cloud-only file (rename) must sync cleanly without missing-chunk error
    vault_b.rename_file(f1.uuid(), "renamed_big.jpg").unwrap();
    eng_b.sync().await.unwrap();

    // Hydrate on demand downloads the original chunk
    let hydrated_chunks = eng_b.hydrate_file(f1.uuid()).await.unwrap();
    assert_eq!(hydrated_chunks, 1);
    assert!(vault_b.is_file_hydrated(f1.uuid()).unwrap());
    assert_eq!(vault_b.read_file_bytes(f1.uuid()).unwrap().len(), 32_768);

    // Import a brand-new unsynced local file on Device B; eviction must NOT delete its chunks
    let local_unsynced = vault_b
        .import_reader("/local_only.txt", "text/plain", &b"do-not-evict-me"[..])
        .unwrap();
    let evict = evict_synced_local_cache(&vault_b, 0).unwrap();
    assert_eq!(evict.evicted_files, 1);
    assert!(!vault_b.is_file_hydrated(f1.uuid()).unwrap());
    assert!(vault_b.is_file_hydrated(local_unsynced.uuid()).unwrap());
    assert!(vault_b.read_asset_bytes(thumb).is_ok());
}

#[tokio::test]
async fn sync_progress_and_cooperative_cancellation() {
    let tmp = tempdir().unwrap();
    let remote_cfg = RemoteConfig::Fs {
        root: tmp.path().join("remote-prog"),
    };

    let (vault, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"prog-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault = Arc::new(vault);
    vault
        .import_reader("/a.bin", "application/octet-stream", &vec![7u8; 4096][..])
        .unwrap();

    let eng = SyncEngine::from_config(Arc::clone(&vault), &remote_cfg).unwrap();

    // Pre-cancelled token aborts immediately with SyncError::Cancelled
    let cancel = Arc::new(AtomicBool::new(true));
    let err = eng
        .sync_with_progress(Some(cancel), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, SyncError::Cancelled));

    // Normal progress run emits Preparing -> Uploading -> Done
    let phases = Arc::new(Mutex::new(Vec::new()));
    let phases_clone = Arc::clone(&phases);
    let cancel_false = Arc::new(AtomicBool::new(false));
    let rep = eng
        .sync_with_progress(Some(cancel_false), move |p| {
            phases_clone.lock().unwrap().push(p.phase);
        })
        .await
        .unwrap();
    assert_eq!(rep.uploaded_chunks, 1);
    let seen = phases.lock().unwrap();
    assert!(seen.contains(&SyncPhase::Preparing));
    assert!(seen.contains(&SyncPhase::Uploading));
    assert!(seen.contains(&SyncPhase::Done));
    assert!(!AtomicBool::new(false).load(Ordering::Relaxed));
}

#[tokio::test]
async fn concurrent_sync_calls_on_same_vault_serialize_cleanly() {
    let tmp = tempdir().unwrap();
    let remote_cfg = RemoteConfig::Fs {
        root: tmp.path().join("remote-concurrent-sync"),
    };

    let (vault, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"conc-sync-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault = Arc::new(vault);
    for i in 0..4 {
        vault
            .import_reader(
                format!("/file_{i}.bin"),
                "application/octet-stream",
                format!("payload-{i}").as_bytes(),
            )
            .unwrap();
    }

    let eng1 = SyncEngine::from_config(Arc::clone(&vault), &remote_cfg).unwrap();
    let eng2 = SyncEngine::from_config(Arc::clone(&vault), &remote_cfg).unwrap();

    let (r1, r2) = tokio::join!(eng1.sync(), eng2.sync());
    let rep1 = r1.unwrap();
    let rep2 = r2.unwrap();
    assert_eq!(rep1.pushed_logs + rep2.pushed_logs, 1);
    assert_eq!(vault.local_sync_seq().unwrap(), 1);
}
