//! Integration tests for 3-2-1 multi-remote sync, OAuth2 token auto-refresh, and transfer policy.

use std::sync::Arc;

use chrono::Utc;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vault_crypto::Argon2Params;
use vault_store::Vault;
use vault_sync::{
    OAuthProvider, OAuthTokenBundle, RemoteConfig, RemoteProfile, RemoteRole, SyncEngine,
    SyncError, SyncRuntimeEnv, TransferPolicy, clone_from_remote, ensure_fresh_profile_token,
    load_remote_profiles, save_transfer_policy, sync_all_remotes, upsert_remote_profile,
};

#[tokio::test]
async fn multi_remote_3_2_1_sync_mirrors_primary_and_peer_changes_without_ping_pong() {
    let tmp = tempdir().unwrap();
    let primary_dir = tmp.path().join("nas-primary");
    let backup_dir = tmp.path().join("offsite-backup");
    let dev_a_dir = tmp.path().join("dev-a");
    let dev_b_dir = tmp.path().join("dev-b");
    let dev_c_dir = tmp.path().join("dev-c");

    let (vault_a, _) = Vault::init(&dev_a_dir, b"pw321", Argon2Params::fast_for_tests()).unwrap();
    let vault_a = Arc::new(vault_a);
    vault_a
        .import_reader("/a.txt", "text/plain", &b"from-device-a"[..])
        .unwrap();

    let p_primary = RemoteProfile::new(
        "Home NAS",
        RemoteRole::Primary,
        RemoteConfig::Fs {
            root: primary_dir.clone(),
        },
    );
    let p_backup = RemoteProfile::new(
        "Offsite Backup",
        RemoteRole::Backup,
        RemoteConfig::Fs {
            root: backup_dir.clone(),
        },
    );
    upsert_remote_profile(&vault_a, p_primary).unwrap();
    upsert_remote_profile(&vault_a, p_backup).unwrap();

    // 1. Device A runs 3-2-1 sync -> both Primary and Backup receive a.txt
    let rep1 = sync_all_remotes(
        Arc::clone(&vault_a),
        SyncRuntimeEnv::default(),
        None,
        |_, _| {},
    )
    .await
    .unwrap();
    assert!(rep1.is_all_ok());
    assert_eq!(rep1.succeeded_count(), 2);
    assert_eq!(rep1.total_uploaded_chunks(), 2);

    // 2. Immediate second run must be a clean no-op (zero ping-pong)
    let rep2 = sync_all_remotes(
        Arc::clone(&vault_a),
        SyncRuntimeEnv::default(),
        None,
        |_, _| {},
    )
    .await
    .unwrap();
    assert!(rep2.is_all_ok());
    assert!(rep2.is_noop());

    // 3. Device B clones from Primary, adds b.txt, pushes to Primary
    let primary_cfg = RemoteConfig::Fs { root: primary_dir };
    let (vault_b, _) = clone_from_remote(&dev_b_dir, b"pw321", &primary_cfg)
        .await
        .unwrap();
    vault_b
        .import_reader("/b.txt", "text/plain", &b"from-device-b"[..])
        .unwrap();
    SyncEngine::from_config(Arc::clone(&vault_b), &primary_cfg)
        .unwrap()
        .sync()
        .await
        .unwrap();

    // 4. Device A runs 3-2-1 sync -> pulls b.txt from Primary and mirrors it to Backup!
    let rep3 = sync_all_remotes(
        Arc::clone(&vault_a),
        SyncRuntimeEnv::default(),
        None,
        |_, _| {},
    )
    .await
    .unwrap();
    assert!(rep3.is_all_ok());
    assert_eq!(vault_a.list_files().unwrap().len(), 2);

    // 5. Device C recovers solely from Backup -> must contain BOTH a.txt and b.txt!
    let backup_cfg = RemoteConfig::Fs { root: backup_dir };
    let (vault_c, _) = clone_from_remote(&dev_c_dir, b"pw321", &backup_cfg)
        .await
        .unwrap();
    assert_eq!(vault_c.list_files().unwrap().len(), 2);
    assert!(vault_c.verify_all().unwrap().is_ok());
}

#[tokio::test]
async fn auto_refreshes_expiring_oauth_token_and_persists_to_vault() {
    let tmp = tempdir().unwrap();
    let (vault, _) =
        Vault::init(tmp.path().join("v"), b"pw", Argon2Params::fast_for_tests()).unwrap();
    let vault = Arc::new(vault);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"access_token":"fresh_tok_999","expires_in":3600}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let bundle = OAuthTokenBundle {
        provider: OAuthProvider::Dropbox,
        client_id: "cid".into(),
        client_secret: None,
        access_token: "stale_tok".into(),
        refresh_token: Some("rt_valid".into()),
        expires_at_unix: Some(Utc::now().timestamp() - 60),
        token_endpoint_override: Some(format!("http://127.0.0.1:{port}/token")),
    };
    let mut profile = RemoteProfile::new(
        "Dropbox Cloud",
        RemoteRole::Primary,
        RemoteConfig::Dropbox {
            access_token: "stale_tok".into(),
            root: "/vault".into(),
        },
    )
    .with_oauth(bundle);
    upsert_remote_profile(&vault, profile.clone()).unwrap();

    let refreshed = ensure_fresh_profile_token(&vault, &mut profile)
        .await
        .unwrap();
    assert!(refreshed);
    assert_eq!(
        profile.oauth.as_ref().unwrap().access_token,
        "fresh_tok_999"
    );
    let reloaded = load_remote_profiles(&vault).unwrap();
    assert_eq!(
        reloaded[0].oauth.as_ref().unwrap().access_token,
        "fresh_tok_999"
    );
}

#[tokio::test]
async fn sync_all_defers_when_transfer_policy_blocks_metered_network() {
    let tmp = tempdir().unwrap();
    let (vault, _) =
        Vault::init(tmp.path().join("v"), b"pw", Argon2Params::fast_for_tests()).unwrap();
    let vault = Arc::new(vault);
    save_transfer_policy(
        &vault,
        &TransferPolicy {
            wifi_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    upsert_remote_profile(
        &vault,
        RemoteProfile::new(
            "NAS",
            RemoteRole::Primary,
            RemoteConfig::Fs {
                root: tmp.path().join("nas"),
            },
        ),
    )
    .unwrap();

    let err = sync_all_remotes(
        Arc::clone(&vault),
        SyncRuntimeEnv {
            on_metered_network: true,
            is_charging: true,
        },
        None,
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SyncError::PolicyDeferred(_)));
}

#[tokio::test]
async fn secrets_and_mfa_entries_converge_across_devices_via_crdt() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let (v1, _) =
        Vault::init(tmp.path().join("v1"), b"pw", Argon2Params::fast_for_tests()).unwrap();
    let v1 = Arc::new(v1);

    let mut login = vault_store::SecretEntry::new_login("GitHub", "alice", "S3cur3!Pass");
    login.totp =
        Some(vault_crypto::OtpConfig::new_totp("JBSWY3DPEHPK3PXP", "GitHub", "alice").unwrap());
    v1.upsert_secret(login).unwrap();

    let cfg = RemoteConfig::Fs {
        root: remote_dir.clone(),
    };
    let eng1 = SyncEngine::new(Arc::clone(&v1), cfg.build_operator().unwrap());
    eng1.sync().await.unwrap();

    let (v2, _) = clone_from_remote(tmp.path().join("v2"), b"pw", &cfg)
        .await
        .unwrap();
    let synced = v2.list_secrets(false).unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].title, "GitHub");
    assert_eq!(synced[0].password, "S3cur3!Pass");
    assert!(synced[0].totp.is_some());
}

#[derive(Clone, Debug, Default)]
struct ChunkOpCounters {
    chunk_stats: Arc<std::sync::atomic::AtomicUsize>,
    chunk_writes: Arc<std::sync::atomic::AtomicUsize>,
    fail_after_writes: Arc<std::sync::atomic::AtomicUsize>,
    stat_paths: Arc<std::sync::Mutex<Vec<String>>>,
}

impl ChunkOpCounters {
    fn reset(&self) {
        self.chunk_stats
            .store(0, std::sync::atomic::Ordering::SeqCst);
        self.chunk_writes
            .store(0, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut guard) = self.stat_paths.lock() {
            guard.clear();
        }
    }

    fn stats(&self) -> usize {
        self.chunk_stats.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn writes(&self) -> usize {
        self.chunk_writes.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn stat_paths(&self) -> Vec<String> {
        self.stat_paths
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
struct CountingLayer(ChunkOpCounters);

impl opendal::raw::Layer for CountingLayer {
    fn apply_service(&self, inner: opendal::raw::Servicer) -> opendal::raw::Servicer {
        Arc::new(CountingService {
            inner,
            counters: self.0.clone(),
        })
    }
}

#[derive(Debug)]
struct CountingService {
    inner: opendal::raw::Servicer,
    counters: ChunkOpCounters,
}

impl opendal::raw::Service for CountingService {
    type Reader = opendal::raw::oio::Reader;
    type Writer = opendal::raw::oio::Writer;
    type Lister = opendal::raw::oio::Lister;
    type Deleter = opendal::raw::oio::Deleter;
    type Copier = opendal::raw::oio::Copier;
    type Composer = opendal::raw::oio::Composer;

    fn info(&self) -> opendal::raw::ServiceInfo {
        self.inner.info()
    }

    fn capability(&self) -> opendal::Capability {
        self.inner.capability()
    }

    fn hints(&self) -> opendal::Hints {
        self.inner.hints()
    }

    async fn create_dir(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpCreateDir,
    ) -> opendal::Result<opendal::raw::RpCreateDir> {
        self.inner.create_dir(ctx, path, args).await
    }

    fn read(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpRead,
    ) -> opendal::Result<Self::Reader> {
        self.inner.read(ctx, path, args)
    }

    fn write(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpWrite,
    ) -> opendal::Result<Self::Writer> {
        if path.starts_with("chunks/") {
            let n = self
                .counters
                .chunk_writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            let limit = self
                .counters
                .fail_after_writes
                .load(std::sync::atomic::Ordering::SeqCst);
            if limit > 0 && n > limit {
                return Err(opendal::Error::new(
                    opendal::ErrorKind::Unexpected,
                    "injected write failure",
                ));
            }
        }
        self.inner.write(ctx, path, args)
    }

    async fn stat(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpStat,
    ) -> opendal::Result<opendal::raw::RpStat> {
        if path.starts_with("chunks/") {
            self.counters
                .chunk_stats
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Ok(mut guard) = self.counters.stat_paths.lock() {
                guard.push(path.to_string());
            }
        }
        self.inner.stat(ctx, path, args).await
    }

    fn delete(&self, ctx: &opendal::OperationContext) -> opendal::Result<Self::Deleter> {
        self.inner.delete(ctx)
    }

    fn copy(
        &self,
        ctx: &opendal::OperationContext,
        from: &str,
        to: &str,
        args: opendal::raw::OpCopy,
    ) -> opendal::Result<Self::Copier> {
        self.inner.copy(ctx, from, to, args)
    }

    async fn rename(
        &self,
        ctx: &opendal::OperationContext,
        from: &str,
        to: &str,
        args: opendal::raw::OpRename,
    ) -> opendal::Result<opendal::raw::RpRename> {
        self.inner.rename(ctx, from, to, args).await
    }

    async fn restore(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpRestore,
    ) -> opendal::Result<opendal::raw::RpRestore> {
        self.inner.restore(ctx, path, args).await
    }

    fn list(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpList,
    ) -> opendal::Result<Self::Lister> {
        self.inner.list(ctx, path, args)
    }

    fn compose(
        &self,
        ctx: &opendal::OperationContext,
        to: &str,
        args: opendal::raw::OpCompose,
    ) -> opendal::Result<Self::Composer> {
        self.inner.compose(ctx, to, args)
    }

    async fn presign(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpPresign,
    ) -> opendal::Result<opendal::raw::RpPresign> {
        self.inner.presign(ctx, path, args).await
    }
}

#[tokio::test]
async fn sync_skips_chunk_head_requests_and_recovers_partial_uploads() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote-counted");
    let (vault, _) = Vault::init(
        tmp.path().join("v"),
        b"cnt-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault = Arc::new(vault);

    // Import 2 initial files (1 chunk each)
    vault
        .import_reader("/f1.txt", "text/plain", &b"first-file"[..])
        .unwrap();
    vault
        .import_reader("/f2.txt", "text/plain", &b"second-file"[..])
        .unwrap();

    let counters = ChunkOpCounters::default();
    let cfg = RemoteConfig::Fs {
        root: remote_dir.clone(),
    };
    let counted_op = cfg
        .build_operator()
        .unwrap()
        .layer(CountingLayer(counters.clone()));
    let eng = SyncEngine::new(Arc::clone(&vault), counted_op.clone()).with_profile_id("primary");

    // 1. Initial sync to empty remote: 0 HEAD/stat calls on chunks/, 2 writes
    let rep1 = eng.sync().await.unwrap();
    assert_eq!(rep1.uploaded_chunks, 2);
    assert_eq!(counters.stats(), 0);
    assert_eq!(counters.writes(), 2);

    // 2. Add a multi-chunk file (700 KiB = 3 chunks at default 256 KiB) with max_concurrency = 1
    // so chunk #1 completes op.write().await deterministically before chunk #2 fails.
    save_transfer_policy(
        &vault,
        &TransferPolicy {
            max_concurrency: 1,
            ..Default::default()
        },
    )
    .unwrap();
    counters.reset();
    counters
        .fail_after_writes
        .store(1, std::sync::atomic::Ordering::SeqCst);
    vault
        .import_reader(
            "/big.bin",
            "application/octet-stream",
            &vec![0x5Au8; 700 * 1024][..],
        )
        .unwrap();
    assert!(eng.sync().await.is_err());

    // 3. Restore default concurrency, clear injected failure, and retry:
    // the 1 already-confirmed chunk must NOT be re-uploaded or stat'd!
    save_transfer_policy(&vault, &TransferPolicy::default()).unwrap();
    counters.reset();
    counters
        .fail_after_writes
        .store(0, std::sync::atomic::Ordering::SeqCst);
    let rep_retry = eng.sync().await.unwrap();
    assert_eq!(rep_retry.uploaded_chunks, 2);
    assert_eq!(counters.stats(), 0);
    assert_eq!(counters.writes(), 2);

    // 4. Add one more file under multi-remote profile mode: 0 stat calls for the 5 existing chunks!
    counters.reset();
    vault
        .import_reader("/f4.txt", "text/plain", &b"fourth-file"[..])
        .unwrap();
    let rep4 = eng.sync().await.unwrap();
    assert_eq!(rep4.uploaded_chunks, 1);
    assert_eq!(counters.stats(), 0);
    assert_eq!(counters.writes(), 1);

    // 5. Mirror to a Backup remote, add another file, and mirror again:
    // initial mirror uploads all 6 chunks with 0 stat calls; second mirror uploads only 1 chunk with 0 stat calls!
    let backup_dir = tmp.path().join("backup-counted");
    let backup_counters = ChunkOpCounters::default();
    let backup_cfg = RemoteConfig::Fs {
        root: backup_dir.clone(),
    };
    let backup_op = backup_cfg
        .build_operator()
        .unwrap()
        .layer(CountingLayer(backup_counters.clone()));
    let backup_eng = SyncEngine::new(Arc::clone(&vault), backup_op).with_profile_id("backup");
    let rep_b1 = backup_eng.sync().await.unwrap();
    assert_eq!(rep_b1.uploaded_chunks, 6);
    assert_eq!(backup_counters.stats(), 0);
    assert_eq!(backup_counters.writes(), 6);

    let f5 = vault
        .import_reader("/f5.txt", "text/plain", &b"fifth-file"[..])
        .unwrap();
    let f5_hex = vault_store::encode_hex(&f5.chunks[0]);
    let f5_remote_path = format!("chunks/{}/{f5_hex}", &f5_hex[0..2]);
    eng.sync().await.unwrap();
    backup_counters.reset();
    let rep_b2 = backup_eng.sync().await.unwrap();
    assert_eq!(rep_b2.uploaded_chunks, 1);
    assert_eq!(backup_counters.stat_paths(), vec![f5_remote_path]);
    assert_eq!(backup_counters.writes(), 1);

    // 6. Wiping primary remote invalidates known_remote cache and cleanly re-uploads all 7 chunks
    std::fs::remove_dir_all(&remote_dir).unwrap();
    std::fs::create_dir_all(&remote_dir).unwrap();
    counters.reset();
    let rep_wiped = eng.sync().await.unwrap();
    assert_eq!(rep_wiped.uploaded_chunks, 7);
    assert_eq!(counters.stats(), 0);
    assert_eq!(counters.writes(), 7);
}

#[tokio::test]
async fn new_backup_remote_with_pending_local_edit_pushes_full_snapshot() {
    let tmp = tempdir().unwrap();
    let (vault, _) = Vault::init(
        tmp.path().join("src"),
        b"pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault = Arc::new(vault);
    let f1 = vault
        .import_reader("/one.txt", "text/plain", &b"first"[..])
        .unwrap();

    let r1 = RemoteConfig::Fs {
        root: tmp.path().join("r1"),
    };
    SyncEngine::from_config(Arc::clone(&vault), &r1)
        .unwrap()
        .sync()
        .await
        .unwrap();

    // Add f2 locally BEFORE syncing brand-new backup remote r2
    let f2 = vault
        .import_reader("/two.txt", "text/plain", &b"second"[..])
        .unwrap();
    let r2 = RemoteConfig::Fs {
        root: tmp.path().join("r2"),
    };
    SyncEngine::from_config(Arc::clone(&vault), &r2)
        .unwrap()
        .sync()
        .await
        .unwrap();

    // Cloning from r2 must restore BOTH f1 and f2
    let (restored, _) = clone_from_remote(tmp.path().join("clone_r2"), b"pw", &r2)
        .await
        .unwrap();
    assert_eq!(restored.list_files().unwrap().len(), 2);
    assert_eq!(&*restored.read_file_bytes(f1.uuid()).unwrap(), b"first");
    assert_eq!(&*restored.read_file_bytes(f2.uuid()).unwrap(), b"second");
}
