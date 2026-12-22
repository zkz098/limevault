use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_store::{DerivativeInput, ImportOptions, Vault};
use vault_sync::{
    RemoteConfig, SyncEngine, SyncError, SyncMode, SyncPreferences, TransferPolicy,
    clone_from_remote, save_sync_preferences, save_transfer_policy,
};

#[derive(Clone, Default, Debug)]
struct PackOpCounters {
    pack_writes: Arc<AtomicUsize>,
    pack_reads: Arc<AtomicUsize>,
    range_reads: Arc<AtomicUsize>,
    fail_after_pack_writes: Arc<AtomicUsize>,
    ignore_range: Arc<AtomicBool>,
    read_paths: Arc<Mutex<Vec<String>>>,
}

impl PackOpCounters {
    fn reset(&self) {
        self.pack_writes.store(0, Ordering::SeqCst);
        self.pack_reads.store(0, Ordering::SeqCst);
        self.range_reads.store(0, Ordering::SeqCst);
        if let Ok(mut g) = self.read_paths.lock() {
            g.clear();
        }
    }
}

#[derive(Clone, Debug)]
struct PackOpLayer(PackOpCounters);

impl opendal::raw::Layer for PackOpLayer {
    fn apply_service(&self, inner: opendal::raw::Servicer) -> opendal::raw::Servicer {
        Arc::new(PackOpService {
            inner,
            counters: self.0.clone(),
        })
    }
}

#[derive(Debug)]
struct PackOpService {
    inner: opendal::raw::Servicer,
    counters: PackOpCounters,
}

impl opendal::raw::Service for PackOpService {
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
        let reader = self.inner.read(ctx, path, args)?;
        if path.starts_with("packs/") {
            self.counters.pack_reads.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut g) = self.counters.read_paths.lock() {
                g.push(path.to_string());
            }
            return Ok(Box::new(PackReader {
                inner: reader,
                counters: self.counters.clone(),
            }));
        }
        Ok(reader)
    }

    fn write(
        &self,
        ctx: &opendal::OperationContext,
        path: &str,
        args: opendal::raw::OpWrite,
    ) -> opendal::Result<Self::Writer> {
        if path.starts_with("packs/") {
            let n = self.counters.pack_writes.fetch_add(1, Ordering::SeqCst) + 1;
            let limit = self.counters.fail_after_pack_writes.load(Ordering::SeqCst);
            if limit > 0 && n > limit {
                return Err(opendal::Error::new(
                    opendal::ErrorKind::Unexpected,
                    "injected pack write failure",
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

struct PackReader {
    inner: opendal::raw::oio::Reader,
    counters: PackOpCounters,
}

impl opendal::raw::oio::ReadDyn for PackReader {
    fn check_range_dyn(&self, range: opendal::BytesRange) -> opendal::Result<()> {
        self.inner.check_range_dyn(range)
    }

    fn open_dyn(
        &self,
        mut range: opendal::BytesRange,
    ) -> opendal::raw::BoxedFuture<
        '_,
        opendal::Result<(
            opendal::raw::RpRead,
            Box<dyn opendal::raw::oio::ReadStreamDyn>,
        )>,
    > {
        if !range.is_full() {
            self.counters.range_reads.fetch_add(1, Ordering::SeqCst);
            if self.counters.ignore_range.load(Ordering::SeqCst) {
                range = opendal::BytesRange::from(..);
            }
        }
        self.inner.open_dyn(range)
    }

    fn read_dyn(
        &self,
        mut range: opendal::BytesRange,
    ) -> opendal::raw::BoxedFuture<'_, opendal::Result<(opendal::raw::RpRead, opendal::Buffer)>>
    {
        if !range.is_full() {
            self.counters.range_reads.fetch_add(1, Ordering::SeqCst);
            if self.counters.ignore_range.load(Ordering::SeqCst) {
                range = opendal::BytesRange::from(..);
            }
        }
        self.inner.read_dyn(range)
    }
}

fn import_sample_photos(vault: &Vault, count: usize) -> Vec<vault_store::FileRecord> {
    (0..count)
        .map(|i| {
            let orig = vec![(i as u8).wrapping_mul(17).wrapping_add(1); 24 * 1024];
            let thumb = vec![(i as u8).wrapping_mul(31).wrapping_add(3); 4 * 1024];
            vault
                .import_reader_with_options(
                    format!("/album/img_{i:02}.jpg"),
                    "image/jpeg",
                    orig.as_slice(),
                    ImportOptions {
                        thumbnail: Some(DerivativeInput {
                            mime_type: "image/jpeg".into(),
                            width: 320,
                            height: 240,
                            bytes: thumb,
                        }),
                        ..ImportOptions::default()
                    },
                )
                .unwrap()
        })
        .collect()
}

fn count_files_recursive(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total += count_files_recursive(&p);
        } else if p.is_file() {
            total += 1;
        }
    }
    total
}

fn find_first_file_recursive(dir: &Path) -> Option<std::path::PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_first_file_recursive(&p) {
                return Some(found);
            }
        } else if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[tokio::test]
async fn packfile_hot_pack_ondemand_and_range_hydration() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote-pack");
    let cfg = RemoteConfig::Fs {
        root: remote_dir.clone(),
    };
    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"pack-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let photos = import_sample_photos(&vault_a, 12);

    let counters = PackOpCounters::default();
    let op_a = cfg
        .build_operator()
        .unwrap()
        .layer(PackOpLayer(counters.clone()));
    let eng_a = SyncEngine::new(Arc::clone(&vault_a), op_a).with_profile_id("primary");
    let rep_a = eng_a.sync().await.unwrap();
    assert_eq!(rep_a.uploaded_chunks, 24);
    assert_eq!(counters.pack_writes.load(Ordering::SeqCst), 2);
    assert_eq!(count_files_recursive(&remote_dir.join("packs/hot")), 1);
    assert_eq!(count_files_recursive(&remote_dir.join("packs/cold")), 1);
    assert_eq!(count_files_recursive(&remote_dir.join("chunks")), 0);

    // Device B syncs in OnDemand mode: fetches ONLY Hot Pack (12 thumbnails), 0 cold pack reads
    let header_bytes = std::fs::read(remote_dir.join("vault.header")).unwrap();
    let vault_b = Arc::new(
        Vault::open_from_remote_header(tmp.path().join("dev-b"), &header_bytes, b"pack-pw")
            .unwrap(),
    );
    save_sync_preferences(
        &vault_b,
        &SyncPreferences {
            mode: SyncMode::OnDemand,
            auto_sync_interval_secs: 0,
            local_cache_limit_mb: 0,
        },
    )
    .unwrap();

    counters.reset();
    let op_b = cfg
        .build_operator()
        .unwrap()
        .layer(PackOpLayer(counters.clone()));
    let eng_b = SyncEngine::new(Arc::clone(&vault_b), op_b).with_profile_id("primary");
    let rep_b = eng_b.sync().await.unwrap();
    assert_eq!(rep_b.upserted_files, 12);
    assert_eq!(rep_b.downloaded_chunks, 12);
    assert_eq!(counters.pack_reads.load(Ordering::SeqCst), 1);
    assert_eq!(counters.range_reads.load(Ordering::SeqCst), 0);
    assert!(!vault_b.is_file_hydrated(photos[0].uuid()).unwrap());

    // Hydrate single photo: must use bounded Range GET on Cold Pack
    counters.reset();
    let hydrated = eng_b.hydrate_file(photos[0].uuid()).await.unwrap();
    assert_eq!(hydrated, 1);
    assert_eq!(counters.pack_reads.load(Ordering::SeqCst), 1);
    assert_eq!(counters.range_reads.load(Ordering::SeqCst), 1);
    assert!(vault_b.is_file_hydrated(photos[0].uuid()).unwrap());
    assert_eq!(
        &*vault_b.read_file_bytes(photos[0].uuid()).unwrap(),
        &*vault_a.read_file_bytes(photos[0].uuid()).unwrap()
    );

    // Full clone downloads both packs in 2 reads and verifies all 12 files
    let (vault_c, rep_c) = clone_from_remote(tmp.path().join("dev-c"), b"pack-pw", &cfg)
        .await
        .unwrap();
    assert_eq!(rep_c.downloaded_chunks, 24);
    assert!(vault_c.verify_all().unwrap().is_ok());
}

#[tokio::test]
async fn packfile_partial_upload_resumes_without_rewriting_confirmed_pack() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote-resume-pack");
    let cfg = RemoteConfig::Fs {
        root: remote_dir.clone(),
    };
    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"pack-resume-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    import_sample_photos(&vault_a, 12);

    save_transfer_policy(
        &vault_a,
        &TransferPolicy {
            max_concurrency: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let counters = PackOpCounters::default();
    counters.fail_after_pack_writes.store(1, Ordering::SeqCst);
    let op_a = cfg
        .build_operator()
        .unwrap()
        .layer(PackOpLayer(counters.clone()));
    let eng_a = SyncEngine::new(Arc::clone(&vault_a), op_a).with_profile_id("primary");
    assert!(eng_a.sync().await.is_err());
    assert_eq!(counters.pack_writes.load(Ordering::SeqCst), 2);

    // Retry must only write the remaining 1 pack and commit both manifests to CRDT
    save_transfer_policy(&vault_a, &TransferPolicy::default()).unwrap();
    counters.reset();
    counters.fail_after_pack_writes.store(0, Ordering::SeqCst);
    let rep_retry = eng_a.sync().await.unwrap();
    assert_eq!(rep_retry.uploaded_chunks, 12);
    assert_eq!(counters.pack_writes.load(Ordering::SeqCst), 1);

    let (vault_b, rep_b) = clone_from_remote(tmp.path().join("dev-b"), b"pack-resume-pw", &cfg)
        .await
        .unwrap();
    assert_eq!(rep_b.upserted_files, 12);
    assert_eq!(rep_b.downloaded_chunks, 24);
    assert!(vault_b.verify_all().unwrap().is_ok());
}

#[tokio::test]
async fn packfile_multi_remote_mirror_and_orphan_gc() {
    let tmp = tempdir().unwrap();
    let primary_dir = tmp.path().join("primary");
    let backup_dir = tmp.path().join("backup");
    let cfg_primary = RemoteConfig::Fs {
        root: primary_dir.clone(),
    };
    let cfg_backup = RemoteConfig::Fs {
        root: backup_dir.clone(),
    };

    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"pack-gc-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let photos = import_sample_photos(&vault_a, 12);

    let eng_primary = SyncEngine::from_config(Arc::clone(&vault_a), &cfg_primary)
        .unwrap()
        .with_profile_id("primary");
    eng_primary.sync().await.unwrap();

    let eng_backup = SyncEngine::from_config(Arc::clone(&vault_a), &cfg_backup)
        .unwrap()
        .with_profile_id("backup");
    let rep_bak = eng_backup.sync().await.unwrap();
    assert_eq!(rep_bak.uploaded_chunks, 24);
    assert_eq!(count_files_recursive(&backup_dir.join("packs/hot")), 1);
    assert_eq!(count_files_recursive(&backup_dir.join("packs/cold")), 1);

    let (vault_c, _) = clone_from_remote(tmp.path().join("dev-c"), b"pack-gc-pw", &cfg_backup)
        .await
        .unwrap();
    assert_eq!(vault_c.list_files().unwrap().len(), 12);
    assert!(vault_c.verify_all().unwrap().is_ok());

    // Delete all files, compact logs (pruning dead pack manifests), and run GC
    for p in photos {
        assert!(vault_a.delete_file(p.uuid()).unwrap());
    }
    eng_primary.compact_remote_logs().await.unwrap();
    let gc = eng_primary
        .gc_remote_orphan_chunks_with_min_age(false, Duration::ZERO)
        .await
        .unwrap();
    assert!(gc.deleted_chunks >= 2);
    assert_eq!(count_files_recursive(&primary_dir.join("packs")), 0);
}

#[tokio::test]
async fn packfile_detects_tamper_and_falls_back_when_range_ignored() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote-tamper");
    let cfg = RemoteConfig::Fs {
        root: remote_dir.clone(),
    };
    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"pack-tamper-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let photos = import_sample_photos(&vault_a, 12);
    SyncEngine::from_config(Arc::clone(&vault_a), &cfg)
        .unwrap()
        .sync()
        .await
        .unwrap();

    // Flip a byte inside the Cold Pack -> clone_from_remote must fail Integrity check
    let cold_pack_file = find_first_file_recursive(&remote_dir.join("packs/cold")).unwrap();
    let orig_bytes = std::fs::read(&cold_pack_file).unwrap();
    let mut tampered = orig_bytes.clone();
    tampered[0] ^= 0xff;
    std::fs::write(&cold_pack_file, &tampered).unwrap();

    let err = clone_from_remote(tmp.path().join("dev-bad"), b"pack-tamper-pw", &cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, SyncError::Integrity(_)));

    // Restore original pack and test fallback when server ignores HTTP Range on hydrate_file
    std::fs::write(&cold_pack_file, &orig_bytes).unwrap();
    let header_bytes = std::fs::read(remote_dir.join("vault.header")).unwrap();
    let vault_b = Arc::new(
        Vault::open_from_remote_header(tmp.path().join("dev-b"), &header_bytes, b"pack-tamper-pw")
            .unwrap(),
    );
    save_sync_preferences(
        &vault_b,
        &SyncPreferences {
            mode: SyncMode::OnDemand,
            auto_sync_interval_secs: 0,
            local_cache_limit_mb: 0,
        },
    )
    .unwrap();

    let counters = PackOpCounters::default();
    counters.ignore_range.store(true, Ordering::SeqCst);
    let op_b = cfg
        .build_operator()
        .unwrap()
        .layer(PackOpLayer(counters.clone()));
    let eng_b = SyncEngine::new(Arc::clone(&vault_b), op_b).with_profile_id("primary");
    eng_b.sync().await.unwrap();

    let hydrated = eng_b.hydrate_file(photos[0].uuid()).await.unwrap();
    assert_eq!(hydrated, 1);
    assert_eq!(
        &*vault_b.read_file_bytes(photos[0].uuid()).unwrap(),
        &*vault_a.read_file_bytes(photos[0].uuid()).unwrap()
    );
}
