use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

use opendal::Operator;
use uuid::Uuid;
use vault_store::{EvictReport, Vault};

use crate::{
    config::{RemoteConfig, load_sync_preferences},
    crdt::VaultCrdt,
    engine_ops::{
        REMOTE_HEADER_PATH, clear_scope_pending_packs, collect_local_state_from_vault,
        ensure_remote_header_op, finalize_pushed_packs_and_delta, list_unseen_peer_logs_op,
        load_remote_mirror_hash, persist_unprojected_sync_state, prepare_hydrate_lookup,
        project_converged_state_op, pull_and_merge_peer_logs_op, push_encrypted_delta_op,
        update_remote_mirror_hashes, vault_sync_mutex,
    },
    error::SyncError,
    maintenance::{
        CompactionReport, DEFAULT_GC_MIN_AGE, REMOTE_GC_EPOCH_PATH, RemoteGcReport,
        compact_remote_logs_impl, fetch_newer_remote_snapshot, gc_remote_orphan_chunks_impl,
    },
    pack_download::download_missing_chunks_with_packs,
    pack_upload::{persist_confirmed_upload_cache, upload_chunks_with_packing},
    policy::{SyncRuntimeEnv, load_transfer_policy},
    progress::{SyncPhase, SyncProgress, check_cancelled},
    remote_cache::{
        PreparedLocalPush, clear_remote_known_chunks, load_local_gc_epoch, prepare_local_push_sync,
        record_remote_known_chunks, remote_scope_key, save_local_gc_epoch,
    },
    transfer::{TransferControl, evict_synced_local_cache, read_bounded_remote},
};

pub use crate::engine_ops::SyncReport;

/// Zero-knowledge cross-device sync engine over OpenDAL + Loro CRDT.
pub struct SyncEngine {
    vault: Arc<Vault>,
    op: Operator,
    profile_id: Option<String>,
    config_fingerprint: Option<String>,
    runtime_env: SyncRuntimeEnv,
}

impl SyncEngine {
    pub fn new(vault: Arc<Vault>, op: Operator) -> Self {
        Self {
            vault,
            op,
            profile_id: None,
            config_fingerprint: None,
            runtime_env: SyncRuntimeEnv::default(),
        }
    }

    pub fn from_config(vault: Arc<Vault>, cfg: &RemoteConfig) -> Result<Self, SyncError> {
        let op = cfg.build_operator()?;
        Ok(Self {
            vault,
            op,
            profile_id: None,
            config_fingerprint: Some(cfg.target_fingerprint()),
            runtime_env: SyncRuntimeEnv::default(),
        })
    }

    fn remote_scope_key(&self) -> Option<String> {
        remote_scope_key(
            self.profile_id.as_deref(),
            self.config_fingerprint.as_deref(),
        )
    }

    /// Attach a remote profile ID so multi-remote (3-2-1) mirroring tracks per-remote state.
    pub fn with_profile_id(mut self, profile_id: impl Into<String>) -> Self {
        self.profile_id = Some(profile_id.into());
        self
    }

    /// Attach host runtime network/power conditions for [`crate::TransferPolicy`] enforcement.
    pub fn with_runtime_env(mut self, runtime_env: SyncRuntimeEnv) -> Self {
        self.runtime_env = runtime_env;
        self
    }

    /// Execute a full bidirectional zero-knowledge sync.
    pub async fn sync(&self) -> Result<SyncReport, SyncError> {
        self.sync_with_progress(None, |_| {}).await
    }

    /// Execute a bidirectional sync with live progress callbacks and cooperative cancellation.
    pub async fn sync_with_progress<F>(
        &self,
        cancel: Option<Arc<AtomicBool>>,
        on_progress: F,
    ) -> Result<SyncReport, SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        let _sync_guard = vault_sync_mutex(self.vault.root()).lock_owned().await;
        self.sync_with_progress_locked(cancel, Arc::new(on_progress))
            .await
    }

    async fn sync_with_progress_locked<F>(
        &self,
        cancel: Option<Arc<AtomicBool>>,
        on_progress: Arc<F>,
    ) -> Result<SyncReport, SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        let bytes_counter = Arc::new(AtomicU64::new(0));
        check_cancelled(&cancel)?;
        on_progress(SyncProgress {
            phase: SyncPhase::Preparing,
            done: 0,
            total: 0,
            bytes_transferred: 0,
        });

        let remote_was_new = ensure_remote_header_op(&self.vault, &self.op).await?;
        if let Some(scope) = self.remote_scope_key() {
            if remote_was_new {
                let v_clear = Arc::clone(&self.vault);
                tokio::task::spawn_blocking(move || clear_remote_known_chunks(&v_clear, &scope))
                    .await
                    .map_err(|e| {
                        SyncError::Config(format!("clear known chunks panicked: {e}"))
                    })??;
            } else if self.op.exists(REMOTE_GC_EPOCH_PATH).await? {
                let remote_token = read_bounded_remote(&self.op, REMOTE_GC_EPOCH_PATH, 64).await?;
                let v_gc = Arc::clone(&self.vault);
                tokio::task::spawn_blocking(move || {
                    if load_local_gc_epoch(&v_gc, &scope)?.as_deref() != Some(&remote_token) {
                        clear_remote_known_chunks(&v_gc, &scope)?;
                        save_local_gc_epoch(&v_gc, &scope, &remote_token)?;
                    }
                    Ok::<_, SyncError>(())
                })
                .await
                .map_err(|e| SyncError::Config(format!("gc epoch check panicked: {e}")))??;
            }
        }
        let (prefs, control, device_id, has_snapshot, crdt, prev_mirror_hash) =
            self.prepare_sync_context().await?;
        let mut report = SyncReport::default();

        self.push_local_phase(
            &crdt,
            &device_id,
            remote_was_new,
            prev_mirror_hash,
            &control,
            &cancel,
            &on_progress,
            &bytes_counter,
            &mut report,
        )
        .await?;

        check_cancelled(&cancel)?;
        let (applied_cursors, snapshot_epoch) = self
            .pull_remote_phase(
                &crdt,
                &device_id,
                &cancel,
                &on_progress,
                &bytes_counter,
                &mut report,
            )
            .await?;

        check_cancelled(&cancel)?;
        let need_snapshot = report.pushed_logs > 0 || report.pulled_logs > 0 || !has_snapshot;
        self.finalize_sync_state(
            &crdt,
            prefs.mode,
            &control,
            need_snapshot,
            &applied_cursors,
            snapshot_epoch,
            &cancel,
            &on_progress,
            &bytes_counter,
            &mut report,
        )
        .await?;

        on_progress(SyncProgress {
            phase: SyncPhase::Done,
            done: 1,
            total: 1,
            bytes_transferred: bytes_counter.load(Ordering::Relaxed),
        });
        Ok(report)
    }

    async fn prepare_sync_context(
        &self,
    ) -> Result<
        (
            crate::config::SyncPreferences,
            TransferControl,
            [u8; 16],
            bool,
            Arc<VaultCrdt>,
            Option<[u8; 32]>,
        ),
        SyncError,
    > {
        let v_prep = Arc::clone(&self.vault);
        let scope_for_prep = self.remote_scope_key();
        let profile_for_prep = self.profile_id.clone();
        let runtime_env = self.runtime_env;
        tokio::task::spawn_blocking(move || {
            let policy = load_transfer_policy(&v_prep)?;
            policy.check_allowed(&runtime_env)?;
            let control = TransferControl::from_policy(&policy);
            let prefs = load_sync_preferences(&v_prep)?;
            let device_id = v_prep.device_id()?;
            let snapshot = v_prep.load_crdt_snapshot()?;
            let has_snapshot = snapshot.is_some();
            let crdt = Arc::new(VaultCrdt::open(&device_id, snapshot.as_deref())?);
            let prev_mirror_hash = match scope_for_prep.as_deref() {
                Some(sc) => match load_remote_mirror_hash(&v_prep, sc)? {
                    Some(h) => Some(h),
                    None => match profile_for_prep.as_deref() {
                        Some(pid) => load_remote_mirror_hash(&v_prep, pid)?,
                        None => None,
                    },
                },
                None => None,
            };
            Ok::<_, SyncError>((
                prefs,
                control,
                device_id,
                has_snapshot,
                crdt,
                prev_mirror_hash,
            ))
        })
        .await
        .map_err(|e| SyncError::Config(format!("sync prep task panicked: {e}")))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_sync_state<F>(
        &self,
        crdt: &Arc<VaultCrdt>,
        mode: crate::config::SyncMode,
        control: &TransferControl,
        need_snapshot: bool,
        applied_cursors: &BTreeMap<[u8; 16], u64>,
        snapshot_epoch: Option<u64>,
        cancel: &Option<Arc<AtomicBool>>,
        on_progress: &Arc<F>,
        bytes_counter: &Arc<AtomicU64>,
        report: &mut SyncReport,
    ) -> Result<(), SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        if report.pulled_logs > 0 {
            let c_extract = Arc::clone(crdt);
            let (converged, new_snapshot) = tokio::task::spawn_blocking(move || {
                let converged = c_extract.extract_state()?;
                let new_snapshot = need_snapshot
                    .then(|| c_extract.export_snapshot())
                    .transpose()?;
                Ok::<_, SyncError>((converged, new_snapshot))
            })
            .await
            .map_err(|e| SyncError::Config(format!("CRDT extract task panicked: {e}")))??;

            let scope = self.remote_scope_key();
            project_converged_state_op(
                &self.vault,
                &self.op,
                &converged,
                mode,
                control,
                scope.as_deref(),
                new_snapshot.as_deref(),
                applied_cursors,
                snapshot_epoch,
                cancel,
                on_progress,
                bytes_counter,
                report,
            )
            .await?;
        } else {
            persist_unprojected_sync_state(
                &self.vault,
                crdt,
                need_snapshot,
                applied_cursors,
                snapshot_epoch,
                self.remote_scope_key(),
            )
            .await?;
        }

        update_remote_mirror_hashes(
            &self.vault,
            self.remote_scope_key(),
            self.profile_id.clone(),
        )
        .await
    }

    /// Download and verify any missing local chunks for a single file on demand (Sparse mode).
    pub async fn hydrate_file(&self, file_id: Uuid) -> Result<u64, SyncError> {
        let (missing, control, packs) = prepare_hydrate_lookup(&self.vault, file_id).await?;
        if missing.is_empty() {
            return Ok(0);
        }
        let confirmed = Arc::new(StdMutex::new(Vec::new()));
        let dl_res = download_missing_chunks_with_packs(
            &self.vault,
            &self.op,
            missing,
            &packs,
            &control,
            &None,
            &Arc::new(|_| {}),
            &Arc::new(AtomicU64::new(0)),
            Some(&confirmed),
        )
        .await;
        if let Some(scope) = self.remote_scope_key() {
            let downloaded = confirmed.lock().map(|g| g.clone()).unwrap_or_default();
            if !downloaded.is_empty() {
                let v_cache = Arc::clone(&self.vault);
                tokio::task::spawn_blocking(move || {
                    record_remote_known_chunks(&v_cache, &scope, &downloaded, None)
                })
                .await
                .map_err(|e| SyncError::Config(format!("save hydrate cache panicked: {e}")))??;
            }
        }
        dl_res
    }

    /// Sync first, then compact remote `meta/logs/` into a single encrypted `meta/snapshot.enc`.
    pub async fn compact_remote_logs(&self) -> Result<CompactionReport, SyncError> {
        let _sync_guard = vault_sync_mutex(self.vault.root()).lock_owned().await;
        self.sync_with_progress_locked(None, Arc::new(|_| {}))
            .await?;
        let scope = self.remote_scope_key();
        compact_remote_logs_impl(&self.vault, &self.op, scope.as_deref()).await
    }

    /// Sync first, then scan (or delete if `!dry_run`) unreferenced remote chunks in `chunks/`
    /// that exceed [`DEFAULT_GC_MIN_AGE`].
    pub async fn gc_remote_orphan_chunks(
        &self,
        dry_run: bool,
    ) -> Result<RemoteGcReport, SyncError> {
        self.gc_remote_orphan_chunks_with_min_age(dry_run, DEFAULT_GC_MIN_AGE)
            .await
    }

    /// Sync first, then scan (or delete if `!dry_run`) unreferenced remote chunks in `chunks/`
    /// whose age exceeds `min_age`.
    pub async fn gc_remote_orphan_chunks_with_min_age(
        &self,
        dry_run: bool,
        min_age: Duration,
    ) -> Result<RemoteGcReport, SyncError> {
        let _sync_guard = vault_sync_mutex(self.vault.root()).lock_owned().await;
        self.sync_with_progress_locked(None, Arc::new(|_| {}))
            .await?;
        let scope = self.remote_scope_key();
        gc_remote_orphan_chunks_impl(&self.vault, &self.op, dry_run, min_age, scope.as_deref())
            .await
    }

    /// Evict cold local original chunks safely while protecting unsynced files and thumbnails.
    pub fn evict_local_cache(&self, budget_bytes: u64) -> Result<EvictReport, SyncError> {
        evict_synced_local_cache(&self.vault, budget_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    async fn push_local_phase<F>(
        &self,
        crdt: &Arc<VaultCrdt>,
        device_id: &[u8; 16],
        remote_was_new: bool,
        prev_mirror_hash: Option<[u8; 32]>,
        control: &TransferControl,
        cancel: &Option<Arc<AtomicBool>>,
        on_progress: &Arc<F>,
        bytes_counter: &Arc<AtomicU64>,
        report: &mut SyncReport,
    ) -> Result<(), SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        if let Some(mut prep) = self
            .prepare_local_push(crdt, remote_was_new, prev_mirror_hash)
            .await?
        {
            let mut new_packs = Vec::new();
            if !prep.candidate_chunks.is_empty() {
                let confirmed = Arc::new(StdMutex::new(Vec::new()));
                let confirmed_packs = Arc::new(StdMutex::new(Vec::new()));
                let candidate_chunks = std::mem::take(&mut prep.candidate_chunks);
                let hot_chunks = std::mem::take(&mut prep.hot_chunks);
                let existing_packs = std::mem::take(&mut prep.existing_packs);
                let upload_res = upload_chunks_with_packing(
                    &self.vault,
                    &self.op,
                    candidate_chunks,
                    prep.skip_exists_check,
                    hot_chunks,
                    existing_packs,
                    control,
                    cancel,
                    on_progress,
                    bytes_counter,
                    &confirmed,
                    &confirmed_packs,
                )
                .await;
                new_packs = confirmed_packs
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let uploaded_ids = confirmed.lock().map(|g| g.clone()).unwrap_or_default();
                let pending_to_save = if upload_res.is_err() {
                    new_packs.clone()
                } else {
                    Vec::new()
                };
                persist_confirmed_upload_cache(
                    &self.vault,
                    self.remote_scope_key(),
                    uploaded_ids,
                    pending_to_save,
                )
                .await?;
                report.uploaded_chunks += upload_res?;
            }
            check_cancelled(cancel)?;
            let scope = self.remote_scope_key();
            finalize_pushed_packs_and_delta(
                &self.vault,
                crdt,
                scope.as_deref(),
                new_packs,
                &mut prep,
            )
            .await?;
            push_encrypted_delta_op(&self.vault, &self.op, device_id, &prep.delta_bytes).await?;
            if let Some(snap) = prep.post_push_snap {
                let v_save = Arc::clone(&self.vault);
                tokio::task::spawn_blocking(move || {
                    v_save.save_sync_state_batch(Some(&snap), &BTreeMap::new())
                })
                .await
                .map_err(|e| SyncError::Config(format!("save pushed snapshot panicked: {e}")))??;
            }
            clear_scope_pending_packs(&self.vault, scope).await?;
            report.pushed_logs += 1;
        }
        Ok(())
    }

    async fn prepare_local_push(
        &self,
        crdt: &Arc<VaultCrdt>,
        remote_was_new: bool,
        prev_mirror_hash: Option<[u8; 32]>,
    ) -> Result<Option<PreparedLocalPush>, SyncError> {
        let v_rec = Arc::clone(&self.vault);
        let c_rec = Arc::clone(crdt);
        let scope = self.remote_scope_key();
        let has_mirror_scope = scope.is_some();
        tokio::task::spawn_blocking(move || {
            let local_state = collect_local_state_from_vault(&v_rec)?;
            prepare_local_push_sync(
                &v_rec,
                &c_rec,
                &local_state,
                remote_was_new,
                has_mirror_scope,
                prev_mirror_hash,
                scope.as_deref(),
            )
        })
        .await
        .map_err(|e| SyncError::Config(format!("reconcile task panicked: {e}")))?
    }

    async fn pull_remote_phase<F>(
        &self,
        crdt: &Arc<VaultCrdt>,
        device_id: &[u8; 16],
        cancel: &Option<Arc<AtomicBool>>,
        on_progress: &Arc<F>,
        bytes_counter: &Arc<AtomicU64>,
        report: &mut SyncReport,
    ) -> Result<(BTreeMap<[u8; 16], u64>, Option<u64>), SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        on_progress(SyncProgress {
            phase: SyncPhase::PullingLogs,
            done: 0,
            total: 0,
            bytes_transferred: bytes_counter.load(Ordering::Relaxed),
        });

        let mut merged_cursors: BTreeMap<[u8; 16], u64> = BTreeMap::new();
        let mut applied_epoch: Option<u64> = None;

        let scope = self.remote_scope_key();
        if let Some(snap_payload) =
            fetch_newer_remote_snapshot(&self.vault, &self.op, scope.as_deref()).await?
        {
            let c_imp = Arc::clone(crdt);
            let snap_bytes = snap_payload.crdt_snapshot;
            tokio::task::spawn_blocking(move || c_imp.import_delta(&snap_bytes))
                .await
                .map_err(|e| SyncError::Config(format!("import snapshot task panicked: {e}")))??;
            for (peer_id, seq) in snap_payload.compacted_cursors {
                if &peer_id != device_id {
                    merged_cursors.insert(peer_id, seq);
                }
            }
            applied_epoch = Some(snap_payload.epoch);
            report.pulled_logs += 1;
        }

        let peer_logs = list_unseen_peer_logs_op(
            &self.vault,
            &self.op,
            device_id,
            &merged_cursors,
            scope.as_deref(),
        )
        .await?;
        let log_cursors = pull_and_merge_peer_logs_op(
            &self.vault,
            &self.op,
            crdt,
            peer_logs,
            cancel,
            on_progress,
            bytes_counter,
            report,
        )
        .await?;
        for (peer_id, seq) in log_cursors {
            merged_cursors
                .entry(peer_id)
                .and_modify(|cur| *cur = (*cur).max(seq))
                .or_insert(seq);
        }

        Ok((merged_cursors, applied_epoch))
    }
}

/// Bootstrap a brand-new local replica from an existing remote vault and perform initial sync.
pub async fn clone_from_remote(
    dest_dir: impl AsRef<Path>,
    password: &[u8],
    cfg: &RemoteConfig,
) -> Result<(Arc<Vault>, SyncReport), SyncError> {
    let op = cfg.build_operator()?;
    if !op.exists(REMOTE_HEADER_PATH).await? {
        return Err(SyncError::Config(
            "remote does not contain vault.header".into(),
        ));
    }
    let header_bytes = op.read(REMOTE_HEADER_PATH).await?.to_vec();
    let dest = dest_dir.as_ref().to_path_buf();
    let pw = password.to_vec();
    let cfg_cloned = cfg.clone();
    let vault = tokio::task::spawn_blocking(move || {
        let vault = Arc::new(Vault::open_from_remote_header(dest, &header_bytes, &pw)?);
        crate::config::save_remote_config(&vault, &cfg_cloned)?;
        Ok::<_, SyncError>(vault)
    })
    .await
    .map_err(|e| SyncError::Config(format!("clone open task panicked: {e}")))??;

    let engine = SyncEngine::from_config(Arc::clone(&vault), cfg)?;
    let report = engine.sync().await?;
    Ok((vault, report))
}
