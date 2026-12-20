use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

use foldhash::HashSet;
use opendal::{EntryMode, Operator};
use uuid::Uuid;
use vault_crypto::VaultHeader;
use vault_store::{EvictReport, FileRecord, Vault};

use crate::{
    config::{RemoteConfig, load_sync_preferences},
    crdt::VaultCrdt,
    crypto_log::encrypt_log_blob,
    engine_ops::{
        RemoteLogEntry, collect_local_state_from_vault, project_converged_state_op,
        pull_and_merge_peer_logs_op, vault_sync_mutex,
    },
    error::SyncError,
    maintenance::{
        CompactionReport, DEFAULT_GC_MIN_AGE, REMOTE_LOGS_PREFIX, RemoteGcReport,
        compact_remote_logs_impl, fetch_newer_remote_snapshot, gc_remote_orphan_chunks_impl,
        parse_remote_log_path, remote_log_path, save_local_snapshot_epoch,
    },
    progress::{SyncPhase, SyncProgress, check_cancelled},
    transfer::{download_missing_chunks, evict_synced_local_cache, upload_missing_chunks},
};

pub use crate::engine_ops::SyncReport;

const REMOTE_HEADER_PATH: &str = "vault.header";

/// Zero-knowledge cross-device sync engine over OpenDAL + Loro CRDT.
pub struct SyncEngine {
    vault: Arc<Vault>,
    op: Operator,
}

impl SyncEngine {
    pub fn new(vault: Arc<Vault>, op: Operator) -> Self {
        Self { vault, op }
    }

    pub fn from_config(vault: Arc<Vault>, cfg: &RemoteConfig) -> Result<Self, SyncError> {
        let op = cfg.build_operator()?;
        Ok(Self::new(vault, op))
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

        let remote_was_new = self.ensure_remote_header().await?;
        let v_prep = Arc::clone(&self.vault);
        let (prefs, device_id, has_snapshot, crdt) = tokio::task::spawn_blocking(move || {
            let prefs = load_sync_preferences(&v_prep)?;
            let device_id = v_prep.device_id()?;
            let snapshot = v_prep.load_crdt_snapshot()?;
            let has_snapshot = snapshot.is_some();
            let crdt = VaultCrdt::open(&device_id, snapshot.as_deref())?;
            Ok::<_, SyncError>((prefs, device_id, has_snapshot, crdt))
        })
        .await
        .map_err(|e| SyncError::Config(format!("sync prep task panicked: {e}")))??;
        let crdt = Arc::new(crdt);
        let mut report = SyncReport::default();

        self.push_local_phase(
            &crdt,
            &device_id,
            remote_was_new,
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

        if report.pulled_logs > 0 {
            let c_extract = Arc::clone(&crdt);
            let (converged, new_snapshot) = tokio::task::spawn_blocking(move || {
                let converged = c_extract.extract_state()?;
                let new_snapshot = if need_snapshot {
                    Some(c_extract.export_snapshot()?)
                } else {
                    None
                };
                Ok::<_, SyncError>((converged, new_snapshot))
            })
            .await
            .map_err(|e| SyncError::Config(format!("CRDT extract task panicked: {e}")))??;

            project_converged_state_op(
                &self.vault,
                &self.op,
                &converged,
                prefs.mode,
                new_snapshot.as_deref(),
                &applied_cursors,
                snapshot_epoch,
                &cancel,
                &on_progress,
                &bytes_counter,
                &mut report,
            )
            .await?;
        } else if need_snapshot || !applied_cursors.is_empty() || snapshot_epoch.is_some() {
            let c_snap = Arc::clone(&crdt);
            let v_save = Arc::clone(&self.vault);
            tokio::task::spawn_blocking(move || {
                let new_snapshot = if need_snapshot {
                    Some(c_snap.export_snapshot()?)
                } else {
                    None
                };
                if new_snapshot.is_some() || !applied_cursors.is_empty() {
                    v_save.save_sync_state_batch(new_snapshot.as_deref(), &applied_cursors)?;
                }
                if let Some(epoch) = snapshot_epoch {
                    save_local_snapshot_epoch(&v_save, epoch)?;
                }
                Ok::<_, SyncError>(())
            })
            .await
            .map_err(|e| SyncError::Config(format!("save sync state task panicked: {e}")))??;
        }

        on_progress(SyncProgress {
            phase: SyncPhase::Done,
            done: 1,
            total: 1,
            bytes_transferred: bytes_counter.load(Ordering::Relaxed),
        });
        Ok(report)
    }

    /// Download and verify any missing local chunks for a single file on demand (Sparse mode).
    pub async fn hydrate_file(&self, file_id: Uuid) -> Result<u64, SyncError> {
        let v = Arc::clone(&self.vault);
        let missing: Vec<[u8; 32]> = tokio::task::spawn_blocking(move || {
            let Some(rec) = v.get_file(file_id)? else {
                return Err(SyncError::Config(format!("file not found: {file_id}")));
            };
            Ok(rec
                .all_chunk_ids()
                .into_iter()
                .filter(|cid| !v.chunk_store().has_chunk(cid))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect())
        })
        .await
        .map_err(|e| SyncError::Config(format!("hydrate lookup task panicked: {e}")))??;
        if missing.is_empty() {
            return Ok(0);
        }
        download_missing_chunks(
            &self.vault,
            &self.op,
            missing,
            &None,
            &Arc::new(|_| {}),
            &Arc::new(AtomicU64::new(0)),
        )
        .await
    }

    /// Sync first, then compact remote `meta/logs/` into a single encrypted `meta/snapshot.enc`.
    pub async fn compact_remote_logs(&self) -> Result<CompactionReport, SyncError> {
        let _sync_guard = vault_sync_mutex(self.vault.root()).lock_owned().await;
        self.sync_with_progress_locked(None, Arc::new(|_| {}))
            .await?;
        compact_remote_logs_impl(&self.vault, &self.op).await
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
        gc_remote_orphan_chunks_impl(&self.vault, &self.op, dry_run, min_age).await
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
        cancel: &Option<Arc<AtomicBool>>,
        on_progress: &Arc<F>,
        bytes_counter: &Arc<AtomicU64>,
        report: &mut SyncReport,
    ) -> Result<(), SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        let v_rec = Arc::clone(&self.vault);
        let c_rec = Arc::clone(crdt);
        let prep = tokio::task::spawn_blocking(move || {
            let local_state = collect_local_state_from_vault(&v_rec)?;
            if let Some(local_delta) =
                c_rec.reconcile_local_and_export_delta_with_chunks(&local_state)?
            {
                let candidate_chunks: Vec<[u8; 32]> = if remote_was_new {
                    local_state
                        .files
                        .iter()
                        .flat_map(FileRecord::all_chunk_ids)
                        .collect()
                } else {
                    local_delta.changed_chunks
                };
                let snap = c_rec.export_snapshot()?;
                Ok::<_, SyncError>(Some((candidate_chunks, local_delta.delta_bytes, snap)))
            } else if remote_was_new && !local_state.files.is_empty() {
                let all_chunks: Vec<[u8; 32]> = local_state
                    .files
                    .iter()
                    .flat_map(FileRecord::all_chunk_ids)
                    .collect();
                let full_snap = c_rec.export_snapshot()?;
                Ok::<_, SyncError>(Some((all_chunks, full_snap.clone(), full_snap)))
            } else {
                Ok::<_, SyncError>(None)
            }
        })
        .await
        .map_err(|e| SyncError::Config(format!("reconcile task panicked: {e}")))??;

        if let Some((candidate_chunks, delta_bytes, post_push_snap)) = prep {
            if !candidate_chunks.is_empty() {
                report.uploaded_chunks += upload_missing_chunks(
                    &self.vault,
                    &self.op,
                    candidate_chunks,
                    remote_was_new,
                    cancel,
                    on_progress,
                    bytes_counter,
                )
                .await?;
            }
            check_cancelled(cancel)?;
            self.push_encrypted_delta(device_id, &delta_bytes).await?;
            let v_save = Arc::clone(&self.vault);
            tokio::task::spawn_blocking(move || {
                v_save.save_sync_state_batch(Some(&post_push_snap), &BTreeMap::new())
            })
            .await
            .map_err(|e| SyncError::Config(format!("save pushed snapshot panicked: {e}")))??;
            report.pushed_logs += 1;
        }
        Ok(())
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

        if let Some(snap_payload) = fetch_newer_remote_snapshot(&self.vault, &self.op).await? {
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

        let peer_logs = self
            .list_unseen_peer_logs(device_id, &merged_cursors)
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

    async fn ensure_remote_header(&self) -> Result<bool, SyncError> {
        if self.op.exists(REMOTE_HEADER_PATH).await? {
            let remote_bytes = self.op.read(REMOTE_HEADER_PATH).await?.to_vec();
            let expected_id = self.vault.vault_id();
            tokio::task::spawn_blocking(move || {
                let remote_header = VaultHeader::from_bytes(&remote_bytes)?;
                if remote_header.vault_id != expected_id {
                    return Err(SyncError::VaultMismatch);
                }
                Ok(false)
            })
            .await
            .map_err(|e| SyncError::Config(format!("header verify task panicked: {e}")))?
        } else {
            let v = Arc::clone(&self.vault);
            let local_bytes = tokio::task::spawn_blocking(move || v.header_bytes())
                .await
                .map_err(|e| SyncError::Config(format!("header read task panicked: {e}")))??;
            self.op.write(REMOTE_HEADER_PATH, local_bytes).await?;
            Ok(true)
        }
    }

    async fn push_encrypted_delta(
        &self,
        device_id: &[u8; 16],
        delta: &[u8],
    ) -> Result<(), SyncError> {
        let v = Arc::clone(&self.vault);
        let dev = *device_id;
        let delta_owned = delta.to_vec();
        let (path, encrypted) = tokio::task::spawn_blocking(move || {
            let next_seq = v.local_sync_seq()? + 1;
            // Reserve next_seq before network write so crash/retry never overwrites an existing log.
            v.set_local_sync_seq(next_seq)?;
            let encrypted = encrypt_log_blob(
                v.keys().meta_log_key(),
                &v.vault_id(),
                &dev,
                next_seq,
                &delta_owned,
            )?;
            let path = remote_log_path(&dev, next_seq);
            Ok::<_, SyncError>((path, encrypted))
        })
        .await
        .map_err(|e| SyncError::Config(format!("encrypt delta task panicked: {e}")))??;

        self.op.write(&path, encrypted).await?;
        Ok(())
    }

    async fn list_unseen_peer_logs(
        &self,
        my_device_id: &[u8; 16],
        snapshot_cursors: &BTreeMap<[u8; 16], u64>,
    ) -> Result<Vec<RemoteLogEntry>, SyncError> {
        if !self.op.exists(REMOTE_LOGS_PREFIX).await? {
            return Ok(Vec::new());
        }

        let entries = self
            .op
            .list_with(REMOTE_LOGS_PREFIX)
            .recursive(true)
            .await?;
        let v = Arc::clone(&self.vault);
        let cursors = tokio::task::spawn_blocking(move || v.load_all_peer_sync_cursors())
            .await
            .map_err(|e| SyncError::Config(format!("load cursors task panicked: {e}")))??;

        let mut pending = Vec::new();
        for entry in entries {
            if entry.metadata().mode() != EntryMode::FILE {
                continue;
            }
            let Some((peer_id, seq)) = parse_remote_log_path(entry.path()) else {
                continue;
            };
            if &peer_id == my_device_id {
                continue;
            }
            let local_cur = cursors.get(&peer_id).copied().unwrap_or(0);
            let snap_cur = snapshot_cursors.get(&peer_id).copied().unwrap_or(0);
            if seq > local_cur.max(snap_cur) {
                pending.push(RemoteLogEntry {
                    device_id: peer_id,
                    seq,
                    path: entry.path().to_string(),
                });
            }
        }

        pending.sort_by_key(|e| (e.device_id, e.seq));
        Ok(pending)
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

    let engine = SyncEngine::new(Arc::clone(&vault), op);
    let report = engine.sync().await?;
    Ok((vault, report))
}
