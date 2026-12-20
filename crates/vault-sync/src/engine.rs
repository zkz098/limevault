use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use foldhash::HashSet;
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{EntryMode, Operator};
use uuid::Uuid;
use vault_crypto::VaultHeader;
use vault_store::{EvictReport, FileRecord, SyncedProjection, Vault};

use crate::{
    config::{RemoteConfig, SyncMode, load_sync_preferences},
    crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt},
    crypto_log::{decrypt_log_blob, encrypt_log_blob},
    error::SyncError,
    maintenance::{
        CompactionReport, REMOTE_LOGS_PREFIX, RemoteGcReport, compact_remote_logs_impl,
        fetch_newer_remote_snapshot, gc_remote_orphan_chunks_impl, parse_remote_log_path,
        remote_log_path, save_local_snapshot_epoch,
    },
    progress::{SyncPhase, SyncProgress, check_cancelled},
    transfer::{
        CHUNK_TRANSFER_CONCURRENCY, desired_chunks_for_mode, download_missing_chunks,
        evict_synced_local_cache, upload_missing_chunks,
    },
};

const REMOTE_HEADER_PATH: &str = "vault.header";

/// Summary of actions performed during a sync cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub pushed_logs: u64,
    pub pulled_logs: u64,
    pub uploaded_chunks: u64,
    pub downloaded_chunks: u64,
    pub upserted_files: u64,
    pub deleted_files: u64,
}

impl SyncReport {
    pub fn is_noop(&self) -> bool {
        self.pushed_logs == 0
            && self.pulled_logs == 0
            && self.uploaded_chunks == 0
            && self.downloaded_chunks == 0
            && self.upserted_files == 0
            && self.deleted_files == 0
    }
}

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
        let on_progress = Arc::new(on_progress);
        let bytes_counter = Arc::new(AtomicU64::new(0));
        check_cancelled(&cancel)?;
        on_progress(SyncProgress {
            phase: SyncPhase::Preparing,
            done: 0,
            total: 0,
            bytes_transferred: 0,
        });

        let remote_was_new = self.ensure_remote_header().await?;
        let prefs = load_sync_preferences(&self.vault)?;
        let device_id = self.vault.device_id()?;
        let snapshot = self.vault.load_crdt_snapshot()?;
        let crdt = VaultCrdt::open(&device_id, snapshot.as_deref())?;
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
        let need_snapshot = report.pushed_logs > 0 || report.pulled_logs > 0 || snapshot.is_none();
        let new_snapshot = if need_snapshot {
            Some(crdt.export_snapshot()?)
        } else {
            None
        };

        if report.pulled_logs > 0 {
            let converged = crdt.extract_state()?;
            self.project_converged_state(
                &converged,
                prefs.mode,
                new_snapshot.as_deref(),
                &applied_cursors,
                &cancel,
                &on_progress,
                &bytes_counter,
                &mut report,
            )
            .await?;
        } else if need_snapshot || !applied_cursors.is_empty() {
            self.vault
                .save_sync_state_batch(new_snapshot.as_deref(), &applied_cursors)?;
        }

        if let Some(epoch) = snapshot_epoch {
            save_local_snapshot_epoch(&self.vault, epoch)?;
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
        let Some(rec) = self.vault.get_file(file_id)? else {
            return Err(SyncError::Config(format!("file not found: {file_id}")));
        };
        let missing: Vec<[u8; 32]> = rec
            .all_chunk_ids()
            .into_iter()
            .filter(|cid| !self.vault.chunk_store().has_chunk(cid))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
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
        self.sync().await?;
        compact_remote_logs_impl(&self.vault, &self.op).await
    }

    /// Sync first, then scan (or delete if `!dry_run`) unreferenced remote chunks in `chunks/`.
    pub async fn gc_remote_orphan_chunks(
        &self,
        dry_run: bool,
    ) -> Result<RemoteGcReport, SyncError> {
        self.sync().await?;
        gc_remote_orphan_chunks_impl(&self.vault, &self.op, dry_run).await
    }

    /// Evict cold local original chunks safely while protecting unsynced files and thumbnails.
    pub fn evict_local_cache(&self, budget_bytes: u64) -> Result<EvictReport, SyncError> {
        evict_synced_local_cache(&self.vault, budget_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    async fn push_local_phase<F>(
        &self,
        crdt: &VaultCrdt,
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
        let local_state = self.collect_local_state()?;
        if let Some(local_delta) =
            crdt.reconcile_local_and_export_delta_with_chunks(&local_state)?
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
            if !candidate_chunks.is_empty() {
                report.uploaded_chunks += upload_missing_chunks(
                    &self.vault,
                    &self.op,
                    candidate_chunks,
                    cancel,
                    on_progress,
                    bytes_counter,
                )
                .await?;
            }
            check_cancelled(cancel)?;
            self.push_encrypted_delta(device_id, &local_delta.delta_bytes)
                .await?;
            report.pushed_logs += 1;
        } else if remote_was_new && !local_state.files.is_empty() {
            let all_chunks: Vec<[u8; 32]> = local_state
                .files
                .iter()
                .flat_map(FileRecord::all_chunk_ids)
                .collect();
            report.uploaded_chunks += upload_missing_chunks(
                &self.vault,
                &self.op,
                all_chunks,
                cancel,
                on_progress,
                bytes_counter,
            )
            .await?;
            check_cancelled(cancel)?;
            let full_snap = crdt.export_snapshot()?;
            self.push_encrypted_delta(device_id, &full_snap).await?;
            report.pushed_logs += 1;
        }
        Ok(())
    }

    async fn pull_remote_phase<F>(
        &self,
        crdt: &VaultCrdt,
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
            crdt.import_delta(&snap_payload.crdt_snapshot)?;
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
        let log_cursors = self
            .pull_and_merge_peer_logs(crdt, peer_logs, cancel, on_progress, bytes_counter, report)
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
            let remote_header = VaultHeader::from_bytes(&remote_bytes)?;
            if remote_header.vault_id != self.vault.vault_id() {
                return Err(SyncError::VaultMismatch);
            }
            Ok(false)
        } else {
            let local_bytes = self.vault.header_bytes()?;
            self.op.write(REMOTE_HEADER_PATH, local_bytes).await?;
            Ok(true)
        }
    }

    async fn push_encrypted_delta(
        &self,
        device_id: &[u8; 16],
        delta: &[u8],
    ) -> Result<(), SyncError> {
        let next_seq = self.vault.local_sync_seq()? + 1;
        let encrypted = encrypt_log_blob(
            self.vault.keys().meta_log_key(),
            &self.vault.vault_id(),
            device_id,
            next_seq,
            delta,
        )?;
        let path = remote_log_path(device_id, next_seq);
        self.op.write(&path, encrypted).await?;
        self.vault.set_local_sync_seq(next_seq)?;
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
        let cursors = self.vault.load_all_peer_sync_cursors()?;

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

    async fn pull_and_merge_peer_logs<F>(
        &self,
        crdt: &VaultCrdt,
        peer_logs: Vec<RemoteLogEntry>,
        cancel: &Option<Arc<AtomicBool>>,
        on_progress: &Arc<F>,
        bytes_counter: &Arc<AtomicU64>,
        report: &mut SyncReport,
    ) -> Result<BTreeMap<[u8; 16], u64>, SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        let mut applied_cursors: BTreeMap<[u8; 16], u64> = BTreeMap::new();
        if peer_logs.is_empty() {
            return Ok(applied_cursors);
        }

        let total = peer_logs.len() as u64;
        let done_counter = Arc::new(AtomicU64::new(0));
        let fetched: Vec<(RemoteLogEntry, Vec<u8>)> = stream::iter(peer_logs)
            .map(|entry| {
                let cancel = cancel.clone();
                let on_progress = Arc::clone(on_progress);
                let done_counter = Arc::clone(&done_counter);
                let bytes_counter = Arc::clone(bytes_counter);
                async move {
                    check_cancelled(&cancel)?;
                    let blob = self.op.read(&entry.path).await?.to_vec();
                    bytes_counter.fetch_add(blob.len() as u64, Ordering::Relaxed);
                    let done = done_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    on_progress(SyncProgress {
                        phase: SyncPhase::PullingLogs,
                        done,
                        total,
                        bytes_transferred: bytes_counter.load(Ordering::Relaxed),
                    });
                    Ok::<(RemoteLogEntry, Vec<u8>), SyncError>((entry, blob))
                }
            })
            .buffered(CHUNK_TRANSFER_CONCURRENCY)
            .try_collect()
            .await?;

        for (log_entry, blob) in fetched {
            let plain_delta = decrypt_log_blob(
                self.vault.keys().meta_log_key(),
                &self.vault.vault_id(),
                &log_entry.device_id,
                log_entry.seq,
                &blob,
            )?;
            crdt.import_delta(&plain_delta)?;
            applied_cursors.insert(log_entry.device_id, log_entry.seq);
            report.pulled_logs += 1;
        }
        Ok(applied_cursors)
    }

    fn collect_local_state(&self) -> Result<LocalVaultState, SyncError> {
        collect_local_state_from_vault(&self.vault)
    }

    #[allow(clippy::too_many_arguments)]
    async fn project_converged_state<F>(
        &self,
        converged: &ConvergedVaultState,
        mode: SyncMode,
        crdt_snapshot: Option<&[u8]>,
        peer_cursors: &BTreeMap<[u8; 16], u64>,
        cancel: &Option<Arc<AtomicBool>>,
        on_progress: &Arc<F>,
        bytes_counter: &Arc<AtomicU64>,
        report: &mut SyncReport,
    ) -> Result<(), SyncError>
    where
        F: Fn(SyncProgress) + Send + Sync + 'static,
    {
        let missing_chunks: Vec<[u8; 32]> = converged
            .files
            .values()
            .flat_map(|rec| desired_chunks_for_mode(rec, mode))
            .filter(|cid| !self.vault.chunk_store().has_chunk(cid))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        if !missing_chunks.is_empty() {
            report.downloaded_chunks += download_missing_chunks(
                &self.vault,
                &self.op,
                missing_chunks,
                cancel,
                on_progress,
                bytes_counter,
            )
            .await?;
        }

        check_cancelled(cancel)?;
        on_progress(SyncProgress {
            phase: SyncPhase::Applying,
            done: 0,
            total: 1,
            bytes_transferred: bytes_counter.load(Ordering::Relaxed),
        });

        let counts = self.vault.apply_synced_projection(&SyncedProjection {
            files: &converged.files,
            albums: &converged.albums,
            album_members: &converged.album_members,
            annotations: &converged.annotations,
            trashed: &converged.trashed,
            crdt_snapshot,
            peer_cursors,
        })?;
        report.upserted_files += counts.upserted_files;
        report.deleted_files += counts.deleted_files;
        Ok(())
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
    let vault = Arc::new(Vault::open_from_remote_header(
        dest_dir,
        &header_bytes,
        password,
    )?);
    crate::config::save_remote_config(&vault, cfg)?;

    let engine = SyncEngine::new(Arc::clone(&vault), op);
    let report = engine.sync().await?;
    Ok((vault, report))
}

struct RemoteLogEntry {
    device_id: [u8; 16],
    seq: u64,
    path: String,
}

pub(crate) fn collect_local_state_from_vault(vault: &Vault) -> Result<LocalVaultState, SyncError> {
    let files = vault.list_all_files_including_trashed()?;
    let albums = vault.list_albums()?.into_iter().map(|(a, _)| a).collect();
    let album_members = vault.all_album_memberships()?;
    let annotations = vault.all_annotations()?;
    let trashed = vault.trashed_file_map()?;
    Ok(LocalVaultState {
        files,
        albums,
        album_members,
        annotations,
        trashed,
    })
}
