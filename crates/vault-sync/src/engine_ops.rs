use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex as StdMutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use foldhash::{HashMap, HashMapExt, HashSet};
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::Operator;
use vault_store::{SyncedProjection, Vault};

use crate::{
    config::SyncMode,
    crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt},
    crypto_log::decrypt_log_blob,
    error::SyncError,
    maintenance::save_local_snapshot_epoch,
    progress::{SyncPhase, SyncProgress, check_cancelled},
    transfer::{CHUNK_TRANSFER_CONCURRENCY, desired_chunks_for_mode, download_missing_chunks},
};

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

pub(crate) struct RemoteLogEntry {
    pub(crate) device_id: [u8; 16],
    pub(crate) seq: u64,
    pub(crate) path: String,
}

/// Process-wide per-vault-directory async mutex serializing cloud sync, compaction, GC, and P2P sync.
pub(crate) fn vault_sync_mutex(vault_root: &Path) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let key = vault_root
        .canonicalize()
        .unwrap_or_else(|_| vault_root.to_path_buf());
    let map_mutex = LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(&key).and_then(|w| w.upgrade()) {
        return existing;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(key, Arc::downgrade(&lock));
    lock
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn pull_and_merge_peer_logs_op<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    crdt: &Arc<VaultCrdt>,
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
    let mut stream = stream::iter(peer_logs)
        .map(|entry| {
            let cancel = cancel.clone();
            let on_progress = Arc::clone(on_progress);
            let done_counter = Arc::clone(&done_counter);
            let bytes_counter = Arc::clone(bytes_counter);
            async move {
                check_cancelled(&cancel)?;
                let blob = op.read(&entry.path).await?.to_vec();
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
        .buffered(CHUNK_TRANSFER_CONCURRENCY);

    while let Some((log_entry, blob)) = stream.try_next().await? {
        let v = Arc::clone(vault);
        let c = Arc::clone(crdt);
        let dev = log_entry.device_id;
        let seq = log_entry.seq;
        tokio::task::spawn_blocking(move || {
            let plain_delta =
                decrypt_log_blob(v.keys().meta_log_key(), &v.vault_id(), &dev, seq, &blob)?;
            c.import_delta(&plain_delta)?;
            Ok::<_, SyncError>(())
        })
        .await
        .map_err(|e| SyncError::Config(format!("merge log task panicked: {e}")))??;

        applied_cursors.insert(log_entry.device_id, log_entry.seq);
        report.pulled_logs += 1;
    }
    Ok(applied_cursors)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn project_converged_state_op<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    converged: &ConvergedVaultState,
    mode: SyncMode,
    crdt_snapshot: Option<&[u8]>,
    peer_cursors: &BTreeMap<[u8; 16], u64>,
    snapshot_epoch: Option<u64>,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    report: &mut SyncReport,
) -> Result<(), SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    let desired_candidates: Vec<[u8; 32]> = converged
        .files
        .values()
        .flat_map(|rec| desired_chunks_for_mode(rec, mode))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let v_chk = Arc::clone(vault);
    let missing_chunks: Vec<[u8; 32]> = tokio::task::spawn_blocking(move || {
        desired_candidates
            .into_iter()
            .filter(|cid| !v_chk.chunk_store().has_chunk(cid))
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| SyncError::Config(format!("check missing chunks panicked: {e}")))?;

    if !missing_chunks.is_empty() {
        report.downloaded_chunks += download_missing_chunks(
            vault,
            op,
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

    let v_proj = Arc::clone(vault);
    let files = converged.files.clone();
    let albums = converged.albums.clone();
    let album_members = converged.album_members.clone();
    let annotations = converged.annotations.clone();
    let trashed = converged.trashed.clone();
    let snap_owned = crdt_snapshot.map(|s| s.to_vec());
    let cursors_owned = peer_cursors.clone();
    let counts = tokio::task::spawn_blocking(move || {
        let counts = v_proj.apply_synced_projection(&SyncedProjection {
            files: &files,
            albums: &albums,
            album_members: &album_members,
            annotations: &annotations,
            trashed: &trashed,
            crdt_snapshot: snap_owned.as_deref(),
            peer_cursors: &cursors_owned,
        })?;
        if let Some(epoch) = snapshot_epoch {
            save_local_snapshot_epoch(&v_proj, epoch)?;
        }
        Ok::<_, SyncError>(counts)
    })
    .await
    .map_err(|e| SyncError::Config(format!("projection task panicked: {e}")))??;
    report.upserted_files += counts.upserted_files;
    report.deleted_files += counts.deleted_files;
    Ok(())
}
