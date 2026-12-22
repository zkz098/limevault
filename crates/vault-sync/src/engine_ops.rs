use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex as StdMutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use foldhash::{HashMap, HashMapExt, HashSet};
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{EntryMode, Operator};
use vault_crypto::VaultHeader;
use vault_store::{FileRecord, SyncedProjection, Vault, encode_hex};

use crate::{
    config::SyncMode,
    crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt},
    crypto_log::{decrypt_log_blob, encrypt_log_blob},
    error::SyncError,
    maintenance::{
        REMOTE_LOGS_PREFIX, parse_remote_log_path, remote_log_path,
        save_local_snapshot_epoch_scoped,
    },
    pack_download::download_missing_chunks_with_packs,
    packfile::PackManifest,
    progress::{SyncPhase, SyncProgress, check_cancelled},
    remote_cache::{
        PreparedLocalPush, clear_pending_packs, load_pending_packs, load_scoped_peer_cursors,
        record_remote_known_chunks, save_scoped_peer_cursors,
    },
    transfer::{
        CHUNK_TRANSFER_CONCURRENCY, MAX_REMOTE_LOG_BYTES, TransferControl, desired_chunks_for_mode,
        list_recursive_or_empty, read_bounded_remote,
    },
};

pub(crate) const REMOTE_HEADER_PATH: &str = "vault.header";

const MIRROR_HASH_PREFIX: &str = "remote_mirror_hash_v1:";

pub(crate) fn load_remote_mirror_hash(
    vault: &Vault,
    profile_id: &str,
) -> Result<Option<[u8; 32]>, SyncError> {
    let key = format!("{MIRROR_HASH_PREFIX}{profile_id}");
    let Some(bytes) = vault.load_sync_meta_blob(&key)? else {
        return Ok(None);
    };
    if bytes.len() != 32 {
        return Ok(None);
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes);
    Ok(Some(hash))
}

pub(crate) fn save_remote_mirror_hash(
    vault: &Vault,
    profile_id: &str,
    hash: &[u8; 32],
) -> Result<(), SyncError> {
    let key = format!("{MIRROR_HASH_PREFIX}{profile_id}");
    vault.save_sync_meta_blob(&key, hash)?;
    Ok(())
}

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
    let secrets = vault.list_secrets(true)?;
    Ok(LocalVaultState {
        files,
        albums,
        album_members,
        annotations,
        trashed,
        secrets,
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
                let blob = read_bounded_remote(op, &entry.path, MAX_REMOTE_LOG_BYTES).await?;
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

    let mut pending_logs: Vec<(RemoteLogEntry, Vec<u8>)> = Vec::new();
    while let Some((log_entry, blob)) = stream.try_next().await? {
        let v = Arc::clone(vault);
        let c = Arc::clone(crdt);
        let dev = log_entry.device_id;
        let seq = log_entry.seq;
        let (plain_delta, has_pending) = tokio::task::spawn_blocking(move || {
            let plain_delta =
                decrypt_log_blob(v.keys().meta_log_key(), &v.vault_id(), &dev, seq, &blob)?;
            let has_pending = c.import_delta_checked(&plain_delta)?;
            Ok::<_, SyncError>((plain_delta, has_pending))
        })
        .await
        .map_err(|e| SyncError::Config(format!("merge log task panicked: {e}")))??;

        if has_pending {
            pending_logs.push((log_entry, plain_delta));
        } else {
            applied_cursors.insert(log_entry.device_id, log_entry.seq);
            report.pulled_logs += 1;
        }
    }

    while !pending_logs.is_empty() {
        let mut next_pending = Vec::new();
        let mut made_progress = false;
        for (log_entry, plain_delta) in pending_logs {
            let c = Arc::clone(crdt);
            let (plain_delta, still_pending) = tokio::task::spawn_blocking(move || {
                let pending = c.import_delta_checked(&plain_delta)?;
                Ok::<_, SyncError>((plain_delta, pending))
            })
            .await
            .map_err(|e| SyncError::Config(format!("retry log task panicked: {e}")))??;
            if still_pending {
                next_pending.push((log_entry, plain_delta));
            } else {
                applied_cursors.insert(log_entry.device_id, log_entry.seq);
                report.pulled_logs += 1;
                made_progress = true;
            }
        }
        if !next_pending.is_empty() && !made_progress {
            let (first, _) = &next_pending[0];
            return Err(SyncError::Integrity(format!(
                "remote log {} seq {} is missing causal prerequisites",
                encode_hex(&first.device_id),
                first.seq
            )));
        }
        pending_logs = next_pending;
    }
    Ok(applied_cursors)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn project_converged_state_op<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    converged: &ConvergedVaultState,
    mode: SyncMode,
    control: &TransferControl,
    remote_scope: Option<&str>,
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

    let confirmed_dl = Arc::new(StdMutex::new(Vec::new()));
    let dl_res = if !missing_chunks.is_empty() {
        Some(
            download_missing_chunks_with_packs(
                vault,
                op,
                missing_chunks,
                &converged.packs,
                control,
                cancel,
                on_progress,
                bytes_counter,
                Some(&confirmed_dl),
            )
            .await,
        )
    } else {
        None
    };

    if let Some(scope) = remote_scope {
        let downloaded = confirmed_dl.lock().map(|g| g.clone()).unwrap_or_default();
        if !downloaded.is_empty() || dl_res.is_none() {
            let live_chunks: HashSet<[u8; 32]> = converged
                .files
                .values()
                .flat_map(FileRecord::all_chunk_ids)
                .collect();
            let v_cache = Arc::clone(vault);
            let sc = scope.to_string();
            tokio::task::spawn_blocking(move || {
                record_remote_known_chunks(&v_cache, &sc, &downloaded, Some(&live_chunks))
            })
            .await
            .map_err(|e| SyncError::Config(format!("save known chunks panicked: {e}")))??;
        }
    }
    if let Some(res) = dl_res {
        report.downloaded_chunks += res?;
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
    let secrets = converged.secrets.clone();
    let snap_owned = crdt_snapshot.map(|s| s.to_vec());
    let cursors_owned = peer_cursors.clone();
    let scope_owned = remote_scope.map(str::to_string);
    let counts = tokio::task::spawn_blocking(move || {
        let counts = v_proj.apply_synced_projection(&SyncedProjection {
            files: &files,
            albums: &albums,
            album_members: &album_members,
            annotations: &annotations,
            trashed: &trashed,
            secrets: &secrets,
            crdt_snapshot: snap_owned.as_deref(),
            peer_cursors: &cursors_owned,
        })?;
        if let Some(epoch) = snapshot_epoch {
            save_local_snapshot_epoch_scoped(&v_proj, scope_owned.as_deref(), epoch)?;
        }
        save_scoped_peer_cursors(&v_proj, scope_owned.as_deref(), &cursors_owned)?;
        Ok::<_, SyncError>(counts)
    })
    .await
    .map_err(|e| SyncError::Config(format!("projection task panicked: {e}")))??;
    report.upserted_files += counts.upserted_files;
    report.deleted_files += counts.deleted_files;
    Ok(())
}

pub(crate) async fn persist_unprojected_sync_state(
    vault: &Arc<Vault>,
    crdt: &Arc<VaultCrdt>,
    need_snapshot: bool,
    cursors: &BTreeMap<[u8; 16], u64>,
    snapshot_epoch: Option<u64>,
    scope: Option<String>,
) -> Result<(), SyncError> {
    if !need_snapshot && cursors.is_empty() && snapshot_epoch.is_none() {
        return Ok(());
    }
    let c_snap = Arc::clone(crdt);
    let v_save = Arc::clone(vault);
    let cursors_owned = cursors.clone();
    tokio::task::spawn_blocking(move || {
        let new_snapshot = need_snapshot
            .then(|| c_snap.export_snapshot())
            .transpose()?;
        if new_snapshot.is_some() || !cursors_owned.is_empty() {
            v_save.save_sync_state_batch(new_snapshot.as_deref(), &cursors_owned)?;
        }
        save_scoped_peer_cursors(&v_save, scope.as_deref(), &cursors_owned)?;
        if let Some(epoch) = snapshot_epoch {
            save_local_snapshot_epoch_scoped(&v_save, scope.as_deref(), epoch)?;
        }
        Ok::<_, SyncError>(())
    })
    .await
    .map_err(|e| SyncError::Config(format!("save sync state task panicked: {e}")))?
}

pub(crate) async fn update_remote_mirror_hashes(
    vault: &Arc<Vault>,
    scope: Option<String>,
    profile_id: Option<String>,
) -> Result<(), SyncError> {
    let Some(scope) = scope else {
        return Ok(());
    };
    let v_hash = Arc::clone(vault);
    tokio::task::spawn_blocking(move || {
        if let Some(snap) = v_hash.load_crdt_snapshot()? {
            let hash = *blake3::hash(&snap).as_bytes();
            save_remote_mirror_hash(&v_hash, &scope, &hash)?;
            if let Some(pid) = profile_id {
                save_remote_mirror_hash(&v_hash, &pid, &hash)?;
            }
        }
        Ok::<_, SyncError>(())
    })
    .await
    .map_err(|e| SyncError::Config(format!("save mirror hash task panicked: {e}")))?
}

pub(crate) async fn ensure_remote_header_op(
    vault: &Arc<Vault>,
    op: &Operator,
) -> Result<bool, SyncError> {
    if op.exists(REMOTE_HEADER_PATH).await? {
        let remote_bytes = read_bounded_remote(op, REMOTE_HEADER_PATH, 32 * 1024).await?;
        let expected_id = vault.vault_id();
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
        let v = Arc::clone(vault);
        let local_bytes = tokio::task::spawn_blocking(move || v.header_bytes())
            .await
            .map_err(|e| SyncError::Config(format!("header read task panicked: {e}")))??;
        op.write(REMOTE_HEADER_PATH, local_bytes).await?;
        Ok(true)
    }
}

pub(crate) async fn push_encrypted_delta_op(
    vault: &Arc<Vault>,
    op: &Operator,
    device_id: &[u8; 16],
    delta: &[u8],
) -> Result<(), SyncError> {
    let v = Arc::clone(vault);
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

    op.write(&path, encrypted).await?;
    Ok(())
}

pub(crate) async fn list_unseen_peer_logs_op(
    vault: &Arc<Vault>,
    op: &Operator,
    my_device_id: &[u8; 16],
    snapshot_cursors: &BTreeMap<[u8; 16], u64>,
    remote_scope: Option<&str>,
) -> Result<Vec<RemoteLogEntry>, SyncError> {
    let entries = list_recursive_or_empty(op, REMOTE_LOGS_PREFIX).await?;
    let v = Arc::clone(vault);
    let scope_owned = remote_scope.map(str::to_string);
    let cursors =
        tokio::task::spawn_blocking(move || load_scoped_peer_cursors(&v, scope_owned.as_deref()))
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

pub(crate) async fn finalize_pushed_packs_and_delta(
    vault: &Arc<Vault>,
    crdt: &Arc<VaultCrdt>,
    scope: Option<&str>,
    new_packs: Vec<PackManifest>,
    prep: &mut PreparedLocalPush,
) -> Result<(), SyncError> {
    let v_pack = Arc::clone(vault);
    let c_pack = Arc::clone(crdt);
    let scope_owned = scope.map(str::to_string);
    let vv_before_bytes = prep.vv_before.clone();
    let need_full = prep.need_full_snapshot;
    let updated = tokio::task::spawn_blocking(move || {
        let mut combined = match scope_owned.as_deref() {
            Some(sc) => load_pending_packs(&v_pack, sc)?,
            None => Vec::new(),
        };
        combined.extend(new_packs);
        if combined.is_empty() || !c_pack.upsert_packs(&combined)? {
            return Ok::<_, SyncError>(None);
        }
        let delta = if need_full {
            c_pack.export_snapshot()?
        } else if let Ok(vv) = loro::VersionVector::decode(&vv_before_bytes) {
            c_pack.export_updates_since(&vv)?
        } else {
            c_pack.export_snapshot()?
        };
        let snap = c_pack.export_snapshot()?;
        Ok(Some((delta, snap)))
    })
    .await
    .map_err(|e| SyncError::Config(format!("pack CRDT finalize panicked: {e}")))??;

    if let Some((delta, snap)) = updated {
        prep.delta_bytes = delta;
        prep.post_push_snap = Some(snap);
    }
    Ok(())
}

pub(crate) async fn clear_scope_pending_packs(
    vault: &Arc<Vault>,
    scope: Option<String>,
) -> Result<(), SyncError> {
    let Some(sc) = scope else {
        return Ok(());
    };
    let v_clr = Arc::clone(vault);
    tokio::task::spawn_blocking(move || clear_pending_packs(&v_clr, &sc))
        .await
        .map_err(|e| SyncError::Config(format!("clear pending packs panicked: {e}")))?
}

pub(crate) async fn prepare_hydrate_lookup(
    vault: &Arc<Vault>,
    file_id: uuid::Uuid,
) -> Result<
    (
        Vec<[u8; 32]>,
        TransferControl,
        HashMap<[u8; 32], PackManifest>,
    ),
    SyncError,
> {
    let v = Arc::clone(vault);
    tokio::task::spawn_blocking(move || {
        let policy = crate::policy::load_transfer_policy(&v)?;
        let control = TransferControl::from_policy(&policy);
        let Some(rec) = v.get_file(file_id)? else {
            return Err(SyncError::Config(format!("file not found: {file_id}")));
        };
        let ids = rec
            .all_chunk_ids()
            .into_iter()
            .filter(|cid| !v.chunk_store().has_chunk(cid))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let packs = if let Some(snap) = v.load_crdt_snapshot()? {
            VaultCrdt::open(&v.device_id()?, Some(&snap))?.extract_packs()?
        } else {
            HashMap::new()
        };
        Ok((ids, control, packs))
    })
    .await
    .map_err(|e| SyncError::Config(format!("hydrate lookup task panicked: {e}")))?
}
