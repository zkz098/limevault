//! Remote encrypted log compaction (`meta/snapshot.enc`) and orphan chunk garbage collection.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use foldhash::{HashSet, HashSetExt};
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{EntryMode, Operator};
use serde::{Deserialize, Serialize};
use vault_store::{FileRecord, Vault, encode_hex};

use crate::{
    crdt::VaultCrdt,
    crypto_log::{decrypt_snapshot_blob, encrypt_snapshot_blob},
    error::SyncError,
};

pub(crate) const REMOTE_LOGS_PREFIX: &str = "meta/logs/";
pub(crate) const REMOTE_SNAPSHOT_PATH: &str = "meta/snapshot.enc";
pub(crate) const REMOTE_CHUNKS_PREFIX: &str = "chunks/";
pub(crate) const REMOTE_SNAPSHOT_EPOCH_KEY: &str = "remote_snapshot_epoch_v1";
const MAINTENANCE_CONCURRENCY: usize = 12;

/// Minimum age an unreferenced remote chunk must reach before orphan GC may delete it.
pub const DEFAULT_GC_MIN_AGE: Duration = Duration::from_secs(24 * 3600);

/// Encrypted payload stored at `meta/snapshot.enc` on the remote backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RemoteSnapshotPayload {
    pub epoch: u64,
    pub crdt_snapshot: Vec<u8>,
    /// Highest log sequence per device folded into `crdt_snapshot`.
    pub compacted_cursors: BTreeMap<[u8; 16], u64>,
}

/// Summary of a remote CRDT log compaction run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactionReport {
    pub snapshot_epoch: u64,
    pub compacted_logs_removed: u64,
    pub snapshot_bytes: u64,
}

/// Summary of a remote orphan chunk garbage-collection scan/sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteGcReport {
    pub scanned_chunks: u64,
    pub live_chunks: u64,
    pub orphan_chunks: u64,
    pub deleted_chunks: u64,
    pub reclaimed_bytes: u64,
    pub dry_run: bool,
}

pub(crate) fn remote_chunk_path(chunk_id: &[u8; 32]) -> String {
    let hex = encode_hex(chunk_id);
    format!("{REMOTE_CHUNKS_PREFIX}{}/{hex}", &hex[0..2])
}

pub(crate) fn remote_log_path(device_id: &[u8; 16], seq: u64) -> String {
    format!(
        "{REMOTE_LOGS_PREFIX}{}/{seq:012}.enc",
        encode_hex(device_id)
    )
}

pub(crate) fn parse_remote_log_path(path: &str) -> Option<([u8; 16], u64)> {
    let trimmed = path.trim_start_matches('/');
    let rel = trimmed.strip_prefix(REMOTE_LOGS_PREFIX)?;
    let (dev_hex, filename) = rel.split_once('/')?;
    let seq_str = filename.strip_suffix(".enc")?;
    let device_id = decode_hex_16(dev_hex)?;
    let seq = seq_str.parse::<u64>().ok()?;
    Some((device_id, seq))
}

pub(crate) fn parse_remote_chunk_path(path: &str) -> Option<[u8; 32]> {
    let trimmed = path.trim_start_matches('/');
    let rel = trimmed.strip_prefix(REMOTE_CHUNKS_PREFIX)?;
    let (_bucket, hex) = rel.split_once('/')?;
    decode_hex_32(hex)
}

pub(crate) fn local_snapshot_epoch(vault: &Vault) -> Result<u64, SyncError> {
    let Some(bytes) = vault.load_sync_meta_blob(REMOTE_SNAPSHOT_EPOCH_KEY)? else {
        return Ok(0);
    };
    let arr: [u8; 8] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SyncError::Serialization("invalid remote_snapshot_epoch bytes".into()))?;
    Ok(u64::from_le_bytes(arr))
}

pub(crate) fn save_local_snapshot_epoch(vault: &Vault, epoch: u64) -> Result<(), SyncError> {
    vault.save_sync_meta_blob(REMOTE_SNAPSHOT_EPOCH_KEY, &epoch.to_le_bytes())?;
    Ok(())
}

/// If `meta/snapshot.enc` exists and has a newer epoch than locally applied, decrypt and
/// return its payload so `SyncEngine` can merge it before listing incremental peer logs.
pub(crate) async fn fetch_newer_remote_snapshot(
    vault: &Arc<Vault>,
    op: &Operator,
) -> Result<Option<RemoteSnapshotPayload>, SyncError> {
    if !op.exists(REMOTE_SNAPSHOT_PATH).await? {
        return Ok(None);
    }
    let blob = op.read(REMOTE_SNAPSHOT_PATH).await?.to_vec();
    let v = Arc::clone(vault);
    tokio::task::spawn_blocking(move || {
        let local_epoch = local_snapshot_epoch(&v)?;
        let (epoch, plain) = decrypt_snapshot_blob(v.keys().meta_log_key(), &v.vault_id(), &blob)?;
        if epoch <= local_epoch {
            return Ok(None);
        }
        let payload: RemoteSnapshotPayload =
            postcard::from_bytes(&plain).map_err(|e| SyncError::Serialization(e.to_string()))?;
        Ok(Some(payload))
    })
    .await
    .map_err(|e| SyncError::Config(format!("snapshot decrypt task panicked: {e}")))?
}

/// Write a fresh encrypted `meta/snapshot.enc` from the converged local CRDT and prune
/// superseded `meta/logs/` entries on the remote backend.
pub(crate) async fn compact_remote_logs_impl(
    vault: &Arc<Vault>,
    op: &Operator,
) -> Result<CompactionReport, SyncError> {
    let v_load = Arc::clone(vault);
    let (device_id, local_seq, peer_cursors, crdt_snapshot) =
        tokio::task::spawn_blocking(move || {
            let device_id = v_load.device_id()?;
            let local_seq = v_load.local_sync_seq()?;
            let peer_cursors = v_load.load_all_peer_sync_cursors()?;
            let snap = v_load.load_crdt_snapshot()?;
            let crdt = VaultCrdt::open(&device_id, snap.as_deref())?;
            let crdt_snapshot = crdt.export_snapshot()?;
            Ok::<_, SyncError>((device_id, local_seq, peer_cursors, crdt_snapshot))
        })
        .await
        .map_err(|e| SyncError::Config(format!("compaction prep task panicked: {e}")))??;

    let mut compacted_cursors: BTreeMap<[u8; 16], u64> =
        peer_cursors.iter().map(|(&pid, &seq)| (pid, seq)).collect();
    if local_seq > 0 {
        compacted_cursors.insert(device_id, local_seq);
    }
    let mut log_paths_to_delete: Vec<String> = Vec::new();

    if op.exists(REMOTE_LOGS_PREFIX).await? {
        let entries = op.list_with(REMOTE_LOGS_PREFIX).recursive(true).await?;
        for entry in entries {
            if entry.metadata().mode() != EntryMode::FILE {
                continue;
            }
            if let Some((peer_id, seq)) = parse_remote_log_path(entry.path()) {
                let applied = if peer_id == device_id {
                    seq <= local_seq
                } else {
                    seq <= peer_cursors.get(&peer_id).copied().unwrap_or(0)
                };
                if applied {
                    compacted_cursors
                        .entry(peer_id)
                        .and_modify(|cur| *cur = (*cur).max(seq))
                        .or_insert(seq);
                    log_paths_to_delete.push(entry.path().to_string());
                }
            }
        }
    }

    let prev_epoch = read_remote_snapshot_epoch(vault, op).await?;
    let new_epoch = prev_epoch.saturating_add(1);
    let payload = RemoteSnapshotPayload {
        epoch: new_epoch,
        crdt_snapshot,
        compacted_cursors,
    };
    let v_enc = Arc::clone(vault);
    let encrypted = tokio::task::spawn_blocking(move || {
        let plain =
            postcard::to_allocvec(&payload).map_err(|e| SyncError::Serialization(e.to_string()))?;
        Ok::<_, SyncError>(encrypt_snapshot_blob(
            v_enc.keys().meta_log_key(),
            &v_enc.vault_id(),
            new_epoch,
            &plain,
        )?)
    })
    .await
    .map_err(|e| SyncError::Config(format!("snapshot encrypt task panicked: {e}")))??;
    let snapshot_bytes = encrypted.len() as u64;

    // Write the new compacted snapshot BEFORE deleting old log files for crash safety
    op.write(REMOTE_SNAPSHOT_PATH, encrypted).await?;
    let v_save = Arc::clone(vault);
    tokio::task::spawn_blocking(move || save_local_snapshot_epoch(&v_save, new_epoch))
        .await
        .map_err(|e| SyncError::Config(format!("save epoch task panicked: {e}")))??;

    let removed = log_paths_to_delete.len() as u64;
    stream::iter(log_paths_to_delete)
        .map(|path| async move {
            op.delete(&path).await?;
            Ok::<(), SyncError>(())
        })
        .buffer_unordered(MAINTENANCE_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;

    Ok(CompactionReport {
        snapshot_epoch: new_epoch,
        compacted_logs_removed: removed,
        snapshot_bytes,
    })
}

async fn list_remote_log_paths(op: &Operator) -> Result<HashSet<String>, SyncError> {
    let mut paths = HashSet::new();
    if !op.exists(REMOTE_LOGS_PREFIX).await? {
        return Ok(paths);
    }
    let entries = op.list_with(REMOTE_LOGS_PREFIX).recursive(true).await?;
    for entry in entries {
        if entry.metadata().mode() == EntryMode::FILE {
            paths.insert(entry.path().to_string());
        }
    }
    Ok(paths)
}

/// Scan `chunks/` on remote and remove chunks no longer referenced by any active or trashed file
/// once they exceed `min_age`, aborting if concurrent remote log activity occurs.
pub(crate) async fn gc_remote_orphan_chunks_impl(
    vault: &Arc<Vault>,
    op: &Operator,
    dry_run: bool,
    min_age: Duration,
) -> Result<RemoteGcReport, SyncError> {
    let v_live = Arc::clone(vault);
    let live_set: HashSet<[u8; 32]> = tokio::task::spawn_blocking(move || {
        let all_files = v_live.list_all_files_including_trashed()?;
        Ok::<_, SyncError>(
            all_files
                .iter()
                .flat_map(FileRecord::all_chunk_ids)
                .collect(),
        )
    })
    .await
    .map_err(|e| SyncError::Config(format!("GC live-set task panicked: {e}")))??;

    let mut report = RemoteGcReport {
        live_chunks: live_set.len() as u64,
        dry_run,
        ..RemoteGcReport::default()
    };

    if !op.exists(REMOTE_CHUNKS_PREFIX).await? {
        return Ok(report);
    }

    let initial_logs = list_remote_log_paths(op).await?;
    let orphans = collect_gc_orphan_candidates(op, &live_set, min_age, &mut report).await?;
    report.orphan_chunks = orphans.len() as u64;
    report.reclaimed_bytes = orphans.iter().map(|(_, sz)| *sz).sum();

    if !dry_run && !orphans.is_empty() {
        let current_logs = list_remote_log_paths(op).await?;
        if current_logs.iter().any(|p| !initial_logs.contains(p)) {
            return Err(SyncError::Config(
                "concurrent remote log activity detected during GC; aborting sweep".into(),
            ));
        }

        let deleted: Vec<u64> = stream::iter(orphans)
            .map(|(path, _)| async move {
                op.delete(&path).await?;
                Ok::<u64, SyncError>(1)
            })
            .buffer_unordered(MAINTENANCE_CONCURRENCY)
            .try_collect()
            .await?;
        report.deleted_chunks = deleted.into_iter().sum();
    }

    Ok(report)
}

async fn collect_gc_orphan_candidates(
    op: &Operator,
    live_set: &HashSet<[u8; 32]>,
    min_age: Duration,
    report: &mut RemoteGcReport,
) -> Result<Vec<(String, u64)>, SyncError> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let min_age_secs = i64::try_from(min_age.as_secs()).unwrap_or(i64::MAX);

    let entries = op.list_with(REMOTE_CHUNKS_PREFIX).recursive(true).await?;
    let mut candidates: Vec<(String, u64, bool)> = Vec::new();
    for entry in entries {
        if entry.metadata().mode() != EntryMode::FILE {
            continue;
        }
        let Some(cid) = parse_remote_chunk_path(entry.path()) else {
            continue;
        };
        report.scanned_chunks += 1;
        if live_set.contains(&cid) {
            continue;
        }
        let size = entry.metadata().content_length();
        let last_modified = entry.metadata().last_modified();
        let needs_stat = size == 0 || (min_age > Duration::ZERO && last_modified.is_none());
        let old_enough = min_age == Duration::ZERO
            || last_modified.is_some_and(|dt| {
                now_secs.saturating_sub(dt.into_inner().as_second()) >= min_age_secs
            });
        if needs_stat || old_enough {
            candidates.push((entry.path().to_string(), size, needs_stat));
        }
    }

    resolve_orphan_stats(op, candidates, min_age, now_secs, min_age_secs).await
}

async fn resolve_orphan_stats(
    op: &Operator,
    candidates: Vec<(String, u64, bool)>,
    min_age: Duration,
    now_secs: i64,
    min_age_secs: i64,
) -> Result<Vec<(String, u64)>, SyncError> {
    let resolved: Vec<Option<(String, u64)>> = stream::iter(candidates)
        .map(|(path, mut size, needs_stat)| async move {
            let mut last_modified = None;
            if needs_stat && let Ok(meta) = op.stat(&path).await {
                if size == 0 {
                    size = meta.content_length();
                }
                last_modified = meta.last_modified();
            }
            let age_ok = min_age == Duration::ZERO
                || !needs_stat
                || last_modified.is_some_and(|dt| {
                    now_secs.saturating_sub(dt.into_inner().as_second()) >= min_age_secs
                });
            Ok::<_, SyncError>(age_ok.then_some((path, size)))
        })
        .buffer_unordered(MAINTENANCE_CONCURRENCY)
        .try_collect()
        .await?;

    Ok(resolved.into_iter().flatten().collect())
}

async fn read_remote_snapshot_epoch(vault: &Arc<Vault>, op: &Operator) -> Result<u64, SyncError> {
    if !op.exists(REMOTE_SNAPSHOT_PATH).await? {
        return Ok(0);
    }
    let blob = op.read(REMOTE_SNAPSHOT_PATH).await?.to_vec();
    let v = Arc::clone(vault);
    tokio::task::spawn_blocking(move || {
        let (epoch, _) = decrypt_snapshot_blob(v.keys().meta_log_key(), &v.vault_id(), &blob)?;
        Ok(epoch)
    })
    .await
    .map_err(|e| SyncError::Config(format!("snapshot epoch task panicked: {e}")))?
}

fn decode_hex_16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let bytes = hex.as_bytes();
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tempfile::tempdir;
    use vault_crypto::Argon2Params;
    use vault_store::Vault;

    use super::*;
    use crate::{RemoteConfig, SyncEngine, clone_from_remote};

    #[tokio::test]
    async fn compaction_preserves_unmerged_peer_log_uploaded_after_sync() {
        let tmp = tempdir().unwrap();
        let remote_cfg = RemoteConfig::Fs {
            root: tmp.path().join("remote-compact-race"),
        };

        let (vault_a, _) = Vault::init(
            tmp.path().join("dev-a"),
            b"race-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let vault_a = Arc::new(vault_a);
        vault_a
            .import_reader("/a.txt", "text/plain", &b"from-a"[..])
            .unwrap();
        let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
        eng_a.sync().await.unwrap();

        let (vault_b, _) = clone_from_remote(tmp.path().join("dev-b"), b"race-pw", &remote_cfg)
            .await
            .unwrap();
        vault_b
            .import_reader("/b.txt", "text/plain", &b"from-b-unmerged"[..])
            .unwrap();
        let eng_b = SyncEngine::from_config(Arc::clone(&vault_b), &remote_cfg).unwrap();
        eng_b.sync().await.unwrap();

        // Simulate Device A running compaction directly using its pre-sync snapshot
        // while Device B's new log is already on remote.
        let op = remote_cfg.build_operator().unwrap();
        let report = compact_remote_logs_impl(&vault_a, &op).await.unwrap();
        assert_eq!(report.compacted_logs_removed, 1);

        let dev_b_id = vault_b.device_id().unwrap();
        let unmerged_log = remote_log_path(&dev_b_id, 1);
        assert!(
            op.exists(&unmerged_log).await.unwrap(),
            "unmerged peer log must NOT be deleted by compaction"
        );

        // Device A's next sync still pulls Device B's unmerged log and converges!
        let rep_a2 = eng_a.sync().await.unwrap();
        assert_eq!(rep_a2.upserted_files, 1);
        assert_eq!(vault_a.list_files().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn gc_grace_window_protects_fresh_chunks_until_min_age() {
        let tmp = tempdir().unwrap();
        let remote_cfg = RemoteConfig::Fs {
            root: tmp.path().join("remote-gc-grace"),
        };
        let (vault_a, _) = Vault::init(
            tmp.path().join("dev-a"),
            b"gc-race-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let vault_a = Arc::new(vault_a);
        let f1 = vault_a
            .import_reader("/live.txt", "text/plain", &b"live"[..])
            .unwrap();
        let f2 = vault_a
            .import_reader("/orphan.txt", "text/plain", &b"orphan"[..])
            .unwrap();
        let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
        eng_a.sync().await.unwrap();

        vault_a.delete_file(f2.uuid()).unwrap();
        eng_a.sync().await.unwrap();

        let op = remote_cfg.build_operator().unwrap();
        let guarded = gc_remote_orphan_chunks_impl(&vault_a, &op, false, DEFAULT_GC_MIN_AGE)
            .await
            .unwrap();
        assert_eq!(guarded.deleted_chunks, 0);

        let swept = gc_remote_orphan_chunks_impl(&vault_a, &op, false, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(swept.deleted_chunks, 1);
        assert!(op.exists(&remote_chunk_path(&f1.chunks[0])).await.unwrap());
    }
}
