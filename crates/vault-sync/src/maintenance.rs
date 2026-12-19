//! Remote encrypted log compaction (`meta/snapshot.enc`) and orphan chunk garbage collection.

use std::collections::BTreeMap;

use foldhash::HashSet;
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
    vault: &Vault,
    op: &Operator,
) -> Result<Option<RemoteSnapshotPayload>, SyncError> {
    if !op.exists(REMOTE_SNAPSHOT_PATH).await? {
        return Ok(None);
    }
    let local_epoch = local_snapshot_epoch(vault)?;
    let blob = op.read(REMOTE_SNAPSHOT_PATH).await?.to_vec();
    let (epoch, plain) =
        decrypt_snapshot_blob(vault.keys().meta_log_key(), &vault.vault_id(), &blob)?;
    if epoch <= local_epoch {
        return Ok(None);
    }
    let payload: RemoteSnapshotPayload =
        postcard::from_bytes(&plain).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(Some(payload))
}

/// Write a fresh encrypted `meta/snapshot.enc` from the converged local CRDT and prune
/// superseded `meta/logs/` entries on the remote backend.
pub(crate) async fn compact_remote_logs_impl(
    vault: &Vault,
    op: &Operator,
) -> Result<CompactionReport, SyncError> {
    let device_id = vault.device_id()?;
    let snap = vault.load_crdt_snapshot()?;
    let crdt = VaultCrdt::open(&device_id, snap.as_deref())?;

    let mut compacted_cursors: BTreeMap<[u8; 16], u64> = BTreeMap::new();
    let mut log_paths_to_delete: Vec<String> = Vec::new();

    if op.exists(REMOTE_LOGS_PREFIX).await? {
        let entries = op.list_with(REMOTE_LOGS_PREFIX).recursive(true).await?;
        for entry in entries {
            if entry.metadata().mode() != EntryMode::FILE {
                continue;
            }
            if let Some((peer_id, seq)) = parse_remote_log_path(entry.path()) {
                compacted_cursors
                    .entry(peer_id)
                    .and_modify(|cur| *cur = (*cur).max(seq))
                    .or_insert(seq);
                log_paths_to_delete.push(entry.path().to_string());
            }
        }
    }

    let prev_epoch = read_remote_snapshot_epoch(vault, op).await?;
    let new_epoch = prev_epoch.saturating_add(1);
    let crdt_snapshot = crdt.export_snapshot()?;
    let payload = RemoteSnapshotPayload {
        epoch: new_epoch,
        crdt_snapshot,
        compacted_cursors,
    };
    let plain =
        postcard::to_allocvec(&payload).map_err(|e| SyncError::Serialization(e.to_string()))?;
    let encrypted = encrypt_snapshot_blob(
        vault.keys().meta_log_key(),
        &vault.vault_id(),
        new_epoch,
        &plain,
    )?;
    let snapshot_bytes = encrypted.len() as u64;

    // Write the new compacted snapshot BEFORE deleting old log files for crash safety
    op.write(REMOTE_SNAPSHOT_PATH, encrypted).await?;
    save_local_snapshot_epoch(vault, new_epoch)?;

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

/// Scan `chunks/` on remote and remove chunks no longer referenced by any active or trashed file.
pub(crate) async fn gc_remote_orphan_chunks_impl(
    vault: &Vault,
    op: &Operator,
    dry_run: bool,
) -> Result<RemoteGcReport, SyncError> {
    let all_files = vault.list_all_files_including_trashed()?;
    let live_set: HashSet<[u8; 32]> = all_files
        .iter()
        .flat_map(FileRecord::all_chunk_ids)
        .collect();

    let mut report = RemoteGcReport {
        live_chunks: live_set.len() as u64,
        dry_run,
        ..RemoteGcReport::default()
    };

    if !op.exists(REMOTE_CHUNKS_PREFIX).await? {
        return Ok(report);
    }

    let entries = op.list_with(REMOTE_CHUNKS_PREFIX).recursive(true).await?;
    let mut orphans: Vec<(String, u64)> = Vec::new();
    for entry in entries {
        if entry.metadata().mode() != EntryMode::FILE {
            continue;
        }
        let Some(cid) = parse_remote_chunk_path(entry.path()) else {
            continue;
        };
        report.scanned_chunks += 1;
        if !live_set.contains(&cid) {
            let path = entry.path().to_string();
            let mut size = entry.metadata().content_length();
            if size == 0
                && let Ok(meta) = op.stat(&path).await
            {
                size = meta.content_length();
            }
            orphans.push((path, size));
        }
    }

    report.orphan_chunks = orphans.len() as u64;
    report.reclaimed_bytes = orphans.iter().map(|(_, sz)| *sz).sum();

    if !dry_run && !orphans.is_empty() {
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

async fn read_remote_snapshot_epoch(vault: &Vault, op: &Operator) -> Result<u64, SyncError> {
    if !op.exists(REMOTE_SNAPSHOT_PATH).await? {
        return Ok(0);
    }
    let blob = op.read(REMOTE_SNAPSHOT_PATH).await?.to_vec();
    let (epoch, _) = decrypt_snapshot_blob(vault.keys().meta_log_key(), &vault.vault_id(), &blob)?;
    Ok(epoch)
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
