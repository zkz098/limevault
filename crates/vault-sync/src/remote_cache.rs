//! Per-remote confirmed chunk inventory cache stored encrypted inside local `redb`.
//!
//! Eliminates redundant remote `HEAD`/`stat` requests on incremental pushes and multi-remote
//! 3-2-1 mirroring while cleanly invalidating when a remote is reset or a profile is removed.

use foldhash::{HashSet, HashSetExt};
use vault_store::{FileRecord, Vault};

use crate::{
    crdt::{LocalVaultState, VaultCrdt},
    error::SyncError,
};

const REMOTE_KNOWN_CHUNKS_PREFIX: &str = "remote_known_chunks_v1:";
const MIRROR_HASH_PREFIX: &str = "remote_mirror_hash_v1:";

pub(crate) struct PreparedLocalPush {
    pub(crate) candidate_chunks: Vec<[u8; 32]>,
    pub(crate) skip_exists_check: bool,
    pub(crate) delta_bytes: Vec<u8>,
    pub(crate) post_push_snap: Option<Vec<u8>>,
}

pub(crate) fn remote_scope_key(
    profile_id: Option<&str>,
    config_fingerprint: Option<&str>,
) -> Option<String> {
    match (profile_id, config_fingerprint) {
        (Some(pid), Some(fp)) => Some(format!("{pid}:{fp}")),
        (Some(pid), None) => Some(format!("profile:{pid}")),
        (None, Some(fp)) => Some(format!("cfg:{fp}")),
        (None, None) => None,
    }
}

pub(crate) fn load_remote_known_chunks(
    vault: &Vault,
    scope: &str,
) -> Result<HashSet<[u8; 32]>, SyncError> {
    let key = format!("{REMOTE_KNOWN_CHUNKS_PREFIX}{scope}");
    let Some(bytes) = vault.load_sync_meta_blob(&key)? else {
        return Ok(HashSet::new());
    };
    if bytes.len() % 32 != 0 {
        return Ok(HashSet::new());
    }
    let (chunks, _) = bytes.as_chunks::<32>();
    let mut out = HashSet::with_capacity(chunks.len());
    for &cid in chunks {
        out.insert(cid);
    }
    Ok(out)
}

pub(crate) fn save_remote_known_chunks(
    vault: &Vault,
    scope: &str,
    chunks: &HashSet<[u8; 32]>,
) -> Result<(), SyncError> {
    let key = format!("{REMOTE_KNOWN_CHUNKS_PREFIX}{scope}");
    if chunks.is_empty() {
        vault.delete_sync_meta_blob(&key)?;
        return Ok(());
    }
    let mut encoded = Vec::with_capacity(chunks.len() * 32);
    for cid in chunks {
        encoded.extend_from_slice(cid);
    }
    vault.save_sync_meta_blob(&key, &encoded)?;
    Ok(())
}

pub(crate) fn clear_remote_known_chunks(vault: &Vault, scope: &str) -> Result<(), SyncError> {
    let key = format!("{REMOTE_KNOWN_CHUNKS_PREFIX}{scope}");
    vault.delete_sync_meta_blob(&key)?;
    Ok(())
}

pub(crate) fn record_remote_known_chunks(
    vault: &Vault,
    scope: &str,
    newly_confirmed: &[[u8; 32]],
    live_filter: Option<&HashSet<[u8; 32]>>,
) -> Result<(), SyncError> {
    if newly_confirmed.is_empty() && live_filter.is_none() {
        return Ok(());
    }
    let mut known = load_remote_known_chunks(vault, scope)?;
    let mut changed = false;
    for cid in newly_confirmed {
        if live_filter.is_none_or(|live| live.contains(cid)) && known.insert(*cid) {
            changed = true;
        }
    }
    if let Some(live) = live_filter {
        let before = known.len();
        known.retain(|cid| live.contains(cid));
        if known.len() != before {
            changed = true;
        }
    }
    if changed {
        save_remote_known_chunks(vault, scope, &known)?;
    }
    Ok(())
}

pub(crate) fn remove_profile_sync_cache(
    vault: &Vault,
    profile_id: &str,
    config_fingerprint: &str,
) -> Result<(), SyncError> {
    vault.delete_sync_meta_blob(&format!("{MIRROR_HASH_PREFIX}{profile_id}"))?;
    clear_remote_known_chunks(vault, &format!("{profile_id}:{config_fingerprint}"))?;
    clear_remote_known_chunks(vault, &format!("profile:{profile_id}"))?;
    Ok(())
}

pub(crate) fn collect_unknown_unique_chunks(
    files: &[FileRecord],
    known_remote: &HashSet<[u8; 32]>,
) -> Vec<[u8; 32]> {
    let mut seen = HashSet::new();
    files
        .iter()
        .flat_map(FileRecord::all_chunk_ids)
        .filter(|cid| seen.insert(*cid) && !known_remote.contains(cid))
        .collect()
}

pub(crate) fn prepare_local_push_sync(
    vault: &Vault,
    crdt: &VaultCrdt,
    local_state: &LocalVaultState,
    remote_was_new: bool,
    has_profile: bool,
    prev_mirror_hash: Option<[u8; 32]>,
    scope: Option<&str>,
) -> Result<Option<PreparedLocalPush>, SyncError> {
    let known_remote = if remote_was_new {
        HashSet::new()
    } else if let Some(sc) = scope {
        load_remote_known_chunks(vault, sc)?
    } else {
        HashSet::new()
    };

    if let Some(local_delta) = crdt.reconcile_local_and_export_delta_with_chunks(local_state)? {
        let (chunks, skip_exists_check) = if remote_was_new || has_profile {
            let delta_set: HashSet<[u8; 32]> = local_delta.changed_chunks.iter().copied().collect();
            let filtered = collect_unknown_unique_chunks(&local_state.files, &known_remote);
            let skip = remote_was_new || filtered.iter().all(|cid| delta_set.contains(cid));
            (filtered, skip)
        } else {
            let filtered = local_delta
                .changed_chunks
                .into_iter()
                .filter(|cid| !known_remote.contains(cid))
                .collect();
            (filtered, true)
        };
        let snap = crdt.export_snapshot()?;
        return Ok(Some(PreparedLocalPush {
            candidate_chunks: chunks,
            skip_exists_check,
            delta_bytes: local_delta.delta_bytes,
            post_push_snap: Some(snap),
        }));
    }

    let current_snap = vault.load_crdt_snapshot()?;
    let mirror_stale = has_profile
        && current_snap
            .as_deref()
            .is_some_and(|s| Some(*blake3::hash(s).as_bytes()) != prev_mirror_hash);
    if !(remote_was_new && !local_state.files.is_empty()) && !mirror_stale {
        return Ok(None);
    }
    let all_chunks = collect_unknown_unique_chunks(&local_state.files, &known_remote);
    let full_snap = match current_snap {
        Some(s) => s,
        None => crdt.export_snapshot()?,
    };
    Ok(Some(PreparedLocalPush {
        candidate_chunks: all_chunks,
        skip_exists_check: remote_was_new,
        delta_bytes: full_snap,
        post_push_snap: None,
    }))
}
