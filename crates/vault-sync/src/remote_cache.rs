//! Per-remote confirmed chunk inventory cache stored encrypted inside local `redb`.
//!
//! Eliminates redundant remote `HEAD`/`stat` requests on incremental pushes and multi-remote
//! 3-2-1 mirroring while cleanly invalidating when a remote is reset or a profile is removed.

use std::collections::BTreeMap;

use foldhash::{HashMap, HashSet, HashSetExt};
use vault_store::{FileRecord, Vault};

use crate::{
    crdt::{LocalVaultState, VaultCrdt},
    error::SyncError,
    packfile::PackManifest,
};

const REMOTE_KNOWN_CHUNKS_PREFIX: &str = "remote_known_chunks_v1:";
const REMOTE_KNOWN_SCOPES_KEY: &str = "remote_known_scopes_v1";
const REMOTE_GC_EPOCH_PREFIX: &str = "remote_gc_epoch_v1:";
const MIRROR_HASH_PREFIX: &str = "remote_mirror_hash_v1:";
const SCOPED_PEER_CURSORS_PREFIX: &str = "peer_cursors_v2:";
const PENDING_PACKS_PREFIX: &str = "pending_packs_v1:";

pub(crate) fn load_scoped_peer_cursors(
    vault: &Vault,
    scope: Option<&str>,
) -> Result<BTreeMap<[u8; 16], u64>, SyncError> {
    if let Some(sc) = scope {
        let key = format!("{SCOPED_PEER_CURSORS_PREFIX}{sc}");
        if let Some(bytes) = vault.load_sync_meta_blob(&key)? {
            let map: BTreeMap<[u8; 16], u64> = postcard::from_bytes(&bytes)
                .map_err(|e| SyncError::Serialization(e.to_string()))?;
            return Ok(map);
        }
        return Ok(BTreeMap::new());
    }
    Ok(vault.load_all_peer_sync_cursors()?.into_iter().collect())
}

pub(crate) fn save_scoped_peer_cursors(
    vault: &Vault,
    scope: Option<&str>,
    delta: &BTreeMap<[u8; 16], u64>,
) -> Result<(), SyncError> {
    let Some(sc) = scope else {
        return Ok(());
    };
    if delta.is_empty() {
        return Ok(());
    }
    let mut map = load_scoped_peer_cursors(vault, Some(sc))?;
    for (&pid, &seq) in delta {
        map.entry(pid)
            .and_modify(|cur| *cur = (*cur).max(seq))
            .or_insert(seq);
    }
    let bytes = postcard::to_allocvec(&map).map_err(|e| SyncError::Serialization(e.to_string()))?;
    vault.save_sync_meta_blob(&format!("{SCOPED_PEER_CURSORS_PREFIX}{sc}"), &bytes)?;
    Ok(())
}

pub(crate) fn load_local_gc_epoch(
    vault: &Vault,
    scope: &str,
) -> Result<Option<Vec<u8>>, SyncError> {
    Ok(vault.load_sync_meta_blob(&format!("{REMOTE_GC_EPOCH_PREFIX}{scope}"))?)
}

pub(crate) fn save_local_gc_epoch(
    vault: &Vault,
    scope: &str,
    token: &[u8],
) -> Result<(), SyncError> {
    vault.save_sync_meta_blob(&format!("{REMOTE_GC_EPOCH_PREFIX}{scope}"), token)?;
    Ok(())
}

pub(crate) struct PreparedLocalPush {
    pub(crate) candidate_chunks: Vec<[u8; 32]>,
    pub(crate) skip_exists_check: bool,
    pub(crate) delta_bytes: Vec<u8>,
    pub(crate) post_push_snap: Option<Vec<u8>>,
    pub(crate) vv_before: Vec<u8>,
    pub(crate) need_full_snapshot: bool,
    pub(crate) hot_chunks: HashSet<[u8; 32]>,
    pub(crate) existing_packs: HashMap<[u8; 32], PackManifest>,
}

pub(crate) fn load_pending_packs(
    vault: &Vault,
    scope: &str,
) -> Result<Vec<PackManifest>, SyncError> {
    let key = format!("{PENDING_PACKS_PREFIX}{scope}");
    let Some(bytes) = vault.load_sync_meta_blob(&key)? else {
        return Ok(Vec::new());
    };
    Ok(postcard::from_bytes(&bytes).unwrap_or_default())
}

pub(crate) fn save_pending_packs(
    vault: &Vault,
    scope: &str,
    packs: &[PackManifest],
) -> Result<(), SyncError> {
    let key = format!("{PENDING_PACKS_PREFIX}{scope}");
    if packs.is_empty() {
        vault.delete_sync_meta_blob(&key)?;
        return Ok(());
    }
    let bytes =
        postcard::to_allocvec(packs).map_err(|e| SyncError::Serialization(e.to_string()))?;
    vault.save_sync_meta_blob(&key, &bytes)?;
    Ok(())
}

pub(crate) fn merge_pending_packs(
    vault: &Vault,
    scope: &str,
    newly_confirmed: &[PackManifest],
) -> Result<(), SyncError> {
    if newly_confirmed.is_empty() {
        return Ok(());
    }
    let mut existing = load_pending_packs(vault, scope)?;
    let mut seen: HashSet<[u8; 32]> = existing.iter().map(|m| m.pack_id).collect();
    let mut changed = false;
    for m in newly_confirmed {
        if seen.insert(m.pack_id) {
            existing.push(m.clone());
            changed = true;
        }
    }
    if changed {
        save_pending_packs(vault, scope, &existing)?;
    }
    Ok(())
}

pub(crate) fn clear_pending_packs(vault: &Vault, scope: &str) -> Result<(), SyncError> {
    vault.delete_sync_meta_blob(&format!("{PENDING_PACKS_PREFIX}{scope}"))?;
    Ok(())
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

fn load_known_scopes(vault: &Vault) -> Result<Vec<String>, SyncError> {
    let Some(bytes) = vault.load_sync_meta_blob(REMOTE_KNOWN_SCOPES_KEY)? else {
        return Ok(Vec::new());
    };
    Ok(postcard::from_bytes(&bytes).unwrap_or_default())
}

fn add_known_scope(vault: &Vault, scope: &str) -> Result<(), SyncError> {
    let mut scopes = load_known_scopes(vault)?;
    if !scopes.iter().any(|s| s == scope) {
        scopes.push(scope.to_string());
        let bytes =
            postcard::to_allocvec(&scopes).map_err(|e| SyncError::Serialization(e.to_string()))?;
        vault.save_sync_meta_blob(REMOTE_KNOWN_SCOPES_KEY, &bytes)?;
    }
    Ok(())
}

fn remove_known_scope(vault: &Vault, scope: &str) -> Result<(), SyncError> {
    let mut scopes = load_known_scopes(vault)?;
    let before = scopes.len();
    scopes.retain(|s| s != scope);
    if scopes.len() != before {
        if scopes.is_empty() {
            vault.delete_sync_meta_blob(REMOTE_KNOWN_SCOPES_KEY)?;
        } else {
            let bytes = postcard::to_allocvec(&scopes)
                .map_err(|e| SyncError::Serialization(e.to_string()))?;
            vault.save_sync_meta_blob(REMOTE_KNOWN_SCOPES_KEY, &bytes)?;
        }
    }
    Ok(())
}

pub(crate) fn load_all_cloud_known_chunks(vault: &Vault) -> Result<HashSet<[u8; 32]>, SyncError> {
    let scopes = load_known_scopes(vault)?;
    let mut union = HashSet::new();
    for scope in scopes {
        union.extend(load_remote_known_chunks(vault, &scope)?);
    }
    Ok(union)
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
        remove_known_scope(vault, scope)?;
        return Ok(());
    }
    let mut encoded = Vec::with_capacity(chunks.len() * 32);
    for cid in chunks {
        encoded.extend_from_slice(cid);
    }
    vault.save_sync_meta_blob(&key, &encoded)?;
    add_known_scope(vault, scope)?;
    Ok(())
}

pub(crate) fn clear_remote_known_chunks(vault: &Vault, scope: &str) -> Result<(), SyncError> {
    let key = format!("{REMOTE_KNOWN_CHUNKS_PREFIX}{scope}");
    vault.delete_sync_meta_blob(&key)?;
    remove_known_scope(vault, scope)?;
    clear_pending_packs(vault, scope)?;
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
    vault.delete_sync_meta_blob(&format!(
        "{MIRROR_HASH_PREFIX}{profile_id}:{config_fingerprint}"
    ))?;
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

fn collect_hot_chunks(files: &[FileRecord]) -> HashSet<[u8; 32]> {
    files
        .iter()
        .filter_map(|rec| rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()))
        .flat_map(|t| t.chunks.iter().copied())
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_local_push_sync(
    vault: &Vault,
    crdt: &VaultCrdt,
    local_state: &LocalVaultState,
    remote_was_new: bool,
    has_mirror_scope: bool,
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
    let pre_snap_hash = vault
        .load_crdt_snapshot()?
        .map(|s| *blake3::hash(&s).as_bytes());
    let mirror_stale =
        has_mirror_scope && pre_snap_hash.is_some() && pre_snap_hash != prev_mirror_hash;
    let vv_before = crdt.export_version_vector();

    if let Some(local_delta) = crdt.reconcile_local_and_export_delta_with_chunks(local_state)? {
        let need_full_snapshot = remote_was_new || mirror_stale;
        let (chunks, skip_exists_check) = if need_full_snapshot {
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
        let delta_bytes = if need_full_snapshot {
            snap.clone()
        } else {
            local_delta.delta_bytes
        };
        let hot_chunks = collect_hot_chunks(&local_state.files);
        let existing_packs = crdt.extract_packs()?;
        return Ok(Some(PreparedLocalPush {
            candidate_chunks: chunks,
            skip_exists_check,
            delta_bytes,
            post_push_snap: Some(snap),
            vv_before,
            need_full_snapshot,
            hot_chunks,
            existing_packs,
        }));
    }

    let current_snap = vault.load_crdt_snapshot()?;
    let current_hash = current_snap.as_deref().map(|s| *blake3::hash(s).as_bytes());
    let mirror_behind =
        has_mirror_scope && current_hash.is_some() && current_hash != prev_mirror_hash;
    let has_pending_packs = match scope {
        Some(sc) => !load_pending_packs(vault, sc)?.is_empty(),
        None => false,
    };
    if !(remote_was_new && !local_state.files.is_empty()) && !mirror_behind && !has_pending_packs {
        return Ok(None);
    }
    let all_chunks = collect_unknown_unique_chunks(&local_state.files, &known_remote);
    let full_snap = match current_snap {
        Some(s) => s,
        None => crdt.export_snapshot()?,
    };
    let hot_chunks = collect_hot_chunks(&local_state.files);
    let existing_packs = crdt.extract_packs()?;
    let need_full_snapshot = (remote_was_new && !local_state.files.is_empty()) || mirror_behind;
    Ok(Some(PreparedLocalPush {
        candidate_chunks: all_chunks,
        skip_exists_check: remote_was_new,
        delta_bytes: full_snap,
        post_push_snap: None,
        vv_before,
        need_full_snapshot,
        hot_chunks,
        existing_packs,
    }))
}
