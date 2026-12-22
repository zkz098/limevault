//! Packfile-aware download (whole-pack & HTTP Range hydration) and orphan Pack GC.

use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{EntryMode, Operator};
use tokio::sync::Semaphore;
use vault_store::{Vault, encode_hex};

use crate::{
    error::SyncError,
    packfile::{
        MAX_REMOTE_PACK_BYTES, PackChunkEntry, PackKind, PackManifest, REMOTE_PACKS_PREFIX,
        parse_remote_pack_path, remote_pack_path, verify_and_parse_pack_footer,
    },
    progress::{SyncPhase, SyncProgress, check_cancelled},
    transfer::{
        TransferControl, download_bare_chunks_no_fsync, effective_download_budget_kib,
        list_recursive_or_empty, read_bounded_remote_range, read_bounded_remote_with_hint,
        record_confirmed,
    },
};

fn is_not_found(err: &SyncError) -> bool {
    matches!(err, SyncError::Remote(e) if e.kind() == opendal::ErrorKind::NotFound)
}

fn is_range_fallback_err(err: &SyncError) -> bool {
    match err {
        SyncError::Integrity(_) => true,
        SyncError::Remote(e) => {
            e.kind() == opendal::ErrorKind::RangeNotSatisfied
                || (e.kind() == opendal::ErrorKind::Unexpected
                    && e.to_string().contains("reader got too much data"))
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn download_missing_chunks_with_packs<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    chunk_ids: Vec<[u8; 32]>,
    packs: &HashMap<[u8; 32], PackManifest>,
    control: &TransferControl,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: Option<&Arc<StdMutex<Vec<[u8; 32]>>>>,
) -> Result<u64, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    let mut chunk_to_pack: HashMap<[u8; 32], ([u8; 32], PackChunkEntry)> = HashMap::new();
    for manifest in packs.values() {
        for entry in &manifest.entries {
            chunk_to_pack
                .entry(entry.chunk_id)
                .or_insert_with(|| (manifest.pack_id, entry.clone()));
        }
    }

    let mut seen = HashSet::with_capacity(chunk_ids.len());
    let mut pack_groups: HashMap<[u8; 32], Vec<PackChunkEntry>> = HashMap::new();
    let mut bare_chunks = Vec::new();
    let mut total = 0u64;
    for cid in chunk_ids {
        if !seen.insert(cid) {
            continue;
        }
        total += 1;
        if let Some((pack_id, entry)) = chunk_to_pack.get(&cid) {
            pack_groups.entry(*pack_id).or_default().push(entry.clone());
        } else {
            bare_chunks.push(cid);
        }
    }

    if total == 0 {
        return Ok(0);
    }
    let done_counter = Arc::new(AtomicU64::new(0));
    on_progress(SyncProgress {
        phase: SyncPhase::Downloading,
        done: 0,
        total,
        bytes_transferred: bytes_counter.load(Ordering::Relaxed),
    });

    let fallback_bare = Arc::new(StdMutex::new(Vec::<[u8; 32]>::new()));
    let dl_budget = effective_download_budget_kib(control.concurrency);
    let dl_mem_sem = Arc::new(Semaphore::new(dl_budget));

    let pack_jobs: Vec<(PackManifest, Vec<PackChunkEntry>)> = pack_groups
        .into_iter()
        .filter_map(|(pid, entries)| packs.get(&pid).map(|m| (m.clone(), entries)))
        .collect();

    let packed_stored: Vec<Vec<[u8; 32]>> = stream::iter(pack_jobs)
        .map(|(manifest, wanted)| {
            let v = Arc::clone(vault);
            let cancel = cancel.clone();
            let on_progress = Arc::clone(on_progress);
            let done_counter = Arc::clone(&done_counter);
            let bytes_counter = Arc::clone(bytes_counter);
            let limiter = control.download_limiter.clone();
            let dl_mem_sem = Arc::clone(&dl_mem_sem);
            let confirmed_remote = confirmed_remote.cloned();
            let fallback_bare = Arc::clone(&fallback_bare);
            async move {
                download_one_pack(
                    v,
                    op,
                    manifest,
                    wanted,
                    limiter,
                    dl_mem_sem,
                    dl_budget,
                    cancel,
                    on_progress,
                    bytes_counter,
                    confirmed_remote,
                    fallback_bare,
                    done_counter,
                    total,
                )
                .await
            }
        })
        .buffer_unordered(control.concurrency)
        .try_collect()
        .await?;

    let mut all_stored: Vec<[u8; 32]> = packed_stored.into_iter().flatten().collect();
    if let Ok(mut fb) = fallback_bare.lock() {
        bare_chunks.append(&mut *fb);
    }
    let bare_stored = download_bare_chunks_no_fsync(
        vault,
        op,
        bare_chunks,
        control,
        cancel,
        on_progress,
        bytes_counter,
        confirmed_remote,
        &done_counter,
        total,
    )
    .await?;
    all_stored.extend(bare_stored);

    let count = all_stored.len() as u64;
    if !all_stored.is_empty() {
        let v_sync = Arc::clone(vault);
        tokio::task::spawn_blocking(move || v_sync.chunk_store().sync_chunks(&all_stored))
            .await
            .map_err(|e| SyncError::Config(format!("chunk fsync task panicked: {e}")))??;
    }
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
async fn download_one_pack<F>(
    vault: Arc<Vault>,
    op: &Operator,
    manifest: PackManifest,
    wanted: Vec<PackChunkEntry>,
    limiter: Option<Arc<crate::policy::BandwidthLimiter>>,
    dl_mem_sem: Arc<Semaphore>,
    dl_budget: usize,
    cancel: Option<Arc<AtomicBool>>,
    on_progress: Arc<F>,
    bytes_counter: Arc<AtomicU64>,
    confirmed_remote: Option<Arc<StdMutex<Vec<[u8; 32]>>>>,
    fallback_bare: Arc<StdMutex<Vec<[u8; 32]>>>,
    done_counter: Arc<AtomicU64>,
    total: u64,
) -> Result<Vec<[u8; 32]>, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    check_cancelled(&cancel)?;
    let wanted_bytes: u64 = wanted.iter().map(|e| u64::from(e.len)).sum();
    let whole_pack = manifest.kind == PackKind::Hot
        || wanted.len() >= 4
        || (manifest.payload_bytes > 0
            && wanted_bytes.saturating_mul(100) >= manifest.payload_bytes.saturating_mul(30));

    if whole_pack {
        download_pack_whole(
            &vault,
            op,
            &manifest,
            &wanted,
            limiter.as_ref(),
            &dl_mem_sem,
            dl_budget,
            &cancel,
            &on_progress,
            &bytes_counter,
            confirmed_remote.as_ref(),
            &fallback_bare,
            &done_counter,
            total,
        )
        .await
    } else {
        download_pack_range(
            &vault,
            op,
            &manifest,
            &wanted,
            limiter.as_ref(),
            &dl_mem_sem,
            dl_budget,
            &cancel,
            &on_progress,
            &bytes_counter,
            confirmed_remote.as_ref(),
            &fallback_bare,
            &done_counter,
            total,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_pack_whole<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    manifest: &PackManifest,
    wanted: &[PackChunkEntry],
    limiter: Option<&Arc<crate::policy::BandwidthLimiter>>,
    dl_mem_sem: &Semaphore,
    dl_budget: usize,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: Option<&Arc<StdMutex<Vec<[u8; 32]>>>>,
    fallback_bare: &Arc<StdMutex<Vec<[u8; 32]>>>,
    done_counter: &Arc<AtomicU64>,
    total: u64,
) -> Result<Vec<[u8; 32]>, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    let permits = usize::try_from(manifest.total_bytes.div_ceil(1024))
        .unwrap_or(dl_budget)
        .clamp(1, dl_budget) as u32;
    let _permit = dl_mem_sem
        .acquire_many(permits)
        .await
        .map_err(|_| SyncError::Config("download memory semaphore closed".into()))?;
    let path = remote_pack_path(manifest.kind, &manifest.pack_id);
    let blob = match read_bounded_remote_with_hint(
        op,
        &path,
        MAX_REMOTE_PACK_BYTES,
        Some(manifest.total_bytes as usize),
    )
    .await
    {
        Ok(b) => b,
        Err(err) if is_not_found(&err) => {
            if let Ok(mut fb) = fallback_bare.lock() {
                fb.extend(wanted.iter().map(|e| e.chunk_id));
            }
            return Ok(Vec::new());
        }
        Err(err) => return Err(err),
    };
    let blob_len = blob.len() as u64;
    let v = Arc::clone(vault);
    let kind = manifest.kind;
    let pack_id = manifest.pack_id;
    let wanted_ids: Vec<[u8; 32]> = wanted.iter().map(|e| e.chunk_id).collect();
    let stored = tokio::task::spawn_blocking(move || {
        let entries = verify_and_parse_pack_footer(v.keys(), &v.vault_id(), kind, &pack_id, &blob)?;
        let by_id: HashMap<[u8; 32], (usize, usize)> = entries
            .into_iter()
            .map(|e| (e.chunk_id, (e.offset as usize, e.len as usize)))
            .collect();
        let mut stored_ids = Vec::with_capacity(wanted_ids.len());
        for cid in wanted_ids {
            let (off, len) = by_id.get(&cid).copied().ok_or_else(|| {
                SyncError::Integrity(format!(
                    "chunk {} missing from pack {}",
                    encode_hex(&cid),
                    encode_hex(&pack_id)
                ))
            })?;
            let slice = &blob[off..off + len];
            if v.keys().compute_chunk_id(slice) != cid {
                return Err(SyncError::Integrity(format!(
                    "packed chunk {} failed keyed BLAKE3 check",
                    encode_hex(&cid)
                )));
            }
            if v.chunk_store().put_chunk_with_sync(&cid, slice, false)? {
                stored_ids.push(cid);
            }
        }
        Ok::<Vec<[u8; 32]>, SyncError>(stored_ids)
    })
    .await
    .map_err(|e| SyncError::Config(format!("pack unpack task panicked: {e}")))??;
    drop(_permit);

    if let Some(lim) = limiter {
        lim.acquire(blob_len, cancel).await?;
    }
    if let Some(tracker) = confirmed_remote {
        for e in wanted {
            record_confirmed(tracker, e.chunk_id);
        }
    }
    bytes_counter.fetch_add(blob_len, Ordering::Relaxed);
    let done = done_counter.fetch_add(wanted.len() as u64, Ordering::Relaxed) + wanted.len() as u64;
    on_progress(SyncProgress {
        phase: SyncPhase::Downloading,
        done,
        total,
        bytes_transferred: bytes_counter.load(Ordering::Relaxed),
    });
    Ok(stored)
}

#[allow(clippy::too_many_arguments)]
async fn download_pack_range<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    manifest: &PackManifest,
    wanted: &[PackChunkEntry],
    limiter: Option<&Arc<crate::policy::BandwidthLimiter>>,
    dl_mem_sem: &Semaphore,
    dl_budget: usize,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: Option<&Arc<StdMutex<Vec<[u8; 32]>>>>,
    fallback_bare: &Arc<StdMutex<Vec<[u8; 32]>>>,
    done_counter: &Arc<AtomicU64>,
    total: u64,
) -> Result<Vec<[u8; 32]>, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    let path = remote_pack_path(manifest.kind, &manifest.pack_id);
    let mut stored_ids = Vec::new();
    for (idx, entry) in wanted.iter().enumerate() {
        check_cancelled(cancel)?;
        let _permit = dl_mem_sem
            .acquire_many(1024.min(dl_budget) as u32)
            .await
            .map_err(|_| SyncError::Config("download memory semaphore closed".into()))?;
        let data =
            match read_bounded_remote_range(op, &path, entry.offset, entry.len as usize).await {
                Ok(d) => d,
                Err(err) if is_not_found(&err) => {
                    if let Ok(mut fb) = fallback_bare.lock() {
                        fb.extend(wanted[idx..].iter().map(|e| e.chunk_id));
                    }
                    return Ok(stored_ids);
                }
                Err(err) if is_range_fallback_err(&err) => {
                    drop(_permit);
                    let more = download_pack_whole(
                        vault,
                        op,
                        manifest,
                        &wanted[idx..],
                        limiter,
                        dl_mem_sem,
                        dl_budget,
                        cancel,
                        on_progress,
                        bytes_counter,
                        confirmed_remote,
                        fallback_bare,
                        done_counter,
                        total,
                    )
                    .await?;
                    stored_ids.extend(more);
                    return Ok(stored_ids);
                }
                Err(err) => return Err(err),
            };
        let data_len = data.len() as u64;
        let cid = entry.chunk_id;
        let v = Arc::clone(vault);
        let stored = tokio::task::spawn_blocking(move || {
            if v.keys().compute_chunk_id(&data) != cid {
                return Err(SyncError::Integrity(format!(
                    "range-hydrated chunk {} failed keyed BLAKE3 check",
                    encode_hex(&cid)
                )));
            }
            Ok::<bool, SyncError>(v.chunk_store().put_chunk_with_sync(&cid, &data, false)?)
        })
        .await
        .map_err(|e| SyncError::Config(format!("range chunk store panicked: {e}")))??;
        drop(_permit);

        if let Some(lim) = limiter {
            lim.acquire(data_len, cancel).await?;
        }
        if stored {
            stored_ids.push(cid);
        }
        if let Some(tracker) = confirmed_remote {
            record_confirmed(tracker, cid);
        }
        bytes_counter.fetch_add(data_len, Ordering::Relaxed);
        let done = done_counter.fetch_add(1, Ordering::Relaxed) + 1;
        on_progress(SyncProgress {
            phase: SyncPhase::Downloading,
            done,
            total,
            bytes_transferred: bytes_counter.load(Ordering::Relaxed),
        });
    }
    Ok(stored_ids)
}

pub(crate) async fn collect_gc_orphan_packs(
    op: &Operator,
    crdt_packs: &HashMap<[u8; 32], PackManifest>,
    live_set: &HashSet<[u8; 32]>,
    min_age: Duration,
    now_secs: i64,
    min_age_secs: i64,
) -> Result<Vec<(String, u64)>, SyncError> {
    let entries = list_recursive_or_empty(op, REMOTE_PACKS_PREFIX).await?;
    let mut candidates = Vec::new();
    for entry in entries {
        if entry.metadata().mode() != EntryMode::FILE {
            continue;
        }
        let Some((_kind, pack_id)) = parse_remote_pack_path(entry.path()) else {
            continue;
        };
        let is_live = crdt_packs
            .get(&pack_id)
            .is_some_and(|m| m.entries.iter().any(|e| live_set.contains(&e.chunk_id)));
        if is_live {
            continue;
        }
        let mut size = entry.metadata().content_length();
        let mut last_modified = entry.metadata().last_modified();
        if (size == 0 || (min_age > Duration::ZERO && last_modified.is_none()))
            && let Ok(meta) = op.stat(entry.path()).await
        {
            if size == 0 {
                size = meta.content_length();
            }
            last_modified = meta.last_modified();
        }
        let age_ok = min_age == Duration::ZERO
            || last_modified.is_some_and(|dt| {
                now_secs.saturating_sub(dt.into_inner().as_second()) >= min_age_secs
            });
        if age_ok {
            candidates.push((entry.path().to_string(), size));
        }
    }
    Ok(candidates)
}
