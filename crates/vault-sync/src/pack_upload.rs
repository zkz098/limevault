//! Packfile-aware chunk upload planning and concurrent upload execution.

use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::Operator;
use tokio::sync::Semaphore;
use vault_store::Vault;

use crate::{
    error::SyncError,
    packfile::{
        COLD_PACK_MIN_CHUNKS, HOT_PACK_MIN_CHUNKS, PACK_MAX_CHUNK_BYTES, PackKind, PackManifest,
        TARGET_PACK_BYTES, build_pack_blob, remote_pack_path,
    },
    progress::{SyncPhase, SyncProgress, check_cancelled},
    remote_cache::{merge_pending_packs, record_remote_known_chunks},
    transfer::{
        TransferControl, effective_upload_budget_kib, record_confirmed,
        upload_bare_chunks_with_counter,
    },
};

enum PlannedPack {
    Existing {
        manifest: PackManifest,
        candidate_count: u64,
    },
    New {
        kind: PackKind,
        chunk_ids: Vec<[u8; 32]>,
        total_bytes_hint: u64,
    },
}

struct UploadPlan {
    packs: Vec<PlannedPack>,
    bare_chunks: Vec<([u8; 32], u64)>,
    total_chunks: u64,
}

fn claim_existing_packs(
    store: &vault_store::ChunkStore,
    present: &HashMap<[u8; 32], u64>,
    existing_packs: &HashMap<[u8; 32], PackManifest>,
) -> (HashSet<[u8; 32]>, Vec<PlannedPack>) {
    let mut claimed: HashSet<[u8; 32]> = HashSet::new();
    let mut packs = Vec::new();
    for manifest in existing_packs.values() {
        let candidate_count = manifest
            .entries
            .iter()
            .filter(|e| present.contains_key(&e.chunk_id) && !claimed.contains(&e.chunk_id))
            .count() as u64;
        if candidate_count == 0 {
            continue;
        }
        let all_local = manifest
            .entries
            .iter()
            .all(|e| store.chunk_size_if_present(&e.chunk_id).is_some());
        if !all_local {
            continue;
        }
        for e in &manifest.entries {
            claimed.insert(e.chunk_id);
        }
        packs.push(PlannedPack::Existing {
            manifest: manifest.clone(),
            candidate_count,
        });
    }
    (claimed, packs)
}

struct PartitionedChunks {
    hot: Vec<([u8; 32], u64)>,
    cold: Vec<([u8; 32], u64)>,
    bare: Vec<([u8; 32], u64)>,
}

fn partition_unclaimed_chunks(
    present: HashMap<[u8; 32], u64>,
    claimed: &HashSet<[u8; 32]>,
    hot_chunks: &HashSet<[u8; 32]>,
) -> PartitionedChunks {
    let mut hot = Vec::new();
    let mut cold = Vec::new();
    let mut bare = Vec::new();
    for (cid, len) in present {
        if claimed.contains(&cid) {
            continue;
        }
        if len > PACK_MAX_CHUNK_BYTES as u64 {
            bare.push((cid, len));
        } else if hot_chunks.contains(&cid) {
            hot.push((cid, len));
        } else {
            cold.push((cid, len));
        }
    }
    hot.sort_by_key(|a| a.0);
    cold.sort_by_key(|a| a.0);
    PartitionedChunks { hot, cold, bare }
}

fn plan_pack_uploads(
    vault: &Vault,
    chunk_ids: Vec<[u8; 32]>,
    hot_chunks: &HashSet<[u8; 32]>,
    existing_packs: &HashMap<[u8; 32], PackManifest>,
) -> UploadPlan {
    let store = vault.chunk_store();
    let mut present: HashMap<[u8; 32], u64> = HashMap::with_capacity(chunk_ids.len());
    for cid in chunk_ids {
        if !present.contains_key(&cid)
            && let Some(len) = store.chunk_size_if_present(&cid)
        {
            present.insert(cid, len);
        }
    }
    let total_chunks = present.len() as u64;
    if present.is_empty() {
        return UploadPlan {
            packs: Vec::new(),
            bare_chunks: Vec::new(),
            total_chunks: 0,
        };
    }

    let (claimed, mut packs) = claim_existing_packs(store, &present, existing_packs);
    let mut partitioned = partition_unclaimed_chunks(present, &claimed, hot_chunks);

    greedy_bin_pack(
        partitioned.hot,
        PackKind::Hot,
        HOT_PACK_MIN_CHUNKS,
        &mut packs,
        &mut partitioned.bare,
    );
    greedy_bin_pack(
        partitioned.cold,
        PackKind::Cold,
        COLD_PACK_MIN_CHUNKS,
        &mut packs,
        &mut partitioned.bare,
    );
    UploadPlan {
        packs,
        bare_chunks: partitioned.bare,
        total_chunks,
    }
}

fn greedy_bin_pack(
    items: Vec<([u8; 32], u64)>,
    kind: PackKind,
    min_chunks: usize,
    packs_out: &mut Vec<PlannedPack>,
    bare_out: &mut Vec<([u8; 32], u64)>,
) {
    if items.len() < min_chunks {
        bare_out.extend(items);
        return;
    }
    let mut cur: Vec<([u8; 32], u64)> = Vec::new();
    let mut cur_bytes = 0u64;
    for (cid, len) in items {
        if !cur.is_empty() && cur_bytes.saturating_add(len) > TARGET_PACK_BYTES as u64 {
            flush_pack_bin(&mut cur, cur_bytes, kind, min_chunks, packs_out, bare_out);
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(len);
        cur.push((cid, len));
    }
    flush_pack_bin(&mut cur, cur_bytes, kind, min_chunks, packs_out, bare_out);
}

fn flush_pack_bin(
    cur: &mut Vec<([u8; 32], u64)>,
    cur_bytes: u64,
    kind: PackKind,
    min_chunks: usize,
    packs_out: &mut Vec<PlannedPack>,
    bare_out: &mut Vec<([u8; 32], u64)>,
) {
    if cur.len() < min_chunks {
        bare_out.append(cur);
    } else {
        let chunk_ids = cur.drain(..).map(|(cid, _)| cid).collect();
        packs_out.push(PlannedPack::New {
            kind,
            chunk_ids,
            total_bytes_hint: cur_bytes.saturating_add(1024),
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_chunks_with_packing<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    chunk_ids: Vec<[u8; 32]>,
    skip_exists_check: bool,
    hot_chunks: HashSet<[u8; 32]>,
    existing_packs: HashMap<[u8; 32], PackManifest>,
    control: &TransferControl,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: &Arc<StdMutex<Vec<[u8; 32]>>>,
    confirmed_packs: &Arc<StdMutex<Vec<PackManifest>>>,
) -> Result<u64, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    let v_plan = Arc::clone(vault);
    let plan = tokio::task::spawn_blocking(move || {
        plan_pack_uploads(&v_plan, chunk_ids, &hot_chunks, &existing_packs)
    })
    .await
    .map_err(|e| SyncError::Config(format!("pack plan task panicked: {e}")))?;

    if plan.total_chunks == 0 {
        return Ok(0);
    }
    let done_counter = Arc::new(AtomicU64::new(0));
    on_progress(SyncProgress {
        phase: SyncPhase::Uploading,
        done: 0,
        total: plan.total_chunks,
        bytes_transferred: bytes_counter.load(Ordering::Relaxed),
    });

    let packed_count = upload_planned_packs(
        vault,
        op,
        plan.packs,
        skip_exists_check,
        control,
        cancel,
        on_progress,
        bytes_counter,
        confirmed_remote,
        confirmed_packs,
        &done_counter,
        plan.total_chunks,
    )
    .await?;

    let bare_count = upload_bare_chunks_with_counter(
        vault,
        op,
        plan.bare_chunks,
        skip_exists_check,
        control,
        cancel,
        on_progress,
        bytes_counter,
        confirmed_remote,
        &done_counter,
        plan.total_chunks,
    )
    .await?;

    Ok(packed_count + bare_count)
}

#[allow(clippy::too_many_arguments)]
async fn upload_planned_packs<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    packs: Vec<PlannedPack>,
    skip_exists_check: bool,
    control: &TransferControl,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: &Arc<StdMutex<Vec<[u8; 32]>>>,
    confirmed_packs: &Arc<StdMutex<Vec<PackManifest>>>,
    done_counter: &Arc<AtomicU64>,
    total_chunks: u64,
) -> Result<u64, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    if packs.is_empty() {
        return Ok(0);
    }
    let budget_kib = effective_upload_budget_kib(control.concurrency);
    let mem_sem = Arc::new(Semaphore::new(budget_kib));
    let counts: Vec<u64> = stream::iter(packs)
        .map(|planned| {
            let v = Arc::clone(vault);
            let cancel = cancel.clone();
            let on_progress = Arc::clone(on_progress);
            let done_counter = Arc::clone(done_counter);
            let bytes_counter = Arc::clone(bytes_counter);
            let limiter = control.upload_limiter.clone();
            let mem_sem = Arc::clone(&mem_sem);
            let confirmed_remote = Arc::clone(confirmed_remote);
            let confirmed_packs = Arc::clone(confirmed_packs);
            async move {
                upload_single_planned_pack(
                    v,
                    op,
                    planned,
                    skip_exists_check,
                    limiter,
                    mem_sem,
                    budget_kib,
                    cancel,
                    on_progress,
                    bytes_counter,
                    confirmed_remote,
                    confirmed_packs,
                    done_counter,
                    total_chunks,
                )
                .await
            }
        })
        .buffer_unordered(control.concurrency)
        .try_collect()
        .await?;
    Ok(counts.into_iter().sum())
}

#[allow(clippy::too_many_arguments)]
async fn upload_single_planned_pack<F>(
    vault: Arc<Vault>,
    op: &Operator,
    planned: PlannedPack,
    skip_exists_check: bool,
    limiter: Option<Arc<crate::policy::BandwidthLimiter>>,
    mem_sem: Arc<Semaphore>,
    budget_kib: usize,
    cancel: Option<Arc<AtomicBool>>,
    on_progress: Arc<F>,
    bytes_counter: Arc<AtomicU64>,
    confirmed_remote: Arc<StdMutex<Vec<[u8; 32]>>>,
    confirmed_packs: Arc<StdMutex<Vec<PackManifest>>>,
    done_counter: Arc<AtomicU64>,
    total_chunks: u64,
) -> Result<u64, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    check_cancelled(&cancel)?;
    let (kind, chunk_ids, existing_manifest, candidate_count, size_hint) = match planned {
        PlannedPack::Existing {
            manifest,
            candidate_count,
        } => {
            let ids = manifest.entries.iter().map(|e| e.chunk_id).collect();
            let hint = manifest.total_bytes;
            (manifest.kind, ids, Some(manifest), candidate_count, hint)
        }
        PlannedPack::New {
            kind,
            chunk_ids,
            total_bytes_hint,
        } => {
            let count = chunk_ids.len() as u64;
            (kind, chunk_ids, None, count, total_bytes_hint)
        }
    };

    if let Some(ref m) = existing_manifest {
        let path = remote_pack_path(m.kind, &m.pack_id);
        if !skip_exists_check && op.exists(&path).await? {
            for e in &m.entries {
                record_confirmed(&confirmed_remote, e.chunk_id);
            }
            let done = done_counter.fetch_add(candidate_count, Ordering::Relaxed) + candidate_count;
            on_progress(SyncProgress {
                phase: SyncPhase::Uploading,
                done,
                total: total_chunks,
                bytes_transferred: bytes_counter.load(Ordering::Relaxed),
            });
            return Ok(0);
        }
    }

    if let Some(ref lim) = limiter {
        lim.acquire(size_hint, &cancel).await?;
    }
    let permits = usize::try_from(size_hint.div_ceil(1024))
        .unwrap_or(budget_kib)
        .clamp(1, budget_kib) as u32;
    let _mem_permit = mem_sem
        .acquire_many(permits)
        .await
        .map_err(|_| SyncError::Config("upload memory semaphore closed".into()))?;

    let is_new = existing_manifest.is_none();
    let v_build = Arc::clone(&vault);
    let ids_for_build = chunk_ids.clone();
    let (manifest, blob) = tokio::task::spawn_blocking(move || {
        let mut items = Vec::with_capacity(ids_for_build.len());
        for cid in ids_for_build {
            let data = v_build.chunk_store().get_chunk(&cid)?;
            items.push((cid, data));
        }
        build_pack_blob(v_build.keys(), &v_build.vault_id(), kind, &mut items)
    })
    .await
    .map_err(|e| SyncError::Config(format!("pack build task panicked: {e}")))??;

    let path = remote_pack_path(manifest.kind, &manifest.pack_id);
    let len = blob.len() as u64;
    op.write(&path, blob).await?;
    drop(_mem_permit);

    for cid in &chunk_ids {
        record_confirmed(&confirmed_remote, *cid);
    }
    if is_new && let Ok(mut guard) = confirmed_packs.lock() {
        guard.push(manifest);
    }
    bytes_counter.fetch_add(len, Ordering::Relaxed);
    let done = done_counter.fetch_add(candidate_count, Ordering::Relaxed) + candidate_count;
    on_progress(SyncProgress {
        phase: SyncPhase::Uploading,
        done,
        total: total_chunks,
        bytes_transferred: bytes_counter.load(Ordering::Relaxed),
    });
    Ok(candidate_count)
}

pub(crate) async fn persist_confirmed_upload_cache(
    vault: &Arc<Vault>,
    scope: Option<String>,
    uploaded_ids: Vec<[u8; 32]>,
    pending_packs: Vec<PackManifest>,
) -> Result<(), SyncError> {
    let Some(scope) = scope else {
        return Ok(());
    };
    if uploaded_ids.is_empty() && pending_packs.is_empty() {
        return Ok(());
    }
    let v_cache = Arc::clone(vault);
    tokio::task::spawn_blocking(move || {
        record_remote_known_chunks(&v_cache, &scope, &uploaded_ids, None)?;
        merge_pending_packs(&v_cache, &scope, &pending_packs)
    })
    .await
    .map_err(|e| SyncError::Config(format!("save known chunks panicked: {e}")))?
}
