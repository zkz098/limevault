//! Concurrent encrypted chunk upload/download with progress tracking and safe local cache eviction.

use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use foldhash::{HashSet, HashSetExt};
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{Buffer, Operator};
use tokio::sync::Semaphore;
use vault_store::{EvictReport, FileRecord, Vault, encode_hex};

use crate::{
    config::SyncMode,
    crdt::VaultCrdt,
    error::SyncError,
    policy::{BandwidthLimiter, DEFAULT_TRANSFER_CONCURRENCY, TransferPolicy},
    progress::{SyncPhase, SyncProgress, check_cancelled},
    remote_cache::load_all_cloud_known_chunks,
};

pub(crate) const REMOTE_CHUNKS_PREFIX: &str = "chunks/";

pub(crate) fn remote_chunk_path(chunk_id: &[u8; 32]) -> String {
    let hex = encode_hex(chunk_id);
    format!("{REMOTE_CHUNKS_PREFIX}{}/{hex}", &hex[0..2])
}

pub(crate) const CHUNK_TRANSFER_CONCURRENCY: usize = DEFAULT_TRANSFER_CONCURRENCY;
pub(crate) const MAX_REMOTE_CHUNK_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;
pub(crate) const MAX_REMOTE_LOG_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_REMOTE_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const MAX_INFLIGHT_UPLOAD_KIB: usize = 32 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const MAX_INFLIGHT_UPLOAD_KIB: usize = 96 * 1024;

#[cfg(any(target_os = "android", target_os = "ios"))]
const MAX_INFLIGHT_UPLOAD_KIB_CEILING: usize = 48 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const MAX_INFLIGHT_UPLOAD_KIB_CEILING: usize = 128 * 1024;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const MAX_INFLIGHT_DOWNLOAD_KIB: usize = 32 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const MAX_INFLIGHT_DOWNLOAD_KIB: usize = 96 * 1024;

#[cfg(any(target_os = "android", target_os = "ios"))]
const MAX_INFLIGHT_DOWNLOAD_KIB_CEILING: usize = 48 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const MAX_INFLIGHT_DOWNLOAD_KIB_CEILING: usize = 128 * 1024;

pub(crate) fn effective_upload_budget_kib(concurrency: usize) -> usize {
    MAX_INFLIGHT_UPLOAD_KIB
        .max(concurrency.saturating_mul(4096))
        .min(MAX_INFLIGHT_UPLOAD_KIB_CEILING)
}

pub(crate) fn effective_download_budget_kib(concurrency: usize) -> usize {
    MAX_INFLIGHT_DOWNLOAD_KIB
        .max(concurrency.saturating_mul(4096))
        .min(MAX_INFLIGHT_DOWNLOAD_KIB_CEILING)
}

pub(crate) async fn list_recursive_or_empty(
    op: &Operator,
    prefix: &str,
) -> Result<Vec<opendal::Entry>, SyncError> {
    match op.list_with(prefix).recursive(true).await {
        Ok(entries) => Ok(entries),
        Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err.into()),
    }
}

pub(crate) async fn read_bounded_remote(
    op: &Operator,
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, SyncError> {
    read_bounded_remote_with_hint(op, path, max_bytes, None).await
}

pub(crate) async fn read_bounded_remote_with_hint(
    op: &Operator,
    path: &str,
    max_bytes: usize,
    size_hint: Option<usize>,
) -> Result<Vec<u8>, SyncError> {
    let reader = op.reader(path).await?;
    let mut stream = reader.into_stream(..).await?;
    collect_bounded_stream(&mut stream, path, max_bytes, size_hint).await
}

pub(crate) async fn read_bounded_remote_range(
    op: &Operator,
    path: &str,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, SyncError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let end = offset
        .checked_add(len as u64)
        .ok_or_else(|| SyncError::Integrity(format!("range overflow for '{path}'")))?;
    let reader = op.reader(path).await?;
    let mut stream = reader.into_stream(offset..end).await?;
    let out = collect_bounded_stream(&mut stream, path, len, Some(len)).await?;
    if out.len() != len {
        return Err(SyncError::Integrity(format!(
            "remote range read '{path}' returned {} bytes (expected {len})",
            out.len()
        )));
    }
    Ok(out)
}

async fn collect_bounded_stream(
    stream: &mut (impl futures::Stream<Item = opendal::Result<Buffer>> + Unpin),
    path: &str,
    max_bytes: usize,
    size_hint: Option<usize>,
) -> Result<Vec<u8>, SyncError> {
    let Some(first) = stream.try_next().await? else {
        return Ok(Vec::new());
    };
    if first.len() > max_bytes {
        return Err(SyncError::Integrity(format!(
            "remote object '{path}' exceeds {max_bytes} byte safety limit"
        )));
    }
    let Some(second) = stream.try_next().await? else {
        return Ok(first.to_bytes().into());
    };
    let combined = first.len().saturating_add(second.len());
    if combined > max_bytes {
        return Err(SyncError::Integrity(format!(
            "remote object '{path}' exceeds {max_bytes} byte safety limit"
        )));
    }
    let cap = size_hint.unwrap_or(256 * 1024).max(combined).min(max_bytes);
    let mut out = Vec::with_capacity(cap);
    push_buffer(&mut out, first);
    push_buffer(&mut out, second);
    while let Some(buf) = stream.try_next().await? {
        if out.len().saturating_add(buf.len()) > max_bytes {
            return Err(SyncError::Integrity(format!(
                "remote object '{path}' exceeds {max_bytes} byte safety limit"
            )));
        }
        push_buffer(&mut out, buf);
    }
    Ok(out)
}

fn push_buffer(out: &mut Vec<u8>, buf: Buffer) {
    let bytes = buf.to_bytes();
    out.extend_from_slice(&bytes);
}

/// Runtime rate-limiting and concurrency controls for chunk transfers.
#[derive(Clone)]
pub(crate) struct TransferControl {
    pub(crate) upload_limiter: Option<Arc<BandwidthLimiter>>,
    pub(crate) download_limiter: Option<Arc<BandwidthLimiter>>,
    pub(crate) concurrency: usize,
}

impl Default for TransferControl {
    fn default() -> Self {
        Self {
            upload_limiter: None,
            download_limiter: None,
            concurrency: CHUNK_TRANSFER_CONCURRENCY,
        }
    }
}

impl TransferControl {
    pub(crate) fn from_policy(policy: &TransferPolicy) -> Self {
        Self {
            upload_limiter: policy.upload_limiter(),
            download_limiter: policy.download_limiter(),
            concurrency: policy.effective_concurrency(),
        }
    }
}

pub(crate) fn desired_chunks_for_mode(rec: &FileRecord, mode: SyncMode) -> Vec<[u8; 32]> {
    match mode {
        SyncMode::Full => rec.all_chunk_ids(),
        SyncMode::OnDemand => rec
            .media
            .as_ref()
            .and_then(|m| m.thumbnail.as_ref())
            .map(|t| t.chunks.clone())
            .unwrap_or_default(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_bare_chunks_with_counter<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    unique_chunks: Vec<([u8; 32], u64)>,
    skip_exists_check: bool,
    control: &TransferControl,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: &Arc<StdMutex<Vec<[u8; 32]>>>,
    done_counter: &Arc<AtomicU64>,
    total: u64,
) -> Result<u64, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    if unique_chunks.is_empty() {
        return Ok(0);
    }
    let budget_kib = effective_upload_budget_kib(control.concurrency);
    let mem_sem = Arc::new(Semaphore::new(budget_kib));

    let uploaded: Vec<u64> = stream::iter(unique_chunks)
        .map(|(cid, chunk_len)| {
            let v = Arc::clone(vault);
            let cancel = cancel.clone();
            let on_progress = Arc::clone(on_progress);
            let done_counter = Arc::clone(done_counter);
            let bytes_counter = Arc::clone(bytes_counter);
            let limiter = control.upload_limiter.clone();
            let mem_sem = Arc::clone(&mem_sem);
            let confirmed_remote = Arc::clone(confirmed_remote);
            async move {
                check_cancelled(&cancel)?;
                let path = remote_chunk_path(&cid);
                let res = if !skip_exists_check && op.exists(&path).await? {
                    record_confirmed(&confirmed_remote, cid);
                    0u64
                } else {
                    if let Some(ref lim) = limiter {
                        lim.acquire(chunk_len, &cancel).await?;
                    }
                    let permits = usize::try_from(chunk_len.div_ceil(1024))
                        .unwrap_or(budget_kib)
                        .clamp(1, budget_kib) as u32;
                    let _mem_permit = mem_sem
                        .acquire_many(permits)
                        .await
                        .map_err(|_| SyncError::Config("upload memory semaphore closed".into()))?;
                    let data = tokio::task::spawn_blocking(move || v.chunk_store().get_chunk(&cid))
                        .await
                        .map_err(|e| {
                            SyncError::Config(format!("chunk read task panicked: {e}"))
                        })??;
                    let len = data.len() as u64;
                    op.write(&path, data).await?;
                    drop(_mem_permit);
                    record_confirmed(&confirmed_remote, cid);
                    bytes_counter.fetch_add(len, Ordering::Relaxed);
                    1u64
                };
                let done = done_counter.fetch_add(1, Ordering::Relaxed) + 1;
                on_progress(SyncProgress {
                    phase: SyncPhase::Uploading,
                    done,
                    total,
                    bytes_transferred: bytes_counter.load(Ordering::Relaxed),
                });
                Ok::<u64, SyncError>(res)
            }
        })
        .buffer_unordered(control.concurrency)
        .try_collect()
        .await?;

    Ok(uploaded.into_iter().sum())
}

pub(crate) fn record_confirmed(confirmed: &StdMutex<Vec<[u8; 32]>>, cid: [u8; 32]) {
    if let Ok(mut guard) = confirmed.lock() {
        guard.push(cid);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn download_bare_chunks_no_fsync<F>(
    vault: &Arc<Vault>,
    op: &Operator,
    chunk_ids: Vec<[u8; 32]>,
    control: &TransferControl,
    cancel: &Option<Arc<AtomicBool>>,
    on_progress: &Arc<F>,
    bytes_counter: &Arc<AtomicU64>,
    confirmed_remote: Option<&Arc<StdMutex<Vec<[u8; 32]>>>>,
    done_counter: &Arc<AtomicU64>,
    total: u64,
) -> Result<Vec<[u8; 32]>, SyncError>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    if chunk_ids.is_empty() {
        return Ok(Vec::new());
    }
    let dl_budget = effective_download_budget_kib(control.concurrency);
    let dl_mem_sem = Arc::new(Semaphore::new(dl_budget));
    let downloaded: Vec<Option<[u8; 32]>> = stream::iter(chunk_ids)
        .map(|cid| {
            let v = Arc::clone(vault);
            let cancel = cancel.clone();
            let on_progress = Arc::clone(on_progress);
            let done_counter = Arc::clone(done_counter);
            let bytes_counter = Arc::clone(bytes_counter);
            let limiter = control.download_limiter.clone();
            let dl_mem_sem = Arc::clone(&dl_mem_sem);
            let confirmed_remote = confirmed_remote.cloned();
            async move {
                check_cancelled(&cancel)?;
                let path = remote_chunk_path(&cid);
                let _dl_permit = dl_mem_sem
                    .acquire_many(1024.min(dl_budget) as u32)
                    .await
                    .map_err(|_| SyncError::Config("download memory semaphore closed".into()))?;
                let data = read_bounded_remote_with_hint(
                    op,
                    &path,
                    MAX_REMOTE_CHUNK_BYTES,
                    Some(256 * 1024),
                )
                .await?;
                let data_len = data.len() as u64;
                let stored_cid = tokio::task::spawn_blocking(move || {
                    let actual_id = v.keys().compute_chunk_id(&data);
                    if actual_id != cid {
                        return Err(SyncError::Integrity(format!(
                            "remote chunk {} failed keyed BLAKE3 hash check",
                            encode_hex(&cid)
                        )));
                    }
                    let stored = v.chunk_store().put_chunk_with_sync(&cid, &data, false)?;
                    Ok::<Option<[u8; 32]>, SyncError>(stored.then_some(cid))
                })
                .await
                .map_err(|e| SyncError::Config(format!("chunk store task panicked: {e}")))??;
                drop(_dl_permit);
                if let Some(ref lim) = limiter {
                    lim.acquire(data_len, &cancel).await?;
                }

                if let Some(ref tracker) = confirmed_remote {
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
                Ok::<Option<[u8; 32]>, SyncError>(stored_cid)
            }
        })
        .buffer_unordered(control.concurrency)
        .try_collect()
        .await?;

    Ok(downloaded.into_iter().flatten().collect())
}

/// Evict local cold original chunks while strictly protecting any file not yet present in
/// the last synced CRDT snapshot (so unsynced local imports are never lost).
pub fn evict_synced_local_cache(
    vault: &Vault,
    budget_bytes: u64,
) -> Result<EvictReport, SyncError> {
    let device_id = vault.device_id()?;
    let snap = vault.load_crdt_snapshot()?;
    let synced_files = if let Some(bytes) = snap {
        VaultCrdt::open(&device_id, Some(&bytes))?
            .extract_state()?
            .files
    } else {
        return Ok(EvictReport::default());
    };

    let cloud_known = load_all_cloud_known_chunks(vault)?;
    let all_local = vault.list_all_files_including_trashed()?;
    let mut protected: HashSet<[u8; 32]> = HashSet::new();
    for rec in &all_local {
        let chunks = rec.all_chunk_ids();
        let confirmed_on_cloud =
            !chunks.is_empty() && chunks.iter().all(|c| cloud_known.contains(c));
        if synced_files.get(&rec.uuid()) != Some(rec) || !confirmed_on_cloud {
            protected.extend(chunks);
        }
    }
    Ok(vault.evict_cold_chunks(budget_bytes, &protected)?)
}
