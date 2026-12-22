//! Pipelined dynamic-queue chunk streaming helpers for QUIC P2P synchronization.

use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::Instant;

use foldhash::HashSet;
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use vault_store::{Vault, encode_hex};

use crate::{
    error::SyncError,
    p2p_protocol::{
        P2P_CHUNK_IO_TIMEOUT, P2pFrame, read_chunk_frame, read_done_frame_with_activity,
        write_chunk_frame, write_control_frame,
    },
    transfer::MAX_REMOTE_CHUNK_BYTES,
};

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const CHUNK_STREAMS: usize = 4;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const CHUNK_STREAMS: usize = 8;

pub(crate) const MAX_P2P_CHUNK_STREAMS: usize = 16;

pub(crate) async fn send_requested_chunks(
    vault: Arc<Vault>,
    conn: &Connection,
    control_send: &mut SendStream,
    peer_wants: Vec<[u8; 32]>,
) -> Result<u64, SyncError> {
    let v_filter = Arc::clone(&vault);
    let available: Vec<[u8; 32]> = tokio::task::spawn_blocking(move || {
        peer_wants
            .into_iter()
            .filter(|cid| v_filter.chunk_store().has_chunk(cid))
            .collect()
    })
    .await
    .map_err(|e| SyncError::Config(format!("P2P chunk filter panicked: {e}")))?;
    if available.is_empty() {
        write_control_frame(control_send, &P2pFrame::Done { streams_sent: 0 }).await?;
        return Ok(0);
    }

    let stream_count = available.len().min(CHUNK_STREAMS);
    let queue = Arc::new(available);
    let cursor = Arc::new(AtomicUsize::new(0));
    let mut join_set = JoinSet::new();

    for _ in 0..stream_count {
        let mut uni = conn
            .open_uni()
            .await
            .map_err(|e| SyncError::Config(format!("open chunk uni stream failed: {e}")))?;
        let v = Arc::clone(&vault);
        let q = Arc::clone(&queue);
        let cur = Arc::clone(&cursor);
        join_set.spawn(async move { send_pipelined_uni_stream(v, &mut uni, q, cur).await });
    }

    let streams_sent = join_set.len() as u32;
    let mut total_sent = 0u64;
    while let Some(res) = join_set.join_next().await {
        total_sent +=
            res.map_err(|e| SyncError::Config(format!("chunk sender panicked: {e}")))??;
    }
    write_control_frame(control_send, &P2pFrame::Done { streams_sent }).await?;
    Ok(total_sent)
}

async fn send_pipelined_uni_stream(
    vault: Arc<Vault>,
    uni: &mut SendStream,
    queue: Arc<Vec<[u8; 32]>>,
    cursor: Arc<AtomicUsize>,
) -> Result<u64, SyncError> {
    let (tx, mut rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(2);
    let reader = tokio::spawn(async move {
        loop {
            let idx = cursor.fetch_add(1, Ordering::Relaxed);
            if idx >= queue.len() {
                break;
            }
            let cid = queue[idx];
            let v_read = Arc::clone(&vault);
            let ciphertext =
                tokio::task::spawn_blocking(move || v_read.chunk_store().get_chunk(&cid))
                    .await
                    .map_err(|e| SyncError::Config(format!("P2P chunk read panicked: {e}")))??;
            if tx.send((cid, ciphertext)).await.is_err() {
                break;
            }
        }
        Ok::<(), SyncError>(())
    });

    let mut count = 0u64;
    let mut write_err: Option<SyncError> = None;
    while let Some((cid, ciphertext)) = rx.recv().await {
        let res = tokio::time::timeout(
            P2P_CHUNK_IO_TIMEOUT,
            write_chunk_frame(uni, &cid, &ciphertext),
        )
        .await;
        match res {
            Ok(Ok(())) => count += 1,
            Ok(Err(e)) => {
                write_err = Some(e);
                break;
            }
            Err(_) => {
                write_err = Some(SyncError::Config("P2P chunk stream write timed out".into()));
                break;
            }
        }
    }
    drop(rx);
    let reader_res = reader
        .await
        .map_err(|e| SyncError::Config(format!("P2P chunk reader task panicked: {e}")))?;
    if let Some(err) = write_err {
        return Err(err);
    }
    reader_res?;
    uni.finish()
        .map_err(|e| SyncError::Config(format!("finish chunk stream failed: {e}")))?;
    Ok(count)
}

pub(crate) async fn receive_requested_chunks(
    vault: Arc<Vault>,
    conn: &Connection,
    control_recv: &mut RecvStream,
    expected_wants: Arc<HashSet<[u8; 32]>>,
) -> Result<u64, SyncError> {
    let (expected_tx, mut expected_rx) = oneshot::channel::<u32>();
    let conn_bg = conn.clone();
    let v_bg = Arc::clone(&vault);
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let activity_bg = Arc::clone(&last_activity_ms);

    let receiver_task = tokio::spawn(async move {
        let mut expected: Option<u32> = None;
        let mut accepted_count = 0usize;
        let mut stream_tasks = JoinSet::new();
        while expected.is_none_or(|exp| accepted_count < exp as usize) {
            tokio::select! {
                res = &mut expected_rx, if expected.is_none() => {
                    match res {
                        Ok(exp) => {
                            if exp as usize > MAX_P2P_CHUNK_STREAMS {
                                return Err(SyncError::Config(format!(
                                    "peer reported excessive P2P chunk streams: {exp}"
                                )));
                            }
                            expected = Some(exp);
                        }
                        Err(_) => break,
                    }
                }
                res = tokio::time::timeout(P2P_CHUNK_IO_TIMEOUT, conn_bg.accept_uni()) => {
                    let Ok(Ok(mut uni)) = res else {
                        return Err(SyncError::Config("timed out accepting P2P chunk stream".into()));
                    };
                    accepted_count += 1;
                    if accepted_count > MAX_P2P_CHUNK_STREAMS {
                        return Err(SyncError::Config("peer opened too many P2P chunk streams".into()));
                    }
                    activity_bg.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    let v = Arc::clone(&v_bg);
                    let wants = Arc::clone(&expected_wants);
                    let act = Arc::clone(&activity_bg);
                    stream_tasks.spawn(async move {
                        receive_uni_chunk_stream(&mut uni, &v, &wants, start, &act).await
                    });
                }
            }
        }
        let mut all_stored = Vec::new();
        while let Some(res) = stream_tasks.join_next().await {
            all_stored.extend(
                res.map_err(|e| SyncError::Config(format!("chunk receiver panicked: {e}")))??,
            );
        }
        let count = all_stored.len() as u64;
        if !all_stored.is_empty() {
            tokio::task::spawn_blocking(move || v_bg.chunk_store().sync_chunks(&all_stored))
                .await
                .map_err(|e| SyncError::Config(format!("P2P chunk fsync panicked: {e}")))??;
        }
        Ok::<u64, SyncError>(count)
    });

    let expected_streams =
        read_done_frame_with_activity(control_recv, start, &last_activity_ms, P2P_CHUNK_IO_TIMEOUT)
            .await
            .inspect_err(|_| receiver_task.abort())?;
    let _ = expected_tx.send(expected_streams);
    receiver_task
        .await
        .map_err(|e| SyncError::Config(format!("receiver task panicked: {e}")))?
}

async fn receive_uni_chunk_stream(
    uni: &mut RecvStream,
    vault: &Arc<Vault>,
    expected_wants: &HashSet<[u8; 32]>,
    start: Instant,
    activity: &AtomicU64,
) -> Result<Vec<[u8; 32]>, SyncError> {
    let (tx, mut rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(2);
    let v_writer = Arc::clone(vault);
    let writer = tokio::spawn(async move {
        let mut stored_ids = Vec::new();
        while let Some((chunk_id, ciphertext)) = rx.recv().await {
            let v_put = Arc::clone(&v_writer);
            let stored = tokio::task::spawn_blocking(move || {
                if v_put.keys().compute_chunk_id(&ciphertext) != chunk_id {
                    return Err(SyncError::Integrity(format!(
                        "P2P chunk {} failed BLAKE3 check",
                        encode_hex(&chunk_id)
                    )));
                }
                Ok::<bool, SyncError>(v_put.chunk_store().put_chunk_with_sync(
                    &chunk_id,
                    &ciphertext,
                    false,
                )?)
            })
            .await
            .map_err(|e| SyncError::Config(format!("P2P chunk write panicked: {e}")))??;
            if stored {
                stored_ids.push(chunk_id);
            }
        }
        Ok::<Vec<[u8; 32]>, SyncError>(stored_ids)
    });

    let mut read_err: Option<SyncError> = None;
    loop {
        match tokio::time::timeout(
            P2P_CHUNK_IO_TIMEOUT,
            read_chunk_frame(uni, MAX_REMOTE_CHUNK_BYTES),
        )
        .await
        {
            Ok(Ok(Some((chunk_id, ciphertext)))) => {
                activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                if !expected_wants.contains(&chunk_id) {
                    read_err = Some(SyncError::Integrity(format!(
                        "peer pushed unsolicited chunk {}",
                        encode_hex(&chunk_id)
                    )));
                    break;
                }
                if tx.send((chunk_id, ciphertext)).await.is_err() {
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                read_err = Some(e);
                break;
            }
            Err(_) => {
                read_err = Some(SyncError::Config("P2P chunk read timed out".into()));
                break;
            }
        }
    }
    drop(tx);
    let writer_res = writer
        .await
        .map_err(|e| SyncError::Config(format!("P2P chunk writer panicked: {e}")))?;
    if let Some(err) = read_err {
        return Err(err);
    }
    writer_res
}
