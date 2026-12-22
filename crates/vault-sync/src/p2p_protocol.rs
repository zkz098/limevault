//! Length-prefixed `postcard` wire frames for QUIC P2P synchronization.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use quinn::{ReadExactError, RecvStream, SendStream};
use serde::{Deserialize, Serialize};

use crate::error::SyncError;

pub(crate) const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_AUTH_FRAME_BYTES: usize = 512;
pub(crate) const P2P_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const P2P_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const P2P_CHUNK_IO_TIMEOUT: Duration = Duration::from_secs(30);
const READ_CHUNK_STEP: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum P2pFrame {
    AuthHello {
        vault_id: [u8; 16],
        device_id: [u8; 16],
        nonce: [u8; 32],
        proof: [u8; 32],
    },
    AuthAck {
        device_id: [u8; 16],
        nonce: [u8; 32],
        proof: [u8; 32],
    },
    CrdtSnapshot {
        encrypted_blob: Vec<u8>,
    },
    WantChunks {
        chunk_ids: Vec<[u8; 32]>,
    },
    ChunkData {
        chunk_id: [u8; 32],
        ciphertext: Vec<u8>,
    },
    Done {
        streams_sent: u32,
    },
}

/// Serialize and length-prefix a `P2pFrame` for wire transport or property testing.
pub fn encode_frame_bytes(frame: &P2pFrame) -> Result<Vec<u8>, SyncError> {
    let payload =
        postcard::to_allocvec(frame).map_err(|e| SyncError::Serialization(e.to_string()))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(SyncError::Config("P2P frame exceeds maximum size".into()));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a single length-prefixed `P2pFrame` from a byte slice, returning `(frame, bytes_consumed)`.
pub fn decode_frame_bytes(bytes: &[u8]) -> Result<(P2pFrame, usize), SyncError> {
    if bytes.len() < 4 {
        return Err(SyncError::Config(
            "truncated P2P frame length header".into(),
        ));
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(SyncError::Config(format!(
            "invalid P2P frame length: {len}"
        )));
    }
    let total = 4usize
        .checked_add(len)
        .ok_or_else(|| SyncError::Config("P2P frame length overflow".into()))?;
    if bytes.len() < total {
        return Err(SyncError::Config("truncated P2P frame payload".into()));
    }
    let frame = postcard::from_bytes(&bytes[4..total])
        .map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok((frame, total))
}

pub async fn write_frame(send: &mut SendStream, frame: &P2pFrame) -> Result<(), SyncError> {
    let framed = encode_frame_bytes(frame)?;
    send.write_all(&framed)
        .await
        .map_err(|e| SyncError::Config(format!("QUIC write failed: {e}")))?;
    Ok(())
}

pub async fn read_frame(recv: &mut RecvStream) -> Result<P2pFrame, SyncError> {
    read_frame_opt_bounded(recv, MAX_FRAME_BYTES)
        .await?
        .ok_or_else(|| SyncError::Config("unexpected EOF on QUIC stream".into()))
}

pub async fn read_frame_opt(recv: &mut RecvStream) -> Result<Option<P2pFrame>, SyncError> {
    read_frame_opt_bounded(recv, MAX_FRAME_BYTES).await
}

pub(crate) async fn read_frame_opt_bounded(
    recv: &mut RecvStream,
    max_len: usize,
) -> Result<Option<P2pFrame>, SyncError> {
    let mut len_be = [0u8; 4];
    match recv.read_exact(&mut len_be).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(SyncError::Config(format!("QUIC read failed: {e}"))),
    }
    let len = u32::from_be_bytes(len_be) as usize;
    if len == 0 || len > max_len {
        return Err(SyncError::Config(format!(
            "invalid P2P frame length: {len} (limit {max_len})"
        )));
    }
    // Read incrementally in bounded steps so an unauthenticated peer cannot force
    // an immediate multi-megabyte allocation from a 4-byte length prefix alone.
    let mut buf = Vec::with_capacity(len.min(READ_CHUNK_STEP));
    let mut scratch = vec![0u8; READ_CHUNK_STEP.min(len)];
    while buf.len() < len {
        let step = (len - buf.len()).min(READ_CHUNK_STEP);
        recv.read_exact(&mut scratch[..step])
            .await
            .map_err(|e| SyncError::Config(format!("QUIC read failed: {e}")))?;
        buf.extend_from_slice(&scratch[..step]);
    }
    let frame = postcard::from_bytes(&buf).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(Some(frame))
}

pub(crate) async fn read_auth_frame(recv: &mut RecvStream) -> Result<P2pFrame, SyncError> {
    tokio::time::timeout(P2P_AUTH_TIMEOUT, async {
        read_frame_opt_bounded(recv, MAX_AUTH_FRAME_BYTES)
            .await?
            .ok_or_else(|| SyncError::Config("unexpected EOF during P2P auth".into()))
    })
    .await
    .map_err(|_| SyncError::Config("P2P auth frame read timed out".into()))?
}

pub(crate) async fn write_control_frame(
    send: &mut SendStream,
    frame: &P2pFrame,
) -> Result<(), SyncError> {
    tokio::time::timeout(P2P_CONTROL_TIMEOUT, write_frame(send, frame))
        .await
        .map_err(|_| SyncError::Config("P2P control frame write timed out".into()))?
}

pub(crate) async fn read_control_frame(recv: &mut RecvStream) -> Result<P2pFrame, SyncError> {
    tokio::time::timeout(P2P_CONTROL_TIMEOUT, read_frame(recv))
        .await
        .map_err(|_| SyncError::Config("P2P control frame read timed out".into()))?
}

pub(crate) async fn read_snapshot_frame(recv: &mut RecvStream) -> Result<Vec<u8>, SyncError> {
    match read_control_frame(recv).await? {
        P2pFrame::CrdtSnapshot { encrypted_blob } => Ok(encrypted_blob),
        _ => Err(SyncError::Config("expected CrdtSnapshot frame".into())),
    }
}

pub(crate) async fn read_want_frame(recv: &mut RecvStream) -> Result<Vec<[u8; 32]>, SyncError> {
    match read_control_frame(recv).await? {
        P2pFrame::WantChunks { chunk_ids } => Ok(chunk_ids),
        _ => Err(SyncError::Config("expected WantChunks frame".into())),
    }
}

pub(crate) async fn read_done_frame(recv: &mut RecvStream) -> Result<u32, SyncError> {
    match read_control_frame(recv).await? {
        P2pFrame::Done { streams_sent } => Ok(streams_sent),
        _ => Err(SyncError::Config(
            "expected Done frame on control stream".into(),
        )),
    }
}

/// Wait for `Done` on `recv` without failing long chunk transfers that show active progress,
/// while still aborting if no chunk progress occurs for `inactivity_limit`.
pub(crate) async fn read_done_frame_with_activity(
    recv: &mut RecvStream,
    start: Instant,
    last_activity_ms: &Arc<AtomicU64>,
    inactivity_limit: Duration,
) -> Result<u32, SyncError> {
    let mut read_fut = std::pin::pin!(read_frame(recv));
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            res = &mut read_fut => {
                return match res? {
                    P2pFrame::Done { streams_sent } => Ok(streams_sent),
                    _ => Err(SyncError::Config("expected Done frame on control stream".into())),
                };
            }
            _ = tick.tick() => {
                let now_ms = start.elapsed().as_millis() as u64;
                let last_ms = last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) > inactivity_limit.as_millis() as u64 {
                    return Err(SyncError::Config(
                        "P2P chunk transfer stalled waiting for Done frame".into(),
                    ));
                }
            }
        }
    }
}
