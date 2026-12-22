//! Wire frames for QUIC P2P synchronization (postcard control frames + zero-copy raw chunks).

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
const RAW_CHUNK_FLAG: u32 = 0x8000_0000;
const RAW_CHUNK_HEADER_LEN: usize = 36;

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
    CrdtVersionVector {
        encrypted_blob: Vec<u8>,
    },
    CrdtDelta {
        encrypted_blob: Vec<u8>,
    },
}

pub(crate) enum PeerCrdtInit {
    VersionVector(Vec<u8>),
    LegacySnapshot(Vec<u8>),
}

/// Serialize and length-prefix a `P2pFrame` for wire transport or property testing.
/// `ChunkData` uses the zero-overhead raw binary layout `[RAW_CHUNK_FLAG | len][chunk_id][ciphertext]`.
pub fn encode_frame_bytes(frame: &P2pFrame) -> Result<Vec<u8>, SyncError> {
    if let P2pFrame::ChunkData {
        chunk_id,
        ciphertext,
    } = frame
    {
        if ciphertext.len() > MAX_FRAME_BYTES {
            return Err(SyncError::Config(
                "P2P chunk frame exceeds maximum size".into(),
            ));
        }
        let header_word = RAW_CHUNK_FLAG | (ciphertext.len() as u32);
        let mut out = Vec::with_capacity(RAW_CHUNK_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header_word.to_be_bytes());
        out.extend_from_slice(chunk_id);
        out.extend_from_slice(ciphertext);
        return Ok(out);
    }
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

/// Decode a single wire frame from a byte slice, returning `(frame, bytes_consumed)`.
pub fn decode_frame_bytes(bytes: &[u8]) -> Result<(P2pFrame, usize), SyncError> {
    if bytes.len() < 4 {
        return Err(SyncError::Config(
            "truncated P2P frame length header".into(),
        ));
    }
    let raw_word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if raw_word & RAW_CHUNK_FLAG != 0 {
        let len = (raw_word & !RAW_CHUNK_FLAG) as usize;
        if len > MAX_FRAME_BYTES {
            return Err(SyncError::Config(format!(
                "invalid raw P2P chunk length: {len}"
            )));
        }
        let total = RAW_CHUNK_HEADER_LEN
            .checked_add(len)
            .ok_or_else(|| SyncError::Config("P2P chunk frame length overflow".into()))?;
        if bytes.len() < total {
            return Err(SyncError::Config("truncated raw P2P chunk payload".into()));
        }
        let mut chunk_id = [0u8; 32];
        chunk_id.copy_from_slice(&bytes[4..RAW_CHUNK_HEADER_LEN]);
        let ciphertext = bytes[RAW_CHUNK_HEADER_LEN..total].to_vec();
        return Ok((
            P2pFrame::ChunkData {
                chunk_id,
                ciphertext,
            },
            total,
        ));
    }
    let len = raw_word as usize;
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
    if let P2pFrame::ChunkData {
        chunk_id,
        ciphertext,
    } = frame
    {
        return write_chunk_frame(send, chunk_id, ciphertext).await;
    }
    let framed = encode_frame_bytes(frame)?;
    send.write_all(&framed)
        .await
        .map_err(|e| SyncError::Config(format!("QUIC write failed: {e}")))?;
    Ok(())
}

/// Write a `ChunkData` frame directly to QUIC without intermediate `Vec` copies.
pub(crate) async fn write_chunk_frame(
    send: &mut SendStream,
    chunk_id: &[u8; 32],
    ciphertext: &[u8],
) -> Result<(), SyncError> {
    if ciphertext.len() > MAX_FRAME_BYTES {
        return Err(SyncError::Config(
            "P2P chunk exceeds maximum frame size".into(),
        ));
    }
    let mut header = [0u8; RAW_CHUNK_HEADER_LEN];
    let word = RAW_CHUNK_FLAG | (ciphertext.len() as u32);
    header[..4].copy_from_slice(&word.to_be_bytes());
    header[4..RAW_CHUNK_HEADER_LEN].copy_from_slice(chunk_id);
    send.write_all(&header)
        .await
        .map_err(|e| SyncError::Config(format!("QUIC chunk header write failed: {e}")))?;
    send.write_all(ciphertext)
        .await
        .map_err(|e| SyncError::Config(format!("QUIC chunk payload write failed: {e}")))?;
    Ok(())
}

/// Read a chunk frame (raw zero-copy layout or legacy postcard `ChunkData`) from QUIC.
pub(crate) async fn read_chunk_frame(
    recv: &mut RecvStream,
    max_len: usize,
) -> Result<Option<([u8; 32], Vec<u8>)>, SyncError> {
    let mut len_be = [0u8; 4];
    match recv.read_exact(&mut len_be).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(SyncError::Config(format!("QUIC read failed: {e}"))),
    }
    let raw_word = u32::from_be_bytes(len_be);
    if raw_word & RAW_CHUNK_FLAG != 0 {
        let len = (raw_word & !RAW_CHUNK_FLAG) as usize;
        if len > max_len {
            return Err(SyncError::Config(format!(
                "invalid raw P2P chunk length: {len} (limit {max_len})"
            )));
        }
        let mut chunk_id = [0u8; 32];
        recv.read_exact(&mut chunk_id)
            .await
            .map_err(|e| SyncError::Config(format!("QUIC chunk ID read failed: {e}")))?;
        let mut ciphertext = vec![0u8; len];
        recv.read_exact(&mut ciphertext)
            .await
            .map_err(|e| SyncError::Config(format!("QUIC chunk payload read failed: {e}")))?;
        return Ok(Some((chunk_id, ciphertext)));
    }
    let len = raw_word as usize;
    let buf = read_postcard_payload_bounded(recv, len, max_len).await?;
    let frame: P2pFrame =
        postcard::from_bytes(&buf).map_err(|e| SyncError::Serialization(e.to_string()))?;
    match frame {
        P2pFrame::ChunkData {
            chunk_id,
            ciphertext,
        } => Ok(Some((chunk_id, ciphertext))),
        _ => Err(SyncError::Config(
            "expected ChunkData frame on chunk stream".into(),
        )),
    }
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
    let raw_word = u32::from_be_bytes(len_be);
    if raw_word & RAW_CHUNK_FLAG != 0 {
        let len = (raw_word & !RAW_CHUNK_FLAG) as usize;
        if len > max_len {
            return Err(SyncError::Config(format!(
                "invalid raw P2P chunk length: {len} (limit {max_len})"
            )));
        }
        let mut chunk_id = [0u8; 32];
        recv.read_exact(&mut chunk_id)
            .await
            .map_err(|e| SyncError::Config(format!("QUIC chunk ID read failed: {e}")))?;
        let mut ciphertext = vec![0u8; len];
        recv.read_exact(&mut ciphertext)
            .await
            .map_err(|e| SyncError::Config(format!("QUIC chunk payload read failed: {e}")))?;
        return Ok(Some(P2pFrame::ChunkData {
            chunk_id,
            ciphertext,
        }));
    }
    let len = raw_word as usize;
    let buf = read_postcard_payload_bounded(recv, len, max_len).await?;
    let frame = postcard::from_bytes(&buf).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(Some(frame))
}

async fn read_postcard_payload_bounded(
    recv: &mut RecvStream,
    len: usize,
    max_len: usize,
) -> Result<Vec<u8>, SyncError> {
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
    Ok(buf)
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

pub(crate) async fn read_crdt_init_frame(recv: &mut RecvStream) -> Result<PeerCrdtInit, SyncError> {
    match read_control_frame(recv).await? {
        P2pFrame::CrdtVersionVector { encrypted_blob } => {
            Ok(PeerCrdtInit::VersionVector(encrypted_blob))
        }
        P2pFrame::CrdtSnapshot { encrypted_blob } => {
            Ok(PeerCrdtInit::LegacySnapshot(encrypted_blob))
        }
        _ => Err(SyncError::Config(
            "expected CrdtVersionVector or CrdtSnapshot frame".into(),
        )),
    }
}

pub(crate) async fn read_delta_frame(recv: &mut RecvStream) -> Result<Vec<u8>, SyncError> {
    match read_control_frame(recv).await? {
        P2pFrame::CrdtDelta { encrypted_blob } => Ok(encrypted_blob),
        _ => Err(SyncError::Config("expected CrdtDelta frame".into())),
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
