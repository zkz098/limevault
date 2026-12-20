//! Length-prefixed `postcard` wire frames for QUIC P2P synchronization.

use std::time::Duration;

use quinn::{ReadExactError, RecvStream, SendStream};
use serde::{Deserialize, Serialize};

use crate::error::SyncError;

const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
const P2P_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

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
    read_frame_opt(recv)
        .await?
        .ok_or_else(|| SyncError::Config("unexpected EOF on QUIC stream".into()))
}

pub async fn read_frame_opt(recv: &mut RecvStream) -> Result<Option<P2pFrame>, SyncError> {
    let mut len_be = [0u8; 4];
    match recv.read_exact(&mut len_be).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(SyncError::Config(format!("QUIC read failed: {e}"))),
    }
    let len = u32::from_be_bytes(len_be) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(SyncError::Config(format!(
            "invalid P2P frame length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| SyncError::Config(format!("QUIC read failed: {e}")))?;
    let frame = postcard::from_bytes(&buf).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(Some(frame))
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
