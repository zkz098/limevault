//! Length-prefixed `postcard` wire frames for QUIC P2P synchronization.

use quinn::{ReadExactError, RecvStream, SendStream};
use serde::{Deserialize, Serialize};

use crate::error::SyncError;

const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub async fn write_frame(send: &mut SendStream, frame: &P2pFrame) -> Result<(), SyncError> {
    let payload =
        postcard::to_allocvec(frame).map_err(|e| SyncError::Serialization(e.to_string()))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(SyncError::Config("P2P frame exceeds maximum size".into()));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    send.write_all(&len_be)
        .await
        .map_err(|e| SyncError::Config(format!("QUIC write failed: {e}")))?;
    send.write_all(&payload)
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
