#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_sync::p2p_protocol::{P2pFrame, decode_frame_bytes, encode_frame_bytes};

#[derive(Debug, Arbitrary)]
enum FuzzP2pFrame {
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

impl From<FuzzP2pFrame> for P2pFrame {
    fn from(value: FuzzP2pFrame) -> Self {
        match value {
            FuzzP2pFrame::AuthHello {
                vault_id,
                device_id,
                nonce,
                proof,
            } => Self::AuthHello {
                vault_id,
                device_id,
                nonce,
                proof,
            },
            FuzzP2pFrame::AuthAck {
                device_id,
                nonce,
                proof,
            } => Self::AuthAck {
                device_id,
                nonce,
                proof,
            },
            FuzzP2pFrame::CrdtSnapshot { encrypted_blob } => Self::CrdtSnapshot { encrypted_blob },
            FuzzP2pFrame::WantChunks { chunk_ids } => Self::WantChunks { chunk_ids },
            FuzzP2pFrame::ChunkData {
                chunk_id,
                ciphertext,
            } => Self::ChunkData {
                chunk_id,
                ciphertext,
            },
            FuzzP2pFrame::Done { streams_sent } => Self::Done { streams_sent },
        }
    }
}

#[derive(Debug, Arbitrary)]
enum P2pFuzzInput {
    Raw(Vec<u8>),
    Structured {
        frame: FuzzP2pFrame,
        flip: Option<(u16, u8)>,
        truncate_by: u8,
    },
}

fuzz_target!(|input: P2pFuzzInput| match input {
    P2pFuzzInput::Raw(data) => {
        if let Ok((frame, consumed)) = decode_frame_bytes(&data) {
            assert!(consumed <= data.len());
            let _ = encode_frame_bytes(&frame);
        }
    }
    P2pFuzzInput::Structured {
        frame,
        flip,
        truncate_by,
    } => {
        let native: P2pFrame = frame.into();
        let Ok(mut wire) = encode_frame_bytes(&native) else {
            return;
        };
        let (decoded, used) = decode_frame_bytes(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded, native);

        if let Some((pos, mask)) = flip
            && !wire.is_empty()
        {
            let i = usize::from(pos) % wire.len();
            wire[i] ^= mask;
        }
        let new_len = wire.len().saturating_sub(usize::from(truncate_by));
        let _ = decode_frame_bytes(&wire[..new_len]);
    }
});
