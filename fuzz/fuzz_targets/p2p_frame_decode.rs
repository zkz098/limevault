#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_sync::p2p_protocol::{decode_frame_bytes, encode_frame_bytes};

fuzz_target!(|data: &[u8]| {
    if let Ok((frame, consumed)) = decode_frame_bytes(data) {
        assert!(consumed <= data.len());
        let _ = encode_frame_bytes(&frame);
    }
});
