#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_media::decode_otpauth_from_image_bytes;
use vault_media::image_pipe::{
    decode_rgba_no_exif, decode_thumbhash_rgba, parse_exif_datetime, process_image_bytes,
};

fuzz_target!(|data: &[u8]| {
    if let Some(buf) = decode_thumbhash_rgba(data) {
        assert_eq!(
            buf.pixels.len(),
            (buf.width as usize) * (buf.height as usize) * 4
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_exif_datetime(text);
    }

    // Cap raw input size so image decoding stays fast and bounded during fuzzing.
    if data.len() <= 64 * 1024 {
        let _ = process_image_bytes(data);
        let _ = decode_rgba_no_exif(data, Some(512));
        let _ = decode_otpauth_from_image_bytes(data);
    }
});
