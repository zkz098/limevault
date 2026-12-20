#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_media::{
    decode_animation_frames, extract_pdf_preview_text, inspect_pdf_bytes, parse_srt,
};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_srt(&text);
    let _ = decode_animation_frames(data, "image/gif", 64, 8);
    let _ = decode_animation_frames(data, "image/webp", 64, 8);
    let _ = inspect_pdf_bytes(data);
    let _ = extract_pdf_preview_text(data, 1024);
});
