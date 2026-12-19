#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use vault_media::range_server::{parse_byte_range, parse_http_request};

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let parsed_req = parse_http_request(&mut cursor);

    let (total, rest) = if data.len() >= 8 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&data[..8]);
        (u64::from_le_bytes(buf), &data[8..])
    } else {
        (0u64, data)
    };

    if let Ok((_, _, Some(range_hdr))) = parsed_req
        && let Some((start, end)) = parse_byte_range(&range_hdr, total)
    {
        assert!(start <= end && end < total);
    }

    if let Ok(text) = std::str::from_utf8(rest)
        && let Some((start, end)) = parse_byte_range(text, total)
    {
        assert!(start <= end && end < total);
    }
});
