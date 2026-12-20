#![no_main]

use std::io::Cursor;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_media::range_server::{parse_byte_range, parse_http_request};

#[derive(Debug, Arbitrary)]
enum RangeFuzzInput {
    Raw(Vec<u8>),
    StructuredRange {
        total: u64,
        start: Option<u64>,
        end: Option<u64>,
        suffix: Option<u64>,
    },
    StructuredHttp {
        method: String,
        path: String,
        range_hdr: Option<String>,
        total: u64,
    },
}

fn check_range(hdr: &str, total: u64) {
    if let Some((start, end)) = parse_byte_range(hdr, total) {
        assert!(start <= end && end < total);
    }
}

fuzz_target!(|input: RangeFuzzInput| match input {
    RangeFuzzInput::Raw(data) => {
        let mut cursor = Cursor::new(data.as_slice());
        let parsed_req = parse_http_request(&mut cursor);

        let (total, rest) = if data.len() >= 8 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&data[..8]);
            (u64::from_le_bytes(buf), &data[8..])
        } else {
            (0u64, data.as_slice())
        };

        if let Ok((_, _, Some(range_hdr))) = parsed_req {
            check_range(&range_hdr, total);
        }
        if let Ok(text) = std::str::from_utf8(rest) {
            check_range(text, total);
        }
    }
    RangeFuzzInput::StructuredRange {
        total,
        start,
        end,
        suffix,
    } => {
        let hdr = match (suffix, start, end) {
            (Some(s), _, _) => format!("bytes=-{s}"),
            (None, Some(a), Some(b)) => format!("bytes={a}-{b}"),
            (None, Some(a), None) => format!("bytes={a}-"),
            (None, None, Some(b)) => format!("bytes=-{b}"),
            (None, None, None) => "bytes=".to_string(),
        };
        check_range(&hdr, total);
    }
    RangeFuzzInput::StructuredHttp {
        method,
        path,
        range_hdr,
        total,
    } => {
        let m: String = method
            .chars()
            .filter(|c| !c.is_whitespace())
            .take(16)
            .collect();
        let p: String = path
            .chars()
            .filter(|c| !c.is_whitespace())
            .take(128)
            .collect();
        let raw_req = match range_hdr {
            Some(r) => format!("{m} /{p} HTTP/1.1\r\nRange: {r}\r\n\r\n"),
            None => format!("{m} /{p} HTTP/1.1\r\n\r\n"),
        };
        let mut cursor = Cursor::new(raw_req.as_bytes());
        if let Ok((_, _, Some(hdr))) = parse_http_request(&mut cursor) {
            check_range(&hdr, total);
        }
    }
});
