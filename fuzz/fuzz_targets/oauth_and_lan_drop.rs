#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_mobile_ffi::lan_drop_client::{decode_b64url_32, decode_hex_16, parse_lan_drop_url};
use vault_sync::oauth::{
    format_callback_html_for_fuzz, parse_callback_query_for_fuzz, truncate_error_for_fuzz,
};

#[derive(Debug, Arbitrary)]
struct OAuthLanInput {
    raw: String,
    expected_state: String,
    query: String,
}

fuzz_target!(|input: OAuthLanInput| {
    let _ = parse_callback_query_for_fuzz(&input.query, &input.expected_state);

    let html = format_callback_html_for_fuzz(&input.raw);
    assert!(!html.contains("<script"));

    let trunc = truncate_error_for_fuzz(&input.raw);
    assert!(trunc.len() <= 243);

    if let Ok(parsed) = parse_lan_drop_url(&input.raw) {
        assert!(!parsed.sid_hex.is_empty());
        assert!(!parsed.key_b64.is_empty());
        assert_eq!(parsed.fp_hex.len(), 64);
    }
    let _ = decode_hex_16(&input.raw);
    let _ = decode_b64url_32(&input.raw);
});
