#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_store::secrets_match::{
    base_domain, extract_android_package, normalize_host, score_origin_for_fuzz,
};

#[derive(Debug, Arbitrary)]
struct OriginMatchInput {
    entry_url: String,
    query_origin: String,
    android_pkg: Option<String>,
}

fuzz_target!(|input: OriginMatchInput| {
    let _ = normalize_host(&input.entry_url);
    let _ = normalize_host(&input.query_origin);
    let _ = extract_android_package(&input.entry_url);
    let _ = base_domain(&input.query_origin);

    let score = score_origin_for_fuzz(
        &input.entry_url,
        &input.query_origin,
        input.android_pkg.as_deref(),
    );
    assert!(score <= 100);

    // Security invariants checked on every mutation:
    assert_eq!(
        score_origin_for_fuzz("https://github.com", "http://github.com", None),
        0
    );
    assert_eq!(
        score_origin_for_fuzz(
            "https://github.com",
            r"https://attacker.com\@github.com",
            None
        ),
        0
    );
    assert_eq!(
        score_origin_for_fuzz(
            "https://victim.github.io",
            "https://attacker.github.io",
            None
        ),
        0
    );
    assert_eq!(
        score_origin_for_fuzz("https://10.0.0.1", "https://10.0.0.2", None),
        0
    );
});
