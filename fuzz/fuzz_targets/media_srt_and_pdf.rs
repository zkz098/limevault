#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_media::{
    decode_animation_frames, extract_pdf_preview_text, generate_recovery_kit_pdf,
    inspect_pdf_bytes, parse_srt, MfaBackupItem, RecoveryKitPdfOptions,
};

#[derive(Debug, Arbitrary)]
struct MediaTextPdfInput {
    raw: Vec<u8>,
    vault_label: String,
    recovery_key: String,
    otpauth_uri: String,
}

fuzz_target!(|input: MediaTextPdfInput| {
    let text = String::from_utf8_lossy(&input.raw);
    let _ = parse_srt(&text);
    if input.raw.len() <= 64 * 1024 {
        let _ = decode_animation_frames(&input.raw, "image/gif", 64, 8);
        let _ = decode_animation_frames(&input.raw, "image/webp", 64, 8);
    }
    let _ = inspect_pdf_bytes(&input.raw);
    let _ = extract_pdf_preview_text(&input.raw, 1024);

    let opts = RecoveryKitPdfOptions {
        vault_label: input.vault_label.chars().take(64).collect(),
        created_date: "2026-12-22".into(),
        recovery_key: input.recovery_key.chars().take(128).collect(),
    };
    let items = [MfaBackupItem {
        title: "Fuzz MFA".into(),
        username: "fuzz@example.com".into(),
        otpauth_uri: Some(input.otpauth_uri.chars().take(256).collect()),
        recovery_codes: vec!["1111-2222".into()],
    }];
    let _ = generate_recovery_kit_pdf(&opts, &items);
});
