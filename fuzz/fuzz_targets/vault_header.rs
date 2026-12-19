#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_crypto::{RecoveryKey, VaultHeader};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = VaultHeader::from_bytes(data)
        && let Ok(reencoded) = header.to_bytes()
    {
        let reparsed = VaultHeader::from_bytes(&reencoded)
            .expect("valid VaultHeader must roundtrip through to_bytes/from_bytes");
        assert_eq!(header, reparsed);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = RecoveryKey::from_display_string(text);
    }
});
