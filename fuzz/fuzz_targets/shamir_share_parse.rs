#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_crypto::{RecoveryShare, combine_recovery_shares};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parsed = Vec::new();
    for part in text.split('\n').take(8) {
        if let Ok(share) = RecoveryShare::from_display_string(part) {
            parsed.push(share);
        }
    }
    if !parsed.is_empty() {
        let _ = combine_recovery_shares(&parsed);
    }
});
