#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_store::bruteforce::parse_lockout_state_bytes;

fuzz_target!(|data: &[u8]| {
    if let Some(status) = parse_lockout_state_bytes(data) {
        assert!(status.policy.max_attempts >= 2);
        assert!(status.policy.base_backoff_secs >= 5);
    }
});
