#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_store::bruteforce::{parse_lockout_state_bytes, BruteForcePolicy, BruteForceStatus};

fuzz_target!(|data: &[u8]| {
    if let Some(status) = parse_lockout_state_bytes(data) {
        assert!(status.policy.max_attempts >= 2);
        assert!(status.policy.base_backoff_secs >= 5);
    }

    let policy = BruteForcePolicy::default();
    let _ = policy.max_attempts;
    let _ = core::mem::size_of::<BruteForceStatus>();
});
