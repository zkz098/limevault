//! Pre-unlock brute-force rate limiting and exponential backoff lockout.

use std::fs::{self, OpenOptions};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{
    error::StoreError,
    util::{unix_now, write_atomic},
};

pub(crate) const BRUTE_FORCE_META_KEY: &str = "bruteforce_policy_v1";
const LOCKOUT_STATE_FILENAME: &str = ".lockout.state";
const LOCKOUT_LOCK_FILENAME: &str = ".lockout.lock";

fn with_lockout_lock<R>(root: &Path, f: impl FnOnce() -> R) -> R {
    if !root.exists() {
        return f();
    }
    let lock_path = root.join(LOCKOUT_LOCK_FILENAME);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let Ok(lock_file) = opts.open(&lock_path) else {
        return f();
    };
    let _ = lock_file.lock();
    f()
}

/// Configurable brute-force lockout policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BruteForcePolicy {
    pub enabled: bool,
    pub max_attempts: u32,
    pub base_backoff_secs: u64,
    pub max_backoff_secs: u64,
}

impl Default for BruteForcePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 5,
            base_backoff_secs: 30,
            max_backoff_secs: 3600,
        }
    }
}

impl BruteForcePolicy {
    /// Normalize bounds to sensible minimums/maximums.
    pub fn normalized(self) -> Self {
        let max_attempts = self.max_attempts.clamp(2, 50);
        let base_backoff_secs = self.base_backoff_secs.clamp(5, 3600);
        let max_backoff_secs = self.max_backoff_secs.clamp(base_backoff_secs, 86_400);
        Self {
            enabled: self.enabled,
            max_attempts,
            base_backoff_secs,
            max_backoff_secs,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct BruteForceState {
    failed_attempts: u32,
    last_failed_unix: i64,
    locked_until_unix: i64,
    total_lockouts: u32,
    policy: BruteForcePolicy,
}

/// Public snapshot of the current lockout state (readable prior to unlocking).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BruteForceStatus {
    pub failed_attempts: u32,
    pub locked_remaining_secs: u64,
    pub total_lockouts: u32,
    pub policy: BruteForcePolicy,
}

fn load_state(root: &Path) -> BruteForceState {
    let path = root.join(LOCKOUT_STATE_FILENAME);
    let Ok(bytes) = fs::read(path) else {
        return BruteForceState::default();
    };
    match postcard::from_bytes(&bytes) {
        Ok(state) => state,
        Err(_) => {
            // Fail closed if an existing `.lockout.state` file was corrupted or truncated.
            let policy = BruteForcePolicy::default();
            let now = unix_now();
            BruteForceState {
                failed_attempts: policy.max_attempts,
                last_failed_unix: now,
                locked_until_unix: now.saturating_add(policy.base_backoff_secs as i64),
                total_lockouts: 1,
                policy,
            }
        }
    }
}

fn save_state(root: &Path, state: &BruteForceState) {
    if !root.exists() {
        return;
    }
    let path = root.join(LOCKOUT_STATE_FILENAME);
    if let Ok(bytes) = postcard::to_allocvec(state) {
        let _ = write_atomic(&path, &bytes);
    }
}

fn remaining_lockout_secs(state: &BruteForceState, now: i64) -> u64 {
    if !state.policy.enabled || state.locked_until_unix <= now {
        return 0;
    }
    (state.locked_until_unix - now) as u64
}

/// Verify whether `root` is currently locked out by brute-force protection.
pub fn check_lockout(root: &Path) -> Result<(), StoreError> {
    with_lockout_lock(root, || {
        let state = load_state(root);
        let now = unix_now();
        let remaining = remaining_lockout_secs(&state, now);
        if remaining > 0 {
            return Err(StoreError::LockedOut {
                remaining_secs: remaining,
                failed_attempts: state.failed_attempts,
            });
        }
        Ok(())
    })
}

/// Compute bounded exponential lockout backoff in seconds for `failed_attempts`.
pub fn compute_backoff_secs(policy: BruteForcePolicy, failed_attempts: u32) -> u64 {
    let policy = policy.normalized();
    if !policy.enabled || failed_attempts < policy.max_attempts {
        return 0;
    }
    let over = failed_attempts - policy.max_attempts;
    let shift = over.min(16);
    policy
        .base_backoff_secs
        .saturating_mul(1u64 << shift)
        .min(policy.max_backoff_secs)
}

/// Parse persisted `.lockout.state` bytes for integrity verification or fuzzing.
pub fn parse_lockout_state_bytes(bytes: &[u8]) -> Option<BruteForceStatus> {
    let state: BruteForceState = postcard::from_bytes(bytes).ok()?;
    let policy = state.policy.normalized();
    Some(BruteForceStatus {
        failed_attempts: state.failed_attempts,
        locked_remaining_secs: remaining_lockout_secs(&state, unix_now()),
        total_lockouts: state.total_lockouts,
        policy,
    })
}

/// Record a failed unlock attempt and compute exponential backoff if threshold is reached.
pub fn record_failed_attempt(root: &Path) -> BruteForceStatus {
    with_lockout_lock(root, || {
        let mut state = load_state(root);
        let policy = state.policy.normalized();
        state.policy = policy;
        let now = unix_now();
        state.failed_attempts = state.failed_attempts.saturating_add(1);
        state.last_failed_unix = now;

        let backoff = compute_backoff_secs(policy, state.failed_attempts);
        if backoff > 0 {
            state.locked_until_unix = now.saturating_add(backoff as i64);
            state.total_lockouts = state.total_lockouts.saturating_add(1);
        }

        save_state(root, &state);
        let remaining = remaining_lockout_secs(&state, now);
        BruteForceStatus {
            failed_attempts: state.failed_attempts,
            locked_remaining_secs: remaining,
            total_lockouts: state.total_lockouts,
            policy,
        }
    })
}

/// Reset consecutive failure counters on a successful unlock, returning prior failure count.
pub fn clear_lockout_on_success(root: &Path) -> u32 {
    with_lockout_lock(root, || {
        let mut state = load_state(root);
        let prior = state.failed_attempts;
        if state.failed_attempts > 0 || state.locked_until_unix > 0 {
            state.failed_attempts = 0;
            state.locked_until_unix = 0;
            save_state(root, &state);
        }
        prior
    })
}

/// Inspect current lockout state for a vault directory without unlocking.
pub fn peek_lockout_status(root: &Path) -> BruteForceStatus {
    with_lockout_lock(root, || {
        let state = load_state(root);
        let now = unix_now();
        let policy = state.policy.normalized();
        BruteForceStatus {
            failed_attempts: state.failed_attempts,
            locked_remaining_secs: remaining_lockout_secs(&state, now),
            total_lockouts: state.total_lockouts,
            policy,
        }
    })
}

pub(crate) fn load_state_policy(root: &Path) -> BruteForcePolicy {
    with_lockout_lock(root, || load_state(root).policy.normalized())
}

pub(crate) fn sync_policy_to_state(root: &Path, policy: BruteForcePolicy) {
    with_lockout_lock(root, || {
        let normalized = policy.normalized();
        let mut state = load_state(root);
        state.policy = normalized;
        if !normalized.enabled {
            state.failed_attempts = 0;
            state.locked_until_unix = 0;
        }
        save_state(root, &state);
    });
}
