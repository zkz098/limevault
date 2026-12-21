//! Transfer policy (bandwidth throttling, concurrency, Wi-Fi-only & charging-only gates).

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;
use vault_store::Vault;

use crate::error::SyncError;

const TRANSFER_POLICY_KEY: &str = "transfer_policy_v1";
#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const DEFAULT_TRANSFER_CONCURRENCY: usize = 6;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const DEFAULT_TRANSFER_CONCURRENCY: usize = 12;
const MAX_CONCURRENCY: usize = 32;

/// Persisted transfer & network policy stored encrypted inside `redb`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPolicy {
    /// Maximum upload bandwidth in KiB/s (`0` = unlimited).
    pub max_upload_kbps: u32,
    /// Maximum download bandwidth in KiB/s (`0` = unlimited).
    pub max_download_kbps: u32,
    /// Defer sync when running on a metered/cellular network.
    pub wifi_only: bool,
    /// Defer sync when the device is running on battery (not charging).
    pub charging_only: bool,
    /// Concurrent chunk transfers (`0` = default 12; clamped to `1..=32`).
    pub max_concurrency: u8,
}

impl TransferPolicy {
    pub fn effective_concurrency(&self) -> usize {
        if self.max_concurrency == 0 {
            DEFAULT_TRANSFER_CONCURRENCY
        } else {
            usize::from(self.max_concurrency).clamp(1, MAX_CONCURRENCY)
        }
    }

    pub fn upload_limiter(&self) -> Option<Arc<BandwidthLimiter>> {
        BandwidthLimiter::from_kbps(self.max_upload_kbps)
    }

    pub fn download_limiter(&self) -> Option<Arc<BandwidthLimiter>> {
        BandwidthLimiter::from_kbps(self.max_download_kbps)
    }

    /// Validate whether synchronization is allowed under the current runtime environment.
    pub fn check_allowed(&self, env: &SyncRuntimeEnv) -> Result<(), SyncError> {
        if self.wifi_only && env.on_metered_network {
            return Err(SyncError::PolicyDeferred(
                "metered/cellular network detected while Wi-Fi-only policy is enabled".into(),
            ));
        }
        if self.charging_only && !env.is_charging {
            return Err(SyncError::PolicyDeferred(
                "device is not charging while charging-only policy is enabled".into(),
            ));
        }
        Ok(())
    }
}

/// Runtime network and power conditions reported by the host platform (desktop or Android).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncRuntimeEnv {
    pub on_metered_network: bool,
    pub is_charging: bool,
}

impl Default for SyncRuntimeEnv {
    fn default() -> Self {
        Self {
            on_metered_network: false,
            is_charging: true,
        }
    }
}

/// Cooperative async token-bucket rate limiter for chunk uploads/downloads.
pub struct BandwidthLimiter {
    bytes_per_sec: f64,
    burst_bytes: f64,
    state: Mutex<BucketState>,
}

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

impl BandwidthLimiter {
    /// Construct a limiter from KiB/s (`0` returns `None`, i.e., unlimited).
    pub fn from_kbps(kbps: u32) -> Option<Arc<Self>> {
        if kbps == 0 {
            return None;
        }
        let bytes_per_sec = f64::from(kbps) * 1024.0;
        // Allow up to 1 second of burst (minimum 256 KiB = one standard chunk)
        let burst_bytes = bytes_per_sec.max(256.0 * 1024.0);
        Some(Arc::new(Self {
            bytes_per_sec,
            burst_bytes,
            state: Mutex::new(BucketState {
                tokens: burst_bytes,
                last_refill: Instant::now(),
            }),
        }))
    }

    /// Wait until `bytes` can be transmitted without exceeding the configured rate.
    ///
    /// Large multi-MiB chunks are paced in slices bounded by `burst_bytes` so concurrent
    /// transfers remain smooth and cancellation responds promptly.
    pub async fn acquire(
        &self,
        bytes: u64,
        cancel: &Option<Arc<AtomicBool>>,
    ) -> Result<(), SyncError> {
        if bytes == 0 {
            return Ok(());
        }
        let slice_cap = (self.burst_bytes as u64).max(1);
        let mut remaining = bytes;
        while remaining > 0 {
            let take = remaining.min(slice_cap);
            self.acquire_slice(take, cancel).await?;
            remaining -= take;
        }
        Ok(())
    }

    async fn acquire_slice(
        &self,
        bytes: u64,
        cancel: &Option<Arc<AtomicBool>>,
    ) -> Result<(), SyncError> {
        let need = bytes as f64;
        let wait_duration = {
            let mut guard = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now
                .saturating_duration_since(guard.last_refill)
                .as_secs_f64();
            guard.tokens = (guard.tokens + elapsed * self.bytes_per_sec).min(self.burst_bytes);
            guard.last_refill = now;
            guard.tokens -= need;
            if guard.tokens < 0.0 {
                Duration::from_secs_f64((-guard.tokens) / self.bytes_per_sec)
            } else {
                Duration::ZERO
            }
        };

        if !wait_duration.is_zero() {
            sleep_cancellable(wait_duration, cancel).await?;
        }
        Ok(())
    }
}

async fn sleep_cancellable(
    total: Duration,
    cancel: &Option<Arc<AtomicBool>>,
) -> Result<(), SyncError> {
    let deadline = Instant::now() + total;
    loop {
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(SyncError::Cancelled);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(());
        }
        tokio::time::sleep(rem.min(Duration::from_millis(50))).await;
    }
}

/// Persist [`TransferPolicy`] encrypted-at-rest inside the vault's `redb` database.
pub fn save_transfer_policy(vault: &Vault, policy: &TransferPolicy) -> Result<(), SyncError> {
    let bytes =
        postcard::to_allocvec(policy).map_err(|e| SyncError::Serialization(e.to_string()))?;
    vault.save_sync_meta_blob(TRANSFER_POLICY_KEY, &bytes)?;
    Ok(())
}

/// Load [`TransferPolicy`] from the vault's `redb` database (defaults to unlimited/unrestricted).
pub fn load_transfer_policy(vault: &Vault) -> Result<TransferPolicy, SyncError> {
    let Some(bytes) = vault.load_sync_meta_blob(TRANSFER_POLICY_KEY)? else {
        return Ok(TransferPolicy::default());
    };
    let policy =
        postcard::from_bytes(&bytes).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_checks_wifi_and_charging_conditions() {
        let policy = TransferPolicy {
            wifi_only: true,
            charging_only: true,
            ..Default::default()
        };
        let metered = SyncRuntimeEnv {
            on_metered_network: true,
            is_charging: true,
        };
        assert!(matches!(
            policy.check_allowed(&metered),
            Err(SyncError::PolicyDeferred(_))
        ));

        let battery = SyncRuntimeEnv {
            on_metered_network: false,
            is_charging: false,
        };
        assert!(matches!(
            policy.check_allowed(&battery),
            Err(SyncError::PolicyDeferred(_))
        ));

        assert!(policy.check_allowed(&SyncRuntimeEnv::default()).is_ok());
    }

    #[tokio::test]
    async fn bandwidth_limiter_throttles_after_burst() {
        // 512 KiB/s -> burst is 512 KiB. Acquiring 512 KiB + 128 KiB should sleep ~250ms.
        let limiter = BandwidthLimiter::from_kbps(512).unwrap();
        let start = Instant::now();
        limiter.acquire(512 * 1024, &None).await.unwrap();
        limiter.acquire(128 * 1024, &None).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(180));
    }

    #[tokio::test]
    async fn bandwidth_limiter_respects_cancellation() {
        let limiter = BandwidthLimiter::from_kbps(64).unwrap();
        let cancel = Some(Arc::new(AtomicBool::new(true)));
        limiter.acquire(256 * 1024, &None).await.unwrap();
        let err = limiter.acquire(256 * 1024, &cancel).await.unwrap_err();
        assert!(matches!(err, SyncError::Cancelled));
    }

    #[tokio::test]
    async fn bandwidth_limiter_large_chunk_paces_and_cancels_promptly() {
        let limiter = BandwidthLimiter::from_kbps(512).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cancel_bg.store(true, Ordering::Relaxed);
        });
        let start = Instant::now();
        let err = limiter
            .acquire(2 * 1024 * 1024, &Some(cancel))
            .await
            .unwrap_err();
        assert!(matches!(err, SyncError::Cancelled));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
