//! UniFFI self-update bridge for Android (`sigilup` Ed25519 + ML-DSA-65 verification).

use std::path::PathBuf;

use vault_sync::{
    UpdateChannel, UpdateCheckResult, UpdateConfig, check_for_update, download_and_verify_update,
};

use crate::error::MobileError;

/// Metadata for a cryptographically verified Android APK update.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AppUpdateDto {
    pub version: String,
    pub security_epoch: u64,
    pub channel: String,
    pub url: String,
    pub size: u64,
    pub notes: Option<String>,
}

fn build_android_update_config(cache_dir: &str, current_version: String) -> UpdateConfig {
    let mut cfg = UpdateConfig::for_limevault(current_version, "limevault");
    cfg.channel = UpdateChannel::AndroidArm64Apk;
    cfg.epoch_file = PathBuf::from(cache_dir).join("sigilup-epoch.json");
    cfg
}

/// Check for a signed Android APK update using `sigilup` (Ed25519 + ML-DSA-65 + anti-rollback).
#[uniffi::export]
pub fn check_app_update(
    cache_dir: String,
    current_version: String,
) -> Result<Option<AppUpdateDto>, MobileError> {
    let cfg = build_android_update_config(&cache_dir, current_version);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| MobileError::Internal {
            reason: format!("tokio runtime init failed: {e}"),
        })?;
    match rt
        .block_on(check_for_update(&cfg))
        .map_err(|e| MobileError::Sync {
            reason: e.to_string(),
        })? {
        UpdateCheckResult::UpToDate { .. } => Ok(None),
        UpdateCheckResult::Available(info) => Ok(Some(AppUpdateDto {
            version: info.version,
            security_epoch: info.security_epoch,
            channel: info.channel,
            url: info.url,
            size: info.size,
            notes: info.notes,
        })),
    }
}

/// Download and cryptographically verify (BLAKE3 + SHA-512) the latest signed Android APK
/// into `cache_dir/updates/`, returning the verified local APK path ready for `FileProvider`.
#[uniffi::export]
pub fn download_verified_apk_update(
    cache_dir: String,
    current_version: String,
) -> Result<Option<String>, MobileError> {
    let cfg = build_android_update_config(&cache_dir, current_version);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| MobileError::Internal {
            reason: format!("tokio runtime init failed: {e}"),
        })?;
    let decision = rt
        .block_on(check_for_update(&cfg))
        .map_err(|e| MobileError::Sync {
            reason: e.to_string(),
        })?;
    let UpdateCheckResult::Available(info) = decision else {
        return Ok(None);
    };
    let dest_dir = PathBuf::from(&cache_dir).join("updates");
    let verified = rt
        .block_on(download_and_verify_update(
            &info,
            &dest_dir,
            |_done, _total| {},
        ))
        .map_err(|e| MobileError::Sync {
            reason: e.to_string(),
        })?;
    Ok(Some(verified.to_string_lossy().into_owned()))
}
