use std::path::PathBuf;

use opendal::{Operator, services};
use serde::{Deserialize, Serialize};
use vault_store::Vault;

use crate::error::SyncError;

const REMOTE_CONFIG_KEY: &str = "remote_config_v1";
const SYNC_PREFS_KEY: &str = "sync_prefs_v1";

/// Synchronization download strategy for local device storage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncMode {
    /// Download all original payloads, previews, and thumbnails locally.
    #[default]
    Full,
    /// Sparse / lightweight mode: sync metadata + thumbnails only, fetching originals on demand.
    OnDemand,
}

/// Persisted sync behavior preferences (stored encrypted inside `redb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPreferences {
    pub mode: SyncMode,
    /// Periodic background auto-sync interval in seconds (`0` = manual only).
    pub auto_sync_interval_secs: u32,
    /// Target local CAS disk budget in MiB for cold-chunk eviction (`0` = unlimited).
    pub local_cache_limit_mb: u32,
}

impl Default for SyncPreferences {
    fn default() -> Self {
        Self {
            mode: SyncMode::Full,
            auto_sync_interval_secs: 0,
            local_cache_limit_mb: 0,
        }
    }
}

/// Supported zero-knowledge remote storage backends via Apache OpenDAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteConfig {
    /// Local or network-mounted filesystem (NAS SMB/NFS, external drive, Syncthing folder).
    Fs { root: PathBuf },
    /// WebDAV server (Nextcloud, Alist, Synology, Caddy, etc.).
    WebDav {
        endpoint: String,
        username: String,
        password: String,
        root: String,
    },
    /// S3-compatible object storage (AWS S3, MinIO, Cloudflare R2, Aliyun OSS, Backblaze B2).
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        root: String,
    },
}

impl RemoteConfig {
    /// Build an OpenDAL `Operator` for this remote target.
    pub fn build_operator(&self) -> Result<Operator, SyncError> {
        match self {
            Self::Fs { root } => {
                std::fs::create_dir_all(root).map_err(|e| SyncError::Config(e.to_string()))?;
                let builder = services::Fs::default().root(&root.to_string_lossy());
                Ok(Operator::new(builder)?.finish())
            }
            Self::WebDav {
                endpoint,
                username,
                password,
                root,
            } => {
                if endpoint.trim().is_empty() {
                    return Err(SyncError::Config("WebDAV endpoint cannot be empty".into()));
                }
                let mut builder = services::Webdav::default()
                    .endpoint(endpoint)
                    .root(normalize_remote_root(root));
                if !username.is_empty() {
                    builder = builder.username(username);
                }
                if !password.is_empty() {
                    builder = builder.password(password);
                }
                Ok(Operator::new(builder)?.finish())
            }
            Self::S3 {
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                root,
            } => {
                if bucket.trim().is_empty() {
                    return Err(SyncError::Config("S3 bucket cannot be empty".into()));
                }
                let mut builder = services::S3::default()
                    .bucket(bucket)
                    .region(if region.trim().is_empty() {
                        "auto"
                    } else {
                        region
                    })
                    .root(normalize_remote_root(root));
                if !endpoint.trim().is_empty() {
                    builder = builder.endpoint(endpoint);
                }
                if !access_key_id.is_empty() {
                    builder = builder.access_key_id(access_key_id);
                }
                if !secret_access_key.is_empty() {
                    builder = builder.secret_access_key(secret_access_key);
                }
                Ok(Operator::new(builder)?.finish())
            }
        }
    }

    pub fn display_summary(&self) -> String {
        match self {
            Self::Fs { root } => format!("Folder: {}", root.display()),
            Self::WebDav { endpoint, root, .. } => format!("WebDAV: {endpoint}{root}"),
            Self::S3 {
                bucket,
                endpoint,
                root,
                ..
            } => {
                if endpoint.is_empty() {
                    format!("S3: s3://{bucket}{root}")
                } else {
                    format!("S3: {bucket} @ {endpoint}{root}")
                }
            }
        }
    }
}

/// Persist `RemoteConfig` encrypted-at-rest inside the vault's page-encrypted `redb` database.
pub fn save_remote_config(vault: &Vault, cfg: &RemoteConfig) -> Result<(), SyncError> {
    let bytes = postcard::to_allocvec(cfg).map_err(|e| SyncError::Serialization(e.to_string()))?;
    vault.save_sync_meta_blob(REMOTE_CONFIG_KEY, &bytes)?;
    Ok(())
}

/// Load `RemoteConfig` from the vault's encrypted `redb` database if configured.
pub fn load_remote_config(vault: &Vault) -> Result<Option<RemoteConfig>, SyncError> {
    let Some(bytes) = vault.load_sync_meta_blob(REMOTE_CONFIG_KEY)? else {
        return Ok(None);
    };
    let cfg = postcard::from_bytes(&bytes).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(Some(cfg))
}

/// Persist `SyncPreferences` encrypted-at-rest inside the vault's `redb` database.
pub fn save_sync_preferences(vault: &Vault, prefs: &SyncPreferences) -> Result<(), SyncError> {
    let bytes =
        postcard::to_allocvec(prefs).map_err(|e| SyncError::Serialization(e.to_string()))?;
    vault.save_sync_meta_blob(SYNC_PREFS_KEY, &bytes)?;
    Ok(())
}

/// Load `SyncPreferences` from the vault's `redb` database (defaults to Full / manual).
pub fn load_sync_preferences(vault: &Vault) -> Result<SyncPreferences, SyncError> {
    let Some(bytes) = vault.load_sync_meta_blob(SYNC_PREFS_KEY)? else {
        return Ok(SyncPreferences::default());
    };
    let prefs =
        postcard::from_bytes(&bytes).map_err(|e| SyncError::Serialization(e.to_string()))?;
    Ok(prefs)
}

fn normalize_remote_root(root: &str) -> &str {
    let trimmed = root.trim();
    if trimmed.is_empty() { "/" } else { trimmed }
}
