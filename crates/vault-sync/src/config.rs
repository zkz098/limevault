use std::path::PathBuf;
use std::time::Duration;

use opendal::{
    Operator,
    layers::{RetryLayer, TimeoutLayer},
    services,
};
use serde::{Deserialize, Serialize};
use vault_store::{Vault, encode_hex};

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
    /// Google Drive (OAuth2 access token).
    GDrive { access_token: String, root: String },
    /// Microsoft OneDrive (OAuth2 access token).
    OneDrive { access_token: String, root: String },
    /// Dropbox (OAuth2 access token).
    Dropbox { access_token: String, root: String },
    /// Backblaze B2 native cloud storage.
    B2 {
        application_key_id: String,
        application_key: String,
        bucket: String,
        bucket_id: String,
        root: String,
    },
    /// Aliyun OSS native object storage.
    Oss {
        endpoint: String,
        bucket: String,
        access_key_id: String,
        access_key_secret: String,
        root: String,
    },
}

impl RemoteConfig {
    /// Build an OpenDAL `Operator` for this remote target.
    pub fn build_operator(&self) -> Result<Operator, SyncError> {
        crate::http_client::install_opendal_defaults()?;
        match self {
            Self::Fs { root } => {
                std::fs::create_dir_all(root).map_err(|e| SyncError::Config(e.to_string()))?;
                let builder = services::Fs::default().root(&root.to_string_lossy());
                Ok(Operator::new(builder)?)
            }
            Self::WebDav {
                endpoint,
                username,
                password,
                root,
            } => build_webdav_operator(endpoint, username, password, root),
            Self::S3 {
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                root,
            } => build_s3_operator(
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                root,
            ),
            Self::GDrive { access_token, root } => {
                let token = access_token.trim();
                require_non_empty(token, "Google Drive access token")?;
                let builder = services::Gdrive::default()
                    .access_token(token)
                    .root(normalize_remote_root(root));
                apply_network_layers(Operator::new(builder)?)
            }
            Self::OneDrive { access_token, root } => {
                let token = access_token.trim();
                require_non_empty(token, "OneDrive access token")?;
                let builder = services::Onedrive::default()
                    .access_token(token)
                    .root(normalize_remote_root(root));
                apply_network_layers(Operator::new(builder)?)
            }
            Self::Dropbox { access_token, root } => {
                let token = access_token.trim();
                require_non_empty(token, "Dropbox access token")?;
                let builder = services::Dropbox::default()
                    .access_token(token)
                    .root(normalize_remote_root(root));
                apply_network_layers(Operator::new(builder)?)
            }
            Self::B2 {
                application_key_id,
                application_key,
                bucket,
                bucket_id,
                root,
            } => {
                let bucket = bucket.trim();
                require_non_empty(bucket, "B2 bucket")?;
                let builder = services::B2::default()
                    .application_key_id(application_key_id.trim())
                    .application_key(application_key.trim())
                    .bucket(bucket)
                    .bucket_id(bucket_id.trim())
                    .root(normalize_remote_root(root));
                apply_network_layers(Operator::new(builder)?)
            }
            Self::Oss {
                endpoint,
                bucket,
                access_key_id,
                access_key_secret,
                root,
            } => {
                let bucket = bucket.trim();
                require_non_empty(bucket, "OSS bucket")?;
                let endpoint = validate_http_endpoint(endpoint, "OSS endpoint")?;
                let builder = services::Oss::default()
                    .endpoint(&endpoint)
                    .bucket(bucket)
                    .access_key_id(access_key_id.trim())
                    .access_key_secret(access_key_secret.trim())
                    .root(normalize_remote_root(root));
                apply_network_layers(Operator::new(builder)?)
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
            Self::GDrive { root, .. } => format!("Google Drive: {root}"),
            Self::OneDrive { root, .. } => format!("OneDrive: {root}"),
            Self::Dropbox { root, .. } => format!("Dropbox: {root}"),
            Self::B2 { bucket, root, .. } => format!("Backblaze B2: {bucket}{root}"),
            Self::Oss {
                bucket,
                endpoint,
                root,
                ..
            } => format!("Aliyun OSS: {bucket} @ {endpoint}{root}"),
        }
    }

    /// Stable hash of this remote's target location (excluding volatile OAuth tokens/secrets),
    /// used to scope per-remote known-chunk caches.
    pub(crate) fn target_fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new();
        match self {
            Self::Fs { root } => {
                h.update(b"fs\0");
                h.update(root.to_string_lossy().as_bytes());
            }
            Self::WebDav { endpoint, root, .. } => {
                h.update(b"webdav\0");
                h.update(endpoint.trim().as_bytes());
                h.update(b"\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
            Self::S3 {
                endpoint,
                region,
                bucket,
                root,
                ..
            } => {
                h.update(b"s3\0");
                h.update(endpoint.trim().as_bytes());
                h.update(b"\0");
                h.update(region.trim().as_bytes());
                h.update(b"\0");
                h.update(bucket.trim().as_bytes());
                h.update(b"\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
            Self::GDrive { root, .. } => {
                h.update(b"gdrive\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
            Self::OneDrive { root, .. } => {
                h.update(b"onedrive\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
            Self::Dropbox { root, .. } => {
                h.update(b"dropbox\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
            Self::B2 {
                bucket,
                bucket_id,
                root,
                ..
            } => {
                h.update(b"b2\0");
                h.update(bucket.trim().as_bytes());
                h.update(b"\0");
                h.update(bucket_id.trim().as_bytes());
                h.update(b"\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
            Self::Oss {
                endpoint,
                bucket,
                root,
                ..
            } => {
                h.update(b"oss\0");
                h.update(endpoint.trim().as_bytes());
                h.update(b"\0");
                h.update(bucket.trim().as_bytes());
                h.update(b"\0");
                h.update(normalize_remote_root(root).as_bytes());
            }
        }
        encode_hex(&h.finalize().as_bytes()[..16])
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

fn require_non_empty(value: &str, field: &str) -> Result<(), SyncError> {
    if value.trim().is_empty() {
        return Err(SyncError::Config(format!("{field} cannot be empty")));
    }
    Ok(())
}

fn validate_http_endpoint(raw: &str, field: &str) -> Result<String, SyncError> {
    let trimmed = raw.trim();
    require_non_empty(trimmed, field)?;
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = url::Url::parse(&with_scheme)
        .map_err(|e| SyncError::Config(format!("invalid {field}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none_or(str::is_empty) {
        return Err(SyncError::Config(format!(
            "{field} must be a valid http(s) URL with a host"
        )));
    }
    Ok(with_scheme.trim_end_matches('/').to_string())
}

fn apply_network_layers(op: Operator) -> Result<Operator, SyncError> {
    let op = crate::http_client::apply_platform_http_transport(op)?;
    Ok(op
        .layer(
            TimeoutLayer::new()
                .with_timeout(Duration::from_secs(60))
                .with_io_timeout(Duration::from_secs(120)),
        )
        .layer(
            RetryLayer::new()
                .with_max_times(4)
                .with_min_delay(Duration::from_millis(250))
                .with_max_delay(Duration::from_secs(10))
                .with_jitter(),
        ))
}

fn build_webdav_operator(
    endpoint: &str,
    username: &str,
    password: &str,
    root: &str,
) -> Result<Operator, SyncError> {
    let endpoint = validate_http_endpoint(endpoint, "WebDAV endpoint")?;
    let mut builder = services::Webdav::default()
        .endpoint(&endpoint)
        .root(normalize_remote_root(root));
    if !username.is_empty() {
        builder = builder.username(username);
    }
    if !password.is_empty() {
        builder = builder.password(password);
    }
    apply_network_layers(Operator::new(builder)?)
}

fn build_s3_operator(
    endpoint: &str,
    region: &str,
    bucket: &str,
    access_key_id: &str,
    secret_access_key: &str,
    root: &str,
) -> Result<Operator, SyncError> {
    let bucket = bucket.trim();
    let region = region.trim();
    let access_key_id = access_key_id.trim();
    let secret_access_key = secret_access_key.trim();
    require_non_empty(bucket, "S3 bucket")?;
    require_non_empty(access_key_id, "S3 access key ID")?;
    require_non_empty(secret_access_key, "S3 secret access key")?;

    let mut builder = services::S3::default()
        .disable_config_load()
        .disable_ec2_metadata()
        .bucket(bucket)
        .region(if region.is_empty() { "auto" } else { region })
        .access_key_id(access_key_id)
        .secret_access_key(secret_access_key)
        .root(normalize_remote_root(root));

    if !endpoint.trim().is_empty() {
        let mut normalized = validate_http_endpoint(endpoint, "S3 endpoint")?;
        if let Ok(parsed) = url::Url::parse(&normalized)
            && parsed.path().trim_matches('/') == bucket
            && let Some(stripped) = normalized.strip_suffix(&format!("/{bucket}"))
        {
            normalized = stripped.to_string();
        }
        builder = builder.endpoint(&normalized);
    }
    apply_network_layers(Operator::new(builder)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_cloud_backends_validate_serialize_and_build_operators() {
        let configs = vec![
            RemoteConfig::GDrive {
                access_token: "ya29.test-token".into(),
                root: "/LimeVault".into(),
            },
            RemoteConfig::OneDrive {
                access_token: "od-test-token".into(),
                root: "/Vault".into(),
            },
            RemoteConfig::Dropbox {
                access_token: "sl.test-token".into(),
                root: "/Apps/LimeVault".into(),
            },
            RemoteConfig::B2 {
                application_key_id: "0011223344".into(),
                application_key: "K001secret".into(),
                bucket: "pv-backup".into(),
                bucket_id: "bkt123".into(),
                root: "/vault".into(),
            },
            RemoteConfig::Oss {
                endpoint: "https://oss-cn-hangzhou.aliyuncs.com".into(),
                bucket: "pv-oss".into(),
                access_key_id: "LTAI_test".into(),
                access_key_secret: "secret_test".into(),
                root: "/vault".into(),
            },
        ];

        for cfg in configs {
            let encoded = postcard::to_allocvec(&cfg).unwrap();
            let decoded: RemoteConfig = postcard::from_bytes(&encoded).unwrap();
            assert_eq!(cfg, decoded);
            assert!(!cfg.display_summary().is_empty());
            assert!(cfg.build_operator().is_ok());
        }

        assert!(
            RemoteConfig::GDrive {
                access_token: "  ".into(),
                root: "/".into()
            }
            .build_operator()
            .is_err()
        );
        assert!(
            RemoteConfig::OneDrive {
                access_token: "".into(),
                root: "/".into()
            }
            .build_operator()
            .is_err()
        );
        assert!(
            RemoteConfig::Dropbox {
                access_token: "".into(),
                root: "/".into()
            }
            .build_operator()
            .is_err()
        );
        assert!(
            RemoteConfig::Oss {
                endpoint: "".into(),
                bucket: "b".into(),
                access_key_id: "a".into(),
                access_key_secret: "s".into(),
                root: "/".into(),
            }
            .build_operator()
            .is_err()
        );
    }

    #[tokio::test]
    async fn s3_operator_installs_default_http_transport_and_sends_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut read_total = 0;
            loop {
                let n = socket.read(&mut buf[read_total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                read_total += n;
                if buf[..read_total].windows(4).any(|w| w == b"\r\n\r\n") || read_total == buf.len()
                {
                    break;
                }
            }
            socket
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..read_total])
                .lines()
                .next()
                .unwrap_or_default()
                .to_string()
        });

        let op = RemoteConfig::S3 {
            endpoint: format!("http://{addr}/test-bucket/"),
            region: " auto ".into(),
            bucket: " test-bucket ".into(),
            access_key_id: " test-ak ".into(),
            secret_access_key: " test-sk ".into(),
            root: "/".into(),
        }
        .build_operator()
        .unwrap();

        let exists = op.exists("probe").await.unwrap();
        assert!(!exists);
        let req_line = server.await.unwrap();
        assert!(
            req_line.starts_with("HEAD /test-bucket/probe "),
            "unexpected request: {req_line}"
        );

        // Reject bare scheme-only endpoint and empty credentials
        for bad in [
            ("https://", "ak", "sk"),
            ("https://r2.example.com", "", "sk"),
            ("https://r2.example.com", "ak", "  "),
        ] {
            assert!(
                RemoteConfig::S3 {
                    endpoint: bad.0.into(),
                    region: "auto".into(),
                    bucket: "b".into(),
                    access_key_id: bad.1.into(),
                    secret_access_key: bad.2.into(),
                    root: "/".into(),
                }
                .build_operator()
                .is_err()
            );
        }
    }
}
