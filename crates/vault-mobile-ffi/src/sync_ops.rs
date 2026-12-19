use std::path::PathBuf;
use std::sync::Arc;

use vault_store::Vault;
use vault_sync::{
    RemoteConfig, SyncEngine, SyncReport, clone_from_remote, load_remote_config, save_remote_config,
};

use crate::error::MobileError;
use crate::types::{RemoteSyncConfig, SyncResult};

pub fn to_remote_config(cfg: RemoteSyncConfig) -> RemoteConfig {
    match cfg {
        RemoteSyncConfig::Fs { root } => RemoteConfig::Fs {
            root: PathBuf::from(root),
        },
        RemoteSyncConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        } => RemoteConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        },
        RemoteSyncConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        } => RemoteConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        },
    }
}

pub fn from_remote_config(cfg: RemoteConfig) -> RemoteSyncConfig {
    match cfg {
        RemoteConfig::Fs { root } => RemoteSyncConfig::Fs {
            root: root.to_string_lossy().into_owned(),
        },
        RemoteConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        } => RemoteSyncConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        },
        RemoteConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        } => RemoteSyncConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        },
    }
}

pub fn to_sync_result(report: SyncReport) -> SyncResult {
    SyncResult {
        pushed_logs: report.pushed_logs,
        pulled_logs: report.pulled_logs,
        uploaded_chunks: report.uploaded_chunks,
        downloaded_chunks: report.downloaded_chunks,
        upserted_files: report.upserted_files,
        deleted_files: report.deleted_files,
    }
}

pub fn get_saved_remote(vault: &Vault) -> Result<Option<RemoteSyncConfig>, MobileError> {
    Ok(load_remote_config(vault)?.map(from_remote_config))
}

pub fn save_remote(vault: &Vault, cfg: RemoteSyncConfig) -> Result<(), MobileError> {
    let remote = to_remote_config(cfg);
    save_remote_config(vault, &remote)?;
    Ok(())
}

pub async fn run_sync(vault: Arc<Vault>) -> Result<SyncResult, MobileError> {
    let remote = load_remote_config(&vault)?.ok_or_else(|| MobileError::InvalidArgument {
        reason: "remote sync is not configured".into(),
    })?;
    let engine = SyncEngine::from_config(vault, &remote)?;
    let report = engine.sync().await?;
    Ok(to_sync_result(report))
}

pub async fn clone_remote_vault(
    local_dir: &str,
    password: &str,
    cfg: RemoteSyncConfig,
) -> Result<(Arc<Vault>, SyncResult), MobileError> {
    let remote = to_remote_config(cfg);
    let (vault, report) = clone_from_remote(local_dir, password.as_bytes(), &remote).await?;
    save_remote_config(&vault, &remote)?;
    Ok((vault, to_sync_result(report)))
}
