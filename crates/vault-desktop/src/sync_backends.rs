//! Mapping between Slint `SyncModal` / `SyncState` fields and `vault_sync::RemoteConfig`.

use std::path::PathBuf;

use slint::ComponentHandle;
use vault_sync::{RemoteConfig, SyncPhase, SyncProgress};

use crate::{
    MainWindow, SyncState,
    gallery_model::format_bytes,
    i18n::{tr, tr_fmt},
};

pub fn populate_ui_from_config(ui: &MainWindow, cfg: &RemoteConfig) {
    let ss = ui.global::<SyncState>();
    match cfg {
        RemoteConfig::Fs { root } => {
            ui.set_sync_backend_mode(0);
            ui.set_sync_fs_root(root.display().to_string().into());
        }
        RemoteConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        } => {
            ui.set_sync_backend_mode(1);
            ui.set_sync_webdav_endpoint(endpoint.clone().into());
            ui.set_sync_webdav_user(username.clone().into());
            ui.set_sync_webdav_password(password.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        } => {
            ui.set_sync_backend_mode(2);
            ui.set_sync_s3_endpoint(endpoint.clone().into());
            ui.set_sync_s3_region(region.clone().into());
            ui.set_sync_s3_bucket(bucket.clone().into());
            ui.set_sync_s3_access_key(access_key_id.clone().into());
            ui.set_sync_s3_secret_key(secret_access_key.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::GDrive { access_token, root } => {
            ui.set_sync_backend_mode(3);
            ss.set_cloud_access_token(access_token.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::OneDrive { access_token, root } => {
            ui.set_sync_backend_mode(4);
            ss.set_cloud_access_token(access_token.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::Dropbox { access_token, root } => {
            ui.set_sync_backend_mode(5);
            ss.set_cloud_access_token(access_token.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        } => {
            ui.set_sync_backend_mode(6);
            ui.set_sync_s3_bucket(bucket.clone().into());
            ss.set_b2_bucket_id(bucket_id.clone().into());
            ui.set_sync_s3_access_key(application_key_id.clone().into());
            ui.set_sync_s3_secret_key(application_key.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        } => {
            ui.set_sync_backend_mode(7);
            ui.set_sync_s3_endpoint(endpoint.clone().into());
            ui.set_sync_s3_bucket(bucket.clone().into());
            ui.set_sync_s3_access_key(access_key_id.clone().into());
            ui.set_sync_s3_secret_key(access_key_secret.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
    }
}

pub fn build_config_from_ui(ui: &MainWindow) -> Result<RemoteConfig, String> {
    let ss = ui.global::<SyncState>();
    let remote_root = ui.get_sync_remote_root().to_string();
    match ui.get_sync_backend_mode() {
        0 => {
            let root = ui.get_sync_fs_root().to_string();
            if root.trim().is_empty() {
                return Err(tr("Please select a remote sync folder.").into());
            }
            Ok(RemoteConfig::Fs {
                root: PathBuf::from(root.trim()),
            })
        }
        1 => {
            let endpoint = ui.get_sync_webdav_endpoint().to_string();
            if endpoint.trim().is_empty() {
                return Err(tr("WebDAV endpoint URL is required.").into());
            }
            Ok(RemoteConfig::WebDav {
                endpoint: endpoint.trim().to_string(),
                username: ui.get_sync_webdav_user().to_string(),
                password: ui.get_sync_webdav_password().to_string(),
                root: remote_root,
            })
        }
        2 => build_s3_from_ui(ui, remote_root),
        3..=5 => build_oauth_cloud_from_ui(ui.get_sync_backend_mode(), &ss, remote_root),
        6 => {
            let bucket = ui.get_sync_s3_bucket().to_string();
            if bucket.trim().is_empty() {
                return Err(tr("Bucket name is required.").into());
            }
            Ok(RemoteConfig::B2 {
                application_key_id: ui.get_sync_s3_access_key().to_string(),
                application_key: ui.get_sync_s3_secret_key().to_string(),
                bucket: bucket.trim().to_string(),
                bucket_id: ss.get_b2_bucket_id().to_string().trim().to_string(),
                root: remote_root,
            })
        }
        7 => {
            let endpoint = ui.get_sync_s3_endpoint().to_string();
            let bucket = ui.get_sync_s3_bucket().to_string();
            if endpoint.trim().is_empty() || bucket.trim().is_empty() {
                return Err(tr("OSS endpoint and bucket name are required.").into());
            }
            Ok(RemoteConfig::Oss {
                endpoint: endpoint.trim().to_string(),
                bucket: bucket.trim().to_string(),
                access_key_id: ui.get_sync_s3_access_key().to_string(),
                access_key_secret: ui.get_sync_s3_secret_key().to_string(),
                root: remote_root,
            })
        }
        _ => Err(tr("Unsupported sync backend mode.").into()),
    }
}

fn build_s3_from_ui(ui: &MainWindow, root: String) -> Result<RemoteConfig, String> {
    let bucket = ui.get_sync_s3_bucket().to_string();
    if bucket.trim().is_empty() {
        return Err(tr("S3 bucket name is required.").into());
    }
    Ok(RemoteConfig::S3 {
        endpoint: ui.get_sync_s3_endpoint().to_string().trim().to_string(),
        region: ui.get_sync_s3_region().to_string(),
        bucket: bucket.trim().to_string(),
        access_key_id: ui.get_sync_s3_access_key().to_string(),
        secret_access_key: ui.get_sync_s3_secret_key().to_string(),
        root,
    })
}

fn build_oauth_cloud_from_ui(
    mode: i32,
    ss: &SyncState<'_>,
    root: String,
) -> Result<RemoteConfig, String> {
    let token = ss.get_cloud_access_token().to_string();
    if token.trim().is_empty() {
        return Err(tr("OAuth2 access token is required.").into());
    }
    let access_token = token.trim().to_string();
    match mode {
        3 => Ok(RemoteConfig::GDrive { access_token, root }),
        4 => Ok(RemoteConfig::OneDrive { access_token, root }),
        _ => Ok(RemoteConfig::Dropbox { access_token, root }),
    }
}

pub(crate) fn ratio_to_percent(ratio: f32) -> i32 {
    (ratio.clamp(0.0, 1.0) * 100.0).round() as i32
}

pub(crate) fn format_progress_label(p: SyncProgress) -> String {
    let transferred = format_bytes(p.bytes_transferred);
    match p.phase {
        SyncPhase::Preparing => tr("Preparing encrypted sync...").to_string(),
        SyncPhase::Uploading => tr_fmt(
            "Uploading chunks {}/{} ({})",
            &[&p.done, &p.total, &transferred],
        ),
        SyncPhase::PullingLogs => {
            tr_fmt("Pulling encrypted peer logs {}/{}...", &[&p.done, &p.total])
        }
        SyncPhase::Downloading => tr_fmt(
            "Downloading chunks {}/{} ({})",
            &[&p.done, &p.total, &transferred],
        ),
        SyncPhase::Applying => tr("Applying converged metadata...").to_string(),
        SyncPhase::Done => tr("Sync complete").to_string(),
    }
}
