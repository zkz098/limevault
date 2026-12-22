use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::runtime::Runtime;
use uuid::Uuid;
use vault_store::Vault;
use vault_sync::{
    RemoteConfig, SyncEngine, SyncMode, SyncPreferences, SyncReport, clone_from_remote,
    discover_lan_peers, load_remote_config, load_sync_preferences, save_remote_config,
    save_sync_preferences, sync_with_p2p_peer,
};

use crate::error::MobileError;
use crate::types::{
    P2pPeerInfo, RemoteSyncConfig, SyncPrefsDto, SyncProgressDto, SyncProgressListener, SyncResult,
};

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
        RemoteSyncConfig::GDrive { access_token, root } => {
            RemoteConfig::GDrive { access_token, root }
        }
        RemoteSyncConfig::OneDrive { access_token, root } => {
            RemoteConfig::OneDrive { access_token, root }
        }
        RemoteSyncConfig::Dropbox { access_token, root } => {
            RemoteConfig::Dropbox { access_token, root }
        }
        RemoteSyncConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        } => RemoteConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        },
        RemoteSyncConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        } => RemoteConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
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
        RemoteConfig::GDrive { access_token, root } => {
            RemoteSyncConfig::GDrive { access_token, root }
        }
        RemoteConfig::OneDrive { access_token, root } => {
            RemoteSyncConfig::OneDrive { access_token, root }
        }
        RemoteConfig::Dropbox { access_token, root } => {
            RemoteSyncConfig::Dropbox { access_token, root }
        }
        RemoteConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        } => RemoteSyncConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        },
        RemoteConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        } => RemoteSyncConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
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

pub(crate) fn shared_runtime() -> Result<&'static Runtime, MobileError> {
    static SHARED_RUNTIME: OnceLock<Runtime> = OnceLock::new();
    if let Some(rt) = SHARED_RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| MobileError::Internal {
            reason: format!("failed to create tokio runtime: {e}"),
        })?;
    Ok(SHARED_RUNTIME.get_or_init(|| rt))
}

pub async fn run_sync(
    vault: Arc<Vault>,
    cancel: Option<Arc<AtomicBool>>,
    listener: Option<Arc<dyn SyncProgressListener>>,
) -> Result<SyncResult, MobileError> {
    let remote = load_remote_config(&vault)?.ok_or_else(|| MobileError::InvalidArgument {
        reason: "remote sync is not configured".into(),
    })?;
    if let Some(ref flag) = cancel {
        flag.store(false, Ordering::SeqCst);
    }
    let engine = SyncEngine::from_config(vault, &remote)?;
    let report = engine
        .sync_with_progress(cancel, move |p| {
            if let Some(ref cb) = listener {
                cb.on_progress(SyncProgressDto::from_progress(None, p));
            }
        })
        .await?;
    Ok(to_sync_result(report))
}

pub fn discover_lan_p2p(vault: &Vault, timeout_secs: u32) -> Result<Vec<P2pPeerInfo>, MobileError> {
    if vault.is_decoy() {
        return Err(MobileError::InvalidArgument {
            reason: "LAN P2P sync is disabled in decoy sessions".into(),
        });
    }
    let vid = vault.vault_id();
    let did = vault.device_id()?;
    let peers = discover_lan_peers(
        &vid,
        &did,
        Duration::from_secs(u64::from(timeout_secs.max(1))),
    )?;
    Ok(peers
        .into_iter()
        .map(|p| P2pPeerInfo {
            device_id_hex: p.device_id_hex,
            addr: p.addr.to_string(),
            instance_name: p.instance_name,
        })
        .collect())
}

pub async fn sync_p2p(vault: Arc<Vault>, peer_addr: String) -> Result<SyncResult, MobileError> {
    if vault.is_decoy() {
        return Err(MobileError::InvalidArgument {
            reason: "LAN P2P sync is disabled in decoy sessions".into(),
        });
    }
    let addr: SocketAddr = peer_addr
        .trim()
        .parse()
        .map_err(|_| MobileError::InvalidArgument {
            reason: format!("invalid peer socket address: {peer_addr}"),
        })?;
    let report = sync_with_p2p_peer(vault, addr).await?;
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

pub fn load_sync_prefs(vault: &Vault) -> Result<SyncPrefsDto, MobileError> {
    let p = load_sync_preferences(vault)?;
    Ok(SyncPrefsDto {
        on_demand: matches!(p.mode, SyncMode::OnDemand),
        auto_sync_interval_secs: p.auto_sync_interval_secs,
        local_cache_limit_mb: p.local_cache_limit_mb,
    })
}

pub fn save_sync_prefs(vault: &Vault, dto: SyncPrefsDto) -> Result<(), MobileError> {
    let prefs = SyncPreferences {
        mode: if dto.on_demand {
            SyncMode::OnDemand
        } else {
            SyncMode::Full
        },
        auto_sync_interval_secs: dto.auto_sync_interval_secs,
        local_cache_limit_mb: dto.local_cache_limit_mb,
    };
    save_sync_preferences(vault, &prefs)?;
    Ok(())
}

pub async fn hydrate_file_from_remote(
    vault: Arc<Vault>,
    file_id: Uuid,
) -> Result<u64, MobileError> {
    let remote = load_remote_config(&vault)?.ok_or_else(|| MobileError::InvalidArgument {
        reason: "remote sync is not configured".into(),
    })?;
    let engine = SyncEngine::from_config(vault, &remote)?;
    Ok(engine.hydrate_file(file_id).await?)
}

pub use crate::lan_drop_client::push_file_to_lan_drop;
