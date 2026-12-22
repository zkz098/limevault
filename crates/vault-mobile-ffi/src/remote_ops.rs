//! Multi-remote (3-2-1), OAuth2 PKCE, and transfer policy operations for Mobile FFI.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use vault_store::Vault;
use vault_sync::{
    OAuthProvider, PkceChallenge, RemoteConfig, RemoteProfile, RemoteRole, SyncRuntimeEnv,
    TransferPolicy, build_authorize_url, exchange_authorization_code, load_remote_profiles,
    load_transfer_policy, remove_remote_profile, save_transfer_policy, set_primary_remote,
    sync_all_remotes, upsert_remote_profile,
};

use crate::error::MobileError;
use crate::session::VaultSession;
use crate::sync_ops::{from_remote_config, shared_runtime, to_remote_config, to_sync_result};
use crate::types::{
    MultiSyncResultDto, OAuthStartDto, RemoteProfileDto, RemoteSyncConfig, RemoteSyncOutcomeDto,
    SyncProgressDto, SyncProgressListener, SyncRuntimeEnvDto, TransferPolicyDto,
};

pub fn load_policy(vault: &Vault) -> Result<TransferPolicyDto, MobileError> {
    let p = load_transfer_policy(vault)?;
    Ok(TransferPolicyDto {
        max_upload_kbps: p.max_upload_kbps,
        max_download_kbps: p.max_download_kbps,
        wifi_only: p.wifi_only,
        charging_only: p.charging_only,
        max_concurrency: p.max_concurrency,
    })
}

pub fn save_policy(vault: &Vault, dto: TransferPolicyDto) -> Result<(), MobileError> {
    let policy = TransferPolicy {
        max_upload_kbps: dto.max_upload_kbps,
        max_download_kbps: dto.max_download_kbps,
        wifi_only: dto.wifi_only,
        charging_only: dto.charging_only,
        max_concurrency: dto.max_concurrency,
    };
    save_transfer_policy(vault, &policy)?;
    Ok(())
}

pub fn list_profiles(vault: &Vault) -> Result<Vec<RemoteProfileDto>, MobileError> {
    let profiles = load_remote_profiles(vault)?;
    Ok(profiles
        .into_iter()
        .map(|p| RemoteProfileDto {
            id: p.id,
            name: p.name,
            is_primary: p.role == RemoteRole::Primary,
            enabled: p.enabled,
            summary: p.config.display_summary(),
            has_oauth_refresh: p.oauth.as_ref().is_some_and(|b| b.can_refresh()),
            last_sync_unix: p.last_sync_unix,
            last_error: p.last_error,
            config: from_remote_config(p.config),
        })
        .collect())
}

pub fn upsert_profile(
    vault: &Vault,
    id: Option<String>,
    name: String,
    is_primary: bool,
    enabled: bool,
    config: RemoteSyncConfig,
) -> Result<String, MobileError> {
    let role = if is_primary {
        RemoteRole::Primary
    } else {
        RemoteRole::Backup
    };
    let remote_cfg = to_remote_config(config);
    let existing_oauth = id.as_deref().and_then(|pid| {
        load_remote_profiles(vault)
            .ok()?
            .into_iter()
            .find(|p| p.id == pid)
            .and_then(|p| p.oauth)
    });
    let mut profile = RemoteProfile::new(name, role, remote_cfg);
    if let Some(existing_id) = id.filter(|s| !s.trim().is_empty()) {
        profile.id = existing_id;
    }
    profile.enabled = enabled;
    profile.oauth = existing_oauth;
    let out_id = profile.id.clone();
    upsert_remote_profile(vault, profile)?;
    Ok(out_id)
}

pub fn delete_profile(vault: &Vault, profile_id: &str) -> Result<bool, MobileError> {
    Ok(remove_remote_profile(vault, profile_id)?)
}

pub fn promote_profile(vault: &Vault, profile_id: &str) -> Result<bool, MobileError> {
    Ok(set_primary_remote(vault, profile_id)?)
}

pub async fn run_sync_all(
    vault: Arc<Vault>,
    env: SyncRuntimeEnvDto,
    cancel: Option<Arc<AtomicBool>>,
    listener: Option<Arc<dyn SyncProgressListener>>,
) -> Result<MultiSyncResultDto, MobileError> {
    if let Some(ref flag) = cancel {
        flag.store(false, Ordering::SeqCst);
    }
    let runtime_env = SyncRuntimeEnv {
        on_metered_network: env.on_metered_network,
        is_charging: env.is_charging,
    };
    let report = sync_all_remotes(vault, runtime_env, cancel, move |name, p| {
        if let Some(ref cb) = listener {
            cb.on_progress(SyncProgressDto::from_progress(Some(name.to_string()), p));
        }
    })
    .await?;
    let succeeded_count = report.succeeded_count() as u32;
    let failed_count = report.failed_count() as u32;
    let outcomes = report
        .outcomes
        .into_iter()
        .map(|o| match o.result {
            Ok(rep) => RemoteSyncOutcomeDto {
                profile_id: o.profile_id,
                profile_name: o.profile_name,
                is_primary: o.role == RemoteRole::Primary,
                token_refreshed: o.token_refreshed,
                ok: true,
                error: None,
                result: Some(to_sync_result(rep)),
            },
            Err(err) => RemoteSyncOutcomeDto {
                profile_id: o.profile_id,
                profile_name: o.profile_name,
                is_primary: o.role == RemoteRole::Primary,
                token_refreshed: o.token_refreshed,
                ok: false,
                error: Some(err),
                result: None,
            },
        })
        .collect();
    Ok(MultiSyncResultDto {
        outcomes,
        succeeded_count,
        failed_count,
    })
}

#[uniffi::export]
impl VaultSession {
    pub fn get_transfer_policy(&self) -> Result<TransferPolicyDto, MobileError> {
        self.ensure_open()?;
        load_policy(&self.vault)
    }

    pub fn set_transfer_policy(&self, policy: TransferPolicyDto) -> Result<(), MobileError> {
        self.ensure_open()?;
        save_policy(&self.vault, policy)
    }

    pub fn list_remote_profiles(&self) -> Result<Vec<RemoteProfileDto>, MobileError> {
        self.ensure_open()?;
        list_profiles(&self.vault)
    }

    pub fn upsert_remote_profile(
        &self,
        id: Option<String>,
        name: String,
        is_primary: bool,
        enabled: bool,
        config: RemoteSyncConfig,
    ) -> Result<String, MobileError> {
        self.ensure_open()?;
        upsert_profile(&self.vault, id, name, is_primary, enabled, config)
    }

    pub fn remove_remote_profile(&self, profile_id: String) -> Result<bool, MobileError> {
        self.ensure_open()?;
        delete_profile(&self.vault, &profile_id)
    }

    pub fn set_primary_remote_profile(&self, profile_id: String) -> Result<bool, MobileError> {
        self.ensure_open()?;
        promote_profile(&self.vault, &profile_id)
    }

    pub fn sync_all_remotes(
        &self,
        env: SyncRuntimeEnvDto,
    ) -> Result<MultiSyncResultDto, MobileError> {
        self.ensure_open()?;
        let vault = Arc::clone(&self.vault);
        let cancel = Arc::clone(&self.sync_cancel);
        let lock = Arc::clone(&self.sync_lock);
        shared_runtime()?.block_on(async {
            let _guard = lock.lock().await;
            run_sync_all(vault, env, Some(cancel), None).await
        })
    }

    pub fn sync_all_remotes_with_progress(
        &self,
        env: SyncRuntimeEnvDto,
        listener: Arc<dyn SyncProgressListener>,
    ) -> Result<MultiSyncResultDto, MobileError> {
        self.ensure_open()?;
        let vault = Arc::clone(&self.vault);
        let cancel = Arc::clone(&self.sync_cancel);
        let lock = Arc::clone(&self.sync_lock);
        shared_runtime()?.block_on(async {
            let _guard = lock.lock().await;
            run_sync_all(vault, env, Some(cancel), Some(listener)).await
        })
    }

    pub fn start_oauth_pkce(
        &self,
        provider: String,
        client_id: String,
        redirect_uri: String,
    ) -> Result<OAuthStartDto, MobileError> {
        self.ensure_open()?;
        build_oauth_start(&provider, &client_id, &redirect_uri)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_oauth_pkce(
        &self,
        provider: String,
        client_id: String,
        client_secret: Option<String>,
        redirect_uri: String,
        code: String,
        code_verifier: String,
        profile_name: String,
        is_primary: bool,
        remote_root: String,
    ) -> Result<String, MobileError> {
        self.ensure_open()?;
        let vault = Arc::clone(&self.vault);
        shared_runtime()?.block_on(complete_oauth_and_save_profile(
            vault,
            &provider,
            &client_id,
            client_secret,
            &redirect_uri,
            &code,
            &code_verifier,
            profile_name,
            is_primary,
            remote_root,
        ))
    }
}

pub fn build_oauth_start(
    provider: &str,
    client_id: &str,
    redirect_uri: &str,
) -> Result<OAuthStartDto, MobileError> {
    let prov = OAuthProvider::parse_str(provider)?;
    let pkce = PkceChallenge::generate();
    let authorize_url = build_authorize_url(prov, client_id, redirect_uri, &pkce)?;
    Ok(OAuthStartDto {
        authorize_url,
        code_verifier: pkce.code_verifier,
        state: pkce.state,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn complete_oauth_and_save_profile(
    vault: Arc<Vault>,
    provider: &str,
    client_id: &str,
    client_secret: Option<String>,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
    profile_name: String,
    is_primary: bool,
    remote_root: String,
) -> Result<String, MobileError> {
    let prov = OAuthProvider::parse_str(provider)?;
    let bundle = exchange_authorization_code(
        prov,
        client_id,
        client_secret.as_deref(),
        redirect_uri,
        code,
        code_verifier,
        None,
    )
    .await?;
    let cfg = match prov {
        OAuthProvider::GDrive => RemoteConfig::GDrive {
            access_token: bundle.access_token.clone(),
            root: remote_root,
        },
        OAuthProvider::OneDrive => RemoteConfig::OneDrive {
            access_token: bundle.access_token.clone(),
            root: remote_root,
        },
        OAuthProvider::Dropbox => RemoteConfig::Dropbox {
            access_token: bundle.access_token.clone(),
            root: remote_root,
        },
    };
    let role = if is_primary {
        RemoteRole::Primary
    } else {
        RemoteRole::Backup
    };
    let profile = RemoteProfile::new(profile_name, role, cfg).with_oauth(bundle);
    let id = profile.id.clone();
    upsert_remote_profile(&vault, profile)?;
    Ok(id)
}
