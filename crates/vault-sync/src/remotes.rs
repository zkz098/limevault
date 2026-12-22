//! Multi-remote synchronization profiles (3-2-1 backup orchestration) & OAuth2 auto-refresh.

use std::sync::{Arc, atomic::AtomicBool};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_store::Vault;

use crate::{
    config::{RemoteConfig, load_remote_config, save_remote_config},
    engine::{SyncEngine, SyncReport},
    error::SyncError,
    oauth::{DEFAULT_REFRESH_LEEWAY_SECS, OAuthProvider, OAuthTokenBundle, refresh_access_token},
    policy::{SyncRuntimeEnv, load_transfer_policy},
    progress::{SyncProgress, check_cancelled},
    remote_cache::remove_profile_sync_cache,
};

const REMOTE_PROFILES_KEY: &str = "remote_profiles_v1";

/// Role of a configured remote backend in a 3-2-1 multi-remote backup topology.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteRole {
    /// Primary bidirectional sync remote (synced first, also used for on-demand hydration).
    #[default]
    Primary,
    /// Secondary/offsite cold-backup mirror synced after Primary in 3-2-1 runs.
    Backup,
}

impl RemoteRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Backup => "backup",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, SyncError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "primary" | "main" => Ok(Self::Primary),
            "backup" | "secondary" | "mirror" => Ok(Self::Backup),
            other => Err(SyncError::Config(format!(
                "unknown remote role '{other}' (use primary or backup)"
            ))),
        }
    }
}

/// Named remote backend profile persisted encrypted inside `redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteProfile {
    pub id: String,
    pub name: String,
    pub role: RemoteRole,
    pub enabled: bool,
    pub config: RemoteConfig,
    pub oauth: Option<OAuthTokenBundle>,
    pub last_sync_unix: Option<i64>,
    pub last_error: Option<String>,
}

impl RemoteProfile {
    pub fn new(name: impl Into<String>, role: RemoteRole, config: RemoteConfig) -> Self {
        Self {
            id: Uuid::now_v7().to_string(),
            name: name.into(),
            role,
            enabled: true,
            config,
            oauth: None,
            last_sync_unix: None,
            last_error: None,
        }
    }

    pub fn with_oauth(mut self, bundle: OAuthTokenBundle) -> Self {
        apply_access_token_to_config(&mut self.config, &bundle.access_token);
        self.oauth = Some(bundle);
        self
    }

    pub fn oauth_provider(&self) -> Option<OAuthProvider> {
        match &self.config {
            RemoteConfig::GDrive { .. } => Some(OAuthProvider::GDrive),
            RemoteConfig::OneDrive { .. } => Some(OAuthProvider::OneDrive),
            RemoteConfig::Dropbox { .. } => Some(OAuthProvider::Dropbox),
            _ => None,
        }
    }
}

/// Per-remote outcome from a single or multi-remote sync run.
#[derive(Debug, Clone)]
pub struct RemoteSyncOutcome {
    pub profile_id: String,
    pub profile_name: String,
    pub role: RemoteRole,
    pub token_refreshed: bool,
    pub result: Result<SyncReport, String>,
}

/// Aggregated report across all enabled remotes in a 3-2-1 multi-remote sync run.
#[derive(Debug, Clone, Default)]
pub struct MultiSyncReport {
    pub outcomes: Vec<RemoteSyncOutcome>,
}

impl MultiSyncReport {
    pub fn succeeded_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.result.is_ok()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.result.is_err()).count()
    }

    pub fn is_all_ok(&self) -> bool {
        !self.outcomes.is_empty() && self.failed_count() == 0
    }

    pub fn total_uploaded_chunks(&self) -> u64 {
        self.outcomes
            .iter()
            .filter_map(|o| o.result.as_ref().ok())
            .map(|r| r.uploaded_chunks)
            .sum()
    }

    pub fn total_downloaded_chunks(&self) -> u64 {
        self.outcomes
            .iter()
            .filter_map(|o| o.result.as_ref().ok())
            .map(|r| r.downloaded_chunks)
            .sum()
    }

    pub fn is_noop(&self) -> bool {
        self.outcomes
            .iter()
            .filter_map(|o| o.result.as_ref().ok())
            .all(SyncReport::is_noop)
    }
}

/// Load all configured remote profiles from encrypted `redb`.
/// Automatically migrates a legacy single `remote_config_v1` entry if no profiles exist yet.
pub fn load_remote_profiles(vault: &Vault) -> Result<Vec<RemoteProfile>, SyncError> {
    if let Some(bytes) = vault.load_sync_meta_blob(REMOTE_PROFILES_KEY)? {
        let profiles: Vec<RemoteProfile> =
            postcard::from_bytes(&bytes).map_err(|e| SyncError::Serialization(e.to_string()))?;
        return Ok(profiles);
    }
    if let Some(legacy_cfg) = load_remote_config(vault)? {
        let migrated = RemoteProfile {
            id: "default".to_string(),
            name: legacy_cfg.display_summary(),
            role: RemoteRole::Primary,
            enabled: true,
            config: legacy_cfg,
            oauth: None,
            last_sync_unix: None,
            last_error: None,
        };
        return Ok(vec![migrated]);
    }
    Ok(Vec::new())
}

/// Persist the full list of remote profiles encrypted inside `redb`, keeping the primary
/// profile mirrored into legacy `remote_config_v1` for backward compatibility.
pub fn save_remote_profiles(vault: &Vault, profiles: &[RemoteProfile]) -> Result<(), SyncError> {
    let bytes =
        postcard::to_allocvec(profiles).map_err(|e| SyncError::Serialization(e.to_string()))?;
    vault.save_sync_meta_blob(REMOTE_PROFILES_KEY, &bytes)?;
    if let Some(primary) = profiles
        .iter()
        .find(|p| p.role == RemoteRole::Primary)
        .or_else(|| profiles.first())
    {
        save_remote_config(vault, &primary.config)?;
    } else {
        vault.delete_sync_meta_blob("remote_config_v1")?;
    }
    Ok(())
}

/// Insert or update a remote profile by `id`. If the upserted profile has `RemoteRole::Primary`,
/// any other profile previously marked `Primary` is demoted to `Backup`.
pub fn upsert_remote_profile(vault: &Vault, profile: RemoteProfile) -> Result<(), SyncError> {
    let mut profiles = load_remote_profiles(vault)?;
    if profile.role == RemoteRole::Primary {
        for p in &mut profiles {
            if p.id != profile.id && p.role == RemoteRole::Primary {
                p.role = RemoteRole::Backup;
            }
        }
    }
    if let Some(existing) = profiles.iter_mut().find(|p| p.id == profile.id) {
        *existing = profile;
    } else {
        let mut p = profile;
        if profiles.is_empty() {
            p.role = RemoteRole::Primary;
        }
        profiles.push(p);
    }
    save_remote_profiles(vault, &profiles)
}

/// Remove a remote profile by `id`. Returns `true` if a profile was removed.
pub fn remove_remote_profile(vault: &Vault, profile_id: &str) -> Result<bool, SyncError> {
    let mut profiles = load_remote_profiles(vault)?;
    let removed_fp = profiles
        .iter()
        .find(|p| p.id == profile_id)
        .map(|p| p.config.target_fingerprint());
    let Some(fp) = removed_fp else {
        return Ok(false);
    };
    profiles.retain(|p| p.id != profile_id);
    if !profiles.iter().any(|p| p.role == RemoteRole::Primary)
        && let Some(first) = profiles.first_mut()
    {
        first.role = RemoteRole::Primary;
    }
    save_remote_profiles(vault, &profiles)?;
    remove_profile_sync_cache(vault, profile_id, &fp)?;
    Ok(true)
}

/// Promote the specified profile to `RemoteRole::Primary` and demote all others to `Backup`.
pub fn set_primary_remote(vault: &Vault, profile_id: &str) -> Result<bool, SyncError> {
    let mut profiles = load_remote_profiles(vault)?;
    if !profiles.iter().any(|p| p.id == profile_id) {
        return Ok(false);
    }
    for p in &mut profiles {
        p.role = if p.id == profile_id {
            RemoteRole::Primary
        } else {
            RemoteRole::Backup
        };
    }
    save_remote_profiles(vault, &profiles)?;
    Ok(true)
}

/// Ensure a profile's OAuth2 access token is fresh before syncing.
/// If expiring and a `refresh_token` is present, refreshes it and persists the updated profile.
pub async fn ensure_fresh_profile_token(
    vault: &Arc<Vault>,
    profile: &mut RemoteProfile,
) -> Result<bool, SyncError> {
    let Some(bundle) = profile.oauth.as_ref() else {
        return Ok(false);
    };
    if !bundle.is_expiring(DEFAULT_REFRESH_LEEWAY_SECS) {
        return Ok(false);
    }
    if !bundle.can_refresh() {
        return Err(SyncError::OAuth(format!(
            "{} access token expired and cannot auto-refresh; please re-authorize",
            bundle.provider.display_name()
        )));
    }
    let refreshed = refresh_access_token(bundle).await?;
    apply_access_token_to_config(&mut profile.config, &refreshed.access_token);
    profile.oauth = Some(refreshed);
    let v_save = Arc::clone(vault);
    let p_clone = profile.clone();
    tokio::task::spawn_blocking(move || upsert_remote_profile(&v_save, p_clone))
        .await
        .map_err(|e| SyncError::Config(format!("save refreshed token panicked: {e}")))??;
    Ok(true)
}

/// Synchronize a single remote profile by `profile_id`, with automatic OAuth2 token refresh
/// and transfer policy enforcement.
pub async fn sync_profile<F>(
    vault: Arc<Vault>,
    profile_id: &str,
    env: SyncRuntimeEnv,
    cancel: Option<Arc<AtomicBool>>,
    on_progress: F,
) -> Result<RemoteSyncOutcome, SyncError>
where
    F: Fn(&str, SyncProgress) + Send + Sync + 'static,
{
    let pid = profile_id.to_string();
    let v_load = Arc::clone(&vault);
    let mut profile = tokio::task::spawn_blocking(move || {
        let policy = load_transfer_policy(&v_load)?;
        policy.check_allowed(&env)?;
        let profiles = load_remote_profiles(&v_load)?;
        profiles
            .into_iter()
            .find(|p| p.id == pid)
            .ok_or_else(|| SyncError::Config(format!("remote profile not found: {pid}")))
    })
    .await
    .map_err(|e| SyncError::Config(format!("load profile task panicked: {e}")))??;

    let cb = Arc::new(on_progress);
    Ok(run_single_profile_sync(&vault, &mut profile, env, cancel, cb).await)
}

/// Execute a 3-2-1 multi-remote synchronization across all enabled profiles:
/// Primary remote first (pulling latest peer updates), followed by all enabled Backup remotes.
pub async fn sync_all_remotes<F>(
    vault: Arc<Vault>,
    env: SyncRuntimeEnv,
    cancel: Option<Arc<AtomicBool>>,
    on_progress: F,
) -> Result<MultiSyncReport, SyncError>
where
    F: Fn(&str, SyncProgress) + Send + Sync + 'static,
{
    let v_load = Arc::clone(&vault);
    let mut enabled: Vec<RemoteProfile> = tokio::task::spawn_blocking(move || {
        let policy = load_transfer_policy(&v_load)?;
        policy.check_allowed(&env)?;
        let profiles = load_remote_profiles(&v_load)?;
        Ok::<_, SyncError>(profiles.into_iter().filter(|p| p.enabled).collect())
    })
    .await
    .map_err(|e| SyncError::Config(format!("load profiles task panicked: {e}")))??;

    if enabled.is_empty() {
        return Err(SyncError::Config(
            "no enabled remote sync profiles configured".into(),
        ));
    }

    // Primary first, then Backup remotes in configured order.
    enabled.sort_by_key(|p| match p.role {
        RemoteRole::Primary => 0u8,
        RemoteRole::Backup => 1u8,
    });

    let cb = Arc::new(on_progress);
    let mut outcomes = Vec::with_capacity(enabled.len());
    for mut profile in enabled {
        check_cancelled(&cancel)?;
        let outcome =
            run_single_profile_sync(&vault, &mut profile, env, cancel.clone(), Arc::clone(&cb))
                .await;
        outcomes.push(outcome);
    }
    Ok(MultiSyncReport { outcomes })
}

async fn run_single_profile_sync<F>(
    vault: &Arc<Vault>,
    profile: &mut RemoteProfile,
    env: SyncRuntimeEnv,
    cancel: Option<Arc<AtomicBool>>,
    on_progress: Arc<F>,
) -> RemoteSyncOutcome
where
    F: Fn(&str, SyncProgress) + Send + Sync + 'static,
{
    let token_refreshed = match ensure_fresh_profile_token(vault, profile).await {
        Ok(refreshed) => refreshed,
        Err(err) => {
            let msg = err.to_string();
            record_profile_status(vault, &profile.id, None, Some(msg.clone())).await;
            return RemoteSyncOutcome {
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                role: profile.role,
                token_refreshed: false,
                result: Err(msg),
            };
        }
    };

    let engine = match SyncEngine::from_config(Arc::clone(vault), &profile.config) {
        Ok(e) => e.with_profile_id(profile.id.clone()).with_runtime_env(env),
        Err(err) => {
            let msg = err.to_string();
            record_profile_status(vault, &profile.id, None, Some(msg.clone())).await;
            return RemoteSyncOutcome {
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                role: profile.role,
                token_refreshed,
                result: Err(msg),
            };
        }
    };

    let pname = profile.name.clone();
    let res = engine
        .sync_with_progress(cancel, move |p| on_progress(&pname, p))
        .await;
    match res {
        Ok(report) => {
            record_profile_status(vault, &profile.id, Some(Utc::now().timestamp()), None).await;
            RemoteSyncOutcome {
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                role: profile.role,
                token_refreshed,
                result: Ok(report),
            }
        }
        Err(err) => {
            let msg = err.to_string();
            record_profile_status(vault, &profile.id, None, Some(msg.clone())).await;
            RemoteSyncOutcome {
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                role: profile.role,
                token_refreshed,
                result: Err(msg),
            }
        }
    }
}

async fn record_profile_status(
    vault: &Arc<Vault>,
    profile_id: &str,
    last_sync: Option<i64>,
    last_error: Option<String>,
) {
    let v = Arc::clone(vault);
    let pid = profile_id.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut profiles) = load_remote_profiles(&v)
            && let Some(p) = profiles.iter_mut().find(|p| p.id == pid)
        {
            if let Some(ts) = last_sync {
                p.last_sync_unix = Some(ts);
            }
            p.last_error = last_error;
            let _ = save_remote_profiles(&v, &profiles);
        }
    })
    .await;
}

pub(crate) fn apply_access_token_to_config(cfg: &mut RemoteConfig, new_token: &str) {
    match cfg {
        RemoteConfig::GDrive { access_token, .. }
        | RemoteConfig::OneDrive { access_token, .. }
        | RemoteConfig::Dropbox { access_token, .. } => {
            *access_token = new_token.to_string();
        }
        _ => {}
    }
}
