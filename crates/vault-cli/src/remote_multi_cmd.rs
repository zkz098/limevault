//! CLI subcommands for OAuth2 PKCE login, multi-remote (3-2-1) profiles, and transfer policy.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Subcommand;
use vault_store::Vault;
use vault_sync::{
    OAuthProvider, RemoteConfig, RemoteProfile, RemoteRole, SyncRuntimeEnv,
    complete_pkce_loopback_flow, load_remote_profiles, load_transfer_policy, remove_remote_profile,
    save_remote_profiles, save_transfer_policy, set_primary_remote, start_pkce_loopback_flow,
    sync_all_remotes, upsert_remote_profile,
};

use crate::remote::RemoteArgs;

#[derive(Debug, Subcommand)]
pub enum ProfileAction {
    /// List all configured remote profiles (Primary + Backup 3-2-1 targets)
    List {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Add or update a named remote profile
    Add {
        vault_dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "backup")]
        role: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
        #[command(flatten)]
        remote: Box<RemoteArgs>,
    },
    /// Remove a remote profile by ID
    Remove {
        vault_dir: PathBuf,
        profile_id: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Promote a remote profile to Primary
    SetPrimary {
        vault_dir: PathBuf,
        profile_id: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Enable or disable a remote profile
    Toggle {
        vault_dir: PathBuf,
        profile_id: String,
        #[arg(long)]
        enabled: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub fn run_profile(action: ProfileAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ProfileAction::List {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let profiles = load_remote_profiles(&vault)?;
            if profiles.is_empty() {
                println!("No remote profiles configured.");
                return Ok(());
            }
            for p in profiles {
                let oauth_tag = p
                    .oauth
                    .as_ref()
                    .map(|b| {
                        if b.can_refresh() {
                            " [OAuth2 auto-refresh]"
                        } else {
                            " [OAuth2 token]"
                        }
                    })
                    .unwrap_or("");
                let status = if p.enabled { "enabled" } else { "disabled" };
                println!(
                    "{} | {} | {} | {} | {}{}",
                    p.id,
                    p.role.as_str(),
                    status,
                    p.name,
                    p.config.display_summary(),
                    oauth_tag
                );
            }
        }
        ProfileAction::Add {
            vault_dir,
            name,
            role,
            password,
            remote,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let cfg = (*remote).into_remote_config()?;
            let role = RemoteRole::parse_str(&role)?;
            let profile = RemoteProfile::new(name, role, cfg);
            let id = profile.id.clone();
            upsert_remote_profile(&vault, profile)?;
            println!("Saved remote profile {id} ({})", role.as_str());
        }
        ProfileAction::Remove {
            vault_dir,
            profile_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if remove_remote_profile(&vault, &profile_id)? {
                println!("Removed remote profile {profile_id}");
            } else {
                println!("Remote profile not found: {profile_id}");
            }
        }
        ProfileAction::SetPrimary {
            vault_dir,
            profile_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if set_primary_remote(&vault, &profile_id)? {
                println!("Promoted {profile_id} to Primary remote");
            } else {
                println!("Remote profile not found: {profile_id}");
            }
        }
        ProfileAction::Toggle {
            vault_dir,
            profile_id,
            enabled,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let mut profiles = load_remote_profiles(&vault)?;
            let Some(p) = profiles.iter_mut().find(|p| p.id == profile_id) else {
                return Err(format!("remote profile not found: {profile_id}").into());
            };
            p.enabled = enabled;
            save_remote_profiles(&vault, &profiles)?;
            println!(
                "Remote profile {profile_id} is now {}",
                if enabled { "enabled" } else { "disabled" }
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_oauth_login(
    vault_dir: &PathBuf,
    provider_raw: &str,
    client_id: String,
    client_secret: Option<String>,
    name: Option<String>,
    role_raw: &str,
    remote_root: String,
    port: u16,
    timeout_secs: u64,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let provider = OAuthProvider::parse_str(provider_raw)?;
    let role = RemoteRole::parse_str(role_raw)?;
    let rt = tokio::runtime::Runtime::new()?;
    let bundle = rt.block_on(async {
        let pending =
            start_pkce_loopback_flow(provider, client_id, client_secret, port, None).await?;
        println!(
            "Open this URL in your browser to authorize {}:\n{}\n",
            provider.display_name(),
            pending.authorize_url
        );
        println!(
            "Waiting for loopback callback on {}...",
            pending.redirect_uri
        );
        complete_pkce_loopback_flow(pending, Duration::from_secs(timeout_secs.max(15)), None).await
    })?;

    let cfg = match provider {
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
    let profile_name = name.unwrap_or_else(|| provider.display_name().to_string());
    let can_refresh = bundle.can_refresh();
    let profile = RemoteProfile::new(profile_name, role, cfg).with_oauth(bundle);
    let id = profile.id.clone();
    upsert_remote_profile(&vault, profile)?;
    println!(
        "Authorized {} and saved profile {id} (auto-refresh={})",
        provider.display_name(),
        can_refresh
    );
    Ok(())
}

pub fn run_sync_all(
    vault_dir: &PathBuf,
    metered: bool,
    on_battery: bool,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Arc::new(Vault::open_with_password(vault_dir, password.as_bytes())?);
    let env = SyncRuntimeEnv {
        on_metered_network: metered,
        is_charging: !on_battery,
    };
    let rt = tokio::runtime::Runtime::new()?;
    let report = rt.block_on(sync_all_remotes(vault, env, None, |_, _| {}))?;
    for o in &report.outcomes {
        let refresh_note = if o.token_refreshed {
            " [token refreshed]"
        } else {
            ""
        };
        match &o.result {
            Ok(rep) => println!(
                "OK   [{}] {}{}: +{}↑ / +{}↓ chunks, {} upserted, {} deleted",
                o.role.as_str(),
                o.profile_name,
                refresh_note,
                rep.uploaded_chunks,
                rep.downloaded_chunks,
                rep.upserted_files,
                rep.deleted_files
            ),
            Err(err) => eprintln!(
                "FAIL [{}] {}{}: {}",
                o.role.as_str(),
                o.profile_name,
                refresh_note,
                err
            ),
        }
    }
    if report.failed_count() > 0 {
        return Err(format!(
            "{} remote(s) failed during 3-2-1 sync",
            report.failed_count()
        )
        .into());
    }
    Ok(())
}

pub fn run_policy(
    vault_dir: &PathBuf,
    max_upload_kbps: Option<u32>,
    max_download_kbps: Option<u32>,
    wifi_only: Option<bool>,
    charging_only: Option<bool>,
    concurrency: Option<u8>,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_password(vault_dir, password.as_bytes())?;
    let mut policy = load_transfer_policy(&vault)?;
    if let Some(v) = max_upload_kbps {
        policy.max_upload_kbps = v;
    }
    if let Some(v) = max_download_kbps {
        policy.max_download_kbps = v;
    }
    if let Some(v) = wifi_only {
        policy.wifi_only = v;
    }
    if let Some(v) = charging_only {
        policy.charging_only = v;
    }
    if let Some(v) = concurrency {
        policy.max_concurrency = v;
    }
    save_transfer_policy(&vault, &policy)?;
    println!(
        "Transfer policy: upload={} KiB/s, download={} KiB/s, wifi_only={}, charging_only={}, concurrency={}",
        policy.max_upload_kbps,
        policy.max_download_kbps,
        policy.wifi_only,
        policy.charging_only,
        policy.effective_concurrency()
    );
    Ok(())
}
