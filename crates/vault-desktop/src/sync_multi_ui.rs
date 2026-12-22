//! Desktop UI wiring for OAuth2 PKCE login, Multi-Remote (3-2-1) profiles, and Transfer Policy.

use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, VecModel};
use vault_store::Vault;
use vault_sync::{
    OAuthProvider, RemoteConfig, RemoteProfile, RemoteRole, SyncRuntimeEnv, TransferPolicy,
    complete_pkce_loopback_flow, load_remote_profiles, load_transfer_policy, remove_remote_profile,
    save_transfer_policy, set_primary_remote, start_pkce_loopback_flow, sync_all_remotes,
    upsert_remote_profile,
};

use crate::{
    MainWindow, RemoteProfileEntry, SyncState,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
    storage_ui::refresh_storage_analysis_ui,
    sync_backends::{
        build_config_from_ui, format_progress_label, populate_ui_from_config, ratio_to_percent,
    },
    workers,
};

/// Load multi-remote profiles and transfer policy into `SyncState`.
pub fn load_multi_sync_into_ui(ui: &MainWindow, vault: &Vault) {
    let ss = ui.global::<SyncState>();
    ss.set_oauth_busy(false);
    ss.set_oauth_status("".into());
    ss.set_oauth_error(false);
    if vault.is_decoy() {
        ss.set_remote_profiles(ModelRc::new(VecModel::<RemoteProfileEntry>::default()));
        ss.set_max_upload_kbps(0);
        ss.set_max_download_kbps(0);
        ss.set_wifi_only(false);
        ss.set_charging_only(false);
        ss.set_oauth_has_refresh(false);
        return;
    }

    let policy = load_transfer_policy(vault).unwrap_or_default();
    ss.set_max_upload_kbps(policy.max_upload_kbps as i32);
    ss.set_max_download_kbps(policy.max_download_kbps as i32);
    ss.set_wifi_only(policy.wifi_only);
    ss.set_charging_only(policy.charging_only);

    refresh_profiles_model(ui, vault);
}

pub fn refresh_profiles_model(ui: &MainWindow, vault: &Vault) {
    let ss = ui.global::<SyncState>();
    let profiles = load_remote_profiles(vault).unwrap_or_default();
    let has_primary_refresh = profiles
        .iter()
        .find(|p| p.role == RemoteRole::Primary)
        .and_then(|p| p.oauth.as_ref())
        .is_some_and(|b| b.can_refresh());
    ss.set_oauth_has_refresh(has_primary_refresh);

    let entries: Vec<RemoteProfileEntry> = profiles
        .into_iter()
        .map(|p| {
            let role_label = match p.role {
                RemoteRole::Primary => tr("Primary"),
                RemoteRole::Backup => tr("Backup"),
            };
            let status_note = match p.last_error {
                Some(err) => tr_fmt("Last error: {}", &[&err]),
                None if p.last_sync_unix.is_some() => tr("Synced").to_string(),
                None => String::new(),
            };
            RemoteProfileEntry {
                id: p.id.into(),
                name: p.name.into(),
                role_label: role_label.into(),
                summary: p.config.display_summary().into(),
                is_primary: p.role == RemoteRole::Primary,
                enabled: p.enabled,
                oauth_refresh: p.oauth.as_ref().is_some_and(|b| b.can_refresh()),
                status_note: status_note.into(),
            }
        })
        .collect();
    ss.set_remote_profiles(ModelRc::new(VecModel::from(entries)));
}

pub fn wire_multi_sync_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
) {
    wire_transfer_policy_cb(ui, Arc::clone(&vault_slot));
    wire_oauth_login_cb(ui, Arc::clone(&vault_slot), Arc::clone(&cancel_flag));
    wire_profile_crud_cbs(ui, Arc::clone(&vault_slot));
    wire_sync_all_cb(ui, vault_slot, cancel_flag, in_flight);
}

fn wire_transfer_policy_cb(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_save_transfer_policy(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            return;
        }
        let ss = ui.global::<SyncState>();
        let policy = TransferPolicy {
            max_upload_kbps: ss.get_max_upload_kbps().max(0) as u32,
            max_download_kbps: ss.get_max_download_kbps().max(0) as u32,
            wifi_only: ss.get_wifi_only(),
            charging_only: ss.get_charging_only(),
            max_concurrency: 0,
        };
        let _ = save_transfer_policy(&vault, &policy);
    });
}

fn wire_oauth_login_cb(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_start_oauth_login(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            set_oauth_feedback(&ui, tr("Sync is disabled in decoy sessions."), true);
            return;
        }
        let provider = match ui.get_sync_backend_mode() {
            3 => OAuthProvider::GDrive,
            4 => OAuthProvider::OneDrive,
            5 => OAuthProvider::Dropbox,
            _ => return,
        };
        let ss = ui.global::<SyncState>();
        let client_id = ss.get_oauth_client_id().to_string();
        if client_id.trim().is_empty() {
            set_oauth_feedback(&ui, tr("Enter an OAuth2 Client ID first."), true);
            return;
        }
        let client_secret = ss.get_oauth_client_secret().to_string();
        let secret_opt = (!client_secret.trim().is_empty()).then_some(client_secret);
        let remote_root = ui.get_sync_remote_root().to_string();
        let role = if ss.get_profile_role_backup() {
            RemoteRole::Backup
        } else {
            RemoteRole::Primary
        };
        let raw_name = ss.get_profile_name().to_string();
        let profile_name = if raw_name.trim().is_empty() {
            provider.display_name().to_string()
        } else {
            raw_name.trim().to_string()
        };

        cancel_flag.store(false, Ordering::SeqCst);
        ss.set_oauth_busy(true);
        set_oauth_feedback(
            &ui,
            tr("Opening browser for OAuth2 PKCE authorization..."),
            false,
        );

        let ui_cb = ui.as_weak();
        let cancel_inner = Arc::clone(&cancel_flag);
        workers::spawn_async(async move {
            let res = run_oauth_flow_async(
                Arc::clone(&vault),
                provider,
                client_id,
                secret_opt,
                profile_name,
                role,
                remote_root,
                cancel_inner,
            )
            .await;
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_cb.upgrade() else { return };
                let ss = ui.global::<SyncState>();
                ss.set_oauth_busy(false);
                match res {
                    Ok((token, can_refresh)) => {
                        ss.set_cloud_access_token(token.into());
                        ss.set_oauth_has_refresh(can_refresh);
                        let msg = if can_refresh {
                            tr("OAuth2 authorized with automatic token refresh.")
                        } else {
                            tr("OAuth2 authorized (no refresh token returned).")
                        };
                        set_oauth_feedback(&ui, msg, false);
                        refresh_profiles_model(&ui, &vault);
                    }
                    Err(err) => set_oauth_feedback(&ui, &err, true),
                }
            });
        });
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_oauth_flow_async(
    vault: Arc<Vault>,
    provider: OAuthProvider,
    client_id: String,
    client_secret: Option<String>,
    profile_name: String,
    role: RemoteRole,
    remote_root: String,
    cancel: Arc<AtomicBool>,
) -> Result<(String, bool), String> {
    let pending = start_pkce_loopback_flow(provider, client_id, client_secret, 0, None)
        .await
        .map_err(|e| e.to_string())?;
    open_url_in_browser(&pending.authorize_url);
    let bundle = complete_pkce_loopback_flow(pending, Duration::from_secs(180), Some(cancel))
        .await
        .map_err(|e| e.to_string())?;
    let token = bundle.access_token.clone();
    let can_refresh = bundle.can_refresh();
    let cfg = match provider {
        OAuthProvider::GDrive => RemoteConfig::GDrive {
            access_token: token.clone(),
            root: remote_root,
        },
        OAuthProvider::OneDrive => RemoteConfig::OneDrive {
            access_token: token.clone(),
            root: remote_root,
        },
        OAuthProvider::Dropbox => RemoteConfig::Dropbox {
            access_token: token.clone(),
            root: remote_root,
        },
    };
    let profile = RemoteProfile::new(profile_name, role, cfg).with_oauth(bundle);
    tokio::task::spawn_blocking(move || upsert_remote_profile(&vault, profile))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok((token, can_refresh))
}

fn wire_profile_crud_cbs(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    let v_save = Arc::clone(&vault_slot);
    ui.global::<SyncState>().on_save_remote_profile(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = v_save.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            return;
        }
        let cfg = match build_config_from_ui(&ui) {
            Ok(c) => c,
            Err(msg) => {
                ui.set_sync_error(msg.into());
                return;
            }
        };
        let ss = ui.global::<SyncState>();
        let raw_name = ss.get_profile_name().to_string();
        let name = if raw_name.trim().is_empty() {
            cfg.display_summary()
        } else {
            raw_name.trim().to_string()
        };
        let role = if ss.get_profile_role_backup() {
            RemoteRole::Backup
        } else {
            RemoteRole::Primary
        };
        if let Err(e) = upsert_remote_profile(&vault, RemoteProfile::new(name, role, cfg)) {
            ui.set_sync_error(e.to_string().into());
            return;
        }
        ui.set_sync_error("".into());
        ss.set_profile_name("".into());
        refresh_profiles_model(&ui, &vault);
    });

    let ui_weak = ui.as_weak();
    let v_sel = Arc::clone(&vault_slot);
    ui.global::<SyncState>()
        .on_select_remote_profile(move |pid| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = v_sel.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if let Ok(profiles) = load_remote_profiles(&vault)
                && let Some(p) = profiles.into_iter().find(|p| p.id == pid.as_str())
            {
                populate_ui_from_config(&ui, &p.config);
                let ss = ui.global::<SyncState>();
                ss.set_profile_name(p.name.into());
                ss.set_profile_role_backup(p.role == RemoteRole::Backup);
                ss.set_oauth_has_refresh(p.oauth.as_ref().is_some_and(|b| b.can_refresh()));
                if let Some(b) = p.oauth {
                    ss.set_oauth_client_id(b.client_id.into());
                }
            }
        });

    let ui_weak = ui.as_weak();
    let v_del = Arc::clone(&vault_slot);
    ui.global::<SyncState>()
        .on_delete_remote_profile(move |pid| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = v_del.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let _ = remove_remote_profile(&vault, pid.as_str());
            refresh_profiles_model(&ui, &vault);
        });

    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_set_primary_profile(move |pid| {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let _ = set_primary_remote(&vault, pid.as_str());
        refresh_profiles_model(&ui, &vault);
    });
}

fn wire_sync_all_cb(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_sync_all_remotes(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            ui.set_sync_error(tr("Sync is disabled in decoy sessions.").into());
            return;
        }
        if in_flight.swap(true, Ordering::SeqCst) {
            return;
        }
        cancel_flag.store(false, Ordering::SeqCst);
        let ss = ui.global::<SyncState>();
        ss.set_syncing(true);
        ss.set_progress_ratio(0.05);
        ss.set_progress_percent(0);
        ss.set_progress_text(tr("Running 3-2-1 multi-remote sync...").into());
        ui.set_sync_error("".into());

        let ui_done = ui.as_weak();
        let ui_prog = ui.as_weak();
        let cancel_inner = Arc::clone(&cancel_flag);
        let in_flight_inner = Arc::clone(&in_flight);

        workers::spawn_async(async move {
            let res = sync_all_remotes(
                Arc::clone(&vault),
                SyncRuntimeEnv::default(),
                Some(cancel_inner),
                move |name, prog| {
                    let msg = format!("[{name}] {}", format_progress_label(prog));
                    let ratio = prog.ratio();
                    let percent = ratio_to_percent(ratio);
                    let weak = ui_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = weak.upgrade() {
                            let ss = ui.global::<SyncState>();
                            ss.set_progress_text(msg.into());
                            ss.set_progress_ratio(ratio);
                            ss.set_progress_percent(percent);
                        }
                    });
                },
            )
            .await;

            in_flight_inner.store(false, Ordering::SeqCst);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_done.upgrade() else { return };
                let ss = ui.global::<SyncState>();
                ss.set_syncing(false);
                refresh_profiles_model(&ui, &vault);
                match res {
                    Ok(report) => {
                        ss.set_progress_ratio(1.0);
                        ss.set_progress_percent(100);
                        let summary = tr_fmt(
                            "3-2-1 Sync: {}/{} ok (+{}↑ / +{}↓ chunks)",
                            &[
                                &report.succeeded_count(),
                                &report.outcomes.len(),
                                &report.total_uploaded_chunks(),
                                &report.total_downloaded_chunks(),
                            ],
                        );
                        ui.set_status_text(summary.clone().into());
                        if report.failed_count() > 0 {
                            ui.set_sync_error(summary.into());
                        }
                        refresh_storage_analysis_ui(&ui, vault);
                        trigger_refresh_on_ui(&ui);
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        ui.set_sync_error(msg.clone().into());
                        ui.set_status_text(tr_fmt("Sync failed: {}", &[&msg]).into());
                    }
                }
            });
        });
    });
}

fn set_oauth_feedback(ui: &MainWindow, msg: &str, is_err: bool) {
    let ss = ui.global::<SyncState>();
    ss.set_oauth_status(msg.into());
    ss.set_oauth_error(is_err);
}

fn is_safe_oauth_browser_url(raw: &str) -> bool {
    if raw.chars().any(|c| c.is_control() || c == '"') {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https" && parsed.host_str().is_some_and(|h| !h.is_empty())
}

fn open_url_in_browser(url: &str) {
    if !is_safe_oauth_browser_url(url) {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(rundll) = vault_store::resolve_trusted_executable("rundll32.exe") {
            let _ = Command::new(rundll)
                .args(["url.dll,FileProtocolHandler", url])
                .spawn();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}
