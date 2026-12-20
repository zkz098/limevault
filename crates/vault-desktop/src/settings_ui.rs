use std::rc::Rc;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;
use vault_crypto::Argon2Params;
use vault_media::AudioPlaybackHandle;
use vault_store::{Vault, encode_hex};

use crate::{
    ColorModePref, MainWindow, OpacityPreset, RecentVaultEntry, Theme, ThemeAccent,
    gallery_model::format_bytes,
    i18n::{Language, apply_translation, tr, tr_fmt},
    recent::{RecentVault, load_recent_vaults},
    state::{AppState, trigger_refresh_on_ui},
    win_hello, workers,
};
use slint::{ModelRc, VecModel};
use std::path::Path;
use std::sync::Arc;

const APP_SETTINGS_KEY: &str = "app_settings_v1";

/// User preferences persisted encrypted-at-rest inside the vault's `redb` database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub color_mode: u8,     // 0 = System, 1 = Light, 2 = Dark
    pub accent: u8,         // 0 = Lime, 1 = Amber, 2 = Sky, 3 = Violet, 4 = Mono
    pub opacity_preset: u8, // 0 = Default, 1 = Acrylic, 2 = Frosted
    pub language_index: i32,
    pub reduced_motion: bool,
    pub cache_budget_mb: u32,
    pub video_max_edge: u32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            color_mode: 2,
            accent: 0,
            opacity_preset: 1,
            language_index: Language::detect_system().to_index(),
            reduced_motion: false,
            cache_budget_mb: 256,
            video_max_edge: 1280,
        }
    }
}

/// Populate the Lock Screen's recent vaults list and update Windows Hello readiness
/// for the currently entered vault path.
pub fn refresh_recent_vaults_ui(ui: &MainWindow, items: &[RecentVault]) {
    let entries: Vec<RecentVaultEntry> = items
        .iter()
        .take(5)
        .map(|rv| RecentVaultEntry {
            hello_ready: win_hello::is_ready_for_vault_path(Path::new(&rv.path)),
            path: rv.path.clone().into(),
            name: rv.name.clone().into(),
        })
        .collect();
    ui.set_recent_vaults(ModelRc::new(VecModel::from(entries)));
    refresh_hello_ready_for_current_path(ui);
}

pub fn refresh_hello_ready_for_current_path(ui: &MainWindow) {
    let path_str = ui.get_vault_path().to_string();
    let ready = !path_str.trim().is_empty()
        && win_hello::is_ready_for_vault_path(Path::new(path_str.trim()));
    ui.set_hello_ready_for_path(ready);
    crate::security_ui::refresh_keyfile_ready_for_current_path(ui);
}

pub fn load_and_apply_vault_settings(ui: &MainWindow, state: &AppState, vault: &Arc<Vault>) {
    let settings = vault
        .load_sync_meta_blob(APP_SETTINGS_KEY)
        .ok()
        .flatten()
        .and_then(|bytes| postcard::from_bytes::<AppSettings>(&bytes).ok())
        .unwrap_or_default();

    apply_settings_to_ui(ui, state, &settings);
    crate::security_ui::load_security_settings(ui, vault);
    crate::tray_ui::load_workflow_prefs_into_ui(ui, vault);
    crate::sync_ui::load_sync_preferences_into_ui(ui, vault);
    crate::scrub_ui::load_scrub_into_ui(ui, vault);
    crate::storage_ui::run_startup_storage_and_trash_check(ui, vault);
    ui.set_settings_vault_id(encode_hex(&vault.vault_id()).into());
    refresh_settings_runtime_info(ui, state);
}

/// Apply persisted encrypted settings (if present) and refresh the gallery immediately after unlock.
pub fn apply_settings_and_refresh(ui: &MainWindow) {
    crate::state::with_app_state(|state| {
        if let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) {
            load_and_apply_vault_settings(ui, state, &vault);
        }
    });
    trigger_refresh_on_ui(ui);
}

pub fn save_current_settings(ui: &MainWindow, state: &AppState) {
    let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let theme = ui.global::<Theme>();
    let settings = AppSettings {
        color_mode: match theme.get_mode() {
            ColorModePref::System => 0,
            ColorModePref::Light => 1,
            ColorModePref::Dark => 2,
        },
        accent: match theme.get_accent() {
            ThemeAccent::Lime => 0,
            ThemeAccent::Amber => 1,
            ThemeAccent::Sky => 2,
            ThemeAccent::Violet => 3,
            ThemeAccent::Monochrome => 4,
        },
        opacity_preset: match theme.get_opacity_preset() {
            OpacityPreset::Default => 0,
            OpacityPreset::Acrylic => 1,
            OpacityPreset::Frosted => 2,
        },
        language_index: ui.get_language_index(),
        reduced_motion: theme.get_reduced_motion(),
        cache_budget_mb: ui.get_settings_cache_budget_mb().max(64) as u32,
        video_max_edge: ui.get_settings_video_max_edge().max(480) as u32,
    };

    if let Ok(bytes) = postcard::to_allocvec(&settings) {
        let _ = vault.save_sync_meta_blob(APP_SETTINGS_KEY, &bytes);
    }
}

pub fn wire_settings_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_open_settings(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) {
                let vid = vault.vault_id();
                ui.set_settings_vault_id(encode_hex(&vid).into());
                ui.set_settings_hello_available(win_hello::is_available());
                ui.set_settings_hello_enabled(win_hello::has_enrolled_credential(&vid));
                crate::security_ui::refresh_key_slots_ui(&ui, &vault);
                crate::security_advanced_ui::load_advanced_security_into_ui(&ui, &vault);
                crate::storage_ui::refresh_storage_analysis_ui(&ui, Arc::clone(&vault));
            } else {
                ui.set_settings_hello_available(win_hello::is_available());
                ui.set_settings_hello_enabled(false);
            }
            ui.set_settings_hello_feedback("".into());
            ui.set_settings_pw_feedback("".into());
            ui.set_settings_current_pw("".into());
            ui.set_settings_new_pw("".into());
            ui.set_settings_confirm_pw("".into());
            if !ui.get_is_unlocked() && (ui.get_settings_tab() == 1 || ui.get_settings_tab() == 2) {
                ui.set_settings_tab(0);
            }
            refresh_settings_runtime_info(&ui, &st);
            ui.set_settings_open(true);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_save_settings(move || {
            if let Some(ui) = ui_weak.upgrade() {
                save_current_settings(&ui, &st);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_settings_set_cache_mb(move |mb| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let clamped = mb.clamp(64, 2048);
            ui.set_settings_cache_budget_mb(clamped);
            st.cache.set_max_bytes((clamped as usize) * 1024 * 1024);
            save_current_settings(&ui, &st);
            refresh_settings_runtime_info(&ui, &st);
            st.refresh_from_vault(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_settings_clear_cache(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            st.cache.clear();
            refresh_settings_runtime_info(&ui, &st);
            ui.set_status_text(tr("Decoded RAM cache cleared").into());
            st.refresh_from_vault(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_settings_set_video_max_edge(move |edge| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_settings_video_max_edge(edge);
            st.video_player.set_max_edge(edge.max(480) as u32);
            save_current_settings(&ui, &st);
        });
    }

    wire_windows_hello_toggle(ui, Rc::clone(&state));
    wire_change_password_callback(ui, state);
}

fn wire_windows_hello_toggle(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_settings_toggle_windows_hello(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        let vid = vault.vault_id();
        let currently_enabled = ui.get_settings_hello_enabled();
        let prov = tr(win_hello::provider_name());

        if currently_enabled {
            match win_hello::revoke(&vid) {
                Ok(()) => {
                    ui.set_settings_hello_enabled(false);
                    let msg = tr_fmt("{} quick unlock disabled.", &[&prov]);
                    set_hello_msg(&ui, &msg, false);
                    let recent = load_recent_vaults();
                    refresh_recent_vaults_ui(&ui, &recent);
                }
                Err(e) => {
                    let msg = tr_fmt("{} error: {}", &[&prov, &e]);
                    set_hello_msg(&ui, &msg, true);
                }
            }
            return;
        }

        let vmk = vault.keys().vmk().clone();
        let prompt = tr_fmt(
            "Verify your identity to enable {} for Private Vault",
            &[&prov],
        );
        ui.set_settings_hello_busy(true);
        ui.set_settings_hello_feedback("".into());
        let ui_weak_inner = ui.as_weak();

        workers::spawn_io(move || {
            let res = win_hello::enroll(&vid, &vmk, &prompt);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_settings_hello_busy(false);
                let prov = tr(win_hello::provider_name());
                match res {
                    Ok(()) => {
                        ui.set_settings_hello_enabled(true);
                        let msg = tr_fmt("{} quick unlock enabled.", &[&prov]);
                        set_hello_msg(&ui, &msg, false);
                        let recent = load_recent_vaults();
                        refresh_recent_vaults_ui(&ui, &recent);
                    }
                    Err(e) => {
                        ui.set_settings_hello_enabled(false);
                        let msg = if e == "canceled" {
                            tr_fmt("{} verification was canceled.", &[&prov])
                        } else {
                            tr_fmt("{} error: {}", &[&prov, &e])
                        };
                        set_hello_msg(&ui, &msg, true);
                    }
                }
            });
        });
    });
}

fn set_hello_msg(ui: &MainWindow, msg: &str, is_err: bool) {
    ui.set_settings_hello_feedback(msg.into());
    ui.set_settings_hello_feedback_error(is_err);
}

fn wire_change_password_callback(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_settings_change_password(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        let cur_pw = ui.get_settings_current_pw().to_string();
        let new_pw = ui.get_settings_new_pw().to_string();
        let confirm_pw = ui.get_settings_confirm_pw().to_string();

        if cur_pw.is_empty() {
            set_pw_msg(&ui, tr("Please enter your current master password."), true);
            return;
        }
        if new_pw.len() < 8 {
            set_pw_msg(
                &ui,
                tr("Master password should be at least 8 characters."),
                true,
            );
            return;
        }
        if new_pw != confirm_pw {
            set_pw_msg(&ui, tr("Passwords do not match."), true);
            return;
        }

        ui.set_settings_pw_busy(true);
        ui.set_settings_pw_feedback("".into());
        let ui_weak_inner = ui.as_weak();

        workers::spawn_io(move || {
            let res = vault.change_password_verified(
                cur_pw.as_bytes(),
                new_pw.as_bytes(),
                Argon2Params::default(),
            );
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_settings_pw_busy(false);
                match res {
                    Ok(()) => {
                        ui.set_settings_current_pw("".into());
                        ui.set_settings_new_pw("".into());
                        ui.set_settings_confirm_pw("".into());
                        set_pw_msg(
                            &ui,
                            tr("Master password updated without re-encrypting vault files."),
                            false,
                        );
                    }
                    Err(e) => {
                        let msg = tr_fmt("Password update failed: {}", &[&e]);
                        set_pw_msg(&ui, &msg, true);
                    }
                }
            });
        });
    });
}

fn set_pw_msg(ui: &MainWindow, msg: &str, is_err: bool) {
    ui.set_settings_pw_feedback(msg.into());
    ui.set_settings_pw_feedback_error(is_err);
}

fn apply_settings_to_ui(ui: &MainWindow, state: &AppState, s: &AppSettings) {
    let theme = ui.global::<Theme>();
    theme.set_mode(match s.color_mode {
        0 => ColorModePref::System,
        1 => ColorModePref::Light,
        _ => ColorModePref::Dark,
    });
    theme.set_accent(match s.accent {
        1 => ThemeAccent::Amber,
        2 => ThemeAccent::Sky,
        3 => ThemeAccent::Violet,
        4 => ThemeAccent::Monochrome,
        _ => ThemeAccent::Lime,
    });
    theme.set_opacity_preset(match s.opacity_preset {
        0 => OpacityPreset::Default,
        2 => OpacityPreset::Frosted,
        _ => OpacityPreset::Acrylic,
    });
    theme.set_reduced_motion(s.reduced_motion);

    let lang = Language::from_index(s.language_index);
    apply_translation(lang);
    ui.set_language_index(lang.to_index());

    let mb = s.cache_budget_mb.clamp(64, 2048);
    ui.set_settings_cache_budget_mb(mb as i32);
    state.cache.set_max_bytes((mb as usize) * 1024 * 1024);

    let edge = s.video_max_edge.clamp(480, 3840);
    ui.set_settings_video_max_edge(edge as i32);
    state.video_player.set_max_edge(edge);
}

pub fn refresh_settings_runtime_info(ui: &MainWindow, state: &AppState) {
    ui.set_settings_cache_usage(format_bytes(state.cache.current_bytes() as u64).into());
    let backend_label = if AudioPlaybackHandle::supports_live_gain() {
        tr("Native cpal (Audio Master Clock)")
    } else {
        tr("Fallback ffplay (Loopback Stream)")
    };
    ui.set_settings_audio_backend(backend_label.into());
}
