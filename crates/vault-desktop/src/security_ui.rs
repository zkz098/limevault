//! Session security controls: idle auto-lock, Privacy Shield, clipboard auto-clear,
//! recovery key rotation, and v2 Keyfile slot enrollment/unlock.

use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};
use vault_crypto::{ExtraSlotKind, generate_keyfile_bytes};
use vault_store::{Vault, encode_hex};

use crate::{
    KeySlotEntry, MainWindow, SecurityState, clipboard,
    i18n::{tr, tr_fmt},
    security_advanced_ui,
    state::AppState,
    window_protect::{self, OsLockMonitor},
    workers,
};

const SECURITY_SETTINGS_KEY: &str = "security_settings_v1";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySettings {
    pub auto_lock_minutes: u32,
    pub privacy_shield_enabled: bool,
    pub clipboard_clear_seconds: u32,
    #[serde(default = "default_true")]
    pub screen_capture_protection: bool,
    #[serde(default = "default_true")]
    pub lock_on_os_lock: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 10,
            privacy_shield_enabled: false,
            clipboard_clear_seconds: 30,
            screen_capture_protection: true,
            lock_on_os_lock: true,
        }
    }
}

pub struct SecurityRuntime {
    pub clipboard_deadline: Arc<Mutex<Option<Instant>>>,
    pub os_lock_monitor: Arc<OsLockMonitor>,
    pub _ticker: Timer,
}

pub fn load_security_settings(ui: &MainWindow, vault: &Vault) {
    let settings = vault
        .load_sync_meta_blob(SECURITY_SETTINGS_KEY)
        .ok()
        .flatten()
        .and_then(|b| postcard::from_bytes::<SecuritySettings>(&b).ok())
        .unwrap_or_default();

    let sec = ui.global::<SecurityState>();
    sec.set_auto_lock_minutes(settings.auto_lock_minutes as i32);
    sec.set_privacy_shield_enabled(settings.privacy_shield_enabled);
    sec.set_clipboard_clear_seconds(settings.clipboard_clear_seconds as i32);
    sec.set_screen_capture_protection(settings.screen_capture_protection);
    sec.set_lock_on_os_lock(settings.lock_on_os_lock);
    sec.set_privacy_shield_active(false);
    sec.set_is_decoy_session(vault.is_decoy());
    sec.set_duress_enabled(vault.has_duress_space());
    sec.set_duress_feedback("".into());
    sec.invoke_touch_activity();
    let _ = window_protect::apply_capture_protection(ui, settings.screen_capture_protection);
    refresh_key_slots_ui(ui, vault);
}

pub fn save_security_settings(ui: &MainWindow, vault: &Vault) {
    let sec = ui.global::<SecurityState>();
    let settings = SecuritySettings {
        auto_lock_minutes: sec.get_auto_lock_minutes().max(0) as u32,
        privacy_shield_enabled: sec.get_privacy_shield_enabled(),
        clipboard_clear_seconds: sec.get_clipboard_clear_seconds().max(0) as u32,
        screen_capture_protection: sec.get_screen_capture_protection(),
        lock_on_os_lock: sec.get_lock_on_os_lock(),
    };
    if let Ok(bytes) = postcard::to_allocvec(&settings) {
        let _ = vault.save_sync_meta_blob(SECURITY_SETTINGS_KEY, &bytes);
    }
}

pub fn refresh_key_slots_ui(ui: &MainWindow, vault: &Vault) {
    let sec = ui.global::<SecurityState>();
    sec.set_header_version(vault.header_version() as i32);
    let rows: Vec<KeySlotEntry> = vault
        .list_extra_slots()
        .into_iter()
        .map(|slot| {
            let kind = match slot.kind {
                ExtraSlotKind::Keyfile { .. } => tr("Keyfile"),
                ExtraSlotKind::Password { .. } => tr("Password"),
            };
            KeySlotEntry {
                slot_id_hex: encode_hex(&slot.slot_id).into(),
                label: slot.label.into(),
                kind_label: kind.into(),
            }
        })
        .collect();
    sec.set_extra_slots(ModelRc::new(VecModel::from(rows)));
}

pub fn refresh_keyfile_ready_for_current_path(ui: &MainWindow) {
    let path_str = ui.get_vault_path().to_string();
    let ready = !path_str.trim().is_empty()
        && Vault::peek_has_keyfile_slots(Path::new(path_str.trim())).unwrap_or(false);
    ui.global::<SecurityState>()
        .set_keyfile_ready_for_path(ready);
}

pub fn wire_security_callbacks(ui: &MainWindow, state: Rc<AppState>) -> SecurityRuntime {
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let clipboard_clear_gen = Arc::new(AtomicU64::new(0));
    let clipboard_deadline: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let os_lock_monitor = Arc::new(OsLockMonitor::new());

    wire_preference_callbacks(
        ui,
        Rc::clone(&state),
        Arc::clone(&last_activity),
        Arc::clone(&os_lock_monitor),
    );
    wire_clipboard_callback(
        ui,
        Arc::clone(&clipboard_clear_gen),
        Arc::clone(&clipboard_deadline),
    );
    wire_recovery_and_keyfile_callbacks(ui, Rc::clone(&state));
    security_advanced_ui::wire_advanced_security_callbacks(ui, state);

    let ticker = start_security_ticker(
        ui,
        Arc::clone(&last_activity),
        Arc::clone(&clipboard_deadline),
        Arc::clone(&os_lock_monitor),
    );

    SecurityRuntime {
        clipboard_deadline,
        os_lock_monitor,
        _ticker: ticker,
    }
}

fn wire_preference_callbacks(
    ui: &MainWindow,
    state: Rc<AppState>,
    last_activity: Arc<Mutex<Instant>>,
    os_lock_monitor: Arc<OsLockMonitor>,
) {
    let sec = ui.global::<SecurityState>();
    {
        let act = Arc::clone(&last_activity);
        sec.on_touch_activity(move || {
            if let Ok(mut guard) = act.lock() {
                *guard = Instant::now();
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        let act = Arc::clone(&last_activity);
        sec.on_set_auto_lock_minutes(move |mins| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.global::<SecurityState>()
                .set_auto_lock_minutes(mins.clamp(0, 240));
            if let Ok(mut guard) = act.lock() {
                *guard = Instant::now();
            }
            if let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) {
                save_security_settings(&ui, &vault);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_toggle_privacy_shield_pref(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = ui.global::<SecurityState>();
            s.set_privacy_shield_enabled(!s.get_privacy_shield_enabled());
            if let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) {
                save_security_settings(&ui, &vault);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        sec.on_activate_privacy_shield(move || {
            if let Some(ui) = ui_weak.upgrade()
                && ui.get_is_unlocked()
            {
                ui.global::<SecurityState>().set_privacy_shield_active(true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let act = Arc::clone(&last_activity);
        sec.on_dismiss_privacy_shield(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<SecurityState>()
                    .set_privacy_shield_active(false);
                if let Ok(mut guard) = act.lock() {
                    *guard = Instant::now();
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_set_clipboard_clear_seconds(move |secs| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.global::<SecurityState>()
                .set_clipboard_clear_seconds(secs.clamp(0, 300));
            if let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) {
                save_security_settings(&ui, &vault);
            }
        });
    }
    wire_protection_toggles(ui, state, os_lock_monitor);
}

fn wire_protection_toggles(
    ui: &MainWindow,
    state: Rc<AppState>,
    os_lock_monitor: Arc<OsLockMonitor>,
) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        let mon = Arc::clone(&os_lock_monitor);
        sec.on_toggle_screen_capture_protection(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = ui.global::<SecurityState>();
            let next = !s.get_screen_capture_protection();
            s.set_screen_capture_protection(next);
            mon.sync_capture_protection(&ui, next);
            if let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) {
                save_security_settings(&ui, &vault);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        sec.on_toggle_lock_on_os_lock(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = ui.global::<SecurityState>();
            let next = !s.get_lock_on_os_lock();
            s.set_lock_on_os_lock(next);
            os_lock_monitor.reset_state();
            if let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) {
                save_security_settings(&ui, &vault);
            }
        });
    }
}

fn wire_clipboard_callback(
    ui: &MainWindow,
    clear_gen: Arc<AtomicU64>,
    deadline_slot: Arc<Mutex<Option<Instant>>>,
) {
    let sec = ui.global::<SecurityState>();
    let ui_weak = ui.as_weak();
    sec.on_copy_secret_to_clipboard(move |secret| {
        let Some(ui) = ui_weak.upgrade() else { return };
        let text = secret.to_string();
        if text.is_empty() {
            return;
        }
        let secs = ui.global::<SecurityState>().get_clipboard_clear_seconds();
        let ui_inner = ui.as_weak();
        let gen_ref = Arc::clone(&clear_gen);
        let dl_ref = Arc::clone(&deadline_slot);

        workers::spawn_io(move || {
            let res = clipboard::copy_text(&text);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_inner.upgrade() else { return };
                match res {
                    Ok(()) => {
                        gen_ref.fetch_add(1, Ordering::SeqCst);
                        if secs > 0 {
                            if let Ok(mut g) = dl_ref.lock() {
                                *g = Some(Instant::now() + Duration::from_secs(secs as u64));
                            }
                            ui.global::<SecurityState>().set_clipboard_countdown(secs);
                            ui.set_status_text(
                                tr_fmt("Copied to clipboard (auto-clears in {}s)", &[&secs]).into(),
                            );
                        } else {
                            ui.set_status_text(tr("Copied to clipboard").into());
                        }
                    }
                    Err(e) => {
                        ui.set_status_text(tr_fmt("Clipboard copy failed: {}", &[&e]).into());
                    }
                }
            });
        });
    });
}

fn wire_recovery_and_keyfile_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_rotate_recovery_callback(ui, Rc::clone(&state));
    wire_enroll_keyfile_callbacks(ui, Rc::clone(&state));
    wire_remove_slot_callback(ui, state);
}

fn wire_rotate_recovery_callback(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    let ui_weak = ui.as_weak();
    sec.on_rotate_recovery_key(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let s = ui.global::<SecurityState>();
        let pw = s.get_rotate_pw_input().to_string();
        if pw.is_empty() {
            set_sec_feedback(&ui, tr("Please enter your current master password."), true);
            return;
        }
        s.set_security_busy(true);
        set_sec_feedback(&ui, "", false);
        let ui_inner = ui.as_weak();

        workers::spawn_io(move || {
            let res = vault.rotate_recovery_key_verified(pw.as_bytes());
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_inner.upgrade() else { return };
                let s = ui.global::<SecurityState>();
                s.set_security_busy(false);
                s.set_rotate_pw_input("".into());
                match res {
                    Ok(new_key) => {
                        ui.set_created_recovery_key(new_key.to_display_string().into());
                        set_sec_feedback(
                            &ui,
                            tr("Recovery key rotated — previous recovery key is now invalid."),
                            false,
                        );
                    }
                    Err(e) => {
                        let msg = tr_fmt("Recovery rotation failed: {}", &[&e]);
                        set_sec_feedback(&ui, &msg, true);
                    }
                }
            });
        });
    });
}

fn wire_enroll_keyfile_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_generate_and_enroll_keyfile(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let Some(dest) = rfd::FileDialog::new()
                .set_title(tr("Save Generated Keyfile"))
                .set_file_name("private-vault.key")
                .save_file()
            else {
                return;
            };
            let label = ui
                .global::<SecurityState>()
                .get_keyfile_label_input()
                .to_string();
            let bytes = generate_keyfile_bytes();
            if let Err(e) = fs::write(&dest, bytes) {
                set_sec_feedback(&ui, &tr_fmt("Keyfile write failed: {}", &[&e]), true);
                return;
            }
            let effective_label = if label.trim().is_empty() {
                dest.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Keyfile")
                    .to_string()
            } else {
                label
            };
            match vault.add_keyfile_slot(effective_label, &bytes) {
                Ok(_) => {
                    ui.global::<SecurityState>()
                        .set_keyfile_label_input("".into());
                    refresh_key_slots_ui(&ui, &vault);
                    set_sec_feedback(
                        &ui,
                        tr("Keyfile generated and enrolled (Header v2)."),
                        false,
                    );
                }
                Err(e) => set_sec_feedback(&ui, &tr_fmt("Keyfile enroll failed: {}", &[&e]), true),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        sec.on_enroll_existing_keyfile(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let Some(src) = rfd::FileDialog::new()
                .set_title(tr("Select Keyfile to Enroll"))
                .pick_file()
            else {
                return;
            };
            let bytes = match fs::read(&src) {
                Ok(b) => b,
                Err(e) => {
                    set_sec_feedback(&ui, &tr_fmt("Keyfile read failed: {}", &[&e]), true);
                    return;
                }
            };
            let label = ui
                .global::<SecurityState>()
                .get_keyfile_label_input()
                .to_string();
            let effective_label = if label.trim().is_empty() {
                src.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Keyfile")
                    .to_string()
            } else {
                label
            };
            match vault.add_keyfile_slot(effective_label, &bytes) {
                Ok(_) => {
                    ui.global::<SecurityState>()
                        .set_keyfile_label_input("".into());
                    refresh_key_slots_ui(&ui, &vault);
                    set_sec_feedback(&ui, tr("Keyfile enrolled (Header v2)."), false);
                }
                Err(e) => set_sec_feedback(&ui, &tr_fmt("Keyfile enroll failed: {}", &[&e]), true),
            }
        });
    }
}

fn wire_remove_slot_callback(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    let ui_weak = ui.as_weak();
    sec.on_remove_key_slot(move |slot_hex| {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let Some(slot_id) = parse_hex_16(&slot_hex) else {
            return;
        };
        match vault.remove_extra_slot(&slot_id) {
            Ok(true) => {
                refresh_key_slots_ui(&ui, &vault);
                set_sec_feedback(&ui, tr("Key slot revoked."), false);
            }
            Ok(false) => {}
            Err(e) => set_sec_feedback(&ui, &tr_fmt("Revoke failed: {}", &[&e]), true),
        }
    });
}

fn start_security_ticker(
    ui: &MainWindow,
    last_activity: Arc<Mutex<Instant>>,
    clipboard_deadline: Arc<Mutex<Option<Instant>>>,
    os_lock_monitor: Arc<OsLockMonitor>,
) -> Timer {
    let timer = Timer::default();
    let ui_weak = ui.as_weak();
    timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let sec = ui.global::<SecurityState>();
        os_lock_monitor.sync_capture_protection(&ui, sec.get_screen_capture_protection());
        tick_clipboard_countdown(&ui, &clipboard_deadline);
        if os_lock_monitor.poll_should_lock(sec.get_lock_on_os_lock(), ui.get_is_unlocked()) {
            ui.invoke_lock_vault();
            ui.set_status_text(tr("Auto-locked on OS screen lock or sleep — keys zeroized").into());
            return;
        }
        tick_idle_and_shield(&ui, &last_activity);
    });
    timer
}

fn tick_clipboard_countdown(ui: &MainWindow, clipboard_deadline: &Arc<Mutex<Option<Instant>>>) {
    let mut clear_now = false;
    let mut remaining_secs = 0i32;
    if let Ok(mut guard) = clipboard_deadline.lock()
        && let Some(dl) = *guard
    {
        let now = Instant::now();
        if now >= dl {
            *guard = None;
            clear_now = true;
        } else {
            remaining_secs = dl.duration_since(now).as_secs().max(1) as i32;
        }
    }
    ui.global::<SecurityState>()
        .set_clipboard_countdown(remaining_secs);
    if clear_now {
        let ui_inner = ui.as_weak();
        workers::spawn_io(move || {
            let _ = clipboard::clear_clipboard();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_inner.upgrade() {
                    ui.set_status_text(tr("Clipboard automatically cleared").into());
                }
            });
        });
    }
}

fn tick_idle_and_shield(ui: &MainWindow, last_activity: &Arc<Mutex<Instant>>) {
    if !ui.get_is_unlocked() {
        return;
    }
    let sec = ui.global::<SecurityState>();
    if sec.get_privacy_shield_enabled() && ui.window().is_minimized() {
        sec.set_privacy_shield_active(true);
    }
    let mins = sec.get_auto_lock_minutes();
    if mins > 0
        && let Ok(guard) = last_activity.lock()
        && guard.elapsed() >= Duration::from_secs((mins as u64) * 60)
    {
        ui.invoke_lock_vault();
        ui.set_status_text(tr("Auto-locked due to inactivity — keys zeroized").into());
    }
}

pub fn clear_clipboard_on_lock(runtime: &SecurityRuntime, ui: &MainWindow) {
    let had_secret = runtime
        .clipboard_deadline
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .is_some();
    runtime.os_lock_monitor.reset_state();
    let sec = ui.global::<SecurityState>();
    sec.set_clipboard_countdown(0);
    sec.set_privacy_shield_active(false);
    sec.set_is_decoy_session(false);
    sec.set_duress_enabled(false);
    sec.invoke_clear_recovery_shares();
    if had_secret {
        workers::spawn_io(|| {
            let _ = clipboard::clear_clipboard();
        });
    }
}

fn set_sec_feedback(ui: &MainWindow, msg: &str, is_err: bool) {
    let s = ui.global::<SecurityState>();
    s.set_security_feedback(msg.into());
    s.set_security_feedback_error(is_err);
}

fn parse_hex_16(hex: &str) -> Option<[u8; 16]> {
    let trimmed = hex.trim();
    if trimmed.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}
