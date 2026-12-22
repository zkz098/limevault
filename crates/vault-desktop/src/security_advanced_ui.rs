//! Desktop UI wiring for Shamir M-of-N recovery key splitting, Duress / Decoy space,
//! FIDO2 hardware keys, brute-force policy, and encrypted audit log.

use std::path::Path;
use std::rc::Rc;

use chrono::{DateTime, Local};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vault_crypto::{Argon2Params, ExtraSlotKind, RecoveryKey, split_recovery_key};
use vault_media::{
    RecoveryKitPdfOptions, generate_recovery_kit_pdf, generate_shamir_shares_pdf,
    mfa_backup_items_from_secrets,
};
use vault_store::{BruteForcePolicy, Fido2Driver, Libfido2CliDriver, Vault, encode_hex};

use crate::{
    AuditLogEntry, KeySlotEntry, MainWindow, SecurityState,
    i18n::{tr, tr_fmt},
    state::AppState,
    workers,
};

pub fn wire_advanced_security_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_shamir_split_callbacks(ui);
    wire_recovery_pdf_callbacks(ui, Rc::clone(&state));
    wire_duress_callbacks(ui, Rc::clone(&state));
    wire_fido2_callbacks(ui, Rc::clone(&state));
    wire_bruteforce_and_audit_callbacks(ui, state);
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
                ExtraSlotKind::Fido2HmacSecret { .. } => tr("FIDO2"),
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

pub fn refresh_lock_path_security(ui: &MainWindow) {
    let path_str = ui.get_vault_path().to_string();
    let trimmed = path_str.trim();
    let sec = ui.global::<SecurityState>();
    if trimmed.is_empty() {
        sec.set_keyfile_ready_for_path(false);
        sec.set_fido2_ready_for_path(false);
        sec.set_lockout_banner("".into());
        return;
    }
    let path = Path::new(trimmed);
    sec.set_keyfile_ready_for_path(Vault::peek_has_keyfile_slots(path).unwrap_or(false));
    sec.set_fido2_ready_for_path(
        Vault::peek_fido2_slots(path)
            .map(|s| !s.is_empty())
            .unwrap_or(false),
    );
    let st = Vault::peek_lockout_status(path);
    if st.locked_remaining_secs > 0 {
        sec.set_lockout_banner(
            tr_fmt(
                "Brute-force lockout active: wait {}s ({} failed attempts)",
                &[&st.locked_remaining_secs, &st.failed_attempts],
            )
            .into(),
        );
    } else if st.failed_attempts > 0 {
        sec.set_lockout_banner(
            tr_fmt(
                "Warning: {} failed unlock attempt(s) recorded",
                &[&st.failed_attempts],
            )
            .into(),
        );
    } else {
        sec.set_lockout_banner("".into());
    }
}

pub fn load_advanced_security_into_ui(ui: &MainWindow, vault: &Vault) {
    let sec = ui.global::<SecurityState>();
    if let Ok(policy) = vault.brute_force_policy() {
        sec.set_bf_enabled(policy.enabled);
        sec.set_bf_max_attempts(policy.max_attempts as i32);
        sec.set_bf_base_backoff(policy.base_backoff_secs as i32);
    }
    populate_audit_logs_ui(ui, vault);
}

fn populate_audit_logs_ui(ui: &MainWindow, vault: &Vault) {
    let entries = vault.list_audit_logs(25).unwrap_or_default();
    let rows: Vec<AuditLogEntry> = entries
        .into_iter()
        .map(|e| {
            let dt = DateTime::from_timestamp(e.timestamp_unix, 0)
                .map(|u| u.with_timezone(&Local).format("%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "-".into());
            AuditLogEntry {
                seq: e.seq as i32,
                time_label: dt.into(),
                event_label: e.event.as_str().into(),
                detail: e.detail.into(),
            }
        })
        .collect();
    ui.global::<SecurityState>()
        .set_audit_logs(ModelRc::new(VecModel::from(rows)));
}

fn wire_shamir_split_callbacks(ui: &MainWindow) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        sec.on_split_recovery_key(move |threshold, total| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = ui.global::<SecurityState>();
            let raw_key = if !ui.get_created_recovery_key().is_empty() {
                ui.get_created_recovery_key().to_string()
            } else {
                s.get_shamir_source_key().to_string()
            };
            if raw_key.trim().is_empty() {
                set_shamir_feedback(&ui, tr("Enter a valid recovery key first."), true);
                return;
            }
            let key = match RecoveryKey::from_display_string(&raw_key) {
                Ok(k) => k,
                Err(_) => {
                    set_shamir_feedback(&ui, tr("Invalid recovery key format."), true);
                    return;
                }
            };
            let m = threshold.clamp(2, 16) as u8;
            let n = total.clamp(m as i32, 16) as u8;
            match split_recovery_key(&key, m, n) {
                Ok(shares) => {
                    let list: Vec<SharedString> = shares
                        .iter()
                        .map(|sh| sh.to_display_string().into())
                        .collect();
                    s.set_recovery_shares(ModelRc::new(VecModel::from(list)));
                    s.set_shamir_threshold(m as i32);
                    s.set_shamir_total(n as i32);
                    set_shamir_feedback(
                        &ui,
                        &tr_fmt(
                            "Generated {} shares (any {} required to recover).",
                            &[&n, &m],
                        ),
                        false,
                    );
                }
                Err(e) => {
                    set_shamir_feedback(&ui, &tr_fmt("Split failed: {}", &[&e]), true);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        sec.on_save_recovery_shares(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = ui.global::<SecurityState>();
            let shares = collect_shares_text(&s);
            if shares.is_empty() {
                return;
            }
            let Some(dest) = rfd::FileDialog::new()
                .set_title(tr("Save Recovery Key Shares"))
                .set_file_name("limevault-recovery-shares.txt")
                .save_file()
            else {
                return;
            };
            let m = s.get_shamir_threshold();
            let n = s.get_shamir_total();
            let body = format!(
                "# LimeVault Recovery Key Shares ({m}-of-{n})\n\
                 # Store each share in a separate physical location.\n\
                 # Any {m} shares reconstruct the full recovery key.\n\n\
                 {shares}\n"
            );
            match vault_store::write_private_file(&dest, body.as_bytes()) {
                Ok(()) => set_shamir_feedback(&ui, tr("Recovery shares saved to file."), false),
                Err(e) => set_shamir_feedback(&ui, &tr_fmt("Save failed: {}", &[&e]), true),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        sec.on_clear_recovery_shares(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = ui.global::<SecurityState>();
                s.set_recovery_shares(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
                s.set_shamir_source_key("".into());
                s.set_shamir_feedback("".into());
                s.set_shamir_feedback_error(false);
            }
        });
    }
}

fn collect_shares_vec(sec: &SecurityState<'_>) -> Vec<String> {
    use slint::Model;
    let model = sec.get_recovery_shares();
    let mut lines = Vec::with_capacity(model.row_count());
    for i in 0..model.row_count() {
        if let Some(item) = model.row_data(i) {
            lines.push(item.to_string());
        }
    }
    lines
}

fn collect_shares_text(sec: &SecurityState<'_>) -> String {
    collect_shares_vec(sec).join("\n")
}

fn wire_recovery_pdf_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_export_recovery_pdf(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            export_recovery_kit_pdf_action(&ui, &st);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_export_shares_pdf(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            export_shares_pdf_action(&ui, &st);
        });
    }
}

fn export_recovery_kit_pdf_action(ui: &MainWindow, state: &AppState) {
    let s = ui.global::<SecurityState>();
    let raw_key = if !ui.get_created_recovery_key().is_empty() {
        ui.get_created_recovery_key().to_string()
    } else {
        s.get_shamir_source_key().to_string()
    };
    if raw_key.trim().is_empty() {
        set_shamir_feedback(ui, tr("Enter a valid recovery key first."), true);
        return;
    }
    if RecoveryKey::from_display_string(&raw_key).is_err() {
        set_shamir_feedback(ui, tr("Invalid recovery key format."), true);
        return;
    }
    let Some(dest) = rfd::FileDialog::new()
        .set_title(tr("Export Emergency Recovery Kit PDF"))
        .set_file_name("limevault-emergency-kit.pdf")
        .add_filter("PDF", &["pdf"])
        .save_file()
    else {
        return;
    };
    let active = state.vault.lock().ok().and_then(|g| g.clone());
    let vault_label = active
        .as_ref()
        .and_then(|v| v.root().file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("LimeVault")
        .to_string();
    let mfa_items = active
        .as_ref()
        .and_then(|v| v.list_secrets(false).ok())
        .map(|list| mfa_backup_items_from_secrets(&list))
        .unwrap_or_default();
    let opts = RecoveryKitPdfOptions {
        vault_label,
        created_date: Local::now().format("%Y-%m-%d").to_string(),
        recovery_key: raw_key.trim().to_string(),
    };
    match generate_recovery_kit_pdf(&opts, &mfa_items)
        .map_err(|e| e.to_string())
        .and_then(|bytes| vault_store::write_private_file(&dest, &bytes).map_err(|e| e.to_string()))
    {
        Ok(()) => set_shamir_feedback(ui, tr("Emergency recovery PDF exported."), false),
        Err(e) => set_shamir_feedback(ui, &tr_fmt("Save failed: {}", &[&e]), true),
    }
}

fn export_shares_pdf_action(ui: &MainWindow, state: &AppState) {
    let s = ui.global::<SecurityState>();
    let shares = collect_shares_vec(&s);
    if shares.is_empty() {
        return;
    }
    let Some(dest) = rfd::FileDialog::new()
        .set_title(tr("Export Shamir Shares PDF"))
        .set_file_name("limevault-shamir-shares.pdf")
        .add_filter("PDF", &["pdf"])
        .save_file()
    else {
        return;
    };
    let vault_label = state
        .vault
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .and_then(|v| {
            v.root()
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "LimeVault".to_string());
    let threshold = s.get_shamir_threshold().clamp(2, 16) as u8;
    let date = Local::now().format("%Y-%m-%d").to_string();
    match generate_shamir_shares_pdf(&vault_label, &date, threshold, &shares)
        .map_err(|e| e.to_string())
        .and_then(|bytes| vault_store::write_private_file(&dest, &bytes).map_err(|e| e.to_string()))
    {
        Ok(()) => set_shamir_feedback(ui, tr("Shamir recovery shares PDF exported."), false),
        Err(e) => set_shamir_feedback(ui, &tr_fmt("Save failed: {}", &[&e]), true),
    }
}

fn wire_duress_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_submit_set_duress_password(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if vault.is_decoy() {
                return;
            }
            let s = ui.global::<SecurityState>();
            let real_pw = s.get_duress_real_pw_input().to_string();
            let duress_pw = s.get_duress_pw_input().to_string();
            let confirm_pw = s.get_duress_confirm_pw_input().to_string();

            if real_pw.is_empty() {
                set_duress_feedback(&ui, tr("Please enter your current master password."), true);
                return;
            }
            if duress_pw.len() < 4 {
                set_duress_feedback(
                    &ui,
                    tr("Duress password must be at least 4 characters."),
                    true,
                );
                return;
            }
            if duress_pw != confirm_pw {
                set_duress_feedback(&ui, tr("Duress passwords do not match."), true);
                return;
            }

            s.set_duress_busy(true);
            set_duress_feedback(&ui, "", false);
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let res = vault.set_duress_password(
                    real_pw.as_bytes(),
                    duress_pw.as_bytes(),
                    Argon2Params::default(),
                );
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    let s = ui.global::<SecurityState>();
                    s.set_duress_busy(false);
                    s.set_duress_real_pw_input("".into());
                    s.set_duress_pw_input("".into());
                    s.set_duress_confirm_pw_input("".into());
                    match res {
                        Ok(()) => {
                            s.set_duress_enabled(true);
                            set_duress_feedback(
                                &ui,
                                tr("Duress password configured — unlocking with it opens an isolated decoy vault."),
                                false,
                            );
                        }
                        Err(e) => {
                            let msg = tr_fmt("Duress setup failed: {}", &[&e]);
                            set_duress_feedback(&ui, &msg, true);
                        }
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        sec.on_clear_duress_password(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if vault.is_decoy() {
                return;
            }
            match vault.clear_duress_password() {
                Ok(true) => {
                    ui.global::<SecurityState>().set_duress_enabled(false);
                    set_duress_feedback(
                        &ui,
                        tr("Duress password removed and decoy space deleted."),
                        false,
                    );
                }
                Ok(false) => {}
                Err(e) => {
                    let msg = tr_fmt("Failed to remove duress space: {}", &[&e]);
                    set_duress_feedback(&ui, &msg, true);
                }
            }
        });
    }
}

fn set_shamir_feedback(ui: &MainWindow, msg: &str, is_err: bool) {
    let s = ui.global::<SecurityState>();
    s.set_shamir_feedback(msg.into());
    s.set_shamir_feedback_error(is_err);
}

fn set_duress_feedback(ui: &MainWindow, msg: &str, is_err: bool) {
    let s = ui.global::<SecurityState>();
    s.set_duress_feedback(msg.into());
    s.set_duress_feedback_error(is_err);
}

fn wire_fido2_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        sec.on_detect_fido2_devices(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = ui.global::<SecurityState>();
            s.set_fido2_busy(true);
            s.set_fido2_feedback("".into());
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let res = Libfido2CliDriver.list_devices();
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    let s = ui.global::<SecurityState>();
                    s.set_fido2_busy(false);
                    match res {
                        Ok(devs) if devs.is_empty() => {
                            s.set_fido2_device_path("".into());
                            s.set_fido2_device_label("".into());
                            s.set_fido2_feedback(tr("No FIDO2 hardware key detected.").into());
                            s.set_fido2_feedback_error(true);
                        }
                        Ok(devs) => {
                            let first = &devs[0];
                            s.set_fido2_device_path(first.path.clone().into());
                            s.set_fido2_device_label(
                                format!("{} ({})", first.description, first.path).into(),
                            );
                            s.set_fido2_feedback(
                                tr_fmt("Detected {} FIDO2 device(s).", &[&devs.len()]).into(),
                            );
                            s.set_fido2_feedback_error(false);
                        }
                        Err(e) => {
                            s.set_fido2_feedback(tr_fmt("FIDO2 scan failed: {}", &[&e]).into());
                            s.set_fido2_feedback_error(true);
                        }
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        sec.on_enroll_fido2_key(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let s = ui.global::<SecurityState>();
            let device = s.get_fido2_device_path().to_string();
            if device.trim().is_empty() {
                s.set_fido2_feedback(tr("Click Detect Key first to select a FIDO2 device.").into());
                s.set_fido2_feedback_error(true);
                return;
            }
            let raw_label = s.get_fido2_label_input().to_string();
            let label = if raw_label.trim().is_empty() {
                "Hardware Key".to_string()
            } else {
                raw_label.trim().to_string()
            };
            let pin = s.get_fido2_pin_input().to_string();
            s.set_fido2_busy(true);
            s.set_fido2_feedback(tr("Touch your FIDO2 security key to confirm...").into());
            s.set_fido2_feedback_error(false);
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let pin_opt = if pin.is_empty() {
                    None
                } else {
                    Some(pin.as_str())
                };
                let res =
                    vault.enroll_fido2_with_driver(&Libfido2CliDriver, &device, &label, pin_opt);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    let s = ui.global::<SecurityState>();
                    s.set_fido2_busy(false);
                    s.set_fido2_pin_input("".into());
                    match res {
                        Ok(_) => {
                            s.set_fido2_label_input("".into());
                            s.set_fido2_feedback(tr("Hardware security key enrolled.").into());
                            s.set_fido2_feedback_error(false);
                            refresh_key_slots_ui(&ui, &vault);
                            populate_audit_logs_ui(&ui, &vault);
                        }
                        Err(e) => {
                            s.set_fido2_feedback(tr_fmt("Enroll failed: {}", &[&e]).into());
                            s.set_fido2_feedback_error(true);
                        }
                    }
                });
            });
        });
    }
}

fn wire_bruteforce_and_audit_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_update_bruteforce_policy(move |enabled, max_attempts, base_backoff| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let policy = BruteForcePolicy {
                enabled,
                max_attempts: max_attempts.max(2) as u32,
                base_backoff_secs: base_backoff.max(5) as u64,
                max_backoff_secs: 3600,
            };
            if vault.set_brute_force_policy(policy).is_ok() {
                let s = ui.global::<SecurityState>();
                s.set_bf_enabled(policy.enabled);
                s.set_bf_max_attempts(policy.max_attempts as i32);
                s.set_bf_base_backoff(policy.base_backoff_secs as i32);
                s.set_audit_feedback(tr("Brute-force protection policy updated.").into());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        sec.on_refresh_audit_logs(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) {
                populate_audit_logs_ui(&ui, &vault);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        sec.on_clear_audit_logs(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone())
                && let Ok(removed) = vault.clear_audit_logs()
            {
                populate_audit_logs_ui(&ui, &vault);
                ui.global::<SecurityState>()
                    .set_audit_feedback(tr_fmt("Cleared {} audit entries.", &[&removed]).into());
            }
        });
    }
}
