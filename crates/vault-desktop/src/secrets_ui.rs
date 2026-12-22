//! Desktop UI callbacks and live 1s TOTP ticker for Password & MFA Manager.

use std::fs;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use uuid::Uuid;
use vault_crypto::{
    OtpConfig, PasswordGenOptions, PasswordStrength, build_otpauth_uri, estimate_password_strength,
    generate_passphrase, generate_password, generate_totp_now,
};
use vault_store::{SecretEntry, SecretKind, Vault};

use crate::{
    MainWindow, SecretItem, SecretsState,
    i18n::{tr, tr_fmt},
    secrets_qr,
    security_ui::{SecurityRuntime, copy_secret_with_auto_clear},
};

/// Keeps the 1-second TOTP countdown timer alive for the lifetime of the desktop window.
pub struct SecretsRuntime {
    _totp_timer: Timer,
}

pub fn reset_secrets_on_lock(ui: &MainWindow) {
    let s = ui.global::<SecretsState>();
    s.set_open(false);
    s.set_search_query(SharedString::default());
    s.set_items(ModelRc::new(VecModel::default()));
    s.set_audit_summary(SharedString::default());
    s.set_edit_totp_qr_image(slint::Image::default());
    s.set_status_error(false);
    clear_editor(ui);
}

pub fn wire_secrets_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    security_runtime: Rc<SecurityRuntime>,
) -> SecretsRuntime {
    wire_crud_callbacks(ui, Arc::clone(&vault_slot));
    wire_tools_and_io_callbacks(ui, Arc::clone(&vault_slot), security_runtime);
    wire_qr_and_autofill_callbacks(ui);

    let totp_timer = Timer::default();
    let ui_tick = ui.as_weak();
    let vs_tick = Arc::clone(&vault_slot);
    totp_timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        if let Some(ui) = ui_tick.upgrade()
            && ui.get_is_unlocked()
            && ui.global::<SecretsState>().get_open()
        {
            refresh_secrets_ui(&ui, &vs_tick);
            refresh_editor_totp(&ui);
        }
    });

    SecretsRuntime {
        _totp_timer: totp_timer,
    }
}

fn wire_crud_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let secrets = ui.global::<SecretsState>();
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_open_modal(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<SecretsState>().set_open(true);
                refresh_secrets_ui(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_refresh_list(move || {
            if let Some(ui) = ui_weak.upgrade() {
                refresh_secrets_ui(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_select_secret(move |id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = active_vault(&vs) else {
                return;
            };
            let Ok(uuid) = Uuid::parse_str(id_str.as_str()) else {
                return;
            };
            if let Ok(Some(entry)) = vault.get_secret(uuid) {
                populate_editor(&ui, &entry);
                refresh_secrets_ui(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_new_secret(move || {
            if let Some(ui) = ui_weak.upgrade() {
                clear_editor(&ui);
                refresh_secrets_ui(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_save_secret(move || {
            if let Some(ui) = ui_weak.upgrade() {
                save_editor_entry(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_delete_secret(move || {
            if let Some(ui) = ui_weak.upgrade() {
                delete_editor_entry(&ui, &vs);
            }
        });
    }
}

fn delete_editor_entry(ui: &MainWindow, vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>) {
    let Some(vault) = active_vault(vault_slot) else {
        return;
    };
    let s = ui.global::<SecretsState>();
    let Ok(uuid) = Uuid::parse_str(s.get_edit_id().as_str()) else {
        return;
    };
    match vault.delete_secret_permanently(uuid) {
        Ok(_) => {
            clear_editor(ui);
            s.set_status_error(false);
            s.set_status_text(tr("Secret deleted.").into());
            refresh_secrets_ui(ui, vault_slot);
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.to_string().into());
        }
    }
}

fn wire_tools_and_io_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    security_runtime: Rc<SecurityRuntime>,
) {
    let secrets = ui.global::<SecretsState>();
    {
        let ui_weak = ui.as_weak();
        secrets.on_generate_password(move || {
            if let Some(ui) = ui_weak.upgrade() {
                apply_generated_password(&ui, generate_password(&PasswordGenOptions::default()));
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        secrets.on_generate_passphrase(move || {
            if let Some(ui) = ui_weak.upgrade() {
                apply_generated_password(&ui, generate_passphrase(5, "-"));
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let sec_rt = Rc::clone(&security_runtime);
        secrets.on_copy_field(move |field| {
            if let Some(ui) = ui_weak.upgrade() {
                copy_editor_field(&ui, &sec_rt, field.as_str());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_import_secrets(move || {
            if let Some(ui) = ui_weak.upgrade() {
                run_import_dialog(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_export_secrets(move || {
            if let Some(ui) = ui_weak.upgrade() {
                run_export_dialog(&ui, &vs);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        secrets.on_export_mfa_pdf(move || {
            if let Some(ui) = ui_weak.upgrade()
                && let Some(vault) = active_vault(&vs)
            {
                secrets_qr::export_mfa_backup_pdf_dialog(&ui, &vault);
            }
        });
    }
}

fn wire_qr_and_autofill_callbacks(ui: &MainWindow) {
    let secrets = ui.global::<SecretsState>();
    {
        let ui_weak = ui.as_weak();
        secrets.on_scan_totp_qr_image(move || {
            if let Some(ui) = ui_weak.upgrade()
                && secrets_qr::scan_qr_from_file_dialog(&ui)
            {
                refresh_editor_totp(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        secrets.on_scan_totp_qr_clipboard(move || {
            if let Some(ui) = ui_weak.upgrade()
                && secrets_qr::scan_qr_from_clipboard(&ui)
            {
                refresh_editor_totp(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        secrets.on_toggle_totp_qr(move || {
            if let Some(ui) = ui_weak.upgrade() {
                secrets_qr::toggle_totp_qr_preview(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        secrets.on_register_browser_autofill(move || {
            if let Some(ui) = ui_weak.upgrade() {
                secrets_qr::register_desktop_browser_autofill(&ui);
            }
        });
    }
}

fn apply_generated_password(ui: &MainWindow, pw: String) {
    let s = ui.global::<SecretsState>();
    s.set_edit_strength_label(format_strength(&pw).into());
    s.set_edit_password(pw.into());
    s.set_reveal_password(true);
}

fn copy_editor_field(ui: &MainWindow, sec_rt: &SecurityRuntime, field: &str) {
    if !ui.get_is_unlocked() {
        return;
    }
    let s = ui.global::<SecretsState>();
    let text = match field {
        "username" => s.get_edit_username().to_string(),
        "password" => s.get_edit_password().to_string(),
        "totp" => s.get_edit_totp_code().to_string().replace(' ', ""),
        _ => String::new(),
    };
    if text.is_empty() {
        return;
    }
    match copy_secret_with_auto_clear(sec_rt, ui, &text) {
        Ok(_) => {
            s.set_status_error(false);
            s.set_status_text(tr("Copied to clipboard (auto-clears in 30s).").into());
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
        }
    }
}

fn run_import_dialog(ui: &MainWindow, vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>) {
    let Some(vault) = active_vault(vault_slot) else {
        return;
    };
    let Some(path) = rfd::FileDialog::new()
        .add_filter("Passwords (JSON/CSV)", &["json", "csv"])
        .pick_file()
    else {
        return;
    };
    let s = ui.global::<SecretsState>();
    let is_csv = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    let res = fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|raw| {
            if is_csv {
                vault.import_secrets_csv(&raw)
            } else {
                vault.import_secrets_json(&raw)
            }
            .map_err(|e| e.to_string())
        });
    match res {
        Ok(n) => {
            s.set_status_error(false);
            s.set_status_text(tr_fmt("Imported {} secret(s).", &[&n.to_string()]).into());
            refresh_secrets_ui(ui, vault_slot);
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
        }
    }
}

fn run_export_dialog(ui: &MainWindow, vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>) {
    let Some(vault) = active_vault(vault_slot) else {
        return;
    };
    let Some(path) = rfd::FileDialog::new()
        .set_file_name("vault-secrets.json")
        .add_filter("JSON", &["json"])
        .add_filter("CSV", &["csv"])
        .save_file()
    else {
        return;
    };
    let s = ui.global::<SecretsState>();
    let is_csv = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    let data = if is_csv {
        vault.export_secrets_csv()
    } else {
        vault.export_secrets_json()
    };
    match data.map_err(|e| e.to_string()).and_then(|txt| {
        vault_store::write_private_file(&path, txt.as_bytes()).map_err(|e| e.to_string())
    }) {
        Ok(()) => {
            s.set_status_error(false);
            s.set_status_text(tr("Exported secrets successfully.").into());
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
        }
    }
}

fn active_vault(slot: &Arc<Mutex<Option<Arc<Vault>>>>) -> Option<Arc<Vault>> {
    slot.lock().ok().and_then(|g| g.clone())
}

fn refresh_secrets_ui(ui: &MainWindow, vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>) {
    let Some(vault) = active_vault(vault_slot) else {
        return;
    };
    let s = ui.global::<SecretsState>();
    let query = s.get_search_query().to_string();
    let filter_mode = s.get_filter_mode();
    let selected_id = s.get_edit_id().to_string();

    let entries = if query.trim().is_empty() {
        vault.list_secrets(false).unwrap_or_default()
    } else {
        vault.search_secrets(&query).unwrap_or_default()
    };

    let items: Vec<SecretItem> = entries
        .into_iter()
        .filter(|e| match filter_mode {
            1 => e.kind == SecretKind::Login,
            2 => e.totp.is_some(),
            _ => true,
        })
        .map(|e| {
            let (code, rem) = e
                .totp
                .as_ref()
                .and_then(|o| generate_totp_now(o).ok())
                .map(|c| (format_totp_display(&c.code), c.remaining_secs as i32))
                .unwrap_or_default();
            let id = e.id().to_string();
            SecretItem {
                selected: id == selected_id,
                secret_id: id.into(),
                kind: e.kind.as_str().into(),
                title: e.title.into(),
                username: e.username.into(),
                url: e.urls.first().cloned().unwrap_or_default().into(),
                has_totp: e.totp.is_some(),
                totp_code: code.into(),
                totp_remaining: rem,
                favorite: e.favorite,
            }
        })
        .collect();
    s.set_items(ModelRc::new(VecModel::from(items)));

    if let Ok(audit) = vault.audit_secrets() {
        let summary = tr_fmt(
            "Total: {} | MFA: {} | Weak: {} | Reused: {} | No MFA: {}",
            &[
                &audit.total_entries.to_string(),
                &audit.total_mfa.to_string(),
                &audit.weak_ids.len().to_string(),
                &audit.reused_groups.len().to_string(),
                &audit.missing_mfa_ids.len().to_string(),
            ],
        );
        s.set_audit_summary(summary.into());
    }
}

fn populate_editor(ui: &MainWindow, entry: &SecretEntry) {
    let s = ui.global::<SecretsState>();
    s.set_edit_id(entry.id().to_string().into());
    s.set_edit_kind(match entry.kind {
        SecretKind::TotpOnly => 1,
        SecretKind::SecureNote => 2,
        _ => 0,
    });
    s.set_edit_title(entry.title.clone().into());
    s.set_edit_username(entry.username.clone().into());
    s.set_edit_password(entry.password.clone().into());
    s.set_reveal_password(false);
    s.set_edit_url(entry.urls.first().cloned().unwrap_or_default().into());
    s.set_edit_totp_input(
        entry
            .totp
            .as_ref()
            .map(build_otpauth_uri)
            .unwrap_or_default()
            .into(),
    );
    s.set_show_totp_qr(false);
    s.set_edit_recovery_codes(entry.recovery_codes.join(", ").into());
    s.set_edit_notes(entry.notes.clone().into());
    s.set_edit_strength_label(format_strength(&entry.password).into());
    s.set_status_text(SharedString::default());
    refresh_editor_totp(ui);
}

fn clear_editor(ui: &MainWindow) {
    let s = ui.global::<SecretsState>();
    s.set_edit_id(SharedString::default());
    s.set_edit_kind(0);
    s.set_edit_title(SharedString::default());
    s.set_edit_username(SharedString::default());
    s.set_edit_password(SharedString::default());
    s.set_reveal_password(false);
    s.set_edit_url(SharedString::default());
    s.set_edit_totp_input(SharedString::default());
    s.set_edit_totp_code(SharedString::default());
    s.set_edit_totp_remaining(0);
    s.set_show_totp_qr(false);
    s.set_edit_recovery_codes(SharedString::default());
    s.set_edit_notes(SharedString::default());
    s.set_edit_strength_label(SharedString::default());
    s.set_status_text(SharedString::default());
}

fn save_editor_entry(ui: &MainWindow, vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>) {
    let Some(vault) = active_vault(vault_slot) else {
        return;
    };
    let s = ui.global::<SecretsState>();
    let title = s.get_edit_title().to_string();
    let username = s.get_edit_username().to_string();
    let password = s.get_edit_password().to_string();

    let mut entry = SecretEntry::new_login(title, username, password);
    entry.kind = match s.get_edit_kind() {
        1 => SecretKind::TotpOnly,
        2 => SecretKind::SecureNote,
        _ => SecretKind::Login,
    };
    if let Ok(uuid) = Uuid::parse_str(s.get_edit_id().as_str()) {
        entry.secret_id = *uuid.as_bytes();
    }
    let url = s.get_edit_url().to_string();
    if !url.trim().is_empty() {
        entry.urls.push(url.trim().to_string());
    }
    let totp_raw = s.get_edit_totp_input().to_string();
    if !totp_raw.trim().is_empty() {
        match OtpConfig::from_uri_or_secret(&totp_raw, &entry.title, &entry.username) {
            Ok(otp) => entry.totp = Some(otp),
            Err(e) => {
                s.set_status_error(true);
                s.set_status_text(e.to_string().into());
                return;
            }
        }
    }
    entry.recovery_codes = s
        .get_edit_recovery_codes()
        .split([',', '\n', ' '])
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    entry.notes = s.get_edit_notes().to_string();

    match vault.upsert_secret(entry) {
        Ok(saved) => {
            populate_editor(ui, &saved);
            s.set_status_error(false);
            s.set_status_text(tr("Secret saved.").into());
            refresh_secrets_ui(ui, vault_slot);
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.to_string().into());
        }
    }
}

fn refresh_editor_totp(ui: &MainWindow) {
    let s = ui.global::<SecretsState>();
    let raw = s.get_edit_totp_input().to_string();
    if raw.trim().is_empty() {
        s.set_edit_totp_code(SharedString::default());
        s.set_edit_totp_remaining(0);
        return;
    }
    if let Ok(otp) = OtpConfig::from_uri_or_secret(&raw, "", "")
        && let Ok(code) = generate_totp_now(&otp)
    {
        s.set_edit_totp_code(format_totp_display(&code.code).into());
        s.set_edit_totp_remaining(code.remaining_secs as i32);
    }
}

fn format_totp_display(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else if code.len() == 8 {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

fn format_strength(pw: &str) -> String {
    if pw.is_empty() {
        return String::new();
    }
    let (score, tier) = estimate_password_strength(pw);
    let label = match tier {
        PasswordStrength::Weak => tr("Weak"),
        PasswordStrength::Fair => tr("Fair"),
        PasswordStrength::Good => tr("Good"),
        PasswordStrength::Strong => tr("Strong"),
    };
    format!("{label} ({score}/100)")
}
