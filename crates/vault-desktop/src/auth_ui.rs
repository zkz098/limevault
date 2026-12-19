use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_crypto::{Argon2Params, RecoveryKey};
use vault_store::Vault;

use crate::{
    MainWindow,
    i18n::{tr, tr_fmt},
    settings_ui::apply_settings_and_refresh,
};

pub fn wire_auth_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    wire_browse_vault_dir(ui);
    wire_submit_unlock(ui, Arc::clone(&vault_slot));
    wire_submit_create(ui, Arc::clone(&vault_slot));
    wire_submit_recover(ui, vault_slot);

    let ui_weak = ui.as_weak();
    ui.on_dismiss_recovery_modal(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_created_recovery_key("".into());
        }
    });
}

fn wire_browse_vault_dir(ui: &MainWindow) {
    let ui_weak = ui.as_weak();
    ui.on_browse_vault_dir(move || {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title(tr("Select Private Vault Directory"))
            .pick_folder()
            && let Some(ui) = ui_weak.upgrade()
        {
            ui.set_vault_path(folder.display().to_string().into());
        }
    });
}

fn wire_submit_unlock(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_submit_unlock(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let path = ui.get_vault_path().to_string();
        let pw = ui.get_password_input().to_string();
        if path.trim().is_empty() || pw.is_empty() {
            ui.set_auth_error(tr("Please enter both vault directory and master password.").into());
            return;
        }
        ui.set_auth_busy(true);
        ui.set_auth_error("".into());

        let slot = Arc::clone(&vault_slot);
        let ui_weak_inner = ui.as_weak();
        rayon::spawn(move || {
            let res = Vault::open_with_password(PathBuf::from(&path), pw.as_bytes());
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok(vault) => {
                        if let Ok(mut guard) = slot.lock() {
                            *guard = Some(Arc::new(vault));
                        }
                        ui.set_password_input("".into());
                        ui.set_is_unlocked(true);
                        ui.set_status_text(
                            tr("Vault unlocked (zero-knowledge session active)").into(),
                        );
                        apply_settings_and_refresh(&ui);
                    }
                    Err(e) => ui.set_auth_error(tr_fmt("Unlock failed: {}", &[&e]).into()),
                }
            });
        });
    });
}

fn wire_submit_create(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_submit_create(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let path = ui.get_vault_path().to_string();
        let pw = ui.get_password_input().to_string();
        let confirm = ui.get_confirm_password_input().to_string();

        if path.trim().is_empty() {
            ui.set_auth_error(tr("Please select a directory for the new vault.").into());
            return;
        }
        if pw.len() < 8 {
            ui.set_auth_error(tr("Master password should be at least 8 characters.").into());
            return;
        }
        if pw != confirm {
            ui.set_auth_error(tr("Passwords do not match.").into());
            return;
        }

        ui.set_auth_busy(true);
        ui.set_auth_error("".into());
        let slot = Arc::clone(&vault_slot);
        let ui_weak_inner = ui.as_weak();

        rayon::spawn(move || {
            let res = Vault::init(PathBuf::from(&path), pw.as_bytes(), Argon2Params::default());
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok((vault, recovery)) => {
                        if let Ok(mut guard) = slot.lock() {
                            *guard = Some(Arc::new(vault));
                        }
                        ui.set_password_input("".into());
                        ui.set_confirm_password_input("".into());
                        ui.set_created_recovery_key(recovery.to_display_string().into());
                        ui.set_is_unlocked(true);
                        ui.set_status_text(tr("New encrypted vault created").into());
                        apply_settings_and_refresh(&ui);
                    }
                    Err(e) => ui.set_auth_error(tr_fmt("Failed to create vault: {}", &[&e]).into()),
                }
            });
        });
    });
}

fn wire_submit_recover(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_submit_recover(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let path = ui.get_vault_path().to_string();
        let rk_str = ui.get_recovery_key_input().to_string();
        if path.trim().is_empty() || rk_str.trim().is_empty() {
            ui.set_auth_error(tr("Please enter both vault directory and recovery key.").into());
            return;
        }
        let recovery = match RecoveryKey::from_display_string(&rk_str) {
            Ok(rk) => rk,
            Err(_) => {
                ui.set_auth_error(tr("Invalid recovery key format.").into());
                return;
            }
        };

        ui.set_auth_busy(true);
        ui.set_auth_error("".into());
        let slot = Arc::clone(&vault_slot);
        let ui_weak_inner = ui.as_weak();

        rayon::spawn(move || {
            let res = Vault::open_with_recovery_key(PathBuf::from(&path), &recovery);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok(vault) => {
                        if let Ok(mut guard) = slot.lock() {
                            *guard = Some(Arc::new(vault));
                        }
                        ui.set_recovery_key_input("".into());
                        ui.set_is_unlocked(true);
                        ui.set_status_text(tr("Unlocked via recovery key").into());
                        apply_settings_and_refresh(&ui);
                    }
                    Err(e) => ui.set_auth_error(tr_fmt("Recovery unlock failed: {}", &[&e]).into()),
                }
            });
        });
    });
}
