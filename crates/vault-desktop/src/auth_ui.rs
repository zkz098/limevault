use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_crypto::{Argon2Params, RecoveryKey, RecoveryShare, combine_recovery_shares};
use vault_store::{Fido2Driver, Libfido2CliDriver, Vault};

use crate::{
    MainWindow, SecurityState,
    i18n::{tr, tr_fmt},
    recent::{record_recent_vault, remove_recent_vault},
    security_advanced_ui,
    settings_ui::{
        apply_settings_and_refresh, refresh_hello_ready_for_current_path, refresh_recent_vaults_ui,
    },
    win_hello, workers,
};

pub fn wire_auth_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    wire_browse_vault_dir(ui);
    wire_path_and_recent(ui);
    wire_submit_unlock(ui, Arc::clone(&vault_slot));
    wire_submit_windows_hello(ui, Arc::clone(&vault_slot));
    wire_keyfile_unlock_callbacks(ui, Arc::clone(&vault_slot));
    wire_fido2_unlock_callback(ui, Arc::clone(&vault_slot));
    wire_submit_create(ui, Arc::clone(&vault_slot));
    wire_submit_recover(ui, vault_slot);

    let ui_weak = ui.as_weak();
    ui.on_dismiss_recovery_modal(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_created_recovery_key("".into());
            ui.global::<SecurityState>().invoke_clear_recovery_shares();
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
            refresh_hello_ready_for_current_path(&ui);
        }
    });
}

fn wire_path_and_recent(ui: &MainWindow) {
    {
        let ui_weak = ui.as_weak();
        ui.on_vault_path_changed(move |_path| {
            if let Some(ui) = ui_weak.upgrade() {
                refresh_hello_ready_for_current_path(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_select_recent_vault(move |path| {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_vault_path(path);
                ui.set_auth_error("".into());
                ui.set_auth_mode(0);
                refresh_hello_ready_for_current_path(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_remove_recent_vault(move |path| {
            let updated = remove_recent_vault(&path);
            if let Some(ui) = ui_weak.upgrade() {
                refresh_recent_vaults_ui(&ui, &updated);
            }
        });
    }
}

fn finish_unlock_on_ui(
    ui: &MainWindow,
    slot: &Arc<Mutex<Option<Arc<Vault>>>>,
    vault: Vault,
    vault_path: &Path,
    status_msg: &str,
) {
    finish_unlock_from_external(ui, slot, Arc::new(vault), vault_path, status_msg);
}

pub(crate) fn finish_unlock_from_external(
    ui: &MainWindow,
    slot: &Arc<Mutex<Option<Arc<Vault>>>>,
    vault: Arc<Vault>,
    vault_path: &Path,
    status_msg: &str,
) {
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(vault);
    }
    let updated = record_recent_vault(vault_path);
    refresh_recent_vaults_ui(ui, &updated);
    ui.set_password_input("".into());
    ui.set_confirm_password_input("".into());
    ui.set_recovery_key_input("".into());
    ui.set_is_unlocked(true);
    ui.set_status_text(status_msg.into());
    apply_settings_and_refresh(ui);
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
        let vault_path = PathBuf::from(path.trim());
        workers::spawn_io(move || {
            let res = Vault::open_with_password(&vault_path, pw.as_bytes());
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok(vault) => finish_unlock_on_ui(
                        &ui,
                        &slot,
                        vault,
                        &vault_path,
                        tr("Vault unlocked (zero-knowledge session active)"),
                    ),
                    Err(e) => {
                        ui.set_auth_error(tr_fmt("Unlock failed: {}", &[&e]).into());
                        security_advanced_ui::refresh_lock_path_security(&ui);
                    }
                }
            });
        });
    });
}

fn wire_submit_windows_hello(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_submit_windows_hello(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let path = ui.get_vault_path().to_string();
        if path.trim().is_empty() {
            ui.set_auth_error(tr("Please select a directory for the new vault.").into());
            return;
        }
        ui.set_auth_busy(true);
        ui.set_auth_error("".into());

        let slot = Arc::clone(&vault_slot);
        let ui_weak_inner = ui.as_weak();
        let vault_path = PathBuf::from(path.trim());
        let prompt = tr("Verify your identity to unlock Private Vault").to_string();

        workers::spawn_io(move || {
            let res: Result<Vault, String> = (|| {
                let vid = Vault::peek_vault_id(&vault_path).map_err(|e| e.to_string())?;
                let vmk = win_hello::unlock_vmk(&vid, &prompt)?;
                Vault::open_with_vmk(&vault_path, vmk).map_err(|e| e.to_string())
            })();

            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok(vault) => {
                        let prov = tr(win_hello::provider_name());
                        let msg = tr_fmt("Vault unlocked via {}", &[&prov]);
                        finish_unlock_on_ui(&ui, &slot, vault, &vault_path, &msg);
                    }
                    Err(e) if e == "canceled" => {
                        let prov = tr(win_hello::provider_name());
                        ui.set_auth_error(tr_fmt("{} verification was canceled.", &[&prov]).into());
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
        let vault_path = PathBuf::from(path.trim());

        workers::spawn_io(move || {
            let res = Vault::init(&vault_path, pw.as_bytes(), Argon2Params::default());
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok((vault, recovery)) => {
                        ui.set_created_recovery_key(recovery.to_display_string().into());
                        finish_unlock_on_ui(
                            &ui,
                            &slot,
                            vault,
                            &vault_path,
                            tr("New encrypted vault created"),
                        );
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
        let recovery = match parse_recovery_key_or_shares(&rk_str) {
            Ok(rk) => rk,
            Err(msg) => {
                ui.set_auth_error(msg.into());
                return;
            }
        };

        ui.set_auth_busy(true);
        ui.set_auth_error("".into());
        let slot = Arc::clone(&vault_slot);
        let ui_weak_inner = ui.as_weak();
        let vault_path = PathBuf::from(path.trim());

        workers::spawn_io(move || {
            let res = Vault::open_with_recovery_key(&vault_path, &recovery);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_auth_busy(false);
                match res {
                    Ok(vault) => finish_unlock_on_ui(
                        &ui,
                        &slot,
                        vault,
                        &vault_path,
                        tr("Unlocked via recovery key"),
                    ),
                    Err(e) => ui.set_auth_error(tr_fmt("Recovery unlock failed: {}", &[&e]).into()),
                }
            });
        });
    });
}

fn wire_keyfile_unlock_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let sec = ui.global::<SecurityState>();
    {
        let ui_weak = ui.as_weak();
        sec.on_browse_unlock_keyfile(move || {
            if let Some(file) = rfd::FileDialog::new()
                .set_title(tr("Select Keyfile to Unlock Vault"))
                .pick_file()
                && let Some(ui) = ui_weak.upgrade()
            {
                ui.global::<SecurityState>()
                    .set_unlock_keyfile_path(file.display().to_string().into());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        sec.on_submit_keyfile_unlock(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let path = ui.get_vault_path().to_string();
            let kf_path = ui
                .global::<SecurityState>()
                .get_unlock_keyfile_path()
                .to_string();
            if path.trim().is_empty() || kf_path.trim().is_empty() {
                ui.set_auth_error(tr("Please select both vault directory and keyfile.").into());
                return;
            }
            ui.set_auth_busy(true);
            ui.set_auth_error("".into());
            let slot = Arc::clone(&vault_slot);
            let ui_inner = ui.as_weak();
            let vault_path = PathBuf::from(path.trim());
            let keyfile_path = PathBuf::from(kf_path.trim());

            workers::spawn_io(move || {
                let res = Vault::open_with_keyfile(&vault_path, &keyfile_path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    ui.set_auth_busy(false);
                    match res {
                        Ok(vault) => {
                            ui.global::<SecurityState>()
                                .set_unlock_keyfile_path("".into());
                            finish_unlock_on_ui(
                                &ui,
                                &slot,
                                vault,
                                &vault_path,
                                tr("Vault unlocked via Keyfile"),
                            );
                        }
                        Err(e) => {
                            ui.set_auth_error(tr_fmt("Unlock failed: {}", &[&e]).into());
                            security_advanced_ui::refresh_lock_path_security(&ui);
                        }
                    }
                });
            });
        });
    }
}

fn wire_fido2_unlock_callback(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<SecurityState>()
        .on_submit_fido2_unlock(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let path = ui.get_vault_path().to_string();
            if path.trim().is_empty() {
                ui.set_auth_error(tr("Please select a directory for the new vault.").into());
                return;
            }
            let pin = ui
                .global::<SecurityState>()
                .get_fido2_pin_input()
                .to_string();
            ui.set_auth_busy(true);
            ui.set_auth_error("".into());
            let slot = Arc::clone(&vault_slot);
            let ui_inner = ui.as_weak();
            let vault_path = PathBuf::from(path.trim());

            workers::spawn_io(move || {
                let res = (|| -> Result<Vault, String> {
                    let driver = Libfido2CliDriver;
                    let devs = driver.list_devices().map_err(|e| e.to_string())?;
                    let first = devs
                        .first()
                        .ok_or_else(|| tr("No FIDO2 hardware key detected.").to_string())?;
                    let pin_opt = if pin.is_empty() {
                        None
                    } else {
                        Some(pin.as_str())
                    };
                    Vault::open_with_fido2_driver(&vault_path, &driver, &first.path, pin_opt)
                        .map_err(|e| e.to_string())
                })();
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    ui.set_auth_busy(false);
                    ui.global::<SecurityState>().set_fido2_pin_input("".into());
                    match res {
                        Ok(vault) => finish_unlock_on_ui(
                            &ui,
                            &slot,
                            vault,
                            &vault_path,
                            tr("Vault unlocked via Hardware Key"),
                        ),
                        Err(e) => {
                            ui.set_auth_error(tr_fmt("Unlock failed: {}", &[&e]).into());
                            security_advanced_ui::refresh_lock_path_security(&ui);
                        }
                    }
                });
            });
        });
}

/// Accept either a standard Base32 Recovery Key or M Shamir shares (`PVS1-...`) separated by
/// whitespace, commas, or semicolons.
fn parse_recovery_key_or_shares(input: &str) -> Result<RecoveryKey, String> {
    let trimmed = input.trim();
    if trimmed.to_ascii_uppercase().contains("PVS1-") {
        let tokens: Vec<&str> = trimmed
            .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';')
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect();
        let shares: Vec<RecoveryShare> = tokens
            .iter()
            .map(|t| RecoveryShare::from_display_string(t))
            .collect::<Result<_, _>>()
            .map_err(|e| tr_fmt("Invalid recovery share: {}", &[&e]))?;
        combine_recovery_shares(&shares)
            .map_err(|e| tr_fmt("Failed to combine recovery shares: {}", &[&e]))
    } else {
        RecoveryKey::from_display_string(trimmed)
            .map_err(|_| tr("Invalid recovery key format.").to_string())
    }
}
