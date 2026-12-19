//! Desktop UI wiring for Shamir M-of-N recovery key splitting and Duress / Decoy space.

use std::fs;
use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vault_crypto::{Argon2Params, RecoveryKey, split_recovery_key};

use crate::{
    MainWindow, SecurityState,
    i18n::{tr, tr_fmt},
    state::AppState,
    workers,
};

pub fn wire_advanced_security_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_shamir_split_callbacks(ui);
    wire_duress_callbacks(ui, state);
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
                .set_file_name("private-vault-recovery-shares.txt")
                .save_file()
            else {
                return;
            };
            let m = s.get_shamir_threshold();
            let n = s.get_shamir_total();
            let body = format!(
                "# Private Vault Recovery Key Shares ({m}-of-{n})\n\
                 # Store each share in a separate physical location.\n\
                 # Any {m} shares reconstruct the full recovery key.\n\n\
                 {shares}\n"
            );
            match fs::write(&dest, body) {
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

fn collect_shares_text(sec: &SecurityState<'_>) -> String {
    use slint::Model;
    let model = sec.get_recovery_shares();
    let mut lines = Vec::with_capacity(model.row_count());
    for i in 0..model.row_count() {
        if let Some(item) = model.row_data(i) {
            lines.push(item.to_string());
        }
    }
    lines.join("\n")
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
