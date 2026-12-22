//! Desktop callbacks for Trash, batch export, encrypted notes, inline rename,
//! and virtual album cover/description editing.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use slint::{ComponentHandle, Image};
use uuid::Uuid;
use vault_store::Vault;

use crate::{
    MainWindow, VaultExtras,
    i18n::{tr, tr_fmt},
    state::{AppState, trigger_refresh_on_ui},
    workers,
};

pub fn wire_extras_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_trash_callbacks(ui, Rc::clone(&state));
    wire_batch_export_callback(ui, Rc::clone(&state));
    wire_album_edit_callbacks(ui, Rc::clone(&state));
    wire_lightbox_extra_callbacks(ui, state);
}

fn wire_trash_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let ex = ui.global::<VaultExtras>();

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_select_trash_view(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            *st.trash_view.borrow_mut() = true;
            *st.selected_album.borrow_mut() = None;
            *st.favorites_only.borrow_mut() = false;
            st.selected_files.borrow_mut().clear();
            ui.set_selected_count(0);
            ui.set_favorites_only(false);
            ui.global::<VaultExtras>().set_trash_view(true);
            st.refresh_from_vault(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_empty_trash(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let res = vault.empty_trash();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_inner.upgrade() {
                        match res {
                            Ok(n) => {
                                ui.set_status_text(
                                    tr_fmt("Permanently deleted {} file(s) from Trash", &[&n])
                                        .into(),
                                );
                                trigger_refresh_on_ui(&ui);
                            }
                            Err(e) => {
                                ui.set_status_text(tr_fmt("Empty trash failed: {}", &[&e]).into());
                            }
                        }
                    }
                });
            });
        });
    }

    wire_batch_trash_ops(ui, state);
}

fn wire_batch_trash_ops(ui: &MainWindow, state: Rc<AppState>) {
    let ex = ui.global::<VaultExtras>();
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_batch_trash(move || {
            run_batch_file_op(&ui_weak, &st, BatchOp::Trash);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_batch_restore(move || {
            run_batch_file_op(&ui_weak, &st, BatchOp::Restore);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_batch_purge(move || {
            run_batch_file_op(&ui_weak, &st, BatchOp::Purge);
        });
    }
}

#[derive(Clone, Copy)]
enum BatchOp {
    Trash,
    Restore,
    Purge,
}

fn run_batch_file_op(ui_weak: &slint::Weak<MainWindow>, state: &AppState, op: BatchOp) {
    let Some(ui) = ui_weak.upgrade() else { return };
    let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let ids: Vec<Uuid> = state.selected_files.borrow().iter().copied().collect();
    if ids.is_empty() {
        return;
    }
    state.selected_files.borrow_mut().clear();
    ui.set_selected_count(0);

    let ui_inner = ui.as_weak();
    workers::spawn_io(move || {
        let res = match op {
            BatchOp::Trash => vault.batch_trash_files(&ids),
            BatchOp::Restore => vault.batch_restore_files(&ids),
            BatchOp::Purge => vault.batch_delete_files(&ids),
        };
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_inner.upgrade() {
                match res {
                    Ok(n) => {
                        let msg = match op {
                            BatchOp::Trash => tr_fmt("Moved {} file(s) to Trash", &[&n]),
                            BatchOp::Restore => tr_fmt("Restored {} file(s) from Trash", &[&n]),
                            BatchOp::Purge => {
                                tr_fmt("Permanently deleted {} file(s) and freed chunks", &[&n])
                            }
                        };
                        ui.set_status_text(msg.into());
                        trigger_refresh_on_ui(&ui);
                    }
                    Err(e) => ui.set_status_text(tr_fmt("Operation failed: {}", &[&e]).into()),
                }
            }
        });
    });
}

fn wire_batch_export_callback(ui: &MainWindow, state: Rc<AppState>) {
    let ex = ui.global::<VaultExtras>();
    let ui_weak = ui.as_weak();
    ex.on_batch_export(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let ids: Vec<Uuid> = state.selected_files.borrow().iter().copied().collect();
        if ids.is_empty() {
            return;
        }
        let Some(dest_dir) = rfd::FileDialog::new()
            .set_title(tr("Select Folder for Batch Export"))
            .pick_folder()
        else {
            return;
        };

        let count = ids.len();
        ui.set_busy(true);
        ui.set_status_text(tr_fmt("Decrypting and exporting {} file(s)...", &[&count]).into());
        let ui_inner = ui.as_weak();

        workers::spawn_io(move || {
            let (exported, failed) = export_files_to_dir(&vault, &ids, &dest_dir);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_inner.upgrade() {
                    ui.set_busy(false);
                    let dir_str = dest_dir.display().to_string();
                    if failed == 0 {
                        ui.set_status_text(
                            tr_fmt(
                                "Batch exported {} file(s) to {} (BLAKE3 verified)",
                                &[&exported, &dir_str],
                            )
                            .into(),
                        );
                    } else {
                        ui.set_status_text(
                            tr_fmt(
                                "Batch export finished: {} exported, {} failed",
                                &[&exported, &failed],
                            )
                            .into(),
                        );
                    }
                }
            });
        });
    });
}

fn export_files_to_dir(vault: &Vault, ids: &[Uuid], dest_dir: &Path) -> (usize, usize) {
    let mut exported = 0usize;
    let mut failed = 0usize;
    for &fid in ids {
        let Ok(Some(rec)) = vault.get_file(fid) else {
            failed += 1;
            continue;
        };
        let Ok(target) = unique_dest_path(dest_dir, &rec.name) else {
            failed += 1;
            continue;
        };
        match vault.export_file(fid, &target) {
            Ok(_) => exported += 1,
            Err(_) => failed += 1,
        }
    }
    (exported, failed)
}

fn unique_dest_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let base_name = vault_store::sanitize_filename(name);
    let initial = dir.join(&base_name);
    if !initial.exists() {
        return Ok(initial);
    }
    let path = Path::new(&base_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&base_name);
    let ext = path.extension().and_then(|s| s.to_str());
    for i in 1u32..10_000 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = dir.join(candidate_name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("too many filename collisions in export directory".into())
}

fn wire_album_edit_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let ex = ui.global::<VaultExtras>();

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_save_album_details(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(aid) = *st.selected_album.borrow() else {
                return;
            };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let ex = ui.global::<VaultExtras>();
            let name = ex.get_edit_album_name().to_string();
            let desc = ex.get_edit_album_desc().to_string();
            match vault.update_album(aid, &name, &desc) {
                Ok(Some(alb)) => {
                    ex.set_editing_album(false);
                    ui.set_status_text(tr_fmt("Updated album '{}'", &[&alb.name]).into());
                    st.refresh_from_vault(&ui);
                }
                Ok(None) => {}
                Err(e) => ui.set_status_text(tr_fmt("Update album failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ex.on_clear_album_cover(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(aid) = *state.selected_album.borrow() else {
                return;
            };
            let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if vault.set_album_cover(aid, None).is_ok() {
                ui.set_status_text(tr("Cleared album cover").into());
                state.refresh_from_vault(&ui);
            }
        });
    }
}

fn wire_lightbox_extra_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    let ex = ui.global::<VaultExtras>();

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_lightbox_save_note(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            let note = ui
                .global::<VaultExtras>()
                .get_lightbox_note_input()
                .to_string();
            match vault.set_note(fid, note) {
                Ok(_) => {
                    ui.set_status_text(tr("Saved encrypted note").into());
                    st.refresh_from_vault(&ui);
                }
                Err(e) => ui.set_status_text(tr_fmt("Save note failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_lightbox_submit_rename(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            let ex = ui.global::<VaultExtras>();
            let new_name = ex.get_lightbox_rename_input().to_string();
            match vault.rename_file(fid, &new_name) {
                Ok(Some(rec)) => {
                    ex.set_lightbox_renaming(false);
                    ui.set_lightbox_title(rec.name.clone().into());
                    ui.set_status_text(tr_fmt("Renamed file to '{}'", &[&rec.name]).into());
                    st.refresh_from_vault(&ui);
                }
                Ok(None) => {}
                Err(e) => ui.set_status_text(tr_fmt("Rename failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_lightbox_set_as_album_cover(move |album_id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Ok(aid) = Uuid::parse_str(&album_id_str) else {
                return;
            };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            match vault.set_album_cover(aid, Some(fid)) {
                Ok(Some(alb)) => {
                    ui.set_status_text(tr_fmt("Updated cover for album '{}'", &[&alb.name]).into());
                    st.refresh_from_vault(&ui);
                }
                Ok(None) => {}
                Err(e) => ui.set_status_text(tr_fmt("Set cover failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ex.on_lightbox_restore_file(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            if vault.restore_file(fid).is_ok() {
                close_lightbox_after_mutation(&ui, &st);
                ui.set_status_text(tr("Restored file from Trash").into());
                st.refresh_from_vault(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ex.on_lightbox_purge_file(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &state) else {
                return;
            };
            if vault.delete_file(fid).is_ok() {
                close_lightbox_after_mutation(&ui, &state);
                ui.set_status_text(tr("Permanently deleted file and freed chunks").into());
                state.refresh_from_vault(&ui);
            }
        });
    }
}

fn close_lightbox_after_mutation(ui: &MainWindow, state: &AppState) {
    state.video_player.stop();
    state.audio_player.stop();
    state
        .lightbox_request_id
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    state.media_viewer.reset_on_close_or_lock(ui);
    ui.set_lightbox_open(false);
    ui.set_lightbox_image(Image::default());
    ui.set_video_playing(false);
}

fn current_lightbox_target(ui: &MainWindow, state: &AppState) -> Option<(Arc<Vault>, Uuid)> {
    let idx = ui.get_lightbox_index();
    if idx < 0 {
        return None;
    }
    let rec = state.gallery_model.record_at(idx as usize)?;
    let vault = state.vault.lock().ok().and_then(|g| g.clone())?;
    Some((vault, rec.uuid()))
}
