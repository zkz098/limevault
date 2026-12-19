use std::rc::Rc;

use slint::ComponentHandle;
use uuid::Uuid;

use crate::{
    MainWindow, VaultExtras,
    i18n::{tr, tr_fmt},
    state::{AppState, trigger_refresh_on_ui},
    workers,
};

pub fn wire_organize_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_sidebar_callbacks(ui, Rc::clone(&state));
    wire_batch_callbacks(ui, Rc::clone(&state));
    wire_lightbox_org_callbacks(ui, state);
}

fn wire_sidebar_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_select_library_filter(move |media_filter, favorites_only| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let was_trash = *st.trash_view.borrow();
            *st.trash_view.borrow_mut() = false;
            ui.global::<VaultExtras>().set_trash_view(false);
            *st.selected_album.borrow_mut() = None;
            *st.favorites_only.borrow_mut() = favorites_only;
            ui.set_media_filter(media_filter);
            ui.set_favorites_only(favorites_only);
            if was_trash {
                st.selected_files.borrow_mut().clear();
                ui.set_selected_count(0);
                st.refresh_from_vault(&ui);
            } else {
                st.refresh_filter_view(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_select_album(move |album_id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let was_trash = *st.trash_view.borrow();
            *st.trash_view.borrow_mut() = false;
            ui.global::<VaultExtras>().set_trash_view(false);
            let parsed = Uuid::parse_str(&album_id_str).ok();
            let cur = *st.selected_album.borrow();
            *st.selected_album.borrow_mut() = if cur == parsed { None } else { parsed };
            *st.favorites_only.borrow_mut() = false;
            ui.set_favorites_only(false);
            if was_trash {
                st.selected_files.borrow_mut().clear();
                ui.set_selected_count(0);
                st.refresh_from_vault(&ui);
            } else {
                st.refresh_filter_view(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_create_album(move |name| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            match vault.create_album(name.to_string(), "") {
                Ok(alb) => {
                    ui.set_status_text(tr_fmt("Created virtual album '{}'", &[&alb.name]).into());
                    st.refresh_from_vault(&ui);
                }
                Err(e) => ui.set_status_text(tr_fmt("Create album failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_delete_album(move |album_id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Ok(aid) = Uuid::parse_str(&album_id_str) else {
                return;
            };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if *st.selected_album.borrow() == Some(aid) {
                *st.selected_album.borrow_mut() = None;
            }
            match vault.delete_album(aid) {
                Ok(_) => {
                    ui.set_status_text(tr("Deleted virtual album (files preserved)").into());
                    st.refresh_from_vault(&ui);
                }
                Err(e) => ui.set_status_text(tr_fmt("Delete album failed: {}", &[&e]).into()),
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_toggle_tag_filter(move |norm| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let key = norm.to_string();
            {
                let mut set = st.selected_tags.borrow_mut();
                if !set.remove(&key) {
                    set.insert(key);
                }
            }
            st.refresh_filter_view(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_clear_tag_filters(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            state.selected_tags.borrow_mut().clear();
            state.refresh_filter_view(&ui);
        });
    }
}

fn wire_batch_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    wire_batch_selection_callbacks(ui, Rc::clone(&state));
    wire_batch_mutation_callbacks(ui, state);
}

fn wire_batch_selection_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_toggle_select_item(move |file_id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Ok(fid) = Uuid::parse_str(&file_id_str) else {
                return;
            };
            let (now_selected, total_selected) = {
                let mut set = st.selected_files.borrow_mut();
                let inserted = if set.remove(&fid) {
                    false
                } else {
                    set.insert(fid);
                    true
                };
                (inserted, set.len())
            };
            ui.set_selected_count(total_selected as i32);
            st.gallery_model.set_item_selected(fid, now_selected);
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_batch_clear_selection(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            state.selected_files.borrow_mut().clear();
            ui.set_selected_count(0);
            state.gallery_model.set_selected(Default::default());
        });
    }
}

fn wire_batch_mutation_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_batch_favorite(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let ids: Vec<Uuid> = st.selected_files.borrow().iter().copied().collect();
            let count = ids.len();
            if count == 0 {
                return;
            }
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let _ = vault.batch_set_favorite(&ids, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_inner.upgrade() {
                        ui.set_status_text(tr_fmt("Starred {} selected file(s)", &[&count]).into());
                        trigger_refresh_on_ui(&ui);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_batch_add_tag(move |tag| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = st.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let ids: Vec<Uuid> = st.selected_files.borrow().iter().copied().collect();
            let count = ids.len();
            if count == 0 {
                return;
            }
            let tag_str = tag.to_string();
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let _ = vault.batch_add_tag(&ids, &tag_str);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_inner.upgrade() {
                        ui.set_status_text(
                            tr_fmt("Added tag '#{}' to {} file(s)", &[&tag_str, &count]).into(),
                        );
                        trigger_refresh_on_ui(&ui);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_batch_add_to_album(move |album_id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Ok(aid) = Uuid::parse_str(&album_id_str) else {
                return;
            };
            let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let ids: Vec<Uuid> = state.selected_files.borrow().iter().copied().collect();
            let count = ids.len();
            if count == 0 {
                return;
            }
            let ui_inner = ui.as_weak();
            workers::spawn_io(move || {
                let _ = vault.batch_add_files_to_album(aid, &ids);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_inner.upgrade() {
                        ui.set_status_text(tr_fmt("Added {} file(s) to album", &[&count]).into());
                        trigger_refresh_on_ui(&ui);
                    }
                });
            });
        });
    }
}

fn wire_lightbox_org_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_lightbox_toggle_favorite(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            let next = !ui.get_lightbox_is_favorite();
            if vault.set_favorite(fid, next).is_ok() {
                st.refresh_from_vault(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_lightbox_add_tag(move |tag| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            if vault.add_tag(fid, &tag).is_ok() {
                st.refresh_from_vault(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_lightbox_remove_tag(move |tag| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some((vault, fid)) = current_lightbox_target(&ui, &st) else {
                return;
            };
            if vault.remove_tag(fid, &tag).is_ok() {
                st.refresh_from_vault(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_lightbox_toggle_album(move |album_id_str| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Ok(aid) = Uuid::parse_str(&album_id_str) else {
                return;
            };
            let Some((vault, fid)) = current_lightbox_target(&ui, &state) else {
                return;
            };
            let members = vault.list_file_album_ids(fid).unwrap_or_default();
            let res = if members.contains(&aid) {
                vault.remove_file_from_album(aid, fid)
            } else {
                vault.add_file_to_album(aid, fid)
            };
            if res.is_ok() {
                state.refresh_from_vault(&ui);
            }
        });
    }
}

fn current_lightbox_target(
    ui: &MainWindow,
    state: &AppState,
) -> Option<(std::sync::Arc<vault_store::Vault>, Uuid)> {
    let idx = ui.get_lightbox_index();
    if idx < 0 {
        return None;
    }
    let rec = state.gallery_model.record_at(idx as usize)?;
    let vault = state.vault.lock().ok().and_then(|g| g.clone())?;
    Some((vault, rec.uuid()))
}
