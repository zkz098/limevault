#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod auth_ui;
mod cache;
mod gallery_model;
mod i18n;
mod organize_ui;
mod recent;
mod settings_ui;
mod state;
mod sync_ui;
mod video_ui;
mod win_hello;

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

use slint::{ComponentHandle, Image, ModelRc};
use uuid::Uuid;
use vault_media::import_media_file;
use vault_store::Vault;

use crate::{
    auth_ui::wire_auth_callbacks,
    cache::RgbaCache,
    gallery_model::{GalleryRowModel, format_bytes, register_active_gallery_model},
    i18n::{Language, apply_translation, tr, tr_fmt},
    organize_ui::wire_organize_callbacks,
    recent::load_recent_vaults,
    settings_ui::{
        refresh_recent_vaults_ui, refresh_settings_runtime_info, save_current_settings,
        wire_settings_callbacks,
    },
    state::{AppState, register_app_state, trigger_refresh_on_ui},
    sync_ui::wire_sync_callbacks,
    video_ui::VideoPlayerController,
};

slint::include_modules!();

/// Default total decoded RGBA cache budget (256 MiB across thumbnails + previews).
const IMAGE_CACHE_BUDGET_BYTES: usize = 256 * 1024 * 1024;

fn main() -> Result<(), slint::PlatformError> {
    let ui = MainWindow::new()?;
    let initial_lang = Language::detect_system();
    apply_translation(initial_lang);
    ui.set_language_index(initial_lang.to_index());
    ui.set_status_text(tr("Ready").into());

    let recent_items = load_recent_vaults();
    if let Some(arg_path) = std::env::args().nth(1) {
        ui.set_vault_path(arg_path.into());
    } else if let Some(first) = recent_items.first() {
        ui.set_vault_path(first.path.clone().into());
    }
    refresh_recent_vaults_ui(&ui, &recent_items);

    let vault_slot: Arc<Mutex<Option<Arc<Vault>>>> = Arc::new(Mutex::new(None));
    let cache = Arc::new(RgbaCache::new(IMAGE_CACHE_BUDGET_BYTES));
    let generation = Arc::new(AtomicU64::new(0));
    let gallery_model = GalleryRowModel::new(
        Arc::clone(&cache),
        Arc::clone(&vault_slot),
        Arc::clone(&generation),
    );
    register_active_gallery_model(&gallery_model);
    ui.set_gallery_rows(ModelRc::from(gallery_model.clone()));

    let state = Rc::new(AppState {
        vault: Arc::clone(&vault_slot),
        all_records: RefCell::new(Vec::new()),
        selected_album: RefCell::new(None),
        selected_tags: RefCell::new(HashSet::new()),
        favorites_only: RefCell::new(false),
        selected_files: RefCell::new(HashSet::new()),
        cache,
        gallery_model,
        generation,
        lightbox_request_id: Arc::new(AtomicU64::new(0)),
        video_player: VideoPlayerController::new(),
    });
    register_app_state(&state);

    wire_language_callback(&ui, Rc::clone(&state));
    wire_auth_callbacks(&ui, Arc::clone(&vault_slot));
    wire_sync_callbacks(&ui, vault_slot);
    wire_settings_callbacks(&ui, Rc::clone(&state));
    wire_organize_callbacks(&ui, Rc::clone(&state));
    wire_gallery_callbacks(&ui, Rc::clone(&state));
    wire_lightbox_callbacks(&ui, state);

    ui.run()
}

fn wire_language_callback(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_select_language(move |idx| {
        let lang = Language::from_index(idx);
        apply_translation(lang);
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_language_index(lang.to_index());
            ui.set_status_text(tr("Ready").into());
            refresh_settings_runtime_info(&ui, &state);
            if ui.get_is_unlocked() {
                save_current_settings(&ui, &state);
                state.refresh_from_vault(&ui);
            }
        }
    });
}

fn wire_gallery_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_filter_changed(move |query, filter| {
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.apply_filter(&ui, &query, filter);
            }
        });
    }

    {
        let state_ref = Rc::clone(&state);
        ui.on_viewport_width_changed(move |width_px| {
            let usable = (width_px - 32.0).max(208.0);
            let cols = ((usable + 12.0) / (196.0 + 12.0)).floor() as usize;
            state_ref.gallery_model.set_columns(cols.max(1));
        });
    }

    wire_import_callback(ui, Arc::clone(&state.vault));
    wire_verify_callback(ui, Arc::clone(&state.vault));
    wire_lock_callback(ui, state);
}

fn wire_import_callback(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_import_files(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let Some(paths) = rfd::FileDialog::new()
            .set_title(tr("Import Files into Private Vault"))
            .pick_files()
        else {
            return;
        };
        if paths.is_empty() {
            return;
        }

        let total = paths.len();
        ui.set_busy(true);
        ui.set_status_text(tr_fmt("Encrypting & importing {}/{} files...", &[&0, &total]).into());
        let ui_weak_inner = ui.as_weak();

        rayon::spawn(move || {
            let mut ok_count = 0usize;
            let mut err_count = 0usize;
            for (i, path) in paths.into_iter().enumerate() {
                match import_media_file(&vault, &path, None) {
                    Ok(_) => ok_count += 1,
                    Err(_) => err_count += 1,
                }
                let done = i + 1;
                let ui_prog = ui_weak_inner.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_prog.upgrade() {
                        ui.set_status_text(
                            tr_fmt("Encrypting & importing {}/{} files...", &[&done, &total])
                                .into(),
                        );
                    }
                });
            }

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak_inner.upgrade() {
                    ui.set_busy(false);
                    ui.set_status_text(
                        tr_fmt("Imported {} files ({} failed)", &[&ok_count, &err_count]).into(),
                    );
                    trigger_refresh_on_ui(&ui);
                }
            });
        });
    });
}

fn wire_verify_callback(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_verify_vault(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        ui.set_busy(true);
        ui.set_status_text(tr("Verifying all encrypted chunks & BLAKE3 digests...").into());
        let ui_weak_inner = ui.as_weak();

        rayon::spawn(move || {
            let res = vault.verify_all();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_busy(false);
                match res {
                    Ok(report) if report.is_ok() => ui.set_status_text(
                        tr_fmt(
                            "Integrity OK: {} files ({} encrypted chunks verified)",
                            &[&report.files_checked, &report.chunks_checked],
                        )
                        .into(),
                    ),
                    Ok(report) => {
                        let failed = report.failures.len();
                        ui.set_status_text(
                            tr_fmt(
                                "Integrity FAILED: {} corrupted file(s) out of {}",
                                &[&failed, &report.files_checked],
                            )
                            .into(),
                        );
                    }
                    Err(e) => ui.set_status_text(tr_fmt("Verification error: {}", &[&e]).into()),
                }
            });
        });
    });
}

fn wire_lock_callback(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_lock_vault(move || {
        state.video_player.stop();
        state.generation.fetch_add(1, Ordering::SeqCst);
        state.lightbox_request_id.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = state.vault.lock() {
            *guard = None;
        }
        state.cache.clear();
        state.all_records.borrow_mut().clear();
        *state.selected_album.borrow_mut() = None;
        state.selected_tags.borrow_mut().clear();
        *state.favorites_only.borrow_mut() = false;
        state.selected_files.borrow_mut().clear();
        state.gallery_model.set_selected(HashSet::new());
        state.gallery_model.set_favorites(HashSet::new());
        state.gallery_model.set_records(Vec::new());

        if let Some(ui) = ui_weak.upgrade() {
            ui.set_selected_count(0);
            ui.set_favorites_only(false);
            ui.set_favorites_count(0);
            ui.set_settings_open(false);
            ui.set_sync_modal_open(false);
            ui.set_lightbox_open(false);
            ui.set_lightbox_image(Image::default());
            ui.set_total_filtered_items(0);
            ui.set_stats_summary("".into());
            ui.set_status_text(tr("Vault locked — keys zeroized from memory").into());
            ui.set_is_unlocked(false);
            let recent_items = load_recent_vaults();
            refresh_recent_vaults_ui(&ui, &recent_items);
        }
    });
}

fn wire_lightbox_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_open_item(move |idx| {
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.open_lightbox(&ui, idx, false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_close_lightbox(move || {
            state_ref.video_player.stop();
            state_ref.lightbox_request_id.fetch_add(1, Ordering::SeqCst);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_lightbox_open(false);
                ui.set_lightbox_image(Image::default());
                ui.set_video_playing(false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_lightbox_prev(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let cur = ui.get_lightbox_index();
                if cur > 0 {
                    state_ref.open_lightbox(&ui, cur - 1, false);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_lightbox_next(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let cur = ui.get_lightbox_index();
                let len = state_ref.gallery_model.len() as i32;
                if cur >= 0 && cur + 1 < len {
                    state_ref.open_lightbox(&ui, cur + 1, false);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_lightbox_load_original(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let cur = ui.get_lightbox_index();
                state_ref.open_lightbox(&ui, cur, true);
            }
        });
    }

    wire_video_callbacks(ui, Rc::clone(&state));
    wire_lightbox_export(ui, Rc::clone(&state));
    wire_lightbox_delete(ui, state);
}

fn wire_video_callbacks(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_video_toggle_play(move || {
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.video_player.toggle_play(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_video_seek_ratio(move |ratio| {
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.video_player.seek_ratio(&ui, ratio);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_video_skip_ms(move |delta| {
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.video_player.skip_ms(&ui, delta);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_video_toggle_mute(move || {
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.video_player.toggle_mute(&ui);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_video_set_volume(move |vol| {
            if let Some(ui) = ui_weak.upgrade() {
                state.video_player.set_volume(&ui, vol);
            }
        });
    }
}

fn wire_lightbox_export(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_lightbox_export(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let cur = ui.get_lightbox_index();
        if cur < 0 {
            return;
        }
        let Some(rec) = state.gallery_model.record_at(cur as usize) else {
            return;
        };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let Some(dest) = rfd::FileDialog::new()
            .set_title(tr("Export Decrypted File"))
            .set_file_name(&rec.name)
            .save_file()
        else {
            return;
        };

        let file_id: Uuid = rec.uuid();
        let ui_weak_inner = ui.as_weak();
        ui.set_status_text(tr_fmt("Decrypting and exporting {}...", &[&rec.name]).into());

        rayon::spawn(move || {
            let res = vault.export_file(file_id, &dest);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak_inner.upgrade() {
                    match res {
                        Ok(n) => {
                            let dest_str = dest.display().to_string();
                            let size_str = format_bytes(n);
                            ui.set_status_text(
                                tr_fmt(
                                    "Exported {} ({}, BLAKE3 verified)",
                                    &[&dest_str, &size_str],
                                )
                                .into(),
                            );
                        }
                        Err(e) => ui.set_status_text(tr_fmt("Export failed: {}", &[&e]).into()),
                    }
                }
            });
        });
    });
}

fn wire_lightbox_delete(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_lightbox_delete(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let cur = ui.get_lightbox_index();
        if cur < 0 {
            return;
        }
        let Some(rec) = state.gallery_model.record_at(cur as usize) else {
            return;
        };
        let Some(vault) = state.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        match vault.delete_file(rec.uuid()) {
            Ok(_) => {
                state.video_player.stop();
                ui.set_lightbox_open(false);
                ui.set_lightbox_image(Image::default());
                ui.set_status_text(tr_fmt("Deleted {} and freed chunks", &[&rec.name]).into());
                state.refresh_from_vault(&ui);
            }
            Err(e) => ui.set_status_text(tr_fmt("Delete failed: {}", &[&e]).into()),
        }
    });
}
