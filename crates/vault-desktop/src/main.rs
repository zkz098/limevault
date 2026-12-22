#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod album_banner;
mod audio_ui;
mod auth_ui;
mod cache;
mod clipboard;
mod clone_ui;
mod dedupe_ui;
mod extras_ui;
mod gallery_model;
mod i18n;
mod import_ui;
mod lan_drop_server;
mod lan_drop_tls;
mod lan_drop_ui;
mod mount_ui;
mod organize_ui;
mod p2p_ui;
mod recent;
mod scrub_ui;
mod secrets_qr;
mod secrets_ui;
mod security_advanced_ui;
mod security_ui;
mod settings_ui;
mod state;
mod storage_ui;
mod sync_backends;
mod sync_hydrate;
mod sync_multi_ui;
mod sync_ui;
mod tray_ui;
mod update_ui;
mod video_subs;
mod video_ui;
mod viewer_callbacks;
mod viewer_ui;
mod win_hello;
mod window_protect;
mod workers;
mod workflow_ui;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use slint::{ComponentHandle, Image, ModelRc};
use uuid::Uuid;
use vault_store::Vault;

use crate::{
    audio_ui::AudioPlayerController,
    auth_ui::wire_auth_callbacks,
    cache::RgbaCache,
    clone_ui::wire_clone_remote_callbacks,
    dedupe_ui::{close_dedupe_on_lock, wire_dedupe_callbacks},
    extras_ui::wire_extras_callbacks,
    gallery_model::{GalleryRowModel, format_bytes, register_active_gallery_model},
    i18n::{Language, apply_translation, tr, tr_fmt},
    import_ui::{close_and_cancel_import_on_lock, wire_batch_import_callbacks},
    lan_drop_ui::{LanDropRuntime, stop_lan_drop_on_lock, wire_lan_drop_callbacks},
    mount_ui::{MountRuntime, stop_mount_on_lock, wire_mount_callbacks},
    organize_ui::wire_organize_callbacks,
    p2p_ui::{P2pRuntime, stop_p2p_on_lock, wire_p2p_callbacks},
    recent::load_recent_vaults,
    scrub_ui::{ScrubRuntime, cancel_scrub_on_lock, wire_scrub_callbacks},
    secrets_ui::{reset_secrets_on_lock, wire_secrets_callbacks},
    security_ui::{SecurityRuntime, clear_clipboard_on_lock, wire_security_callbacks},
    settings_ui::{
        refresh_recent_vaults_ui, refresh_settings_runtime_info, save_current_settings,
        wire_settings_callbacks,
    },
    state::{AppState, register_app_state},
    storage_ui::wire_storage_callbacks,
    sync_hydrate::hydrate_file_async,
    sync_ui::{SyncRuntime, cancel_sync_on_lock, wire_sync_callbacks},
    tray_ui::{init_tray_and_close_handler, refresh_tray_language},
    update_ui::wire_update_callbacks,
    video_ui::VideoPlayerController,
    viewer_callbacks::wire_media_viewer_callbacks,
    viewer_ui::{MediaViewerController, register_active_viewer},
    workflow_ui::wire_workflow_callbacks,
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
    ui.global::<SecurityState>()
        .set_biometric_provider(tr(win_hello::provider_name()).into());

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

    let media_viewer = MediaViewerController::new();
    register_active_viewer(&media_viewer);

    let state = Rc::new(AppState {
        vault: Arc::clone(&vault_slot),
        all_records: RefCell::new(Vec::new()),
        cached_favorites: RefCell::new(HashSet::new()),
        cached_annotations: RefCell::new(HashMap::new()),
        selected_album: RefCell::new(None),
        selected_tags: RefCell::new(HashSet::new()),
        favorites_only: RefCell::new(false),
        trash_view: RefCell::new(false),
        selected_files: RefCell::new(HashSet::new()),
        playback_speed_idx: RefCell::new(2), // 1.0x
        cache,
        gallery_model,
        generation,
        hydration_scan_gen: Arc::new(AtomicU64::new(0)),
        lightbox_request_id: Arc::new(AtomicU64::new(0)),
        video_player: VideoPlayerController::new(),
        audio_player: AudioPlayerController::new(),
        media_viewer,
    });
    register_app_state(&state);

    let security_runtime = Rc::new(wire_security_callbacks(&ui, Rc::clone(&state)));
    let _tray_runtime = init_tray_and_close_handler(&ui, Arc::clone(&vault_slot));
    wire_language_callback(&ui, Rc::clone(&state));
    wire_auth_callbacks(&ui, Arc::clone(&vault_slot));
    wire_clone_remote_callbacks(&ui, Arc::clone(&vault_slot));
    let sync_runtime = Rc::new(wire_sync_callbacks(&ui, Arc::clone(&vault_slot)));
    let scrub_runtime = Rc::new(wire_scrub_callbacks(&ui, Arc::clone(&vault_slot)));
    let lan_drop_runtime = Rc::new(wire_lan_drop_callbacks(
        &ui,
        Arc::clone(&vault_slot),
        Rc::clone(&security_runtime),
    ));
    let mount_runtime = wire_mount_callbacks(&ui, Arc::clone(&vault_slot));
    let p2p_runtime = wire_p2p_callbacks(&ui, Arc::clone(&vault_slot));
    let _secrets_runtime =
        wire_secrets_callbacks(&ui, Arc::clone(&vault_slot), Rc::clone(&security_runtime));
    wire_dedupe_callbacks(&ui, Arc::clone(&vault_slot));
    wire_storage_callbacks(&ui, vault_slot);
    wire_settings_callbacks(&ui, Rc::clone(&state));
    wire_update_callbacks(&ui);
    wire_organize_callbacks(&ui, Rc::clone(&state));
    wire_extras_callbacks(&ui, Rc::clone(&state));
    wire_media_viewer_callbacks(&ui, Rc::clone(&state));
    let runtimes = LockRuntimes {
        security: security_runtime,
        sync: sync_runtime,
        scrub: scrub_runtime,
        lan_drop: lan_drop_runtime,
        mount: mount_runtime,
        p2p: p2p_runtime,
    };
    wire_gallery_callbacks(&ui, Rc::clone(&state), runtimes);
    wire_lightbox_callbacks(&ui, state);

    ui.run()
}

struct LockRuntimes {
    security: Rc<SecurityRuntime>,
    sync: Rc<SyncRuntime>,
    scrub: Rc<ScrubRuntime>,
    lan_drop: Rc<LanDropRuntime>,
    mount: Arc<MountRuntime>,
    p2p: Arc<P2pRuntime>,
}

fn wire_language_callback(ui: &MainWindow, state: Rc<AppState>) {
    let ui_weak = ui.as_weak();
    ui.on_select_language(move |idx| {
        let lang = Language::from_index(idx);
        apply_translation(lang);
        refresh_tray_language();
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_language_index(lang.to_index());
            ui.set_status_text(tr("Ready").into());
            ui.global::<SecurityState>()
                .set_biometric_provider(tr(win_hello::provider_name()).into());
            refresh_settings_runtime_info(&ui, &state);
            if ui.get_is_unlocked() {
                save_current_settings(&ui, &state);
                state.refresh_from_vault(&ui);
            }
        }
    });
}

fn wire_gallery_callbacks(ui: &MainWindow, state: Rc<AppState>, runtimes: LockRuntimes) {
    {
        let ui_weak = ui.as_weak();
        let state_ref = Rc::clone(&state);
        ui.on_filter_changed(move |query, filter| {
            if let Some(ui) = ui_weak.upgrade() {
                let effective = if *state_ref.trash_view.borrow() {
                    0
                } else {
                    filter
                };
                state_ref.apply_filter(&ui, &query, effective);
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

    let import_handle = wire_batch_import_callbacks(ui, Arc::clone(&state.vault));
    wire_workflow_callbacks(ui, Arc::clone(&state.vault), import_handle.clone());
    wire_verify_callback(ui, Arc::clone(&state.vault));
    wire_lock_callback(ui, state, import_handle.cancel_flag, runtimes);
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

        workers::spawn_io(move || {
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

fn wire_lock_callback(
    ui: &MainWindow,
    state: Rc<AppState>,
    import_cancel: Arc<AtomicBool>,
    runtimes: LockRuntimes,
) {
    let ui_weak = ui.as_weak();
    ui.on_lock_vault(move || {
        state.video_player.stop();
        state.audio_player.stop();
        state.generation.fetch_add(1, Ordering::SeqCst);
        state.hydration_scan_gen.fetch_add(1, Ordering::SeqCst);
        state.lightbox_request_id.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = state.vault.lock() {
            *guard = None;
        }
        state.cache.clear();
        state.all_records.borrow_mut().clear();
        state.cached_favorites.borrow_mut().clear();
        state.cached_annotations.borrow_mut().clear();
        *state.selected_album.borrow_mut() = None;
        state.selected_tags.borrow_mut().clear();
        *state.favorites_only.borrow_mut() = false;
        *state.trash_view.borrow_mut() = false;
        state.selected_files.borrow_mut().clear();
        state.gallery_model.set_selected(HashSet::new());
        state.gallery_model.set_favorites(HashSet::new());
        state.gallery_model.set_cloud_only_ids(HashSet::new());
        state.gallery_model.set_records(Vec::new());

        if let Some(ui) = ui_weak.upgrade() {
            state.media_viewer.reset_on_close_or_lock(&ui);
            reset_secrets_on_lock(&ui);
            clear_clipboard_on_lock(&runtimes.security, &ui);
            cancel_sync_on_lock(&runtimes.sync, &ui);
            cancel_scrub_on_lock(&runtimes.scrub, &ui);
            stop_lan_drop_on_lock(&runtimes.lan_drop, &ui);
            stop_mount_on_lock(&runtimes.mount, &ui);
            stop_p2p_on_lock(&runtimes.p2p, &ui);
            close_dedupe_on_lock(&ui);
            close_and_cancel_import_on_lock(&ui, &import_cancel);
            ui.set_created_recovery_key("".into());
            let ex = ui.global::<VaultExtras>();
            ex.set_drag_hovering(false);
            ex.set_trash_view(false);
            ex.set_trash_count(0);
            ex.set_has_active_album(false);
            ex.set_editing_album(false);
            ex.set_active_album_has_cover(false);
            ex.set_active_album_cover(Image::default());
            ex.set_lightbox_note_input("".into());
            ex.set_lightbox_renaming(false);
            ex.set_lightbox_in_trash(false);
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
            state_ref.audio_player.stop();
            state_ref.lightbox_request_id.fetch_add(1, Ordering::SeqCst);
            if let Some(ui) = ui_weak.upgrade() {
                state_ref.media_viewer.reset_on_close_or_lock(&ui);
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
    wire_transport_playback(ui, Rc::clone(&state));
    wire_transport_audio(ui, state);
}

fn wire_transport_playback(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_video_toggle_play(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.global::<MediaViewerState>().get_viewer_kind() == 2 {
                    st.audio_player.toggle_play(&ui);
                } else {
                    st.video_player.toggle_play(&ui);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_video_seek_ratio(move |ratio| {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.global::<MediaViewerState>().get_viewer_kind() == 2 {
                    st.audio_player.seek_ratio(&ui, ratio);
                } else {
                    st.video_player.seek_ratio(&ui, ratio);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_video_skip_ms(move |delta| {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.global::<MediaViewerState>().get_viewer_kind() == 2 {
                    state.audio_player.skip_ms(&ui, delta);
                } else {
                    state.video_player.skip_ms(&ui, delta);
                }
            }
        });
    }
}

fn wire_transport_audio(ui: &MainWindow, state: Rc<AppState>) {
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_video_toggle_mute(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.global::<MediaViewerState>().get_viewer_kind() == 2 {
                    st.audio_player.toggle_mute(&ui);
                } else {
                    st.video_player.toggle_mute(&ui);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_video_set_volume(move |vol| {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.global::<MediaViewerState>().get_viewer_kind() == 2 {
                    state.audio_player.set_volume(&ui, vol);
                } else {
                    state.video_player.set_volume(&ui, vol);
                }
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
        let needs_hydrate = !vault.is_record_hydrated(&rec);
        let ui_weak_inner = ui.as_weak();
        ui.set_status_text(tr_fmt("Decrypting and exporting {}...", &[&rec.name]).into());

        workers::spawn_async(async move {
            let res: Result<u64, String> = async {
                if needs_hydrate {
                    hydrate_file_async(Arc::clone(&vault), file_id).await?;
                }
                let v_export = Arc::clone(&vault);
                let dest_export = dest.clone();
                tokio::task::spawn_blocking(move || v_export.export_file(file_id, &dest_export))
                    .await
                    .map_err(|e| format!("Export worker failed: {e}"))?
                    .map_err(|e| e.to_string())
            }
            .await;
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

        match vault.trash_file(rec.uuid()) {
            Ok(_) => {
                state.video_player.stop();
                state.audio_player.stop();
                state.lightbox_request_id.fetch_add(1, Ordering::SeqCst);
                state.media_viewer.reset_on_close_or_lock(&ui);
                ui.set_lightbox_open(false);
                ui.set_lightbox_image(Image::default());
                ui.set_video_playing(false);
                ui.set_status_text(tr_fmt("Moved {} to Trash", &[&rec.name]).into());
                state.refresh_from_vault(&ui);
            }
            Err(e) => ui.set_status_text(tr_fmt("Move to Trash failed: {}", &[&e]).into()),
        }
    });
}
