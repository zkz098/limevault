//! Desktop workflow integrations:
//! - Drag & Drop files/folders directly into the window (coalesced multi-file winit events).
//! - `Ctrl+V` zero-disk clipboard image encryption & import directly into the open vault.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Local;
use slint::{
    ComponentHandle, Timer, TimerMode,
    winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent},
};
use vault_media::import_rgba_frame_to_vault;
use vault_store::Vault;

use crate::{
    MainWindow, VaultExtras, clipboard,
    i18n::{tr, tr_fmt},
    import_ui::ImportQueueHandle,
    state::trigger_refresh_on_ui,
    tray_ui, workers,
};

const DROP_COALESCE_MS: u64 = 50;

/// Wire drag-and-drop window events and `Ctrl+V` clipboard image import.
pub fn wire_workflow_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    import_handle: ImportQueueHandle,
) {
    wire_drag_and_drop(ui, import_handle);
    wire_clipboard_image_import(ui, vault_slot);
}

fn wire_drag_and_drop(ui: &MainWindow, import_handle: ImportQueueHandle) {
    let pending_paths: Rc<RefCell<Vec<PathBuf>>> = Rc::new(RefCell::new(Vec::new()));
    let flush_timer = Rc::new(Timer::default());
    let ui_weak = ui.as_weak();

    ui.window().on_winit_window_event(move |_win, event| {
        match event {
            WindowEvent::HoveredFile(_) => {
                set_drag_hovering(&ui_weak, true);
            }
            WindowEvent::HoveredFileCancelled => {
                set_drag_hovering(&ui_weak, false);
            }
            WindowEvent::DroppedFile(path) => {
                set_drag_hovering(&ui_weak, false);
                pending_paths.borrow_mut().push(path.clone());

                let pending = Rc::clone(&pending_paths);
                let ui_cb = ui_weak.clone();
                let handle = import_handle.clone();
                flush_timer.start(
                    TimerMode::SingleShot,
                    Duration::from_millis(DROP_COALESCE_MS),
                    move || {
                        let paths: Vec<PathBuf> = pending.borrow_mut().drain(..).collect();
                        if paths.is_empty() {
                            return;
                        }
                        if let Some(ui) = ui_cb.upgrade()
                            && ui.get_is_unlocked()
                        {
                            tray_ui::restore_and_show_window(&ui);
                            handle.enqueue_dropped_paths(&ui, paths);
                        }
                    },
                );
            }
            _ => {}
        }
        EventResult::Propagate
    });
}

fn set_drag_hovering(ui_weak: &slint::Weak<MainWindow>, hovering: bool) {
    let weak = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            ui.global::<VaultExtras>()
                .set_drag_hovering(hovering && ui.get_is_unlocked());
        }
    });
}

fn wire_clipboard_image_import(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<VaultExtras>()
        .on_paste_clipboard_image(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if !ui.get_is_unlocked() || ui.get_busy() {
                return;
            }
            let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            ui.set_status_text(tr("Checking clipboard for image...").into());
            let ui_inner = ui.as_weak();

            workers::spawn_io(move || {
                let res = import_clipboard_image_in_memory(&vault);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    match res {
                        Ok(Some(name)) => {
                            ui.set_status_text(
                                tr_fmt("Imported clipboard image {} (zero-disk)", &[&name]).into(),
                            );
                            trigger_refresh_on_ui(&ui);
                        }
                        Ok(None) => {
                            ui.set_status_text(tr("No image found in clipboard").into());
                        }
                        Err(e) => {
                            ui.set_status_text(tr_fmt("Clipboard import failed: {}", &[&e]).into());
                        }
                    }
                });
            });
        });
}

fn import_clipboard_image_in_memory(vault: &Vault) -> Result<Option<String>, String> {
    let Some(rgba) = clipboard::read_clipboard_rgba_image()? else {
        return Ok(None);
    };
    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let filename = format!("Clipboard_{stamp}.png");
    let vpath = format!("/{filename}");
    import_rgba_frame_to_vault(vault, &vpath, &rgba).map_err(|e| e.to_string())?;
    Ok(Some(filename))
}
