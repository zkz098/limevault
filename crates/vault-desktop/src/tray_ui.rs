//! System tray integration (pure-Rust `tray-icon` / `ksni` on Linux, native Win32/macOS),
//! close-to-tray interception, one-click restore, and instant tray quick-lock.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use serde::{Deserialize, Serialize};
use slint::{
    CloseRequestResponse, ComponentHandle, Timer, TimerMode, winit_030::WinitWindowAccessor,
};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use vault_store::Vault;

use crate::{MainWindow, SecurityState, i18n::tr};

const WORKFLOW_PREFS_KEY: &str = "desktop_workflow_prefs_v1";
const TRAY_MENU_SHOW: &str = "tray_show";
const TRAY_MENU_LOCK: &str = "tray_lock";
const TRAY_MENU_QUIT: &str = "tray_quit";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DesktopWorkflowPrefs {
    minimize_to_tray: bool,
}

impl Default for DesktopWorkflowPrefs {
    fn default() -> Self {
        Self {
            minimize_to_tray: true,
        }
    }
}

thread_local! {
    static TRAY_INSTANCE: RefCell<Option<TrayIcon>> = const { RefCell::new(None) };
}

/// Keeps the tray event polling timer alive for the lifetime of `MainWindow`.
pub struct TrayRuntime {
    _poll_timer: Timer,
}

/// Initialize the system tray icon, menu event poller, and close-to-tray window hook.
pub fn init_tray_and_close_handler(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> TrayRuntime {
    let available = try_create_tray_icon();
    let sec = ui.global::<SecurityState>();
    sec.set_tray_available(available);
    sec.set_minimize_to_tray(available);

    wire_minimize_pref_toggle(ui, vault_slot);
    wire_close_request_handler(ui);
    let poll_timer = start_tray_event_poller(ui);

    TrayRuntime {
        _poll_timer: poll_timer,
    }
}

/// Load persisted minimize-to-tray preference on vault unlock.
pub fn load_workflow_prefs_into_ui(ui: &MainWindow, vault: &Vault) {
    let prefs = vault
        .load_sync_meta_blob(WORKFLOW_PREFS_KEY)
        .ok()
        .flatten()
        .and_then(|b| postcard::from_bytes::<DesktopWorkflowPrefs>(&b).ok())
        .unwrap_or_default();
    let sec = ui.global::<SecurityState>();
    sec.set_minimize_to_tray(prefs.minimize_to_tray && sec.get_tray_available());
}

/// Refresh tray menu labels and tooltip after switching UI language.
pub fn refresh_tray_language() {
    TRAY_INSTANCE.with(|cell| {
        if let Some(tray) = cell.borrow_mut().as_mut() {
            tray.set_menu(Some(Box::new(build_tray_menu())));
            let _ = tray.set_tooltip(Some(tr("Private Vault")));
        }
    });
}

/// Restore and bring the main window to the foreground (e.g. from tray click or file drop).
pub fn restore_and_show_window(ui: &MainWindow) {
    let _ = ui.show();
    let _ = ui.window().with_winit_window(|win| {
        win.set_visible(true);
        win.set_minimized(false);
        win.focus_window();
    });
}

fn hide_window_to_tray(ui: &MainWindow) {
    if ui.get_is_unlocked() && ui.global::<SecurityState>().get_privacy_shield_enabled() {
        ui.global::<SecurityState>().set_privacy_shield_active(true);
    }
    let _ = ui.window().with_winit_window(|win| {
        win.set_visible(false);
    });
}

fn try_create_tray_icon() -> bool {
    let built = TrayIconBuilder::new()
        .with_menu(Box::new(build_tray_menu()))
        .with_tooltip(tr("Private Vault"))
        .with_icon(create_shield_tray_icon())
        .build();
    match built {
        Ok(icon) => {
            TRAY_INSTANCE.with(|cell| *cell.borrow_mut() = Some(icon));
            true
        }
        Err(_) => false,
    }
}

fn build_tray_menu() -> Menu {
    let menu = Menu::new();
    let show = MenuItem::with_id(TRAY_MENU_SHOW, tr("Show Private Vault"), true, None);
    let lock = MenuItem::with_id(TRAY_MENU_LOCK, tr("Quick Lock Vault"), true, None);
    let sep = PredefinedMenuItem::separator();
    let quit = MenuItem::with_id(TRAY_MENU_QUIT, tr("Quit"), true, None);
    let _ = menu.append_items(&[&show, &lock, &sep, &quit]);
    menu
}

fn wire_minimize_pref_toggle(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<SecurityState>()
        .on_toggle_minimize_to_tray(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let sec = ui.global::<SecurityState>();
            let next = !sec.get_minimize_to_tray();
            sec.set_minimize_to_tray(next);
            if let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone())
                && let Ok(bytes) = postcard::to_allocvec(&DesktopWorkflowPrefs {
                    minimize_to_tray: next,
                })
            {
                let _ = vault.save_sync_meta_blob(WORKFLOW_PREFS_KEY, &bytes);
            }
        });
}

fn wire_close_request_handler(ui: &MainWindow) {
    let ui_weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        let Some(ui) = ui_weak.upgrade() else {
            return CloseRequestResponse::HideWindow;
        };
        let sec = ui.global::<SecurityState>();
        if sec.get_tray_available() && sec.get_minimize_to_tray() {
            hide_window_to_tray(&ui);
            CloseRequestResponse::KeepWindowShown
        } else {
            if ui.get_is_unlocked() {
                ui.invoke_lock_vault();
            }
            CloseRequestResponse::HideWindow
        }
    });
}

fn start_tray_event_poller(ui: &MainWindow) -> Timer {
    let ui_weak = ui.as_weak();
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, Duration::from_millis(150), move || {
        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            let Some(ui) = ui_weak.upgrade() else { return };
            match ev.id.as_ref() {
                TRAY_MENU_SHOW => restore_and_show_window(&ui),
                TRAY_MENU_LOCK => {
                    if ui.get_is_unlocked() {
                        ui.invoke_lock_vault();
                    }
                }
                TRAY_MENU_QUIT => {
                    if ui.get_is_unlocked() {
                        ui.invoke_lock_vault();
                    }
                    TRAY_INSTANCE.with(|cell| *cell.borrow_mut() = None);
                    let _ = slint::quit_event_loop();
                }
                _ => {}
            }
        }
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
                && let Some(ui) = ui_weak.upgrade()
            {
                restore_and_show_window(&ui);
            }
        }
    });
    timer
}

/// Synthesize a crisp 32x32 RGBA shield icon in pure Rust (zero external file dependency).
fn create_shield_tray_icon() -> tray_icon::Icon {
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = (x as i32 - 16).abs();
            let in_top = (4..=17).contains(&y) && dx <= 10;
            let in_bottom = (18..=27).contains(&y) && dx <= (27 - y as i32);
            let inside_shield = in_top || in_bottom;
            let is_keyhole =
                ((11..=15).contains(&y) && dx <= 2) || ((16..=21).contains(&y) && dx <= 1);
            let px = ((y * SIZE + x) * 4) as usize;
            if inside_shield {
                let color = if is_keyhole {
                    [20, 24, 28, 255]
                } else {
                    [132, 204, 22, 255]
                };
                rgba[px..px + 4].copy_from_slice(&color);
            }
        }
    }
    tray_icon::Icon::from_rgba(rgba, SIZE, SIZE).expect("valid 32x32 RGBA tray icon")
}
