//! Ephemeral LAN Encrypted Drop modal controller & auto-expiry timer.

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Image, Timer, TimerMode};
use vault_store::Vault;

use crate::{
    LanDropState, MainWindow,
    gallery_model::rgba_to_slint_image,
    i18n::{tr, tr_fmt},
    lan_drop_server::{LanDropHandle, render_qr_rgba, start_lan_drop_server},
    security_ui::{SecurityRuntime, copy_secret_with_auto_clear},
    state::trigger_refresh_on_ui,
    workers,
};

const IDLE_TIMEOUT_SECS: u64 = 600;
const IDLE_CHECK_INTERVAL_SECS: u64 = 15;

/// Holds the active ephemeral LAN Drop listener and its inactivity auto-stop timer.
pub struct LanDropRuntime {
    handle: Arc<Mutex<Option<LanDropHandle>>>,
    _idle_timer: Timer,
}

pub fn wire_lan_drop_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    security_runtime: Rc<SecurityRuntime>,
) -> LanDropRuntime {
    let handle_slot: Arc<Mutex<Option<LanDropHandle>>> = Arc::new(Mutex::new(None));
    let last_activity: Arc<Mutex<Instant>> = Arc::new(Mutex::new(Instant::now()));

    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        let hs = Arc::clone(&handle_slot);
        let la = Arc::clone(&last_activity);
        ui.global::<LanDropState>().on_open_modal(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = ui.global::<LanDropState>();
            st.set_open(true);
            st.set_feedback_text("".into());
            st.set_feedback_error(false);
            if !st.get_running() {
                start_server_flow(&ui, Arc::clone(&vs), Arc::clone(&hs), Arc::clone(&la));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        let hs = Arc::clone(&handle_slot);
        let la = Arc::clone(&last_activity);
        ui.global::<LanDropState>().on_start_server(move || {
            if let Some(ui) = ui_weak.upgrade() {
                start_server_flow(&ui, Arc::clone(&vs), Arc::clone(&hs), Arc::clone(&la));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let hs = Arc::clone(&handle_slot);
        ui.global::<LanDropState>().on_stop_server(move || {
            if let Some(ui) = ui_weak.upgrade() {
                stop_handle_and_reset(&hs, &ui, false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let sec_rt = Rc::clone(&security_runtime);
        ui.global::<LanDropState>().on_copy_url(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if !ui.get_is_unlocked() {
                return;
            }
            let st = ui.global::<LanDropState>();
            let url = st.get_url().to_string();
            if url.is_empty() {
                return;
            }
            match copy_secret_with_auto_clear(&sec_rt, &ui, &url) {
                Ok(_) => {
                    st.set_feedback_error(false);
                    st.set_feedback_text(tr("LAN Drop URL copied to clipboard.").into());
                }
                Err(e) => {
                    st.set_feedback_error(true);
                    st.set_feedback_text(tr_fmt("Copy failed: {}", &[&e]).into());
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let hs = Arc::clone(&handle_slot);
        ui.global::<LanDropState>().on_close(move || {
            if let Some(ui) = ui_weak.upgrade() {
                stop_handle_and_reset(&hs, &ui, true);
            }
        });
    }

    let idle_timer = Timer::default();
    let ui_weak = ui.as_weak();
    let hs = Arc::clone(&handle_slot);
    let la = Arc::clone(&last_activity);
    idle_timer.start(
        TimerMode::Repeated,
        Duration::from_secs(IDLE_CHECK_INTERVAL_SECS),
        move || {
            let active = hs.lock().map(|g| g.is_some()).unwrap_or(false);
            if !active {
                return;
            }
            let elapsed = la.lock().map(|t| t.elapsed().as_secs()).unwrap_or(0);
            if elapsed >= IDLE_TIMEOUT_SECS
                && let Some(ui) = ui_weak.upgrade()
            {
                stop_handle_and_reset(&hs, &ui, false);
                let st = ui.global::<LanDropState>();
                st.set_feedback_error(false);
                st.set_feedback_text(
                    tr("LAN Drop automatically stopped after 10 minutes of inactivity.").into(),
                );
            }
        },
    );

    LanDropRuntime {
        handle: handle_slot,
        _idle_timer: idle_timer,
    }
}

/// Immediately stop the ephemeral LAN Drop server and close the modal on vault lock.
pub fn stop_lan_drop_on_lock(runtime: &LanDropRuntime, ui: &MainWindow) {
    stop_handle_and_reset(&runtime.handle, ui, true);
}

fn start_server_flow(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    handle_slot: Arc<Mutex<Option<LanDropHandle>>>,
    last_activity: Arc<Mutex<Instant>>,
) {
    let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let expected_vault_id = vault.vault_id();
    let vs_check = Arc::clone(&vault_slot);
    if let Ok(mut guard) = last_activity.lock() {
        *guard = Instant::now();
    }

    let ui_weak = ui.as_weak();
    let ui_weak_cb = ui.as_weak();
    let la_cb = Arc::clone(&last_activity);

    workers::spawn_async(async move {
        let on_received = Arc::new(move |filename: String, count: u64| {
            if let Ok(mut guard) = la_cb.lock() {
                *guard = Instant::now();
            }
            let ui_weak_inner = ui_weak_cb.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak_inner.upgrade() {
                    let st = ui.global::<LanDropState>();
                    st.set_received_count(count as i32);
                    st.set_last_file_text(tr_fmt("Last: {}", &[&filename]).into());
                    ui.set_status_text(
                        tr_fmt("LAN Drop received and encrypted {}", &[&filename]).into(),
                    );
                    trigger_refresh_on_ui(&ui);
                }
            });
        });

        let bind_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let started = start_lan_drop_server(vault, bind_addr, on_received).await;
        let result = started.and_then(|handle| {
            let qr = render_qr_rgba(&handle.url, 6)?;
            Ok((handle, qr))
        });

        let _ = slint::invoke_from_event_loop(move || {
            let same_vault_unlocked = vs_check.lock().ok().is_some_and(|g| {
                g.as_ref()
                    .is_some_and(|v| v.vault_id() == expected_vault_id)
            });
            if !same_vault_unlocked {
                if let Ok((mut handle, _)) = result {
                    handle.stop();
                }
                return;
            }
            let Some(ui) = ui_weak.upgrade() else {
                if let Ok((mut handle, _)) = result {
                    handle.stop();
                }
                return;
            };
            let st = ui.global::<LanDropState>();
            match result {
                Ok((handle, qr_buf)) => {
                    let url = handle.url.clone();
                    if let Ok(mut guard) = handle_slot.lock() {
                        *guard = Some(handle);
                    }
                    st.set_running(true);
                    st.set_url(url.into());
                    st.set_qr_image(rgba_to_slint_image(&qr_buf));
                    st.set_has_qr(true);
                    st.set_received_count(0);
                    st.set_last_file_text("".into());
                    st.set_feedback_error(false);
                    st.set_feedback_text("".into());
                }
                Err(e) => {
                    st.set_running(false);
                    st.set_has_qr(false);
                    st.set_feedback_error(true);
                    st.set_feedback_text(tr_fmt("Failed to start LAN Drop: {}", &[&e]).into());
                }
            }
        });
    });
}

fn stop_handle_and_reset(
    handle_slot: &Arc<Mutex<Option<LanDropHandle>>>,
    ui: &MainWindow,
    close_modal: bool,
) {
    if let Ok(mut guard) = handle_slot.lock()
        && let Some(mut handle) = guard.take()
    {
        handle.stop();
    }
    let st = ui.global::<LanDropState>();
    st.set_running(false);
    st.set_url("".into());
    st.set_qr_image(Image::default());
    st.set_has_qr(false);
    st.set_last_file_text("".into());
    if close_modal {
        st.set_open(false);
        st.set_feedback_text("".into());
        st.set_feedback_error(false);
    }
}
