//! Desktop UI wiring for the loopback WebDAV virtual encrypted drive mount.

use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_mount::{MountConfig, MountHandle, VaultMountServer};
use vault_store::Vault;

use crate::{
    MainWindow, SecurityState,
    i18n::{tr, tr_fmt},
};

#[derive(Default)]
pub struct MountRuntime {
    active: Mutex<Option<MountHandle>>,
}

pub fn wire_mount_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> Arc<MountRuntime> {
    let runtime = Arc::new(MountRuntime::default());
    let sec = ui.global::<SecurityState>();

    {
        let ui_weak = ui.as_weak();
        sec.on_toggle_mount_read_only(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = ui.global::<SecurityState>();
                s.set_mount_read_only(!s.get_mount_read_only());
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let rt = Arc::clone(&runtime);
        let slot = Arc::clone(&vault_slot);
        sec.on_start_virtual_mount(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = slot.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            // Stop any prior mount before starting a new one
            if let Ok(mut guard) = rt.active.lock()
                && let Some(prev) = guard.take()
            {
                prev.unmount();
            }
            let s = ui.global::<SecurityState>();
            let read_only = s.get_mount_read_only();
            let cfg = MountConfig::random_ephemeral(read_only);
            match VaultMountServer::start(vault, cfg) {
                Ok(handle) => {
                    s.set_mount_url(handle.url().into());
                    s.set_mount_user(handle.username().into());
                    s.set_mount_pass(handle.password().into());
                    s.set_mount_hint(handle.mount_command_hint().into());
                    s.set_mount_active(true);
                    s.set_mount_feedback(
                        tr("Virtual encrypted drive mounted over loopback WebDAV.").into(),
                    );
                    s.set_mount_feedback_error(false);
                    if let Ok(mut guard) = rt.active.lock() {
                        *guard = Some(handle);
                    }
                }
                Err(e) => {
                    s.set_mount_feedback(tr_fmt("Mount failed: {}", &[&e]).into());
                    s.set_mount_feedback_error(true);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let rt = Arc::clone(&runtime);
        sec.on_stop_virtual_mount(move || {
            if let Ok(mut guard) = rt.active.lock()
                && let Some(handle) = guard.take()
            {
                handle.unmount();
            }
            if let Some(ui) = ui_weak.upgrade() {
                clear_mount_ui(&ui, Some(tr("Virtual encrypted drive unmounted.")));
            }
        });
    }

    runtime
}

pub fn stop_mount_on_lock(runtime: &MountRuntime, ui: &MainWindow) {
    if let Ok(mut guard) = runtime.active.lock()
        && let Some(handle) = guard.take()
    {
        handle.unmount();
    }
    clear_mount_ui(ui, None);
}

fn clear_mount_ui(ui: &MainWindow, message: Option<&str>) {
    let s = ui.global::<SecurityState>();
    s.set_mount_active(false);
    s.set_mount_url("".into());
    s.set_mount_user("".into());
    s.set_mount_pass("".into());
    s.set_mount_hint("".into());
    s.set_mount_feedback(message.unwrap_or("").into());
    s.set_mount_feedback_error(false);
}
