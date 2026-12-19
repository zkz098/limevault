//! Storage analytics UI, cold local CAS eviction, and automatic Trash expiration wiring.

use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_store::{CategoryStorage, Vault};
use vault_sync::evict_synced_local_cache;

use crate::{
    MainWindow, StorageState,
    gallery_model::format_bytes,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
    workers,
};

pub fn wire_storage_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    wire_refresh_storage(ui, Arc::clone(&vault_slot));
    wire_set_trash_retention(ui, Arc::clone(&vault_slot));
    wire_purge_expired_trash(ui, Arc::clone(&vault_slot));
    wire_evict_local_cache(ui, vault_slot);
}

/// Populate `StorageState` from `Vault::analyze_storage` on a background I/O thread.
pub fn refresh_storage_analysis_ui(ui: &MainWindow, vault: Arc<Vault>) {
    let ui_weak = ui.as_weak();
    workers::spawn_io(move || {
        let breakdown = vault.analyze_storage();
        let retention = vault.trash_retention_days().unwrap_or(0);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = ui.global::<StorageState>();
            st.set_trash_retention_days(retention as i32);
            if let Ok(b) = breakdown {
                st.set_photos_summary(format_category(b.photos).into());
                st.set_videos_summary(format_category(b.videos).into());
                st.set_audio_summary(format_category(b.audio).into());
                st.set_docs_summary(format_category(b.documents).into());
                st.set_other_summary(format_category(b.other).into());
                st.set_trash_summary(format_category(b.trash).into());
                st.set_derivatives_summary(format_bytes(b.derivative_plain_bytes).into());
                let cas_size = format_bytes(b.local_cas_bytes);
                st.set_local_cas_summary(
                    tr_fmt("{} ({} chunks)", &[&cas_size, &b.local_cas_chunks]).into(),
                );
                st.set_hydration_summary(
                    tr_fmt(
                        "{} local · {} cloud-only",
                        &[&b.hydrated_files, &b.cloud_only_files],
                    )
                    .into(),
                );
            }
        });
    });
}

/// Called right after vault unlock: purges expired Trash items if auto-expiration is enabled.
pub fn run_startup_storage_and_trash_check(ui: &MainWindow, vault: &Arc<Vault>) {
    let retention = vault.trash_retention_days().unwrap_or(0);
    let st = ui.global::<StorageState>();
    st.set_trash_retention_days(retention as i32);
    st.set_storage_feedback("".into());

    if retention > 0
        && let Ok(purged) = vault.purge_expired_trash(retention)
        && purged > 0
    {
        ui.set_status_text(
            tr_fmt(
                "Auto-purged {} expired item(s) from Trash (>{} days)",
                &[&purged, &retention],
            )
            .into(),
        );
    }
    refresh_storage_analysis_ui(ui, Arc::clone(vault));
}

fn wire_refresh_storage(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>().on_refresh_storage(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        ui.global::<StorageState>().set_storage_feedback("".into());
        refresh_storage_analysis_ui(&ui, vault);
    });
}

fn wire_set_trash_retention(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>()
        .on_set_trash_retention_days(move |days| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            let d = days.max(0) as u32;
            if vault.set_trash_retention_days(d).is_ok() {
                let st = ui.global::<StorageState>();
                st.set_trash_retention_days(d as i32);
                let msg = if d == 0 {
                    tr("Automatic Trash expiration disabled.").to_string()
                } else {
                    tr_fmt(
                        "Trashed items older than {} days will auto-purge on unlock.",
                        &[&d],
                    )
                };
                st.set_storage_feedback(msg.into());
            }
        });
}

fn wire_purge_expired_trash(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>().on_purge_expired_trash(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let days = ui
            .global::<StorageState>()
            .get_trash_retention_days()
            .max(0) as u32;
        if days == 0 {
            return;
        }
        match vault.purge_expired_trash(days) {
            Ok(removed) => {
                let msg = tr_fmt("Purged {} expired item(s) from Trash.", &[&removed]);
                ui.global::<StorageState>()
                    .set_storage_feedback(msg.clone().into());
                ui.set_status_text(msg.into());
                refresh_storage_analysis_ui(&ui, vault);
                trigger_refresh_on_ui(&ui);
            }
            Err(e) => {
                ui.global::<StorageState>()
                    .set_storage_feedback(tr_fmt("Purge failed: {}", &[&e]).into());
            }
        }
    });
}

fn wire_evict_local_cache(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>().on_evict_local_cache(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let ui_weak_inner = ui.as_weak();
        workers::spawn_io(move || {
            let res = evict_synced_local_cache(&vault, 0);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                let st = ui.global::<StorageState>();
                match res {
                    Ok(rep) => {
                        let freed = format_bytes(rep.freed_bytes);
                        let msg = tr_fmt(
                            "Evicted {} synced file(s) ({} freed; thumbnails kept).",
                            &[&rep.evicted_files, &freed],
                        );
                        st.set_storage_feedback(msg.clone().into());
                        ui.set_status_text(msg.into());
                        refresh_storage_analysis_ui(&ui, vault);
                        trigger_refresh_on_ui(&ui);
                    }
                    Err(e) => {
                        st.set_storage_feedback(tr_fmt("Cache eviction failed: {}", &[&e]).into());
                    }
                }
            });
        });
    });
}

fn format_category(cat: CategoryStorage) -> String {
    let size = format_bytes(cat.plain_bytes);
    tr_fmt("{} files · {}", &[&cat.count, &size])
}
