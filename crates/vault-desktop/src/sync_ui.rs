use std::cell::Cell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Timer, TimerMode};
use vault_store::Vault;
use vault_sync::{
    RemoteConfig, SyncEngine, SyncError, SyncMode, SyncPreferences, SyncProgress,
    load_remote_config, load_sync_preferences, save_remote_config, save_sync_preferences,
};

use crate::{
    MainWindow, SyncState,
    gallery_model::format_bytes,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
    storage_ui::refresh_storage_analysis_ui,
    sync_backends::{
        build_config_from_ui, format_progress_label, populate_ui_from_config, ratio_to_percent,
    },
    workers,
};

/// Holds cooperative cancellation state and the periodic background auto-sync timer.
pub struct SyncRuntime {
    pub cancel_flag: Arc<AtomicBool>,
    _auto_timer: Timer,
}

pub fn wire_sync_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> SyncRuntime {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicBool::new(false));
    let last_sync = Rc::new(Cell::new(Instant::now()));

    wire_open_sync_modal(ui, Arc::clone(&vault_slot), Arc::clone(&in_flight));
    wire_browse_fs_root(ui);
    wire_submit_sync(
        ui,
        Arc::clone(&vault_slot),
        Arc::clone(&cancel_flag),
        Arc::clone(&in_flight),
        Rc::clone(&last_sync),
    );
    wire_cancel_and_prefs(ui, Arc::clone(&vault_slot), Arc::clone(&cancel_flag));
    wire_remote_maintenance(ui, Arc::clone(&vault_slot));
    crate::sync_multi_ui::wire_multi_sync_callbacks(
        ui,
        Arc::clone(&vault_slot),
        Arc::clone(&cancel_flag),
        Arc::clone(&in_flight),
    );

    let auto_timer = start_auto_sync_timer(
        ui,
        vault_slot,
        Arc::clone(&cancel_flag),
        in_flight,
        last_sync,
    );

    SyncRuntime {
        cancel_flag,
        _auto_timer: auto_timer,
    }
}

/// Load persisted sync mode & auto-sync interval into `SyncState` on vault unlock.
pub fn load_sync_preferences_into_ui(ui: &MainWindow, vault: &Vault) {
    load_sync_preferences_into_ui_inner(ui, vault, true);
}

fn load_sync_preferences_into_ui_inner(ui: &MainWindow, vault: &Vault, reset_progress: bool) {
    let ss = ui.global::<SyncState>();
    if reset_progress {
        ss.set_syncing(false);
        ss.set_progress_text("".into());
        ss.set_progress_ratio(0.0);
        ss.set_progress_percent(0);
    }
    ss.set_maintenance_feedback("".into());
    if vault.is_decoy() {
        ss.set_sync_mode(0);
        ss.set_auto_sync_interval(0);
        ss.set_local_cache_limit_mb(0);
        return;
    }
    let prefs = load_sync_preferences(vault).unwrap_or_default();
    ss.set_sync_mode(match prefs.mode {
        SyncMode::Full => 0,
        SyncMode::OnDemand => 1,
    });
    ss.set_auto_sync_interval(prefs.auto_sync_interval_secs as i32);
    ss.set_local_cache_limit_mb(prefs.local_cache_limit_mb as i32);
    crate::sync_multi_ui::load_multi_sync_into_ui(ui, vault);
}

/// Abort any in-flight sync transfer immediately when locking the vault.
pub fn cancel_sync_on_lock(runtime: &SyncRuntime, ui: &MainWindow) {
    runtime.cancel_flag.store(true, Ordering::SeqCst);
    let ss = ui.global::<SyncState>();
    ss.set_syncing(false);
    ss.set_progress_text("".into());
    ss.set_progress_ratio(0.0);
    ss.set_progress_percent(0);
    ss.set_maintenance_feedback("".into());
    ss.set_cloud_access_token("".into());
    ss.set_oauth_client_secret("".into());
    ss.set_oauth_client_id("".into());
    ss.set_oauth_status("".into());
    ss.set_oauth_busy(false);
    ss.set_oauth_error(false);
    ui.set_sync_s3_secret_key("".into());
}

fn wire_open_sync_modal(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    in_flight: Arc<AtomicBool>,
) {
    let ui_weak = ui.as_weak();
    ui.on_open_sync_modal(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) {
            load_sync_preferences_into_ui_inner(&ui, &vault, !in_flight.load(Ordering::SeqCst));
            if !vault.is_decoy()
                && let Ok(Some(cfg)) = load_remote_config(&vault)
            {
                populate_ui_from_config(&ui, &cfg);
            }
        }
        ui.set_sync_error("".into());
        ui.set_sync_modal_open(true);
    });
}

fn wire_browse_fs_root(ui: &MainWindow) {
    let ui_weak = ui.as_weak();
    ui.on_browse_sync_fs_root(move || {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title(tr("Select Remote Encrypted Sync Folder"))
            .pick_folder()
            && let Some(ui) = ui_weak.upgrade()
        {
            ui.set_sync_fs_root(folder.display().to_string().into());
        }
    });
}

fn wire_submit_sync(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_sync: Rc<Cell<Instant>>,
) {
    let ui_weak = ui.as_weak();
    ui.on_submit_sync(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            ui.set_sync_error(tr("Sync is disabled in decoy sessions.").into());
            return;
        }
        let cfg = match build_config_from_ui(&ui) {
            Ok(c) => c,
            Err(msg) => {
                ui.set_sync_error(msg.into());
                return;
            }
        };
        save_prefs_from_ui(&ui, &vault);
        launch_sync_task(
            &ui,
            vault,
            cfg,
            false,
            Arc::clone(&cancel_flag),
            Arc::clone(&in_flight),
            Rc::clone(&last_sync),
        );
    });
}

fn wire_cancel_and_prefs(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_cancel_sync(move || {
        cancel_flag.store(true, Ordering::SeqCst);
        if let Some(ui) = ui_weak.upgrade() {
            ui.global::<SyncState>()
                .set_progress_text(tr("Cancelling transfer...").into());
        }
    });

    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_save_sync_prefs(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone())
            && !vault.is_decoy()
        {
            save_prefs_from_ui(&ui, &vault);
        }
    });
}

fn wire_remote_maintenance(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    let v_compact = Arc::clone(&vault_slot);
    ui.global::<SyncState>().on_compact_remote_logs(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        run_maintenance_task(&ui, &v_compact, false);
    });

    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_gc_remote_orphans(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        run_maintenance_task(&ui, &vault_slot, true);
    });
}

fn run_maintenance_task(ui: &MainWindow, vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>, is_gc: bool) {
    let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    if vault.is_decoy() {
        return;
    }
    let cfg = match build_config_from_ui(ui).or_else(|_| {
        load_remote_config(&vault)
            .ok()
            .flatten()
            .ok_or_else(|| tr("Configure a remote sync backend first.").to_string())
    }) {
        Ok(c) => c,
        Err(msg) => {
            set_maint_feedback(ui, &msg, true);
            return;
        }
    };

    let ss = ui.global::<SyncState>();
    ss.set_maintenance_busy(true);
    set_maint_feedback(
        ui,
        if is_gc {
            tr("Scanning and cleaning remote orphan chunks...")
        } else {
            tr("Compacting remote encrypted logs into snapshot...")
        },
        false,
    );
    let ui_weak = ui.as_weak();

    workers::spawn_async(async move {
        let res = async {
            save_remote_config(&vault, &cfg).map_err(|e| e.to_string())?;
            let engine = SyncEngine::from_config(vault, &cfg).map_err(|e| e.to_string())?;
            if is_gc {
                let rep = engine
                    .gc_remote_orphan_chunks(false)
                    .await
                    .map_err(|e| e.to_string())?;
                let freed = format_bytes(rep.reclaimed_bytes);
                Ok::<String, String>(tr_fmt(
                    "Remote GC done: deleted {} orphan chunk(s) ({} reclaimed; {} live)",
                    &[&rep.deleted_chunks, &freed, &rep.live_chunks],
                ))
            } else {
                let rep = engine
                    .compact_remote_logs()
                    .await
                    .map_err(|e| e.to_string())?;
                let snap_sz = format_bytes(rep.snapshot_bytes);
                Ok::<String, String>(tr_fmt(
                    "Compacted {} log(s) into snapshot #{} ({})",
                    &[&rep.compacted_logs_removed, &rep.snapshot_epoch, &snap_sz],
                ))
            }
        }
        .await;

        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.global::<SyncState>().set_maintenance_busy(false);
            match res {
                Ok(msg) => {
                    set_maint_feedback(&ui, &msg, false);
                    ui.set_status_text(msg.into());
                }
                Err(err) => set_maint_feedback(&ui, &err, true),
            }
        });
    });
}

fn start_auto_sync_timer(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_sync: Rc<Cell<Instant>>,
) -> Timer {
    let timer = Timer::default();
    let ui_weak = ui.as_weak();
    timer.start(TimerMode::Repeated, Duration::from_secs(15), move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if !ui.get_is_unlocked() || in_flight.load(Ordering::Relaxed) {
            return;
        }
        let interval = ui.global::<SyncState>().get_auto_sync_interval();
        if interval <= 0 || last_sync.get().elapsed() < Duration::from_secs(interval as u64) {
            return;
        }
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            return;
        }
        let Ok(Some(cfg)) = load_remote_config(&vault) else {
            return;
        };
        launch_sync_task(
            &ui,
            vault,
            cfg,
            true,
            Arc::clone(&cancel_flag),
            Arc::clone(&in_flight),
            Rc::clone(&last_sync),
        );
    });
    timer
}

fn launch_sync_task(
    ui: &MainWindow,
    vault: Arc<Vault>,
    cfg: RemoteConfig,
    is_background: bool,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_sync: Rc<Cell<Instant>>,
) {
    if in_flight.swap(true, Ordering::SeqCst) {
        return;
    }
    cancel_flag.store(false, Ordering::SeqCst);
    last_sync.set(Instant::now());

    let summary_name = cfg.display_summary();
    let ss = ui.global::<SyncState>();
    ss.set_syncing(true);
    ss.set_progress_ratio(0.05);
    ss.set_progress_percent(0);
    ss.set_progress_text(tr_fmt("Syncing with {}...", &[&summary_name]).into());
    if !is_background {
        ui.set_sync_error("".into());
        ui.set_status_text(tr_fmt("Syncing with {}...", &[&summary_name]).into());
    }

    let ui_weak = ui.as_weak();
    let ui_prog = ui.as_weak();
    let cancel_inner = Arc::clone(&cancel_flag);

    workers::spawn_async(async move {
        let result = run_sync_async(Arc::clone(&vault), cfg, cancel_inner, move |prog| {
            let label = format_progress_label(prog);
            let ratio = prog.ratio();
            let percent = ratio_to_percent(ratio);
            let weak = ui_prog.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    let ss = ui.global::<SyncState>();
                    ss.set_progress_text(label.into());
                    ss.set_progress_ratio(ratio);
                    ss.set_progress_percent(percent);
                }
            });
        })
        .await;

        in_flight.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let ss = ui.global::<SyncState>();
            ss.set_syncing(false);
            match result {
                Ok((summary, changed)) => {
                    ss.set_progress_ratio(1.0);
                    ss.set_progress_percent(100);
                    if !is_background {
                        ui.set_sync_modal_open(false);
                        ui.set_status_text(summary.into());
                    } else if changed {
                        ui.set_status_text(summary.into());
                    }
                    if changed || !is_background {
                        refresh_storage_analysis_ui(&ui, vault);
                        trigger_refresh_on_ui(&ui);
                    }
                }
                Err(err) => {
                    if !is_background {
                        ui.set_sync_error(err.clone().into());
                    }
                    ui.set_status_text(tr_fmt("Sync failed: {}", &[&err]).into());
                }
            }
        });
    });
}

async fn run_sync_async<F>(
    vault: Arc<Vault>,
    cfg: RemoteConfig,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<(String, bool), String>
where
    F: Fn(SyncProgress) + Send + Sync + 'static,
{
    save_remote_config(&vault, &cfg).map_err(|e| e.to_string())?;
    let engine = SyncEngine::from_config(vault, &cfg).map_err(|e| e.to_string())?;
    let report = engine
        .sync_with_progress(Some(cancel), on_progress)
        .await
        .map_err(|e| match e {
            SyncError::Cancelled => tr("Sync cancelled by user.").to_string(),
            other => other.to_string(),
        })?;

    if report.is_noop() {
        let s = cfg.display_summary();
        Ok((tr_fmt("Already up to date ({})", &[&s]), false))
    } else {
        Ok((
            tr_fmt(
                "Synced: +{}↑ / +{}↓ chunks, {} updated, {} removed",
                &[
                    &report.uploaded_chunks,
                    &report.downloaded_chunks,
                    &report.upserted_files,
                    &report.deleted_files,
                ],
            ),
            true,
        ))
    }
}

fn save_prefs_from_ui(ui: &MainWindow, vault: &Vault) {
    let ss = ui.global::<SyncState>();
    let prefs = SyncPreferences {
        mode: if ss.get_sync_mode() == 1 {
            SyncMode::OnDemand
        } else {
            SyncMode::Full
        },
        auto_sync_interval_secs: ss.get_auto_sync_interval().max(0) as u32,
        local_cache_limit_mb: ss.get_local_cache_limit_mb().max(0) as u32,
    };
    let _ = save_sync_preferences(vault, &prefs);
}

fn set_maint_feedback(ui: &MainWindow, msg: &str, is_err: bool) {
    let ss = ui.global::<SyncState>();
    ss.set_maintenance_feedback(msg.into());
    ss.set_maintenance_error(is_err);
}
