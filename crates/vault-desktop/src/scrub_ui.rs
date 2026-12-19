//! Background silent integrity scrubbing (bit-rot protection) UI & scheduler.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use chrono::{Local, TimeZone};
use slint::{ComponentHandle, Timer, TimerMode};
use vault_store::{ScrubPreferences, ScrubState, Vault};

use crate::{
    MainWindow, StorageState,
    i18n::{tr, tr_fmt},
    workers,
};

const SCRUB_TICK_SECS: u64 = 30;

/// Holds cooperative cancellation state and the low-priority background scrub timer.
pub struct ScrubRuntime {
    pub cancel_flag: Arc<AtomicBool>,
    _timer: Timer,
}

pub fn wire_scrub_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> ScrubRuntime {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicBool::new(false));
    let last_run = Rc::new(Cell::new(Instant::now()));

    wire_set_interval(ui, Arc::clone(&vault_slot), Rc::clone(&last_run));
    wire_run_now(
        ui,
        Arc::clone(&vault_slot),
        Arc::clone(&cancel_flag),
        Arc::clone(&in_flight),
        Rc::clone(&last_run),
    );
    wire_reset_cycle(ui, Arc::clone(&vault_slot));

    let timer = start_background_scrub_timer(
        ui,
        vault_slot,
        Arc::clone(&cancel_flag),
        in_flight,
        last_run,
    );

    ScrubRuntime {
        cancel_flag,
        _timer: timer,
    }
}

/// Populate scrub preferences & persisted status into `StorageState` on vault unlock.
pub fn load_scrub_into_ui(ui: &MainWindow, vault: &Vault) {
    let st = ui.global::<StorageState>();
    st.set_scrub_running(false);
    if vault.is_decoy() {
        st.set_scrub_interval_secs(0);
        st.set_scrub_has_failures(false);
        st.set_scrub_status_text(tr("Background scrubbing is disabled in decoy sessions.").into());
        return;
    }
    let prefs = vault.load_scrub_preferences().unwrap_or_default();
    let state = vault.load_scrub_state().unwrap_or_default();
    let total_files = vault
        .list_all_files_including_trashed()
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    st.set_scrub_interval_secs(prefs.interval_secs as i32);
    apply_scrub_state_text(&st, &state, total_files);
}

/// Cooperatively cancel any active background scrub batch when locking the vault.
pub fn cancel_scrub_on_lock(runtime: &ScrubRuntime, ui: &MainWindow) {
    runtime.cancel_flag.store(true, Ordering::SeqCst);
    let st = ui.global::<StorageState>();
    st.set_scrub_running(false);
    st.set_scrub_has_failures(false);
    st.set_scrub_status_text("".into());
}

fn wire_set_interval(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    last_run: Rc<Cell<Instant>>,
) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>()
        .on_set_scrub_interval(move |secs| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if vault.is_decoy() {
                return;
            }
            let clamped = secs.max(0) as u32;
            let mut prefs = vault.load_scrub_preferences().unwrap_or_default();
            prefs.interval_secs = clamped;
            if vault.save_scrub_preferences(&prefs).is_ok() {
                ui.global::<StorageState>()
                    .set_scrub_interval_secs(clamped as i32);
                last_run.set(Instant::now());
            }
        });
}

fn wire_run_now(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_run: Rc<Cell<Instant>>,
) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>().on_run_scrub_now(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if vault.is_decoy() {
            return;
        }
        launch_scrub_batch(
            &ui,
            vault,
            Arc::clone(&cancel_flag),
            Arc::clone(&in_flight),
            &last_run,
            false,
        );
    });
}

fn wire_reset_cycle(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<StorageState>().on_reset_scrub_cycle(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if let Ok(state) = vault.reset_scrub_state() {
            let total = vault
                .list_all_files_including_trashed()
                .map(|v| v.len() as u64)
                .unwrap_or(0);
            apply_scrub_state_text(&ui.global::<StorageState>(), &state, total);
        }
    });
}

fn start_background_scrub_timer(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_run: Rc<Cell<Instant>>,
) -> Timer {
    let ui_weak = ui.as_weak();
    let timer = Timer::default();
    timer.start(
        TimerMode::Repeated,
        Duration::from_secs(SCRUB_TICK_SECS),
        move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if !ui.get_is_unlocked() || ui.get_busy() {
                return;
            }
            let interval = ui.global::<StorageState>().get_scrub_interval_secs();
            if interval <= 0 || last_run.get().elapsed() < Duration::from_secs(interval as u64) {
                return;
            }
            let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if vault.is_decoy() {
                return;
            }
            launch_scrub_batch(
                &ui,
                vault,
                Arc::clone(&cancel_flag),
                Arc::clone(&in_flight),
                &last_run,
                true,
            );
        },
    );
    timer
}

fn launch_scrub_batch(
    ui: &MainWindow,
    vault: Arc<Vault>,
    cancel_flag: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_run: &Rc<Cell<Instant>>,
    silent: bool,
) {
    if in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    cancel_flag.store(false, Ordering::SeqCst);
    last_run.set(Instant::now());
    ui.global::<StorageState>().set_scrub_running(true);

    let batch_files = vault
        .load_scrub_preferences()
        .unwrap_or_else(|_| ScrubPreferences::default())
        .batch_files
        .max(1) as usize;
    let ui_weak = ui.as_weak();

    workers::spawn_io(move || {
        let res = vault.scrub_batch(batch_files, &cancel_flag);
        in_flight.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = ui.global::<StorageState>();
            st.set_scrub_running(false);
            match res {
                Ok(rep) => {
                    apply_scrub_state_text(&st, &rep.state, rep.total_files_in_vault);
                    if !rep.failures.is_empty() {
                        let count = rep.failures.len();
                        ui.set_status_text(
                            tr_fmt(
                                "Integrity scrub alert: {} corrupted file(s) detected!",
                                &[&count],
                            )
                            .into(),
                        );
                    } else if !silent {
                        ui.set_status_text(
                            tr_fmt(
                                "Scrubbed {} file(s) ({} chunks) — OK",
                                &[&rep.files_checked, &rep.chunks_checked],
                            )
                            .into(),
                        );
                    }
                }
                Err(e) if !silent => {
                    st.set_scrub_status_text(tr_fmt("Scrub error: {}", &[&e]).into());
                }
                Err(_) => {}
            }
        });
    });
}

fn apply_scrub_state_text(st: &StorageState<'_>, state: &ScrubState, total_files: u64) {
    let has_failures = !state.cycle_failures.is_empty() || state.last_completed_failures > 0;
    st.set_scrub_has_failures(has_failures);

    if !state.cycle_failures.is_empty() {
        let n = state.cycle_failures.len();
        st.set_scrub_status_text(
            tr_fmt(
                "ALERT: {} corrupted file(s) detected in current cycle!",
                &[&n],
            )
            .into(),
        );
        return;
    }

    if state.cycle_files_checked > 0 {
        st.set_scrub_status_text(
            tr_fmt(
                "Cycle in progress: {}/{} files ({} chunks verified)",
                &[
                    &state.cycle_files_checked,
                    &total_files,
                    &state.cycle_chunks_checked,
                ],
            )
            .into(),
        );
        return;
    }

    if let Some(ts) = state.last_completed_unix {
        let when = Local
            .timestamp_opt(ts, 0)
            .single()
            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| ts.to_string());
        if state.last_completed_failures > 0 {
            st.set_scrub_status_text(
                tr_fmt(
                    "Last full scrub ({}): {} failure(s) in {} files",
                    &[
                        &when,
                        &state.last_completed_failures,
                        &state.last_completed_files,
                    ],
                )
                .into(),
            );
        } else {
            st.set_scrub_status_text(
                tr_fmt(
                    "Last full scrub ({}): {} files OK ({} cycles)",
                    &[
                        &when,
                        &state.last_completed_files,
                        &state.total_cycles_completed,
                    ],
                )
                .into(),
            );
        }
        return;
    }

    st.set_scrub_status_text(tr("Not yet scrubbed. Will verify quietly in background.").into());
}
