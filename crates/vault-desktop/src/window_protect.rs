//! Window capture protection (`WDA_EXCLUDEFROMCAPTURE` / `NSWindowSharingNone` via winit)
//! and OS session-lock / system-sleep auto-lock monitoring.
//!
//! 100% pure safe Rust (zero `unsafe`).

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime};

use slint::ComponentHandle;
use slint::winit_030::WinitWindowAccessor;

use crate::{MainWindow, workers};

/// Wall-clock jump threshold (seconds) between consecutive 1s ticks indicating system sleep/hibernate.
const SLEEP_JUMP_THRESHOLD_SECS: u64 = 15;
/// Interval (in 1s ticks) between non-blocking OS lock-screen probes.
const OS_LOCK_PROBE_INTERVAL_TICKS: u64 = 3;

/// Apply OS-level window capture protection (`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
/// on Windows, `NSWindowSharingNone` on macOS) through Slint's safe `winit` accessor.
///
/// Returns `true` if the underlying winit window was already realized and updated.
pub fn apply_capture_protection(ui: &MainWindow, enabled: bool) -> bool {
    ui.window()
        .with_winit_window(|win| {
            win.set_content_protected(enabled);
        })
        .is_some()
}

/// Tracks wall-clock sleep jumps and non-blocking OS lock-screen probes.
pub struct OsLockMonitor {
    last_wall_tick: Mutex<SystemTime>,
    tick_counter: AtomicU64,
    probe_in_flight: Arc<AtomicBool>,
    os_locked_detected: Arc<AtomicBool>,
    last_applied_capture_protect: Mutex<Option<bool>>,
}

impl OsLockMonitor {
    pub fn new() -> Self {
        Self {
            last_wall_tick: Mutex::new(SystemTime::now()),
            tick_counter: AtomicU64::new(0),
            probe_in_flight: Arc::new(AtomicBool::new(false)),
            os_locked_detected: Arc::new(AtomicBool::new(false)),
            last_applied_capture_protect: Mutex::new(None),
        }
    }

    /// Reconcile window capture protection once the winit window is realized or preference changes.
    pub fn sync_capture_protection(&self, ui: &MainWindow, desired: bool) {
        let already = self
            .last_applied_capture_protect
            .lock()
            .ok()
            .and_then(|g| *g);
        if already == Some(desired) {
            return;
        }
        if apply_capture_protection(ui, desired)
            && let Ok(mut g) = self.last_applied_capture_protect.lock()
        {
            *g = Some(desired);
        }
    }

    /// Reset transient lock detection state when a vault is locked or freshly unlocked.
    pub fn reset_state(&self) {
        self.os_locked_detected.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.last_wall_tick.lock() {
            *g = SystemTime::now();
        }
    }

    /// Called once per second by the security ticker.
    /// Returns `true` if OS screen lock or system sleep/hibernate was detected.
    pub fn poll_should_lock(&self, monitor_enabled: bool, is_unlocked: bool) -> bool {
        let now = SystemTime::now();
        let sleep_jumped = if let Ok(mut last) = self.last_wall_tick.lock() {
            let jumped = now
                .duration_since(*last)
                .is_ok_and(|d| d >= Duration::from_secs(SLEEP_JUMP_THRESHOLD_SECS));
            *last = now;
            jumped
        } else {
            false
        };

        if !monitor_enabled || !is_unlocked {
            self.os_locked_detected.store(false, Ordering::SeqCst);
            return false;
        }

        if sleep_jumped || self.os_locked_detected.swap(false, Ordering::SeqCst) {
            return true;
        }

        let tick = self.tick_counter.fetch_add(1, Ordering::Relaxed);
        if tick.is_multiple_of(OS_LOCK_PROBE_INTERVAL_TICKS)
            && self
                .probe_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let in_flight = Arc::clone(&self.probe_in_flight);
            let detected = Arc::clone(&self.os_locked_detected);
            workers::spawn_io(move || {
                if is_os_session_locked() {
                    detected.store(true, Ordering::SeqCst);
                }
                in_flight.store(false, Ordering::SeqCst);
            });
        }

        false
    }
}

/// Platform-specific, 100% safe, non-privileged check for whether the OS lock screen is active.
fn is_os_session_locked() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq LogonUI.exe", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .is_some_and(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                text.to_ascii_lowercase().contains("logonui.exe")
            })
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        Command::new("loginctl")
            .args(["show-session", "auto", "-p", "LockedHint", "--value"])
            .output()
            .ok()
            .is_some_and(|out| {
                out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "yes"
            })
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}
