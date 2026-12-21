use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, VecModel};
use uuid::Uuid;
use vault_media::{
    BatchAlbumMode, BatchImportOptions, BatchImportSummary, PostImportAction, ScanOptions,
    ScannedImportItem, SourceScanSummary, parse_tag_list, run_batch_import, scan_import_sources,
};
use vault_store::Vault;

use crate::{
    ImportSourceEntry, ImportState, MainWindow,
    gallery_model::format_bytes,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
    workers,
};

const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(50);

struct ImportQueueState {
    sources: RefCell<Vec<PathBuf>>,
    scanned: Arc<Mutex<Vec<ScannedImportItem>>>,
    scan_gen: Arc<AtomicU64>,
    cancel_flag: Arc<AtomicBool>,
}

impl ImportQueueState {
    fn new() -> Self {
        Self {
            sources: RefCell::new(Vec::new()),
            scanned: Arc::new(Mutex::new(Vec::new())),
            scan_gen: Arc::new(AtomicU64::new(0)),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    fn append_sources(&self, new_paths: Vec<PathBuf>) {
        let mut sources = self.sources.borrow_mut();
        for p in new_paths {
            if !sources.iter().any(|existing| existing == &p) {
                sources.push(p);
            }
        }
    }

    fn refresh_scan(&self, ui: &MainWindow) {
        let state = ui.global::<ImportState>();
        let opts = ScanOptions {
            recursive: state.get_recursive(),
            media_only: state.get_media_only(),
        };
        let sources_snapshot = self.sources.borrow().clone();
        let expected_gen = self.scan_gen.fetch_add(1, Ordering::SeqCst) + 1;

        if sources_snapshot.is_empty() {
            if let Ok(mut guard) = self.scanned.lock() {
                guard.clear();
            }
            state.set_scanning(false);
            state.set_sources(ModelRc::new(
                VecModel::from(Vec::<ImportSourceEntry>::new()),
            ));
            state.set_scanned_file_count(0);
            state.set_filtered_out_count(0);
            state.set_total_size_text("0 B".into());
            return;
        }

        state.set_scanning(true);
        let scan_gen = Arc::clone(&self.scan_gen);
        let scanned_slot = Arc::clone(&self.scanned);
        let ui_weak = ui.as_weak();

        workers::spawn_io(move || {
            let scan = scan_import_sources(&sources_snapshot, opts);
            if scan_gen.load(Ordering::SeqCst) != expected_gen {
                return;
            }
            let file_count = scan.items.len() as i32;
            let filtered_out = scan.filtered_out as i32;
            let total_size_text = format_bytes(scan.total_bytes);
            let summaries = scan.source_summaries;
            if let Ok(mut guard) = scanned_slot.lock() {
                *guard = scan.items;
            }

            let _ = slint::invoke_from_event_loop(move || {
                if scan_gen.load(Ordering::SeqCst) != expected_gen {
                    return;
                }
                if let Some(ui) = ui_weak.upgrade() {
                    let entries: Vec<ImportSourceEntry> = summaries
                        .iter()
                        .map(build_source_entry_from_summary)
                        .collect();
                    let st = ui.global::<ImportState>();
                    st.set_scanning(false);
                    st.set_sources(ModelRc::new(VecModel::from(entries)));
                    st.set_scanned_file_count(file_count);
                    st.set_filtered_out_count(filtered_out);
                    st.set_total_size_text(total_size_text.into());
                }
            });
        });
    }

    fn clear_all(&self, ui: &MainWindow) {
        self.scan_gen.fetch_add(1, Ordering::SeqCst);
        self.sources.borrow_mut().clear();
        if let Ok(mut guard) = self.scanned.lock() {
            guard.clear();
        }
        let state = ui.global::<ImportState>();
        state.set_scanning(false);
        state.set_sources(ModelRc::new(
            VecModel::from(Vec::<ImportSourceEntry>::new()),
        ));
        state.set_scanned_file_count(0);
        state.set_filtered_out_count(0);
        state.set_total_size_text("0 B".into());
        reset_progress_ui(&state);
    }
}

fn build_source_entry_from_summary(summary: &SourceScanSummary) -> ImportSourceEntry {
    let path = &summary.path;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| path.display().to_string());

    let size_str = format_bytes(summary.total_bytes);
    let detail = if summary.is_dir {
        tr_fmt(
            "Folder · {} file(s) · {}",
            &[&summary.file_count, &size_str],
        )
    } else {
        let parent = path
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        format!("{size_str} · {parent}")
    };

    ImportSourceEntry {
        path: path.display().to_string().into(),
        name: name.into(),
        is_dir: summary.is_dir,
        detail: detail.into(),
    }
}

fn reset_progress_ui(state: &ImportState<'_>) {
    state.set_finished(false);
    state.set_progress_ratio(0.0);
    state.set_progress_percent(0);
    state.set_progress_done(0);
    state.set_progress_total(0);
    state.set_imported_count(0);
    state.set_skipped_count(0);
    state.set_failed_count(0);
    state.set_current_file("".into());
    state.set_progress_bytes_text("".into());
    state.set_summary_text("".into());
    state.set_summary_has_error(false);
}

fn compute_progress_ratio(
    processed: usize,
    total: usize,
    bytes_processed: u64,
    total_bytes: u64,
) -> f32 {
    if total == 0 {
        return 0.0;
    }
    if processed >= total {
        return 1.0;
    }
    if total_bytes > 0 {
        (bytes_processed as f64 / total_bytes as f64).clamp(0.0, 1.0) as f32
    } else {
        (processed as f64 / total as f64).clamp(0.0, 1.0) as f32
    }
}

fn ratio_to_percent(ratio: f32) -> i32 {
    (ratio.clamp(0.0, 1.0) * 100.0).round() as i32
}

fn format_progress_bytes(done: u64, total: u64) -> String {
    if total == 0 {
        return String::new();
    }
    format!("{} / {}", format_bytes(done), format_bytes(total))
}

/// Handle shared with desktop workflow integrations (drag-and-drop, lock cancellation).
#[derive(Clone)]
pub struct ImportQueueHandle {
    queue: Rc<ImportQueueState>,
    pub cancel_flag: Arc<AtomicBool>,
}

impl ImportQueueHandle {
    /// Queue dropped file/folder paths into the Batch Import modal and open it.
    pub fn enqueue_dropped_paths(&self, ui: &MainWindow, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let state = ui.global::<ImportState>();
        if state.get_running() {
            return;
        }
        if state.get_finished() {
            self.queue.clear_all(ui);
        }
        self.queue.append_sources(paths);
        state.set_open(true);
        self.queue.refresh_scan(ui);
    }
}

pub fn wire_batch_import_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> ImportQueueHandle {
    let queue = Rc::new(ImportQueueState::new());
    let cancel_handle = Arc::clone(&queue.cancel_flag);

    wire_open_callback(ui, Rc::clone(&queue));
    wire_source_callbacks(ui, Rc::clone(&queue));
    wire_execution_callbacks(ui, vault_slot, Rc::clone(&queue));

    ImportQueueHandle {
        queue,
        cancel_flag: cancel_handle,
    }
}

pub fn close_and_cancel_import_on_lock(ui: &MainWindow, cancel_flag: &AtomicBool) {
    cancel_flag.store(true, Ordering::Relaxed);
    let state = ui.global::<ImportState>();
    state.set_open(false);
    state.set_scanning(false);
    state.set_running(false);
    reset_progress_ui(&state);
}

fn wire_open_callback(ui: &MainWindow, queue: Rc<ImportQueueState>) {
    let ui_weak = ui.as_weak();
    ui.on_import_files(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let state = ui.global::<ImportState>();
        if state.get_finished() && !state.get_running() {
            queue.clear_all(&ui);
        }
        state.set_open(true);
    });
}

fn wire_source_callbacks(ui: &MainWindow, queue: Rc<ImportQueueState>) {
    let state = ui.global::<ImportState>();

    {
        let ui_weak = ui.as_weak();
        let q = Rc::clone(&queue);
        state.on_add_files(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(paths) = rfd::FileDialog::new()
                .set_title(tr("Select Files for Batch Import"))
                .pick_files()
            else {
                return;
            };
            if paths.is_empty() {
                return;
            }
            reset_progress_ui(&ui.global::<ImportState>());
            q.append_sources(paths);
            q.refresh_scan(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let q = Rc::clone(&queue);
        state.on_add_folders(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Some(paths) = rfd::FileDialog::new()
                .set_title(tr("Select Folders for Batch Import"))
                .pick_folders()
            else {
                return;
            };
            if paths.is_empty() {
                return;
            }
            reset_progress_ui(&ui.global::<ImportState>());
            q.append_sources(paths);
            q.refresh_scan(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let q = Rc::clone(&queue);
        state.on_remove_source(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let Ok(i) = usize::try_from(idx) else { return };
            let mut sources = q.sources.borrow_mut();
            if i < sources.len() {
                sources.remove(i);
            }
            drop(sources);
            reset_progress_ui(&ui.global::<ImportState>());
            q.refresh_scan(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let q = Rc::clone(&queue);
        state.on_clear_sources(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            q.clear_all(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let q = Rc::clone(&queue);
        state.on_options_changed(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            q.refresh_scan(&ui);
        });
    }

    {
        let ui_weak = ui.as_weak();
        state.on_close_modal(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = ui.global::<ImportState>();
            if st.get_running() {
                return;
            }
            if st.get_finished() {
                queue.clear_all(&ui);
                st.set_post_import_mode(0);
            }
            st.set_open(false);
        });
    }
}

fn wire_execution_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    queue: Rc<ImportQueueState>,
) {
    let state = ui.global::<ImportState>();

    {
        let cancel = Arc::clone(&queue.cancel_flag);
        state.on_cancel_import(move || {
            cancel.store(true, Ordering::Relaxed);
        });
    }

    let ui_weak = ui.as_weak();
    state.on_start_import(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let items = queue.scanned.lock().map(|g| g.clone()).unwrap_or_default();
        if items.is_empty() {
            return;
        }

        let st = ui.global::<ImportState>();
        let options = build_batch_options(&st);
        let total = items.len();
        let total_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();

        queue.cancel_flag.store(false, Ordering::Relaxed);
        st.set_running(true);
        st.set_finished(false);
        st.set_progress_ratio(0.0);
        st.set_progress_percent(0);
        st.set_progress_done(0);
        st.set_progress_total(total as i32);
        st.set_imported_count(0);
        st.set_skipped_count(0);
        st.set_failed_count(0);
        st.set_current_file("".into());
        st.set_progress_bytes_text(format_progress_bytes(0, total_bytes).into());
        st.set_summary_text("".into());
        st.set_summary_has_error(false);

        ui.set_busy(true);
        ui.set_status_text(tr_fmt("Encrypting & importing {}/{} files...", &[&0, &total]).into());

        let ui_weak_inner = ui.as_weak();
        let cancel_flag = Arc::clone(&queue.cancel_flag);

        workers::spawn_io(move || {
            let mut last_emit = Instant::now()
                .checked_sub(PROGRESS_THROTTLE_INTERVAL)
                .unwrap_or_else(Instant::now);

            let summary = run_batch_import(&vault, &items, &options, &cancel_flag, |prog| {
                let now = Instant::now();
                let is_final = prog.processed >= prog.total;
                if !is_final && now.duration_since(last_emit) < PROGRESS_THROTTLE_INTERVAL {
                    return;
                }
                last_emit = now;

                let ratio = compute_progress_ratio(
                    prog.processed,
                    prog.total,
                    prog.bytes_processed,
                    prog.total_bytes,
                );
                let pct = ratio_to_percent(ratio);
                let bytes_text = format_progress_bytes(prog.bytes_processed, prog.total_bytes);
                let ui_prog = ui_weak_inner.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_prog.upgrade() {
                        let st = ui.global::<ImportState>();
                        st.set_progress_ratio(ratio);
                        st.set_progress_percent(pct);
                        st.set_progress_done(prog.processed as i32);
                        st.set_progress_total(prog.total as i32);
                        st.set_imported_count(prog.imported as i32);
                        st.set_skipped_count(prog.skipped as i32);
                        st.set_failed_count(prog.failed as i32);
                        st.set_current_file(prog.current_name.into());
                        st.set_progress_bytes_text(bytes_text.into());
                        ui.set_status_text(
                            tr_fmt(
                                "Encrypting & importing {}/{} files...",
                                &[&prog.processed, &prog.total],
                            )
                            .into(),
                        );
                    }
                });
            });

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak_inner.upgrade() {
                    apply_import_finished(&ui, &summary);
                }
            });
        });
    });
}

fn build_batch_options(state: &ImportState<'_>) -> BatchImportOptions {
    let album_mode = match state.get_album_mode() {
        1 => {
            let new_name = state.get_new_album_name().to_string();
            let sel_id = state.get_selected_album_id().to_string();
            if !new_name.trim().is_empty() {
                BatchAlbumMode::CreateOrFindByName(new_name)
            } else if let Ok(uid) = Uuid::parse_str(&sel_id) {
                BatchAlbumMode::Existing(uid)
            } else {
                BatchAlbumMode::None
            }
        }
        2 => BatchAlbumMode::ByFolderName,
        _ => BatchAlbumMode::None,
    };

    let post_import = match state.get_post_import_mode() {
        1 => PostImportAction::Delete,
        2 => PostImportAction::ShredAndDelete,
        _ => PostImportAction::Keep,
    };

    BatchImportOptions {
        skip_duplicates: state.get_skip_duplicates(),
        album_mode,
        tags: parse_tag_list(&state.get_tags_input()),
        concurrency: None,
        post_import,
    }
}

fn apply_import_finished(ui: &MainWindow, summary: &BatchImportSummary) {
    let st = ui.global::<ImportState>();
    let done = summary.imported + summary.skipped + summary.failed;
    let ratio = compute_progress_ratio(
        done,
        summary.total,
        summary.bytes_processed,
        summary.total_bytes,
    );
    st.set_running(false);
    st.set_finished(true);
    st.set_progress_done(done as i32);
    st.set_progress_total(summary.total as i32);
    st.set_progress_ratio(ratio);
    st.set_progress_percent(ratio_to_percent(ratio));
    st.set_progress_bytes_text(
        format_progress_bytes(summary.bytes_processed, summary.total_bytes).into(),
    );
    st.set_imported_count(summary.imported as i32);
    st.set_skipped_count(summary.skipped as i32);
    st.set_failed_count(summary.failed as i32);

    let mut msg = if summary.cancelled {
        tr_fmt(
            "Batch import cancelled: {} imported, {} skipped, {} failed",
            &[&summary.imported, &summary.skipped, &summary.failed],
        )
    } else if summary.cleaned_sources > 0 {
        tr_fmt(
            "Batch import done: {} imported, {} skipped, {} failed ({} source(s) cleaned)",
            &[
                &summary.imported,
                &summary.skipped,
                &summary.failed,
                &summary.cleaned_sources,
            ],
        )
    } else if summary.albums_created > 0 {
        tr_fmt(
            "Batch import done: {} imported, {} skipped, {} failed ({} album(s) created)",
            &[
                &summary.imported,
                &summary.skipped,
                &summary.failed,
                &summary.albums_created,
            ],
        )
    } else {
        tr_fmt(
            "Batch import done: {} imported, {} skipped, {} failed",
            &[&summary.imported, &summary.skipped, &summary.failed],
        )
    };
    if summary.failed > 0
        && let Some(first_err) = summary.errors.first()
    {
        msg.push_str(" — ");
        msg.push_str(first_err);
    }

    st.set_summary_has_error(summary.failed > 0 || summary.cancelled);
    st.set_summary_text(msg.clone().into());
    ui.set_busy(false);
    ui.set_status_text(msg.into());
    trigger_refresh_on_ui(ui);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_progress_ratio_handles_zero_bytes_and_completion() {
        assert_eq!(compute_progress_ratio(0, 0, 0, 0), 0.0);
        assert_eq!(compute_progress_ratio(2, 4, 0, 0), 0.5);
        assert_eq!(compute_progress_ratio(4, 4, 50, 100), 1.0);
        assert!((compute_progress_ratio(1, 4, 250, 1000) - 0.25).abs() < 1e-6);
    }

    #[test]
    fn ratio_to_percent_clamps_and_rounds() {
        assert_eq!(ratio_to_percent(-0.2), 0);
        assert_eq!(ratio_to_percent(0.456), 46);
        assert_eq!(ratio_to_percent(1.5), 100);
    }

    #[test]
    fn format_progress_bytes_formats_or_returns_empty() {
        assert_eq!(format_progress_bytes(0, 0), "");
        assert_eq!(format_progress_bytes(512, 1024), "512 B / 1 KB");
    }
}
