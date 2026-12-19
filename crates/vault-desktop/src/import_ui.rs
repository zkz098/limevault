use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use slint::{ComponentHandle, ModelRc, VecModel};
use uuid::Uuid;
use vault_media::{
    BatchAlbumMode, BatchImportOptions, BatchImportSummary, ScanOptions, ScannedImportItem,
    parse_tag_list, run_batch_import, scan_import_sources,
};
use vault_store::Vault;

use crate::{
    ImportSourceEntry, ImportState, MainWindow,
    gallery_model::format_bytes,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
};

struct ImportQueueState {
    sources: RefCell<Vec<PathBuf>>,
    scanned: RefCell<Vec<ScannedImportItem>>,
    cancel_flag: Arc<AtomicBool>,
}

impl ImportQueueState {
    fn new() -> Self {
        Self {
            sources: RefCell::new(Vec::new()),
            scanned: RefCell::new(Vec::new()),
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
        let scan = scan_import_sources(&sources_snapshot, opts);

        let entries: Vec<ImportSourceEntry> = sources_snapshot
            .iter()
            .map(|p| build_source_entry(p, opts))
            .collect();

        state.set_sources(ModelRc::new(VecModel::from(entries)));
        state.set_scanned_file_count(scan.items.len() as i32);
        state.set_filtered_out_count(scan.filtered_out as i32);
        state.set_total_size_text(format_bytes(scan.total_bytes).into());
        *self.scanned.borrow_mut() = scan.items;
    }

    fn clear_all(&self, ui: &MainWindow) {
        self.sources.borrow_mut().clear();
        self.scanned.borrow_mut().clear();
        let state = ui.global::<ImportState>();
        state.set_sources(ModelRc::new(
            VecModel::from(Vec::<ImportSourceEntry>::new()),
        ));
        state.set_scanned_file_count(0);
        state.set_filtered_out_count(0);
        state.set_total_size_text("0 B".into());
        reset_progress_ui(&state);
    }
}

fn build_source_entry(path: &Path, opts: ScanOptions) -> ImportSourceEntry {
    let is_dir = path.is_dir();
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| path.display().to_string());

    let detail = if is_dir {
        let sub = scan_import_sources(&[path.to_path_buf()], opts);
        let size_str = format_bytes(sub.total_bytes);
        tr_fmt("Folder · {} file(s) · {}", &[&sub.items.len(), &size_str])
    } else {
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let size_str = format_bytes(size);
        let parent = path
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        format!("{size_str} · {parent}")
    };

    ImportSourceEntry {
        path: path.display().to_string().into(),
        name: name.into(),
        is_dir,
        detail: detail.into(),
    }
}

fn reset_progress_ui(state: &ImportState<'_>) {
    state.set_finished(false);
    state.set_progress_done(0);
    state.set_progress_total(0);
    state.set_imported_count(0);
    state.set_skipped_count(0);
    state.set_failed_count(0);
    state.set_current_file("".into());
    state.set_summary_text("".into());
    state.set_summary_has_error(false);
}

pub fn wire_batch_import_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> Arc<AtomicBool> {
    let queue = Rc::new(ImportQueueState::new());
    let cancel_handle = Arc::clone(&queue.cancel_flag);

    wire_open_callback(ui, Rc::clone(&queue));
    wire_source_callbacks(ui, Rc::clone(&queue));
    wire_execution_callbacks(ui, vault_slot, queue);

    cancel_handle
}

pub fn close_and_cancel_import_on_lock(ui: &MainWindow, cancel_flag: &AtomicBool) {
    cancel_flag.store(true, Ordering::Relaxed);
    let state = ui.global::<ImportState>();
    state.set_open(false);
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
        let items = queue.scanned.borrow().clone();
        if items.is_empty() {
            return;
        }

        let st = ui.global::<ImportState>();
        let options = build_batch_options(&st);
        let total = items.len();

        queue.cancel_flag.store(false, Ordering::Relaxed);
        st.set_running(true);
        st.set_finished(false);
        st.set_progress_done(0);
        st.set_progress_total(total as i32);
        st.set_imported_count(0);
        st.set_skipped_count(0);
        st.set_failed_count(0);
        st.set_current_file("".into());
        st.set_summary_text("".into());
        st.set_summary_has_error(false);

        ui.set_busy(true);
        ui.set_status_text(tr_fmt("Encrypting & importing {}/{} files...", &[&0, &total]).into());

        let ui_weak_inner = ui.as_weak();
        let cancel_flag = Arc::clone(&queue.cancel_flag);

        rayon::spawn(move || {
            let summary = run_batch_import(&vault, &items, &options, &cancel_flag, |prog| {
                let ui_prog = ui_weak_inner.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_prog.upgrade() {
                        let st = ui.global::<ImportState>();
                        st.set_progress_done(prog.processed as i32);
                        st.set_progress_total(prog.total as i32);
                        st.set_imported_count(prog.imported as i32);
                        st.set_skipped_count(prog.skipped as i32);
                        st.set_failed_count(prog.failed as i32);
                        st.set_current_file(prog.current_name.into());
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

    BatchImportOptions {
        skip_duplicates: state.get_skip_duplicates(),
        album_mode,
        tags: parse_tag_list(&state.get_tags_input()),
        concurrency: None,
    }
}

fn apply_import_finished(ui: &MainWindow, summary: &BatchImportSummary) {
    let st = ui.global::<ImportState>();
    st.set_running(false);
    st.set_finished(true);
    st.set_imported_count(summary.imported as i32);
    st.set_skipped_count(summary.skipped as i32);
    st.set_failed_count(summary.failed as i32);

    let msg = if summary.cancelled {
        tr_fmt(
            "Batch import cancelled: {} imported, {} skipped, {} failed",
            &[&summary.imported, &summary.skipped, &summary.failed],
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

    st.set_summary_has_error(summary.failed > 0 || summary.cancelled);
    st.set_summary_text(msg.clone().into());
    ui.set_busy(false);
    ui.set_status_text(msg.into());
    trigger_refresh_on_ui(ui);
}
