//! Perceptual hash (`dHash` + `pHash`) similar photo deduplication modal controller.

use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use slint::{ComponentHandle, Image, ModelRc, VecModel};
use uuid::Uuid;
use vault_media::{RgbaImageBuf, decode_rgba_no_exif, scan_similar_photos};
use vault_store::{
    DEFAULT_MAX_DHASH_DISTANCE, DEFAULT_MAX_PHASH_DISTANCE, SimilarPhotoGroup, Vault,
};

use crate::{
    DedupeGroupEntry, DedupeState, MainWindow,
    gallery_model::{format_bytes, rgba_to_slint_image},
    i18n::tr_fmt,
    state::trigger_refresh_on_ui,
    workers,
};

struct PreparedGroup {
    duplicate_ids: Vec<Uuid>,
    best_name: String,
    best_detail: String,
    duplicate_names: String,
    reclaimable_bytes: u64,
    thumb: Option<RgbaImageBuf>,
}

/// Wire `DedupeState` callbacks for scanning and trashing visually similar photos.
pub fn wire_dedupe_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let dup_groups_cache: Arc<Mutex<Vec<Vec<Uuid>>>> = Arc::new(Mutex::new(Vec::new()));
    let scanning_flag = Arc::new(AtomicBool::new(false));

    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        let cache = Arc::clone(&dup_groups_cache);
        let flag = Arc::clone(&scanning_flag);
        ui.global::<DedupeState>().on_open_and_scan(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_settings_open(false);
            ui.global::<DedupeState>().set_open(true);
            run_scan(&ui, Arc::clone(&vs), Arc::clone(&cache), Arc::clone(&flag));
        });
    }

    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        let cache = Arc::clone(&dup_groups_cache);
        let flag = Arc::clone(&scanning_flag);
        ui.global::<DedupeState>().on_rescan(move || {
            if let Some(ui) = ui_weak.upgrade() {
                run_scan(&ui, Arc::clone(&vs), Arc::clone(&cache), Arc::clone(&flag));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.global::<DedupeState>().on_close(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let st = ui.global::<DedupeState>();
                st.set_open(false);
                st.set_feedback_text("".into());
                st.set_feedback_error(false);
            }
        });
    }

    wire_trash_callbacks(ui, vault_slot, dup_groups_cache, scanning_flag);
}

/// Close and reset the deduplication modal when the vault is locked.
pub fn close_dedupe_on_lock(ui: &MainWindow) {
    let st = ui.global::<DedupeState>();
    st.set_open(false);
    st.set_scanning(false);
    st.set_summary_text("".into());
    st.set_reclaimable_text("".into());
    st.set_feedback_text("".into());
    st.set_feedback_error(false);
    st.set_groups(ModelRc::from(Rc::new(
        VecModel::<DedupeGroupEntry>::default(),
    )));
}

fn prepare_group(vault: &Vault, group: &SimilarPhotoGroup) -> Option<PreparedGroup> {
    let best_rec = vault.get_file(group.best_file_id).ok().flatten()?;
    let dims = best_rec
        .media
        .as_ref()
        .filter(|m| m.width > 0 && m.height > 0)
        .map(|m| format!("{}×{} · ", m.width, m.height))
        .unwrap_or_default();
    let best_detail = format!("{}{}", dims, format_bytes(best_rec.plain_size));

    let thumb = best_rec
        .media
        .as_ref()
        .and_then(|m| m.thumbnail.as_ref())
        .and_then(|thumb_ref| vault.read_asset_bytes(thumb_ref).ok())
        .and_then(|bytes| decode_rgba_no_exif(&bytes, Some(160)).ok());

    let dup_ids: Vec<Uuid> = group
        .file_ids
        .iter()
        .copied()
        .filter(|&id| id != group.best_file_id)
        .collect();
    if dup_ids.is_empty() {
        return None;
    }

    let mut dup_names = Vec::with_capacity(dup_ids.len());
    let mut reclaimable_bytes = 0u64;
    for &id in &dup_ids {
        if let Ok(Some(rec)) = vault.get_file(id) {
            dup_names.push(rec.name);
            reclaimable_bytes = reclaimable_bytes.saturating_add(rec.plain_size);
        }
    }

    Some(PreparedGroup {
        duplicate_ids: dup_ids,
        best_name: best_rec.name,
        best_detail,
        duplicate_names: dup_names.join(", "),
        reclaimable_bytes,
        thumb,
    })
}

struct ScanInFlightGuard(Arc<AtomicBool>);

impl Drop for ScanInFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn run_scan(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    dup_groups_cache: Arc<Mutex<Vec<Vec<Uuid>>>>,
    scanning_flag: Arc<AtomicBool>,
) {
    if scanning_flag.swap(true, Ordering::AcqRel) {
        return;
    }
    let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
        scanning_flag.store(false, Ordering::Release);
        return;
    };
    let st = ui.global::<DedupeState>();
    st.set_scanning(true);
    st.set_feedback_text("".into());
    st.set_feedback_error(false);

    let ui_weak = ui.as_weak();
    workers::spawn_io(move || {
        let _guard = ScanInFlightGuard(scanning_flag);
        let res = scan_similar_photos(
            &vault,
            DEFAULT_MAX_DHASH_DISTANCE,
            DEFAULT_MAX_PHASH_DISTANCE,
        )
        .map(|report| {
            let prepared: Vec<PreparedGroup> = report
                .groups
                .iter()
                .filter_map(|group| prepare_group(&vault, group))
                .collect();
            (
                report.scanned_images,
                report.newly_hashed,
                report.reclaimable_bytes,
                prepared,
            )
        })
        .map_err(|e| e.to_string());

        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = ui.global::<DedupeState>();
            st.set_scanning(false);
            match res {
                Ok((scanned, newly_hashed, reclaimable, prepared)) => {
                    let group_count = prepared.len();
                    let entries: Vec<DedupeGroupEntry> = prepared
                        .iter()
                        .enumerate()
                        .map(|(idx, item)| build_entry(idx, item))
                        .collect();
                    if let Ok(mut guard) = dup_groups_cache.lock() {
                        *guard = prepared.into_iter().map(|p| p.duplicate_ids).collect();
                    }
                    st.set_groups(ModelRc::from(Rc::new(VecModel::from(entries))));
                    st.set_summary_text(
                        tr_fmt(
                            "Scanned {} photos ({} newly indexed) — {} similar group(s) found",
                            &[&scanned, &newly_hashed, &group_count],
                        )
                        .into(),
                    );
                    st.set_reclaimable_text(if reclaimable > 0 {
                        format_bytes(reclaimable).into()
                    } else {
                        "".into()
                    });
                }
                Err(e) => {
                    st.set_feedback_error(true);
                    st.set_feedback_text(tr_fmt("Similar photo scan failed: {}", &[&e]).into());
                }
            }
        });
    });
}

fn wire_trash_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    dup_groups_cache: Arc<Mutex<Vec<Vec<Uuid>>>>,
    scanning_flag: Arc<AtomicBool>,
) {
    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        let cache = Arc::clone(&dup_groups_cache);
        let flag = Arc::clone(&scanning_flag);
        ui.global::<DedupeState>()
            .on_trash_group_duplicates(move |group_idx| {
                let Some(ui) = ui_weak.upgrade() else { return };
                let idx = group_idx as usize;
                let dup_ids = match cache.lock().ok().and_then(|g| g.get(idx).cloned()) {
                    Some(ids) if !ids.is_empty() => ids,
                    _ => return,
                };
                spawn_trash_duplicates(&ui, &vs, &cache, &flag, dup_ids);
            });
    }

    {
        let ui_weak = ui.as_weak();
        let vs = Arc::clone(&vault_slot);
        let cache = Arc::clone(&dup_groups_cache);
        let flag = Arc::clone(&scanning_flag);
        ui.global::<DedupeState>().on_trash_all_duplicates(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let dup_ids: Vec<Uuid> = cache
                .lock()
                .map(|g| g.iter().flat_map(|ids| ids.iter().copied()).collect())
                .unwrap_or_default();
            if dup_ids.is_empty() {
                return;
            }
            spawn_trash_duplicates(&ui, &vs, &cache, &flag, dup_ids);
        });
    }
}

fn spawn_trash_duplicates(
    ui: &MainWindow,
    vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>,
    dup_groups_cache: &Arc<Mutex<Vec<Vec<Uuid>>>>,
    scanning_flag: &Arc<AtomicBool>,
    dup_ids: Vec<Uuid>,
) {
    let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let ui_weak = ui.as_weak();
    let vs = Arc::clone(vault_slot);
    let cache = Arc::clone(dup_groups_cache);
    let flag = Arc::clone(scanning_flag);
    workers::spawn_io(move || {
        let res = vault.batch_trash_files(&dup_ids);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = ui.global::<DedupeState>();
            match res {
                Ok(trashed) => {
                    st.set_feedback_error(false);
                    st.set_feedback_text(
                        tr_fmt("Moved {} duplicate photo(s) to Trash.", &[&trashed]).into(),
                    );
                    trigger_refresh_on_ui(&ui);
                    run_scan(&ui, vs, cache, flag);
                }
                Err(e) => {
                    st.set_feedback_error(true);
                    st.set_feedback_text(tr_fmt("Move to Trash failed: {}", &[&e]).into());
                }
            }
        });
    });
}

fn build_entry(idx: usize, item: &PreparedGroup) -> DedupeGroupEntry {
    let (thumbnail, has_thumbnail) = match item.thumb.as_ref() {
        Some(buf) => (rgba_to_slint_image(buf), true),
        None => (Image::default(), false),
    };
    DedupeGroupEntry {
        group_index: idx as i32,
        best_name: item.best_name.clone().into(),
        best_detail: item.best_detail.clone().into(),
        duplicate_count: item.duplicate_ids.len() as i32,
        duplicate_names: item.duplicate_names.clone().into(),
        reclaimable_text: format_bytes(item.reclaimable_bytes).into(),
        thumbnail,
        has_thumbnail,
    }
}
