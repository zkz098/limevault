use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

use slint::{ComponentHandle, Image};
use vault_media::{RgbaImageBuf, decode_rgba_for_display, decode_thumbhash_rgba};
use vault_store::{FileRecord, Vault};

use crate::{
    MainWindow,
    cache::{CacheKey, ImageTier, RgbaCache},
    gallery_model::{GalleryRowModel, format_bytes, format_timestamp, rgba_to_slint_image},
    video_ui::VideoPlayerController,
};

pub struct AppState {
    pub vault: Arc<Mutex<Option<Arc<Vault>>>>,
    pub all_records: RefCell<Vec<FileRecord>>,
    pub cache: Arc<RgbaCache>,
    pub gallery_model: Rc<GalleryRowModel>,
    pub generation: Arc<AtomicU64>,
    pub lightbox_request_id: Arc<AtomicU64>,
    pub video_player: VideoPlayerController,
}

impl AppState {
    pub fn refresh_from_vault(&self, ui: &MainWindow) {
        let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        match (vault.list_files(), vault.stats()) {
            (Ok(records), Ok(stats)) => {
                *self.all_records.borrow_mut() = records;
                ui.set_stats_summary(
                    format!(
                        "{} files · {} · {} chunks · RAM cache {}",
                        stats.file_count,
                        format_bytes(stats.total_plain_bytes),
                        stats.unique_chunk_count,
                        format_bytes(self.cache.current_bytes() as u64)
                    )
                    .into(),
                );
                let query = ui.get_search_query().to_string();
                let filter = ui.get_media_filter();
                self.apply_filter(ui, &query, filter);
            }
            (Err(e), _) | (_, Err(e)) => {
                ui.set_status_text(format!("Failed to read vault index: {e}").into());
            }
        }
    }

    pub fn apply_filter(&self, ui: &MainWindow, query: &str, media_filter: i32) {
        let q = query.trim().to_ascii_lowercase();
        let filtered: Vec<FileRecord> = self
            .all_records
            .borrow()
            .iter()
            .filter(|rec| matches_filter(rec, &q, media_filter))
            .cloned()
            .collect();

        ui.set_total_filtered_items(filtered.len() as i32);
        self.gallery_model.set_records(filtered);
    }

    pub fn open_lightbox(&self, ui: &MainWindow, index: i32, load_original: bool) {
        if index < 0 {
            return;
        }
        let Some(rec) = self.gallery_model.record_at(index as usize) else {
            return;
        };
        self.video_player.stop();
        configure_lightbox_header(ui, &rec, index);

        if rec.is_video() {
            ui.set_lightbox_image(self.immediate_placeholder(&rec));
            ui.set_lightbox_is_original(true);
            if let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) {
                let dur_ms = rec.media.as_ref().and_then(|m| m.duration_ms).unwrap_or(0);
                self.video_player.open_video(ui, vault, rec.uuid(), dur_ms);
            }
            return;
        }

        if !rec.is_image() {
            ui.set_lightbox_image(Image::default());
            ui.set_lightbox_loading(false);
            ui.set_lightbox_is_original(true);
            return;
        }

        let target_tier = pick_target_tier(&rec, load_original);
        if let Some(cached) = self.cache.get(CacheKey {
            file_id: rec.uuid(),
            tier: target_tier,
        }) {
            ui.set_lightbox_image(rgba_to_slint_image(&cached));
            ui.set_lightbox_loading(false);
            ui.set_lightbox_is_original(target_tier == ImageTier::Original);
            self.preload_neighbors(index as usize);
            return;
        }

        ui.set_lightbox_image(self.immediate_placeholder(&rec));
        ui.set_lightbox_loading(true);
        ui.set_lightbox_is_original(false);

        self.spawn_lightbox_decode(ui, rec, index, target_tier);
        self.preload_neighbors(index as usize);
    }

    fn immediate_placeholder(&self, rec: &FileRecord) -> Image {
        self.cache
            .get(CacheKey {
                file_id: rec.uuid(),
                tier: ImageTier::Thumbnail,
            })
            .map(|b| rgba_to_slint_image(&b))
            .or_else(|| {
                rec.media
                    .as_ref()
                    .and_then(|m| m.thumbhash.as_deref())
                    .and_then(decode_thumbhash_rgba)
                    .map(|b| rgba_to_slint_image(&b))
            })
            .unwrap_or_default()
    }

    fn spawn_lightbox_decode(
        &self,
        ui: &MainWindow,
        rec: FileRecord,
        index: i32,
        target_tier: ImageTier,
    ) {
        let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let req_id = self.lightbox_request_id.fetch_add(1, Ordering::SeqCst) + 1;
        let req_counter = Arc::clone(&self.lightbox_request_id);
        let cache = Arc::clone(&self.cache);
        let ui_weak = ui.as_weak();
        let file_id = rec.uuid();

        rayon::spawn(move || {
            let decoded = load_image_tier(&vault, &rec, target_tier);
            if req_counter.load(Ordering::SeqCst) != req_id {
                return;
            }
            match decoded {
                Ok(rgba) => {
                    let arc_rgba = Arc::new(rgba);
                    cache.insert(
                        CacheKey {
                            file_id,
                            tier: target_tier,
                        },
                        Arc::clone(&arc_rgba),
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            if ui.get_lightbox_open() && ui.get_lightbox_index() == index {
                                ui.set_lightbox_image(rgba_to_slint_image(&arc_rgba));
                                ui.set_lightbox_loading(false);
                                ui.set_lightbox_is_original(target_tier == ImageTier::Original);
                            }
                        }
                    });
                }
                Err(err) => {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_lightbox_loading(false);
                            ui.set_status_text(format!("Failed to decode image: {err}").into());
                        }
                    });
                }
            }
        });
    }

    fn preload_neighbors(&self, center: usize) {
        let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let neighbors: Vec<FileRecord> = [center.checked_sub(1), Some(center + 1)]
            .into_iter()
            .flatten()
            .filter_map(|idx| self.gallery_model.record_at(idx))
            .filter(FileRecord::is_image)
            .collect();

        for rec in neighbors {
            let tier = pick_target_tier(&rec, false);
            let key = CacheKey {
                file_id: rec.uuid(),
                tier,
            };
            if self.cache.get(key).is_some() {
                continue;
            }
            let vault_clone = Arc::clone(&vault);
            let cache_clone = Arc::clone(&self.cache);
            rayon::spawn(move || {
                if let Ok(rgba) = load_image_tier(&vault_clone, &rec, tier) {
                    cache_clone.insert(key, Arc::new(rgba));
                }
            });
        }
    }
}

fn matches_filter(rec: &FileRecord, query_lower: &str, media_filter: i32) -> bool {
    let matches_kind = match media_filter {
        1 => rec.is_image(),
        2 => rec.is_video(),
        3 => !rec.is_image() && !rec.is_video(),
        _ => true,
    };
    if !matches_kind {
        return false;
    }
    if query_lower.is_empty() {
        return true;
    }
    rec.name.to_ascii_lowercase().contains(query_lower)
        || rec.virtual_path.to_ascii_lowercase().contains(query_lower)
}

fn configure_lightbox_header(ui: &MainWindow, rec: &FileRecord, index: i32) {
    ui.set_lightbox_open(true);
    ui.set_lightbox_index(index);
    ui.set_lightbox_title(rec.name.clone().into());
    ui.set_lightbox_is_image(rec.is_image());
    ui.set_lightbox_is_video(rec.is_video());
    ui.set_video_playing(false);
    ui.set_video_position_ms(0);
    ui.set_video_duration_ms(0);
    ui.set_lightbox_zoom(1.0);

    let dims = rec
        .media
        .as_ref()
        .filter(|m| m.width > 0 && m.height > 0)
        .map(|m| format!("{}x{} · ", m.width, m.height))
        .unwrap_or_default();
    ui.set_lightbox_meta(
        format!(
            "{}{} · {} · {} chunks · {}",
            dims,
            format_bytes(rec.plain_size),
            format_timestamp(rec.sort_timestamp()),
            rec.chunks.len(),
            rec.virtual_path
        )
        .into(),
    );
}

fn pick_target_tier(rec: &FileRecord, load_original: bool) -> ImageTier {
    let has_preview = rec
        .media
        .as_ref()
        .and_then(|m| m.preview.as_ref())
        .is_some();
    if load_original || !has_preview {
        ImageTier::Original
    } else {
        ImageTier::Preview
    }
}

pub fn load_image_tier(
    vault: &Vault,
    rec: &FileRecord,
    tier: ImageTier,
) -> Result<RgbaImageBuf, String> {
    match tier {
        ImageTier::Thumbnail => {
            if let Some(asset) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()) {
                let bytes = vault.read_asset_bytes(asset).map_err(|e| e.to_string())?;
                decode_rgba_for_display(&bytes, None).map_err(|e| e.to_string())
            } else {
                let bytes = vault
                    .read_file_bytes(rec.uuid())
                    .map_err(|e| e.to_string())?;
                decode_rgba_for_display(&bytes, Some(vault_media::THUMBNAIL_MAX_EDGE))
                    .map_err(|e| e.to_string())
            }
        }
        ImageTier::Preview => {
            if let Some(asset) = rec.media.as_ref().and_then(|m| m.preview.as_ref()) {
                let bytes = vault.read_asset_bytes(asset).map_err(|e| e.to_string())?;
                decode_rgba_for_display(&bytes, None).map_err(|e| e.to_string())
            } else {
                let bytes = vault
                    .read_file_bytes(rec.uuid())
                    .map_err(|e| e.to_string())?;
                decode_rgba_for_display(&bytes, Some(vault_media::PREVIEW_MAX_EDGE))
                    .map_err(|e| e.to_string())
            }
        }
        ImageTier::Original => {
            let bytes = vault
                .read_file_bytes(rec.uuid())
                .map_err(|e| e.to_string())?;
            decode_rgba_for_display(&bytes, None).map_err(|e| e.to_string())
        }
    }
}

thread_local! {
    static APP_STATE: RefCell<Option<std::rc::Weak<AppState>>> = const { RefCell::new(None) };
}

pub fn register_app_state(state: &Rc<AppState>) {
    APP_STATE.with(|slot| {
        *slot.borrow_mut() = Some(Rc::downgrade(state));
    });
}

pub fn trigger_refresh_on_ui(ui: &MainWindow) {
    APP_STATE.with(|slot| {
        if let Some(rc) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
            rc.refresh_from_vault(ui);
        }
    });
}
