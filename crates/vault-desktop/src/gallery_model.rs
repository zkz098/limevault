use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

use chrono::{DateTime, Local};
use foldhash::{HashSet, HashSetExt};
use slint::{
    Image, Model, ModelNotify, ModelRc, ModelTracker, Rgba8Pixel, SharedPixelBuffer, VecModel,
};
use uuid::Uuid;
use vault_media::{
    RgbaImageBuf, decode_rgba_for_display, decode_thumbhash_rgba, format_duration_ms,
};
use vault_store::{FileRecord, Vault};

use crate::{
    GalleryItem, GalleryRow,
    cache::{CacheKey, ImageTier, RgbaCache},
};

/// Convert an `RgbaImageBuf` into a `slint::Image` on the UI thread.
pub fn rgba_to_slint_image(buf: &RgbaImageBuf) -> Image {
    let pixel_buf =
        SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&buf.pixels, buf.width, buf.height);
    Image::from_rgba8(pixel_buf)
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_timestamp(unix: i64) -> String {
    DateTime::from_timestamp(unix, 0)
        .map(|dt| {
            let local: DateTime<Local> = dt.into();
            local.format("%Y-%m-%d").to_string()
        })
        .unwrap_or_default()
}

pub fn format_tile_meta(rec: &FileRecord) -> String {
    let size = format_bytes(rec.plain_size);
    if let Some(media) = &rec.media
        && media.width > 0
        && media.height > 0
    {
        return format!("{}x{} · {}", media.width, media.height, size);
    }
    let date = format_timestamp(rec.sort_timestamp());
    if date.is_empty() {
        size
    } else {
        format!("{date} · {size}")
    }
}

/// Virtualized row-grouped `slint::Model` for the photo gallery `ListView`.
///
/// Slint's `ListView` only calls `row_data(row)` for rows currently inside (or near)
/// the visible viewport. Each `row_data` call:
/// 1. Returns cached 320px thumbnails immediately when present in `RgbaCache`.
/// 2. Otherwise returns an instant zero-I/O `ThumbHash` placeholder and schedules
///    a deduplicated background decryption/decode job on `rayon`.
/// 3. When the worker finishes, it signals `ModelNotify::row_changed(row)` via
///    `slint::invoke_from_event_loop` without blocking the UI thread.
pub struct GalleryRowModel {
    records: RefCell<Vec<FileRecord>>,
    favorites: RefCell<HashSet<Uuid>>,
    selected: RefCell<HashSet<Uuid>>,
    columns: RefCell<usize>,
    notify: ModelNotify,
    cache: Arc<RgbaCache>,
    vault: Arc<Mutex<Option<Arc<Vault>>>>,
    in_flight: Arc<Mutex<HashSet<Uuid>>>,
    generation: Arc<AtomicU64>,
    self_weak: RefCell<Option<std::rc::Weak<Self>>>,
}

impl GalleryRowModel {
    pub fn new(
        cache: Arc<RgbaCache>,
        vault: Arc<Mutex<Option<Arc<Vault>>>>,
        generation: Arc<AtomicU64>,
    ) -> Rc<Self> {
        let rc = Rc::new(Self {
            records: RefCell::new(Vec::new()),
            favorites: RefCell::new(HashSet::new()),
            selected: RefCell::new(HashSet::new()),
            columns: RefCell::new(5),
            notify: ModelNotify::default(),
            cache,
            vault,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            generation,
            self_weak: RefCell::new(None),
        });
        *rc.self_weak.borrow_mut() = Some(Rc::downgrade(&rc));
        rc
    }

    pub fn set_records(&self, records: Vec<FileRecord>) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut set) = self.in_flight.lock() {
            set.clear();
        }
        *self.records.borrow_mut() = records;
        self.notify.reset();
    }

    pub fn set_favorites(&self, favorites: HashSet<Uuid>) {
        *self.favorites.borrow_mut() = favorites;
        self.notify.reset();
    }

    pub fn set_selected(&self, selected: HashSet<Uuid>) {
        *self.selected.borrow_mut() = selected;
        self.notify.reset();
    }

    pub fn set_columns(&self, cols: usize) {
        let cols = cols.max(1);
        if *self.columns.borrow() != cols {
            *self.columns.borrow_mut() = cols;
            self.notify.reset();
        }
    }

    pub fn record_at(&self, index: usize) -> Option<FileRecord> {
        self.records.borrow().get(index).cloned()
    }

    pub fn len(&self) -> usize {
        self.records.borrow().len()
    }

    pub fn notify_file_ready(&self, file_id: Uuid) {
        let cols = *self.columns.borrow();
        let records = self.records.borrow();
        if let Some(idx) = records.iter().position(|r| r.uuid() == file_id) {
            let row = idx / cols.max(1);
            self.notify.row_changed(row);
        }
    }

    fn schedule_thumbnail_decode(&self, rec: &FileRecord) {
        let file_id = rec.uuid();
        {
            let Ok(mut set) = self.in_flight.lock() else {
                return;
            };
            if !set.insert(file_id) {
                return;
            }
        }

        let Some(vault_arc) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            if let Ok(mut set) = self.in_flight.lock() {
                set.remove(&file_id);
            }
            return;
        };

        let cache = Arc::clone(&self.cache);
        let in_flight = Arc::clone(&self.in_flight);
        let generation_arc = Arc::clone(&self.generation);
        let expected_gen = generation_arc.load(Ordering::SeqCst);
        let rec_clone = rec.clone();

        // Store a weak reference in a thread-local-safe handle via `invoke_from_event_loop`
        let weak_model_ptr = self.self_weak.borrow().clone();
        // `Weak<GalleryRowModel>` is !Send, so we dispatch a notification callback through
        // a tiny thread-local registry keyed by generation/file_id via `slint::invoke_from_event_loop`.
        // Instead of passing `Weak` across threads, we register it once on the UI thread!
        let _ = weak_model_ptr;

        rayon::spawn(move || {
            if generation_arc.load(Ordering::SeqCst) != expected_gen {
                if let Ok(mut set) = in_flight.lock() {
                    set.remove(&file_id);
                }
                return;
            }

            let decoded = decrypt_and_decode_thumb(&vault_arc, &rec_clone);
            if let Ok(mut set) = in_flight.lock() {
                set.remove(&file_id);
            }

            if generation_arc.load(Ordering::SeqCst) != expected_gen {
                return;
            }

            if let Ok(rgba) = decoded {
                cache.insert(
                    CacheKey {
                        file_id,
                        tier: ImageTier::Thumbnail,
                    },
                    Arc::new(rgba),
                );
                let _ = slint::invoke_from_event_loop(move || {
                    notify_active_gallery_model(file_id);
                });
            }
        });
    }
}

thread_local! {
    static ACTIVE_GALLERY_MODEL: RefCell<Option<std::rc::Weak<GalleryRowModel>>> =
        const { RefCell::new(None) };
}

pub fn register_active_gallery_model(model: &Rc<GalleryRowModel>) {
    ACTIVE_GALLERY_MODEL.with(|slot| {
        *slot.borrow_mut() = Some(Rc::downgrade(model));
    });
}

fn notify_active_gallery_model(file_id: Uuid) {
    ACTIVE_GALLERY_MODEL.with(|slot| {
        if let Some(rc) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
            rc.notify_file_ready(file_id);
        }
    });
}

fn decrypt_and_decode_thumb(vault: &Vault, rec: &FileRecord) -> Result<RgbaImageBuf, String> {
    if let Some(thumb_asset) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()) {
        let bytes = vault
            .read_asset_bytes(thumb_asset)
            .map_err(|e| e.to_string())?;
        decode_rgba_for_display(&bytes, None).map_err(|e| e.to_string())
    } else {
        // Fallback for images imported without precomputed thumbnail
        let bytes = vault
            .read_file_bytes(rec.uuid())
            .map_err(|e| e.to_string())?;
        decode_rgba_for_display(&bytes, Some(vault_media::THUMBNAIL_MAX_EDGE))
            .map_err(|e| e.to_string())
    }
}

impl Model for GalleryRowModel {
    type Data = GalleryRow;

    fn row_count(&self) -> usize {
        let cols = (*self.columns.borrow()).max(1);
        self.records.borrow().len().div_ceil(cols)
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let cols = (*self.columns.borrow()).max(1);
        let records = self.records.borrow();
        let start = row * cols;
        if start >= records.len() {
            return None;
        }
        let end = (start + cols).min(records.len());

        let mut items = Vec::with_capacity(end - start);
        for (offset, rec) in records[start..end].iter().enumerate() {
            let idx = start + offset;
            let file_id = rec.uuid();
            let is_image = rec.is_image();
            let is_video = rec.is_video();
            let has_thumb = is_image
                || rec
                    .media
                    .as_ref()
                    .is_some_and(|m| m.thumbnail.is_some() || m.thumbhash.is_some());
            let duration_label = rec
                .media
                .as_ref()
                .and_then(|m| m.duration_ms)
                .map(format_duration_ms)
                .unwrap_or_default();

            let (thumbnail, thumb_loaded) = if has_thumb {
                if let Some(cached) = self.cache.get(CacheKey {
                    file_id,
                    tier: ImageTier::Thumbnail,
                }) {
                    (rgba_to_slint_image(&cached), true)
                } else {
                    self.schedule_thumbnail_decode(rec);
                    let placeholder = rec
                        .media
                        .as_ref()
                        .and_then(|m| m.thumbhash.as_deref())
                        .and_then(decode_thumbhash_rgba)
                        .map(|buf| rgba_to_slint_image(&buf))
                        .unwrap_or_default();
                    (placeholder, false)
                }
            } else {
                (Image::default(), true)
            };

            let favorite = self.favorites.borrow().contains(&file_id);
            let selected = self.selected.borrow().contains(&file_id);

            items.push(GalleryItem {
                index: idx as i32,
                file_id: file_id.to_string().into(),
                name: rec.name.clone().into(),
                meta_label: format_tile_meta(rec).into(),
                duration_label: duration_label.into(),
                is_image,
                is_video,
                has_thumb,
                favorite,
                selected,
                thumbnail,
                thumb_loaded,
            });
        }

        Some(GalleryRow {
            items: ModelRc::new(VecModel::from(items)),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
