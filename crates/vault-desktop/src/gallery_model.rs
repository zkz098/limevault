use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use chrono::{DateTime, Local};
use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use slint::{
    Image, Model, ModelNotify, ModelRc, ModelTracker, Rgba8Pixel, SharedPixelBuffer, VecModel,
};
use uuid::Uuid;
use vault_media::{
    RgbaImageBuf, decode_rgba_for_display, decode_rgba_no_exif, decode_thumbhash_rgba,
    format_duration_ms,
};
use vault_store::{FileRecord, Vault};

use crate::{
    GalleryItem, GalleryRow,
    cache::{CacheKey, ImageTier, RgbaCache, rgba_buf_to_pixel_buffer},
    workers,
};

/// Convert an `RgbaImageBuf` into a `slint::Image` on the UI thread.
pub fn rgba_to_slint_image(buf: &RgbaImageBuf) -> Image {
    Image::from_rgba8(rgba_buf_to_pixel_buffer(buf))
}

/// Zero-copy conversion from a cached `SharedPixelBuffer` into a `slint::Image`.
pub fn pixel_buf_to_slint_image(buf: SharedPixelBuffer<Rgba8Pixel>) -> Image {
    Image::from_rgba8(buf)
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
/// Uses `Arc<FileRecord>`, an O(1) `Uuid -> index` map, zero-copy `SharedPixelBuffer` cache
/// hits, cached ThumbHash placeholders, coalesced row updates, and isolated decode workers.
pub struct GalleryRowModel {
    records: RefCell<Vec<Arc<FileRecord>>>,
    index_by_id: RefCell<HashMap<Uuid, usize>>,
    favorites: RefCell<HashSet<Uuid>>,
    selected: RefCell<HashSet<Uuid>>,
    cloud_only_ids: RefCell<HashSet<Uuid>>,
    columns: RefCell<usize>,
    notify: ModelNotify,
    cache: Arc<RgbaCache>,
    vault: Arc<Mutex<Option<Arc<Vault>>>>,
    in_flight: Arc<Mutex<HashSet<Uuid>>>,
    pending_ready: Arc<Mutex<Vec<Uuid>>>,
    flush_scheduled: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
}

impl GalleryRowModel {
    pub fn new(
        cache: Arc<RgbaCache>,
        vault: Arc<Mutex<Option<Arc<Vault>>>>,
        generation: Arc<AtomicU64>,
    ) -> Rc<Self> {
        Rc::new(Self {
            records: RefCell::new(Vec::new()),
            index_by_id: RefCell::new(HashMap::new()),
            favorites: RefCell::new(HashSet::new()),
            selected: RefCell::new(HashSet::new()),
            cloud_only_ids: RefCell::new(HashSet::new()),
            columns: RefCell::new(5),
            notify: ModelNotify::default(),
            cache,
            vault,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            pending_ready: Arc::new(Mutex::new(Vec::new())),
            flush_scheduled: Arc::new(AtomicBool::new(false)),
            generation,
        })
    }

    pub fn set_records(&self, records: Vec<Arc<FileRecord>>) {
        self.replace_records_inner(records);
        self.notify.reset();
    }

    /// Atomically replace favorites and filtered records with a single `notify.reset()`.
    pub fn set_records_and_favorites(
        &self,
        records: Vec<Arc<FileRecord>>,
        favorites: HashSet<Uuid>,
    ) {
        *self.favorites.borrow_mut() = favorites;
        self.replace_records_inner(records);
        self.notify.reset();
    }

    fn replace_records_inner(&self, records: Vec<Arc<FileRecord>>) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut set) = self.in_flight.lock() {
            set.clear();
        }
        if let Ok(mut pending) = self.pending_ready.lock() {
            pending.clear();
        }
        let mut idx_map = HashMap::with_capacity(records.len());
        for (i, rec) in records.iter().enumerate() {
            idx_map.insert(rec.uuid(), i);
        }
        *self.index_by_id.borrow_mut() = idx_map;
        *self.records.borrow_mut() = records;
    }

    pub fn set_favorites(&self, favorites: HashSet<Uuid>) {
        *self.favorites.borrow_mut() = favorites;
        self.notify.reset();
    }

    pub fn set_selected(&self, selected: HashSet<Uuid>) {
        *self.selected.borrow_mut() = selected;
        self.notify.reset();
    }

    pub fn set_cloud_only_ids(&self, ids: HashSet<Uuid>) {
        let mut guard = self.cloud_only_ids.borrow_mut();
        if guard.is_empty() && ids.is_empty() {
            return;
        }
        *guard = ids;
        drop(guard);
        self.notify.reset();
    }

    pub fn mark_hydrated(&self, file_id: Uuid) {
        if !self.cloud_only_ids.borrow_mut().remove(&file_id) {
            return;
        }
        let cols = (*self.columns.borrow()).max(1);
        if let Some(&idx) = self.index_by_id.borrow().get(&file_id) {
            self.notify.row_changed(idx / cols);
        }
    }

    /// Update selection state for a single item and notify only its owning row.
    pub fn set_item_selected(&self, file_id: Uuid, is_selected: bool) {
        {
            let mut sel = self.selected.borrow_mut();
            if is_selected {
                sel.insert(file_id);
            } else {
                sel.remove(&file_id);
            }
        }
        let cols = (*self.columns.borrow()).max(1);
        if let Some(&idx) = self.index_by_id.borrow().get(&file_id) {
            self.notify.row_changed(idx / cols);
        }
    }

    pub fn set_columns(&self, cols: usize) {
        let cols = cols.max(1);
        if *self.columns.borrow() != cols {
            *self.columns.borrow_mut() = cols;
            self.notify.reset();
        }
    }

    pub fn record_at(&self, index: usize) -> Option<Arc<FileRecord>> {
        self.records.borrow().get(index).cloned()
    }

    pub fn len(&self) -> usize {
        self.records.borrow().len()
    }

    pub fn flush_ready_files(&self) {
        self.flush_scheduled.store(false, Ordering::SeqCst);
        let ready_ids: Vec<Uuid> = match self.pending_ready.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => return,
        };
        if ready_ids.is_empty() {
            return;
        }
        let cols = (*self.columns.borrow()).max(1);
        let idx_map = self.index_by_id.borrow();
        let mut dirty_rows: Vec<usize> = ready_ids
            .into_iter()
            .filter_map(|id| idx_map.get(&id).map(|&idx| idx / cols))
            .collect();
        dirty_rows.sort_unstable();
        dirty_rows.dedup();
        for row in dirty_rows {
            self.notify.row_changed(row);
        }
    }

    fn placeholder_for(&self, file_id: Uuid, rec: &FileRecord) -> Image {
        let key = CacheKey {
            file_id,
            tier: ImageTier::ThumbHash,
        };
        if let Some(cached) = self.cache.get(key) {
            return pixel_buf_to_slint_image(cached);
        }
        let Some(buf) = rec
            .media
            .as_ref()
            .and_then(|m| m.thumbhash.as_deref())
            .and_then(decode_thumbhash_rgba)
        else {
            return Image::default();
        };
        let shared = self.cache.insert_rgba_buf(key, &buf);
        pixel_buf_to_slint_image(shared)
    }

    fn schedule_thumbnail_decode(&self, rec: &Arc<FileRecord>) {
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
        let pending_ready = Arc::clone(&self.pending_ready);
        let flush_scheduled = Arc::clone(&self.flush_scheduled);
        let generation_arc = Arc::clone(&self.generation);
        let expected_gen = generation_arc.load(Ordering::SeqCst);
        let cache_gen = cache.generation();
        let rec_arc = Arc::clone(rec);

        workers::spawn_decode(move || {
            run_thumb_decode(ThumbDecodeJob {
                file_id,
                vault: vault_arc,
                rec: rec_arc,
                cache,
                in_flight,
                pending_ready,
                flush_scheduled,
                generation: generation_arc,
                expected_gen,
                cache_gen,
            });
        });
    }
}

struct ThumbDecodeJob {
    file_id: Uuid,
    vault: Arc<Vault>,
    rec: Arc<FileRecord>,
    cache: Arc<RgbaCache>,
    in_flight: Arc<Mutex<HashSet<Uuid>>>,
    pending_ready: Arc<Mutex<Vec<Uuid>>>,
    flush_scheduled: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    expected_gen: u64,
    cache_gen: u64,
}

fn run_thumb_decode(job: ThumbDecodeJob) {
    if job.generation.load(Ordering::SeqCst) != job.expected_gen {
        if let Ok(mut set) = job.in_flight.lock() {
            set.remove(&job.file_id);
        }
        return;
    }

    let decoded = decrypt_and_decode_thumb(&job.vault, &job.rec);
    if let Ok(mut set) = job.in_flight.lock() {
        set.remove(&job.file_id);
    }

    if job.generation.load(Ordering::SeqCst) != job.expected_gen {
        return;
    }

    if let Ok(rgba) = decoded {
        let pixel_buf = rgba_buf_to_pixel_buffer(&rgba);
        if !job.cache.insert_if_gen(
            job.cache_gen,
            CacheKey {
                file_id: job.file_id,
                tier: ImageTier::Thumbnail,
            },
            pixel_buf,
        ) {
            return;
        }
        if let Ok(mut queue) = job.pending_ready.lock() {
            queue.push(job.file_id);
        }
        if !job.flush_scheduled.swap(true, Ordering::SeqCst) {
            let _ = slint::invoke_from_event_loop(flush_active_gallery_model);
        }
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

fn flush_active_gallery_model() {
    ACTIVE_GALLERY_MODEL.with(|slot| {
        if let Some(rc) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
            rc.flush_ready_files();
        }
    });
}

pub fn mark_active_gallery_hydrated(file_id: Uuid) {
    ACTIVE_GALLERY_MODEL.with(|slot| {
        if let Some(rc) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
            rc.mark_hydrated(file_id);
        }
    });
}

/// Scan local chunk hydration off the UI thread and update the active `GalleryRowModel`.
pub fn schedule_hydration_scan(
    vault: Arc<Vault>,
    records: Vec<Arc<FileRecord>>,
    gen_ref: Arc<AtomicU64>,
) {
    let scan_gen = gen_ref.fetch_add(1, Ordering::SeqCst) + 1;
    workers::spawn_io(move || {
        let mut cloud_only = HashSet::new();
        for rec in &records {
            if gen_ref.load(Ordering::SeqCst) != scan_gen {
                return;
            }
            if !vault.is_record_hydrated(rec) {
                cloud_only.insert(rec.uuid());
            }
        }
        if gen_ref.load(Ordering::SeqCst) != scan_gen {
            return;
        }
        let _ = slint::invoke_from_event_loop(move || {
            if gen_ref.load(Ordering::SeqCst) != scan_gen {
                return;
            }
            ACTIVE_GALLERY_MODEL.with(|slot| {
                if let Some(rc) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
                    rc.set_cloud_only_ids(cloud_only);
                }
            });
        });
    });
}

fn decrypt_and_decode_thumb(vault: &Vault, rec: &FileRecord) -> Result<RgbaImageBuf, String> {
    if let Some(thumb_asset) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()) {
        let bytes = vault
            .read_asset_bytes(thumb_asset)
            .map_err(|e| e.to_string())?;
        decode_rgba_no_exif(&bytes, None).map_err(|e| e.to_string())
    } else {
        let bytes = vault
            .read_file_bytes_for_record(rec)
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

        let favorites = self.favorites.borrow();
        let selected = self.selected.borrow();
        let cloud_only_ids = self.cloud_only_ids.borrow();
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
                    (pixel_buf_to_slint_image(cached), true)
                } else {
                    self.schedule_thumbnail_decode(rec);
                    (self.placeholder_for(file_id, rec), false)
                }
            } else {
                (Image::default(), true)
            };

            let cloud_only = cloud_only_ids.contains(&file_id);

            items.push(GalleryItem {
                index: idx as i32,
                file_id: file_id.to_string().into(),
                name: rec.name.clone().into(),
                meta_label: format_tile_meta(rec).into(),
                duration_label: duration_label.into(),
                is_image,
                is_video,
                has_thumb,
                favorite: favorites.contains(&file_id),
                selected: selected.contains(&file_id),
                thumbnail,
                thumb_loaded,
                cloud_only,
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
