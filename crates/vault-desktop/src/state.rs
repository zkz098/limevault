use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

use foldhash::{HashMap, HashMapExt, HashSet};
use slint::{ComponentHandle, Image, ModelRc, SharedString, VecModel};
use uuid::Uuid;
use vault_media::decode_thumbhash_rgba;
use vault_store::{FileAnnotation, FileRecord, Vault};

use crate::{
    AlbumEntry, LightboxAlbumEntry, MainWindow, MediaViewerState, TagEntry, VaultExtras,
    album_banner::{
        configure_lightbox_header, intersect_opt, load_image_tier, matches_filter,
        pick_target_tier, refresh_active_album_banner,
    },
    audio_ui::AudioPlayerController,
    cache::{CacheKey, ImageTier, RgbaCache, rgba_buf_to_pixel_buffer},
    gallery_model::{GalleryRowModel, format_bytes, pixel_buf_to_slint_image, rgba_to_slint_image},
    i18n::tr_fmt,
    video_ui::VideoPlayerController,
    viewer_ui::MediaViewerController,
    workers,
};

pub struct AppState {
    pub vault: Arc<Mutex<Option<Arc<Vault>>>>,
    pub all_records: RefCell<Vec<Arc<FileRecord>>>,
    pub cached_favorites: RefCell<HashSet<Uuid>>,
    pub cached_annotations: RefCell<HashMap<Uuid, FileAnnotation>>,
    pub selected_album: RefCell<Option<Uuid>>,
    pub selected_tags: RefCell<HashSet<String>>,
    pub favorites_only: RefCell<bool>,
    pub trash_view: RefCell<bool>,
    pub selected_files: RefCell<HashSet<Uuid>>,
    pub playback_speed_idx: RefCell<usize>,
    pub cache: Arc<RgbaCache>,
    pub gallery_model: Rc<GalleryRowModel>,
    pub generation: Arc<AtomicU64>,
    pub hydration_scan_gen: Arc<AtomicU64>,
    pub lightbox_request_id: Arc<AtomicU64>,
    pub video_player: VideoPlayerController,
    pub audio_player: AudioPlayerController,
    pub media_viewer: MediaViewerController,
}

impl AppState {
    /// Full index reload after vault unlock, import, sync, delete, or metadata mutation.
    pub fn refresh_from_vault(&self, ui: &MainWindow) {
        let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        let in_trash = *self.trash_view.borrow();
        let trash_count = vault.trashed_count().unwrap_or(0);
        ui.global::<VaultExtras>()
            .set_trash_count(trash_count as i32);

        let list_result = if in_trash {
            vault
                .list_trashed_files()
                .map(|pairs| pairs.into_iter().map(|(r, _)| r).collect())
        } else {
            vault.list_files()
        };

        match (list_result, vault.unique_chunk_count()) {
            (Ok(raw_records), Ok(unique_chunk_count)) => {
                let file_count = raw_records.len() as u64;
                let total_plain_bytes: u64 = raw_records.iter().map(|r| r.plain_size).sum();
                let records: Vec<Arc<FileRecord>> = raw_records.into_iter().map(Arc::new).collect();
                let records_for_hydration = records.clone();
                *self.all_records.borrow_mut() = records;

                let mut ann_map = HashMap::new();
                if let Ok(anns) = vault.all_annotations() {
                    for (fid, ann) in anns {
                        ann_map.insert(fid, ann);
                    }
                }
                *self.cached_annotations.borrow_mut() = ann_map;

                let plain_str = format_bytes(total_plain_bytes);
                let cache_str = format_bytes(self.cache.current_bytes() as u64);
                ui.set_stats_summary(
                    tr_fmt(
                        "{} files · {} · {} chunks · RAM {}",
                        &[&file_count, &plain_str, &unique_chunk_count, &cache_str],
                    )
                    .into(),
                );

                let fav_ids = self.refresh_sidebar(ui, &vault);
                *self.cached_favorites.borrow_mut() = fav_ids.clone();
                refresh_active_album_banner(
                    ui,
                    &self.cache,
                    &vault,
                    *self.selected_album.borrow(),
                    in_trash,
                );

                let query = ui.get_search_query().to_string();
                let filter = if in_trash { 0 } else { ui.get_media_filter() };
                self.apply_filter_inner(ui, &query, filter, Some(fav_ids));
                crate::gallery_model::schedule_hydration_scan(
                    Arc::clone(&vault),
                    records_for_hydration,
                    Arc::clone(&self.hydration_scan_gen),
                );
                if ui.get_lightbox_open() {
                    self.refresh_lightbox_org(ui);
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                ui.set_status_text(tr_fmt("Failed to read vault index: {}", &[&e]).into());
            }
        }
    }

    /// Lightweight view-only refresh when switching library, favorites, album, or tag filters.
    /// Avoids re-reading `FILES_TABLE` or recomputing vault stats from `redb`.
    pub fn refresh_filter_view(&self, ui: &MainWindow) {
        let in_trash = *self.trash_view.borrow();
        if let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) {
            self.refresh_sidebar_active_states(ui, &vault);
            refresh_active_album_banner(
                ui,
                &self.cache,
                &vault,
                *self.selected_album.borrow(),
                in_trash,
            );
        }
        let query = ui.get_search_query().to_string();
        let filter = if in_trash { 0 } else { ui.get_media_filter() };
        self.apply_filter(ui, &query, filter);
    }

    fn refresh_sidebar(&self, ui: &MainWindow, vault: &Vault) -> HashSet<Uuid> {
        let fav_ids: HashSet<Uuid> = vault
            .list_favorite_ids()
            .unwrap_or_default()
            .into_iter()
            .collect();
        ui.set_favorites_count(fav_ids.len() as i32);
        self.refresh_sidebar_active_states(ui, vault);
        fav_ids
    }

    fn refresh_sidebar_active_states(&self, ui: &MainWindow, vault: &Vault) {
        let active_album = *self.selected_album.borrow();
        let album_rows: Vec<AlbumEntry> = vault
            .list_albums()
            .unwrap_or_default()
            .into_iter()
            .map(|(alb, count)| {
                let aid = alb.uuid();
                AlbumEntry {
                    album_id: aid.to_string().into(),
                    name: alb.name.into(),
                    count: count as i32,
                    active: active_album == Some(aid),
                }
            })
            .collect();
        ui.set_sidebar_albums(ModelRc::new(VecModel::from(album_rows)));

        let active_tags = self.selected_tags.borrow();
        let tag_rows: Vec<TagEntry> = vault
            .list_tags()
            .unwrap_or_default()
            .into_iter()
            .map(|t| TagEntry {
                active: active_tags.contains(&t.normalized),
                normalized: t.normalized.into(),
                display_name: t.display_name.into(),
                count: t.file_count as i32,
            })
            .collect();
        ui.set_sidebar_tags(ModelRc::new(VecModel::from(tag_rows)));
    }

    pub fn apply_filter(&self, ui: &MainWindow, query: &str, media_filter: i32) {
        ui.global::<crate::SecurityState>().invoke_touch_activity();
        self.apply_filter_inner(ui, query, media_filter, None);
    }

    fn apply_filter_inner(
        &self,
        ui: &MainWindow,
        query: &str,
        media_filter: i32,
        updated_favorites: Option<HashSet<Uuid>>,
    ) {
        let q = query.trim().to_lowercase();
        let in_trash = *self.trash_view.borrow();
        let allowed_ids = if in_trash {
            None
        } else {
            self.compute_allowed_id_set()
        };
        let anns = self.cached_annotations.borrow();

        let filtered: Vec<Arc<FileRecord>> = self
            .all_records
            .borrow()
            .iter()
            .filter(|rec| {
                if let Some(allowed) = &allowed_ids
                    && !allowed.contains(&rec.uuid())
                {
                    return false;
                }
                matches_filter(rec, anns.get(&rec.uuid()), &q, media_filter)
            })
            .cloned()
            .collect();

        ui.set_total_filtered_items(filtered.len() as i32);
        match updated_favorites {
            Some(favs) => self.gallery_model.set_records_and_favorites(filtered, favs),
            None => self.gallery_model.set_records(filtered),
        }
    }

    fn compute_allowed_id_set(&self) -> Option<HashSet<Uuid>> {
        let mut allowed: Option<HashSet<Uuid>> = None;

        if *self.favorites_only.borrow() {
            let favs = self.cached_favorites.borrow().clone();
            allowed = Some(intersect_opt(allowed, favs));
        }

        let selected_album = *self.selected_album.borrow();
        let tags: Vec<String> = self.selected_tags.borrow().iter().cloned().collect();
        if selected_album.is_none() && tags.is_empty() {
            return allowed;
        }

        let vault = self.vault.lock().ok().and_then(|g| g.clone())?;
        if let Some(album_id) = selected_album {
            let members: HashSet<Uuid> = vault
                .list_album_file_ids(album_id)
                .unwrap_or_default()
                .into_iter()
                .collect();
            allowed = Some(intersect_opt(allowed, members));
        }

        if !tags.is_empty() {
            let tagged: HashSet<Uuid> = vault
                .list_file_ids_with_all_tags(&tags)
                .unwrap_or_default()
                .into_iter()
                .collect();
            allowed = Some(intersect_opt(allowed, tagged));
        }

        allowed
    }

    pub fn refresh_lightbox_org(&self, ui: &MainWindow) {
        let idx = ui.get_lightbox_index();
        if idx < 0 {
            return;
        }
        let Some(rec) = self.gallery_model.record_at(idx as usize) else {
            return;
        };
        let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        let ann = vault.get_annotation(rec.uuid()).unwrap_or_default();
        ui.set_lightbox_is_favorite(ann.favorite);
        let ex = ui.global::<VaultExtras>();
        ex.set_lightbox_note_input(ann.note.into());
        ex.set_lightbox_renaming(false);
        ex.set_lightbox_in_trash(*self.trash_view.borrow());
        let tags: Vec<SharedString> = ann.tags.values().cloned().map(SharedString::from).collect();
        ui.set_lightbox_tags(ModelRc::new(VecModel::from(tags)));

        let member_set: HashSet<Uuid> = vault
            .list_file_album_ids(rec.uuid())
            .unwrap_or_default()
            .into_iter()
            .collect();
        let albums: Vec<LightboxAlbumEntry> = vault
            .list_albums()
            .unwrap_or_default()
            .into_iter()
            .map(|(alb, _)| {
                let aid = alb.uuid();
                LightboxAlbumEntry {
                    album_id: aid.to_string().into(),
                    name: alb.name.into(),
                    member: member_set.contains(&aid),
                }
            })
            .collect();
        ui.set_lightbox_albums(ModelRc::new(VecModel::from(albums)));
    }

    pub fn open_lightbox(&self, ui: &MainWindow, index: i32, load_original: bool) {
        ui.global::<crate::SecurityState>().invoke_touch_activity();
        if index < 0 {
            return;
        }
        let Some(rec) = self.gallery_model.record_at(index as usize) else {
            return;
        };
        self.video_player.stop();
        self.audio_player.stop();
        self.media_viewer.prepare_for_item(ui, &rec);
        configure_lightbox_header(ui, &rec, index);
        self.refresh_lightbox_org(ui);

        let vault = self.vault.lock().ok().and_then(|g| g.clone());
        let mv = ui.global::<MediaViewerState>();

        if let Some(ref v) = vault
            && !v.is_record_hydrated(&rec)
        {
            mv.set_viewer_kind(0);
            ui.set_lightbox_image(self.immediate_placeholder(&rec));
            crate::sync_hydrate::spawn_hydrate_for_ui(ui, Arc::clone(v), rec.uuid(), move |ui| {
                with_app_state(|st| {
                    st.refresh_from_vault(ui);
                    if ui.get_lightbox_open() && ui.get_lightbox_index() == index {
                        st.open_lightbox(ui, index, load_original);
                    }
                });
            });
            return;
        }

        if self.open_lightbox_non_image(ui, vault.as_ref(), &rec, index) {
            return;
        }

        self.open_lightbox_image(ui, vault, rec, index, load_original);
    }

    fn open_lightbox_non_image(
        &self,
        ui: &MainWindow,
        vault: Option<&Arc<Vault>>,
        rec: &Arc<FileRecord>,
        index: i32,
    ) -> bool {
        if rec.is_image() {
            return false;
        }
        let mv = ui.global::<MediaViewerState>();
        ui.set_lightbox_is_original(true);
        let dur_ms = rec.media.as_ref().and_then(|m| m.duration_ms).unwrap_or(0);
        if rec.is_video() {
            mv.set_viewer_kind(1);
            ui.set_lightbox_image(self.immediate_placeholder(rec));
            if let Some(v) = vault {
                self.video_player
                    .open_video(ui, Arc::clone(v), rec.uuid(), dur_ms);
            }
            return true;
        }
        if rec.is_audio() {
            mv.set_viewer_kind(2);
            let has_cover = rec
                .media
                .as_ref()
                .and_then(|m| m.thumbnail.as_ref())
                .is_some();
            mv.set_audio_has_cover(has_cover);
            ui.set_lightbox_image(if has_cover {
                self.immediate_placeholder(rec)
            } else {
                Default::default()
            });
            if let Some(v) = vault {
                self.audio_player.open_audio(
                    ui,
                    Arc::clone(v),
                    rec.uuid(),
                    rec.name.clone(),
                    dur_ms,
                );
            }
            return true;
        }
        ui.set_lightbox_image(Image::default());
        if rec.is_text() {
            mv.set_viewer_kind(3);
            if let Some(v) = vault {
                self.media_viewer
                    .open_text_file(ui, Arc::clone(v), Arc::clone(rec), index);
            }
        } else if rec.is_pdf() {
            mv.set_viewer_kind(4);
            if let Some(v) = vault {
                self.media_viewer
                    .open_pdf_file(ui, Arc::clone(v), Arc::clone(rec), index);
            }
        } else {
            mv.set_viewer_kind(5);
            ui.set_lightbox_loading(false);
        }
        true
    }

    fn open_lightbox_image(
        &self,
        ui: &MainWindow,
        vault: Option<Arc<Vault>>,
        rec: Arc<FileRecord>,
        index: i32,
        load_original: bool,
    ) {
        let mv = ui.global::<MediaViewerState>();
        mv.set_viewer_kind(0);
        if let Some(v) = vault {
            self.media_viewer
                .load_exif_and_animation(ui, v, Arc::clone(&rec), index);
        }

        let target_tier = pick_target_tier(&rec, load_original);
        if let Some(cached) = self.cache.get(CacheKey {
            file_id: rec.uuid(),
            tier: target_tier,
        }) {
            let rgba_copy = vault_media::RgbaImageBuf {
                width: cached.width(),
                height: cached.height(),
                pixels: cached.as_bytes().to_vec(),
            };
            self.media_viewer.set_base_rgba(ui, rgba_copy);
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
        let fid = rec.uuid();
        self.cache
            .get(CacheKey {
                file_id: fid,
                tier: ImageTier::Thumbnail,
            })
            .or_else(|| {
                self.cache.get(CacheKey {
                    file_id: fid,
                    tier: ImageTier::ThumbHash,
                })
            })
            .map(pixel_buf_to_slint_image)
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
        rec: Arc<FileRecord>,
        index: i32,
        target_tier: ImageTier,
    ) {
        let Some(vault) = self.vault.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let req_id = self.lightbox_request_id.fetch_add(1, Ordering::SeqCst) + 1;
        let req_counter = Arc::clone(&self.lightbox_request_id);
        let cache = Arc::clone(&self.cache);
        let cache_gen = cache.generation();
        let ui_weak = ui.as_weak();
        let file_id = rec.uuid();

        workers::spawn_decode(move || {
            let decoded = load_image_tier(&vault, &rec, target_tier);
            if req_counter.load(Ordering::SeqCst) != req_id {
                return;
            }
            match decoded {
                Ok(rgba) => {
                    if !cache.insert_rgba_buf_if_gen(
                        cache_gen,
                        CacheKey {
                            file_id,
                            tier: target_tier,
                        },
                        &rgba,
                    ) {
                        return;
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if req_counter.load(Ordering::SeqCst) != req_id {
                            return;
                        }
                        if let Some(ui) = ui_weak.upgrade()
                            && ui.get_lightbox_open()
                            && ui.get_lightbox_index() == index
                        {
                            with_app_state(|st| st.media_viewer.set_base_rgba(&ui, rgba));
                            ui.set_lightbox_loading(false);
                            ui.set_lightbox_is_original(target_tier == ImageTier::Original);
                        }
                    });
                }
                Err(err) => {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_lightbox_loading(false);
                            ui.set_status_text(
                                tr_fmt("Failed to decode image: {}", &[&err]).into(),
                            );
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
        let neighbors: Vec<Arc<FileRecord>> = [center.checked_sub(1), Some(center + 1)]
            .into_iter()
            .flatten()
            .filter_map(|idx| self.gallery_model.record_at(idx))
            .filter(|r| r.is_image())
            .collect();

        let expected_app_gen = self.generation.load(Ordering::SeqCst);
        let cache_gen = self.cache.generation();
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
            let gen_ref = Arc::clone(&self.generation);
            workers::spawn_decode(move || {
                if gen_ref.load(Ordering::SeqCst) != expected_app_gen {
                    return;
                }
                if let Ok(rgba) = load_image_tier(&vault_clone, &rec, tier)
                    && gen_ref.load(Ordering::SeqCst) == expected_app_gen
                {
                    let _ =
                        cache_clone.insert_if_gen(cache_gen, key, rgba_buf_to_pixel_buffer(&rgba));
                }
            });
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

pub fn with_app_state(f: impl FnOnce(&AppState)) {
    APP_STATE.with(|slot| {
        if let Some(rc) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
            f(&rc);
        }
    });
}

pub fn trigger_refresh_on_ui(ui: &MainWindow) {
    with_app_state(|state| state.refresh_from_vault(ui));
}
