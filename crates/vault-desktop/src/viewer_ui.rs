//! Non-destructive image transforms (rotate/flip), animated GIF/WebP playback,
//! slideshow timer, EXIF loader, RAM-only text/Markdown viewer, and PDF page renderer.

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::{Rc, Weak};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use slint::{ComponentHandle, Image, Timer, TimerMode};
use vault_media::{
    AnimatedFrame, ExifDetails, RgbaImageBuf, decode_animation_frames, extract_exif_details,
    extract_pdf_preview_text, flip_rgba_horizontal, inspect_pdf_bytes, render_pdf_page_rgba,
    rotate_rgba_cw,
};
use vault_store::{FileRecord, Vault, encode_hex};
use zeroize::Zeroizing;

use crate::{
    MainWindow, MediaViewerState,
    gallery_model::{format_bytes, rgba_to_slint_image},
    i18n::{tr, tr_fmt},
    workers,
};

const MAX_TEXT_PREVIEW_BYTES: usize = 2 * 1024 * 1024;
const MAX_ANIMATION_EDGE: u32 = 1280;
const MAX_ANIMATION_FRAMES: usize = 120;
const PDF_RENDER_DPI: u32 = 150;
const PDF_MAX_EDGE: u32 = 1800;

struct AnimState {
    frames: Vec<AnimatedFrame>,
    index: usize,
    playing: bool,
    timer: Timer,
}

type SharedPdfBytes = Arc<Zeroizing<Vec<u8>>>;
type PdfBytesSlot = Arc<Mutex<Option<SharedPdfBytes>>>;

struct ViewerInner {
    base_rgba: RefCell<Option<RgbaImageBuf>>,
    rotation_turns: RefCell<u8>,
    flipped_h: RefCell<bool>,
    anim: RefCell<Option<AnimState>>,
    slideshow_timer: Timer,
    pdf_bytes: PdfBytesSlot,
    pdf_gen: Arc<AtomicU64>,
    aux_gen: Arc<AtomicU64>,
}

/// Manages image transforms, animated GIF/WebP playback, slideshow, EXIF, text, and PDF viewing.
#[derive(Clone)]
pub struct MediaViewerController {
    inner: Rc<ViewerInner>,
}

impl MediaViewerController {
    pub fn new() -> Self {
        Self {
            inner: Rc::new(ViewerInner {
                base_rgba: RefCell::new(None),
                rotation_turns: RefCell::new(0),
                flipped_h: RefCell::new(false),
                anim: RefCell::new(None),
                slideshow_timer: Timer::default(),
                pdf_bytes: Arc::new(Mutex::new(None)),
                pdf_gen: Arc::new(AtomicU64::new(0)),
                aux_gen: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    /// Stop animations, slideshow, and wipe any decrypted PDF/image buffers from RAM.
    pub fn reset_on_close_or_lock(&self, ui: &MainWindow) {
        self.stop_animation();
        self.stop_slideshow(ui);
        self.inner.aux_gen.fetch_add(1, Ordering::SeqCst);
        self.inner.pdf_gen.fetch_add(1, Ordering::SeqCst);
        *self.inner.base_rgba.borrow_mut() = None;
        *self.inner.rotation_turns.borrow_mut() = 0;
        *self.inner.flipped_h.borrow_mut() = false;
        if let Ok(mut g) = self.inner.pdf_bytes.lock() {
            *g = None;
        }
        let mv = ui.global::<MediaViewerState>();
        if mv.get_fullscreen() {
            mv.set_fullscreen(false);
            ui.window().set_fullscreen(false);
        }
        mv.set_is_animated(false);
        mv.set_rotation_deg(0);
        mv.set_flipped_h(false);
        mv.set_text_content("".into());
        mv.set_text_edit_buffer("".into());
        mv.set_text_editing(false);
        mv.set_text_truncated(false);
        mv.set_pdf_has_render(false);
        mv.set_pdf_fallback_text("".into());
        mv.set_active_subtitle_text("".into());
        mv.set_subtitle_count(0);
        mv.set_subtitle_label("".into());
    }

    pub fn prepare_for_item(&self, ui: &MainWindow, rec: &FileRecord) {
        self.stop_animation();
        self.inner.aux_gen.fetch_add(1, Ordering::SeqCst);
        self.inner.pdf_gen.fetch_add(1, Ordering::SeqCst);
        *self.inner.base_rgba.borrow_mut() = None;
        *self.inner.rotation_turns.borrow_mut() = 0;
        *self.inner.flipped_h.borrow_mut() = false;
        if let Ok(mut g) = self.inner.pdf_bytes.lock() {
            *g = None;
        }

        let mv = ui.global::<MediaViewerState>();
        mv.set_rotation_deg(0);
        mv.set_flipped_h(false);
        mv.set_is_animated(false);
        mv.set_animation_playing(true);
        mv.set_text_editing(false);
        mv.set_text_content("".into());
        mv.set_pdf_has_render(false);
        mv.set_pdf_fallback_text("".into());
        mv.set_exif_gps_revealed(false);
        mv.set_active_subtitle_text("".into());
        mv.set_subtitle_count(0);
        mv.set_subtitle_label("".into());
        set_exif_file_info(&mv, rec);
    }

    pub fn set_base_rgba(&self, ui: &MainWindow, rgba: RgbaImageBuf) {
        *self.inner.base_rgba.borrow_mut() = Some(rgba);
        self.apply_image_transform(ui);
    }

    pub fn rotate_cw(&self, ui: &MainWindow) {
        let next = (*self.inner.rotation_turns.borrow() + 1) % 4;
        *self.inner.rotation_turns.borrow_mut() = next;
        ui.global::<MediaViewerState>()
            .set_rotation_deg(i32::from(next) * 90);
        self.apply_image_transform(ui);
    }

    pub fn flip_h(&self, ui: &MainWindow) {
        let next = !*self.inner.flipped_h.borrow();
        *self.inner.flipped_h.borrow_mut() = next;
        ui.global::<MediaViewerState>().set_flipped_h(next);
        self.apply_image_transform(ui);
    }

    fn apply_image_transform(&self, ui: &MainWindow) {
        let turns = *self.inner.rotation_turns.borrow();
        let flipped = *self.inner.flipped_h.borrow();
        if let Some(anim) = self.inner.anim.borrow().as_ref()
            && let Some(frame) = anim.frames.get(anim.index)
        {
            let transformed = transform_rgba(&frame.rgba, turns, flipped);
            ui.set_lightbox_image(rgba_to_slint_image(&transformed));
            return;
        }
        if let Some(base) = self.inner.base_rgba.borrow().as_ref() {
            let transformed = transform_rgba(base, turns, flipped);
            ui.set_lightbox_image(rgba_to_slint_image(&transformed));
        }
    }

    pub fn load_exif_and_animation(
        &self,
        ui: &MainWindow,
        vault: Arc<Vault>,
        rec: Arc<FileRecord>,
        index: i32,
    ) {
        let gen_id = self.inner.aux_gen.load(Ordering::SeqCst);
        let gen_ref = Arc::clone(&self.inner.aux_gen);
        let ui_weak = ui.as_weak();
        let maybe_animated = matches!(rec.mime_type.as_str(), "image/gif" | "image/webp");
        let self_weak: Weak<ViewerInner> = Rc::downgrade(&self.inner);
        let _ = &self_weak;

        workers::spawn_decode(move || {
            let Ok(raw) = vault.read_file_bytes_for_record(&rec) else {
                return;
            };
            if gen_ref.load(Ordering::SeqCst) != gen_id {
                return;
            }
            let exif = extract_exif_details(&raw);
            let anim_frames = if maybe_animated {
                decode_animation_frames(
                    &raw,
                    &rec.mime_type,
                    MAX_ANIMATION_EDGE,
                    MAX_ANIMATION_FRAMES,
                )
                .ok()
                .flatten()
            } else {
                None
            };

            let _ = slint::invoke_from_event_loop(move || {
                if gen_ref.load(Ordering::SeqCst) != gen_id {
                    return;
                }
                if let Some(ui) = ui_weak.upgrade()
                    && ui.get_lightbox_open()
                    && ui.get_lightbox_index() == index
                {
                    apply_exif_to_ui(&ui.global::<MediaViewerState>(), &exif);
                    if let Some(frames) = anim_frames {
                        with_active_viewer(|ctrl| ctrl.start_animation(&ui, frames));
                    }
                }
            });
        });
    }

    pub fn start_animation(&self, ui: &MainWindow, frames: Vec<AnimatedFrame>) {
        self.stop_animation();
        if frames.len() <= 1 {
            return;
        }
        let first_delay = frames[0].delay_ms;
        let mv = ui.global::<MediaViewerState>();
        mv.set_is_animated(true);
        mv.set_animation_playing(true);

        let timer = Timer::default();
        let ui_weak = ui.as_weak();
        let weak_inner = Rc::downgrade(&self.inner);
        timer.start(
            TimerMode::SingleShot,
            Duration::from_millis(first_delay),
            move || {
                if let (Some(ui), Some(inner)) = (ui_weak.upgrade(), weak_inner.upgrade()) {
                    MediaViewerController { inner }.advance_animation_frame(&ui);
                }
            },
        );

        *self.inner.anim.borrow_mut() = Some(AnimState {
            frames,
            index: 0,
            playing: true,
            timer,
        });
        self.apply_image_transform(ui);
    }

    pub fn toggle_animation_play(&self, ui: &MainWindow) {
        let mut slot = self.inner.anim.borrow_mut();
        let Some(anim) = slot.as_mut() else { return };
        anim.playing = !anim.playing;
        ui.global::<MediaViewerState>()
            .set_animation_playing(anim.playing);
        if anim.playing {
            let delay = anim
                .frames
                .get(anim.index)
                .map(|f| f.delay_ms)
                .unwrap_or(100);
            let ui_weak = ui.as_weak();
            let weak_inner = Rc::downgrade(&self.inner);
            anim.timer.start(
                TimerMode::SingleShot,
                Duration::from_millis(delay),
                move || {
                    if let (Some(ui), Some(inner)) = (ui_weak.upgrade(), weak_inner.upgrade()) {
                        MediaViewerController { inner }.advance_animation_frame(&ui);
                    }
                },
            );
        } else {
            anim.timer.stop();
        }
    }

    fn advance_animation_frame(&self, ui: &MainWindow) {
        let next_delay = {
            let mut slot = self.inner.anim.borrow_mut();
            let Some(anim) = slot.as_mut() else { return };
            if !anim.playing || anim.frames.is_empty() {
                return;
            }
            anim.index = (anim.index + 1) % anim.frames.len();
            anim.frames[anim.index].delay_ms
        };
        self.apply_image_transform(ui);
        if let Some(anim) = self.inner.anim.borrow_mut().as_mut()
            && anim.playing
        {
            let ui_weak = ui.as_weak();
            let weak_inner = Rc::downgrade(&self.inner);
            anim.timer.start(
                TimerMode::SingleShot,
                Duration::from_millis(next_delay),
                move || {
                    if let (Some(ui), Some(inner)) = (ui_weak.upgrade(), weak_inner.upgrade()) {
                        MediaViewerController { inner }.advance_animation_frame(&ui);
                    }
                },
            );
        }
    }

    pub fn stop_animation(&self) {
        if let Some(anim) = self.inner.anim.borrow_mut().take() {
            anim.timer.stop();
        }
    }

    pub fn toggle_slideshow(&self, ui: &MainWindow) {
        let mv = ui.global::<MediaViewerState>();
        if mv.get_slideshow_active() {
            self.stop_slideshow(ui);
        } else {
            mv.set_slideshow_active(true);
            self.restart_slideshow_timer(ui);
        }
    }

    pub fn cycle_slideshow_interval(&self, ui: &MainWindow) {
        let mv = ui.global::<MediaViewerState>();
        let next = match mv.get_slideshow_interval_sec() {
            3 => 5,
            5 => 8,
            _ => 3,
        };
        mv.set_slideshow_interval_sec(next);
        if mv.get_slideshow_active() {
            self.restart_slideshow_timer(ui);
        }
    }

    fn restart_slideshow_timer(&self, ui: &MainWindow) {
        let secs = ui
            .global::<MediaViewerState>()
            .get_slideshow_interval_sec()
            .clamp(2, 60) as u64;
        let ui_weak = ui.as_weak();
        let weak_inner = Rc::downgrade(&self.inner);
        self.inner.slideshow_timer.start(
            TimerMode::Repeated,
            Duration::from_secs(secs),
            move || {
                if let Some(ui) = ui_weak.upgrade() {
                    if !ui.get_lightbox_open() {
                        if let Some(inner) = weak_inner.upgrade() {
                            MediaViewerController { inner }.stop_slideshow(&ui);
                        }
                        return;
                    }
                    ui.invoke_lightbox_next();
                }
            },
        );
    }

    pub fn stop_slideshow(&self, ui: &MainWindow) {
        self.inner.slideshow_timer.stop();
        ui.global::<MediaViewerState>().set_slideshow_active(false);
    }

    /// Decrypt and display an encrypted text / Markdown / code file purely in RAM.
    pub fn open_text_file(
        &self,
        ui: &MainWindow,
        vault: Arc<Vault>,
        rec: Arc<FileRecord>,
        index: i32,
    ) {
        let gen_id = self.inner.aux_gen.load(Ordering::SeqCst);
        let gen_ref = Arc::clone(&self.inner.aux_gen);
        let ui_weak = ui.as_weak();
        ui.set_lightbox_loading(true);

        workers::spawn_io(move || {
            let res = vault.read_file_bytes_for_record(&rec);
            if gen_ref.load(Ordering::SeqCst) != gen_id {
                return;
            }
            let _ = slint::invoke_from_event_loop(move || {
                if gen_ref.load(Ordering::SeqCst) != gen_id {
                    return;
                }
                let Some(ui) = ui_weak.upgrade() else { return };
                if !ui.get_lightbox_open() || ui.get_lightbox_index() != index {
                    return;
                }
                ui.set_lightbox_loading(false);
                let mv = ui.global::<MediaViewerState>();
                match res {
                    Ok(bytes) => {
                        let truncated = bytes.len() > MAX_TEXT_PREVIEW_BYTES;
                        let slice = if truncated {
                            &bytes[..MAX_TEXT_PREVIEW_BYTES]
                        } else {
                            &bytes[..]
                        };
                        let text = String::from_utf8_lossy(slice).into_owned();
                        mv.set_text_content(text.into());
                        mv.set_text_truncated(truncated);
                    }
                    Err(e) => {
                        mv.set_text_content(tr_fmt("Failed to decrypt text: {}", &[&e]).into());
                    }
                }
            });
        });
    }

    /// Decrypt an encrypted PDF into RAM and render page 1 (or fallback pure-Rust text preview).
    pub fn open_pdf_file(
        &self,
        ui: &MainWindow,
        vault: Arc<Vault>,
        rec: Arc<FileRecord>,
        index: i32,
    ) {
        let gen_id = self.inner.pdf_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_ref = Arc::clone(&self.inner.pdf_gen);
        let pdf_slot = Arc::clone(&self.inner.pdf_bytes);
        let ui_weak = ui.as_weak();
        ui.set_lightbox_loading(true);

        workers::spawn_io(move || {
            load_pdf_worker(vault, rec, index, gen_id, gen_ref, pdf_slot, ui_weak);
        });
    }

    pub fn render_pdf_page(&self, ui: &MainWindow, page: i32) {
        let mv = ui.global::<MediaViewerState>();
        let max_page = mv.get_pdf_page_count().max(1);
        let target = page.clamp(1, max_page);
        let Some(bytes) = self.inner.pdf_bytes.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let gen_id = self.inner.pdf_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_ref = Arc::clone(&self.inner.pdf_gen);
        let ui_weak = ui.as_weak();
        mv.set_pdf_page(target);
        ui.set_lightbox_loading(true);

        workers::spawn_io(move || {
            let rendered =
                render_pdf_page_rgba(&bytes, target as u32, PDF_RENDER_DPI, PDF_MAX_EDGE);
            let _ = slint::invoke_from_event_loop(move || {
                if gen_ref.load(Ordering::SeqCst) != gen_id {
                    return;
                }
                let Some(ui) = ui_weak.upgrade() else { return };
                ui.set_lightbox_loading(false);
                if let Ok(rgba) = rendered {
                    ui.set_lightbox_image(rgba_to_slint_image(&rgba));
                }
            });
        });
    }
}

thread_local! {
    static ACTIVE_VIEWER: RefCell<Option<Weak<ViewerInner>>> = const { RefCell::new(None) };
}

pub fn register_active_viewer(ctrl: &MediaViewerController) {
    ACTIVE_VIEWER.with(|slot| {
        *slot.borrow_mut() = Some(Rc::downgrade(&ctrl.inner));
    });
}

fn with_active_viewer(f: impl FnOnce(MediaViewerController)) {
    ACTIVE_VIEWER.with(|slot| {
        if let Some(inner) = slot.borrow().as_ref().and_then(Weak::upgrade) {
            f(MediaViewerController { inner });
        }
    });
}

fn transform_rgba(buf: &RgbaImageBuf, turns: u8, flipped: bool) -> Cow<'_, RgbaImageBuf> {
    match (turns % 4, flipped) {
        (0, false) => Cow::Borrowed(buf),
        (0, true) => Cow::Owned(flip_rgba_horizontal(buf)),
        (q, false) => Cow::Owned(rotate_rgba_cw(buf, q)),
        (q, true) => Cow::Owned(flip_rgba_horizontal(&rotate_rgba_cw(buf, q))),
    }
}

fn set_exif_file_info(mv: &MediaViewerState<'_>, rec: &FileRecord) {
    mv.set_exif_camera("".into());
    mv.set_exif_lens("".into());
    mv.set_exif_exposure("".into());
    mv.set_exif_captured("".into());
    mv.set_exif_software("".into());
    mv.set_exif_gps("".into());
    let digest = encode_hex(&rec.plain_blake3);
    let short_hash = digest.get(..16).unwrap_or(&digest);
    let info = format!(
        "{} · {} · {} chunks\nBLAKE3: {}…\nPath: {}",
        rec.mime_type,
        format_bytes(rec.plain_size),
        rec.chunks.len(),
        short_hash,
        rec.virtual_path
    );
    mv.set_exif_file_info(info.into());
}

fn apply_exif_to_ui(mv: &MediaViewerState<'_>, exif: &ExifDetails) {
    mv.set_exif_camera(exif.camera.clone().unwrap_or_default().into());
    mv.set_exif_lens(exif.lens.clone().unwrap_or_default().into());
    mv.set_exif_exposure(exif.exposure.clone().unwrap_or_default().into());
    mv.set_exif_captured(exif.captured_at.clone().unwrap_or_default().into());
    mv.set_exif_software(exif.software.clone().unwrap_or_default().into());
    mv.set_exif_gps(exif.gps_coords.clone().unwrap_or_default().into());
}

fn load_pdf_worker(
    vault: Arc<Vault>,
    rec: Arc<FileRecord>,
    index: i32,
    gen_id: u64,
    gen_ref: Arc<AtomicU64>,
    pdf_slot: PdfBytesSlot,
    ui_weak: slint::Weak<MainWindow>,
) {
    let Ok(bytes) = vault.read_file_bytes_for_record(&rec) else {
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_lightbox_loading(false);
                ui.set_status_text(tr("Failed to decrypt PDF in RAM").into());
            }
        });
        return;
    };
    let bytes = Arc::new(bytes);
    if gen_ref.load(Ordering::SeqCst) != gen_id {
        return;
    }
    let info = inspect_pdf_bytes(&bytes);
    let rendered = if info.can_render_pages {
        render_pdf_page_rgba(&bytes, 1, PDF_RENDER_DPI, PDF_MAX_EDGE).ok()
    } else {
        None
    };
    let fallback = if rendered.is_none() {
        extract_pdf_preview_text(&bytes, 24_000)
    } else {
        String::new()
    };
    if let Ok(mut g) = pdf_slot.lock() {
        if gen_ref.load(Ordering::SeqCst) != gen_id {
            return;
        }
        *g = Some(Arc::clone(&bytes));
    }

    let ver = info.pdf_version.unwrap_or_else(|| "1.x".into());
    let title_suffix = info.title.map(|t| format!(" · {t}")).unwrap_or_default();
    let label = format!("PDF {ver} · {} page(s){title_suffix}", info.page_count);
    let page_count = info.page_count as i32;

    let _ = slint::invoke_from_event_loop(move || {
        if gen_ref.load(Ordering::SeqCst) == gen_id
            && let Some(ui) = ui_weak.upgrade()
            && ui.get_lightbox_open()
            && ui.get_lightbox_index() == index
        {
            apply_pdf_open_ui(&ui, page_count, label, rendered, fallback);
        }
    });
}

fn apply_pdf_open_ui(
    ui: &MainWindow,
    page_count: i32,
    label: String,
    rendered: Option<RgbaImageBuf>,
    fallback: String,
) {
    ui.set_lightbox_loading(false);
    let mv = ui.global::<MediaViewerState>();
    mv.set_pdf_page(1);
    mv.set_pdf_page_count(page_count);
    mv.set_pdf_info_label(label.into());
    if let Some(rgba) = rendered {
        mv.set_pdf_has_render(true);
        ui.set_lightbox_image(rgba_to_slint_image(&rgba));
    } else {
        mv.set_pdf_has_render(false);
        mv.set_pdf_fallback_text(fallback.into());
        ui.set_lightbox_image(Image::default());
    }
}
