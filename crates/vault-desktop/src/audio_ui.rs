//! Standalone zero-disk-plaintext encrypted audio player controller.
//!
//! Keeps `AudioPlaybackHandle` strictly on the UI thread (`!Send` safe for `cpal::Stream`)
//! while running `ffprobe` and `EncryptedRangeServer` setup off-thread.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Timer, TimerMode, Weak};
use uuid::Uuid;
use vault_media::{
    AudioGainState, AudioMasterClock, AudioPlaybackHandle, EncryptedAudioSession,
    format_duration_ms,
};
use vault_store::Vault;

use crate::{
    MainWindow, MediaViewerState,
    i18n::{tr, tr_fmt},
    workers,
};

#[derive(Clone)]
struct AudioShared {
    session: Arc<Mutex<Option<Arc<EncryptedAudioSession>>>>,
    clock: Arc<Mutex<Option<AudioMasterClock>>>,
    session_gen: Arc<AtomicU64>,
    playing: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    duration_ms: Arc<AtomicU64>,
    speed_milli: Arc<AtomicU32>,
    started_at: Arc<Mutex<Option<(Instant, u64)>>>,
    gain: Arc<AudioGainState>,
}

/// Manages zero-disk-plaintext playback for standalone audio files (MP3/FLAC/OGG/WAV/M4A).
pub struct AudioPlayerController {
    shared: AudioShared,
    handle: Rc<RefCell<Option<AudioPlaybackHandle>>>,
    ticker: RefCell<Option<Timer>>,
}

impl AudioPlayerController {
    pub fn new() -> Self {
        Self {
            shared: AudioShared {
                session: Arc::new(Mutex::new(None)),
                clock: Arc::new(Mutex::new(None)),
                session_gen: Arc::new(AtomicU64::new(0)),
                playing: Arc::new(AtomicBool::new(false)),
                position_ms: Arc::new(AtomicU64::new(0)),
                duration_ms: Arc::new(AtomicU64::new(0)),
                speed_milli: Arc::new(AtomicU32::new(1000)),
                started_at: Arc::new(Mutex::new(None)),
                gain: Arc::new(AudioGainState::default()),
            },
            handle: Rc::new(RefCell::new(None)),
            ticker: RefCell::new(None),
        }
    }

    pub fn ensure_ticker(&self, ui: &MainWindow) {
        let mut slot = self.ticker.borrow_mut();
        if slot.is_some() {
            return;
        }
        let timer = Timer::default();
        let shared = self.shared.clone();
        let handle_slot = Rc::clone(&self.handle);
        let ui_weak = ui.as_weak();
        timer.start(TimerMode::Repeated, Duration::from_millis(200), move || {
            tick_audio_progress(&shared, &handle_slot, &ui_weak);
        });
        *slot = Some(timer);
    }

    pub fn open_audio(
        &self,
        ui: &MainWindow,
        vault: Arc<Vault>,
        file_id: Uuid,
        fallback_title: String,
        known_duration_ms: u64,
    ) {
        self.stop();
        self.ensure_ticker(ui);

        let cur_gen = self.shared.session_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.shared.position_ms.store(0, Ordering::SeqCst);
        self.shared
            .duration_ms
            .store(known_duration_ms, Ordering::SeqCst);
        self.shared.playing.store(true, Ordering::SeqCst);

        let mv = ui.global::<MediaViewerState>();
        mv.set_audio_title(fallback_title.clone().into());
        mv.set_audio_artist("".into());
        mv.set_audio_album("".into());
        mv.set_audio_tech_meta("".into());

        ui.set_lightbox_loading(true);
        ui.set_video_playing(true);
        ui.set_video_muted(self.shared.gain.is_muted());
        ui.set_video_volume(self.shared.gain.volume());
        ui.set_video_position_ms(0);
        ui.set_video_duration_ms(known_duration_ms as i32);
        ui.set_video_time_label(format_time_pair(0, known_duration_ms).into());

        let shared = self.shared.clone();
        let ui_weak = ui.as_weak();
        register_audio_handle_slot(&self.handle);
        workers::spawn_io(move || {
            open_audio_worker(
                shared,
                cur_gen,
                vault,
                file_id,
                fallback_title,
                known_duration_ms,
                ui_weak,
            );
        });
    }

    pub fn set_speed(&self, ui: &MainWindow, speed: f64) {
        let milli = (speed.clamp(0.5, 2.0) * 1000.0).round() as u32;
        self.shared.speed_milli.store(milli, Ordering::SeqCst);
        if self.shared.playing.load(Ordering::SeqCst) {
            let pos = current_audio_pos_ms(&self.shared);
            start_playback_on_ui(&self.shared, &self.handle, ui, pos);
        }
    }

    pub fn toggle_play(&self, ui: &MainWindow) {
        if self.shared.playing.load(Ordering::SeqCst) {
            let pos = current_audio_pos_ms(&self.shared);
            self.shared.position_ms.store(pos, Ordering::SeqCst);
            self.shared.playing.store(false, Ordering::SeqCst);
            clear_handle(&self.shared, &self.handle);
            ui.set_video_playing(false);
            return;
        }
        let dur = self.shared.duration_ms.load(Ordering::SeqCst);
        let mut pos = self.shared.position_ms.load(Ordering::SeqCst);
        if dur > 0 && pos + 200 >= dur {
            pos = 0;
        }
        start_playback_on_ui(&self.shared, &self.handle, ui, pos);
    }

    pub fn seek_ratio(&self, ui: &MainWindow, ratio: f32) {
        let dur = self.shared.duration_ms.load(Ordering::SeqCst);
        if dur == 0 {
            return;
        }
        let target = ((dur as f64) * (ratio.clamp(0.0, 1.0) as f64)).round() as u64;
        self.seek_to_ms(ui, target);
    }

    pub fn skip_ms(&self, ui: &MainWindow, delta_ms: i32) {
        let cur = current_audio_pos_ms(&self.shared) as i64;
        let dur = self.shared.duration_ms.load(Ordering::SeqCst) as i64;
        let target = (cur + i64::from(delta_ms)).clamp(0, dur.max(0)) as u64;
        self.seek_to_ms(ui, target);
    }

    pub fn seek_to_ms(&self, ui: &MainWindow, target_ms: u64) {
        let dur = self.shared.duration_ms.load(Ordering::SeqCst);
        let clamped = target_ms.min(dur);
        self.shared.position_ms.store(clamped, Ordering::SeqCst);
        ui.set_video_position_ms(clamped as i32);
        ui.set_video_time_label(format_time_pair(clamped, dur).into());
        if self.shared.playing.load(Ordering::SeqCst) {
            start_playback_on_ui(&self.shared, &self.handle, ui, clamped);
        }
    }

    pub fn toggle_mute(&self, ui: &MainWindow) {
        let next = !self.shared.gain.is_muted();
        self.shared.gain.set_muted(next);
        ui.set_video_muted(next);
        if !AudioPlaybackHandle::supports_live_gain() && self.shared.playing.load(Ordering::SeqCst)
        {
            let pos = current_audio_pos_ms(&self.shared);
            start_playback_on_ui(&self.shared, &self.handle, ui, pos);
        }
    }

    pub fn set_volume(&self, ui: &MainWindow, volume: f32) {
        let clamped = volume.clamp(0.0, 1.0);
        self.shared.gain.set_volume(clamped);
        if clamped > 0.0 && self.shared.gain.is_muted() {
            self.shared.gain.set_muted(false);
            ui.set_video_muted(false);
        }
        ui.set_video_volume(clamped);
        if !AudioPlaybackHandle::supports_live_gain() && self.shared.playing.load(Ordering::SeqCst)
        {
            let pos = current_audio_pos_ms(&self.shared);
            start_playback_on_ui(&self.shared, &self.handle, ui, pos);
        }
    }

    pub fn stop(&self) {
        self.shared.session_gen.fetch_add(1, Ordering::SeqCst);
        self.shared.playing.store(false, Ordering::SeqCst);
        clear_handle(&self.shared, &self.handle);
        if let Ok(mut g) = self.shared.session.lock() {
            *g = None;
        }
    }
}

thread_local! {
    static ACTIVE_AUDIO_HANDLE: RefCell<Option<Rc<RefCell<Option<AudioPlaybackHandle>>>>> =
        const { RefCell::new(None) };
}

fn register_audio_handle_slot(slot: &Rc<RefCell<Option<AudioPlaybackHandle>>>) {
    ACTIVE_AUDIO_HANDLE.with(|cell| {
        *cell.borrow_mut() = Some(Rc::clone(slot));
    });
}

fn start_playback_on_ui(
    shared: &AudioShared,
    handle_slot: &Rc<RefCell<Option<AudioPlaybackHandle>>>,
    ui: &MainWindow,
    pos_ms: u64,
) {
    let Some(sess) = shared.session.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let speed = f64::from(shared.speed_milli.load(Ordering::SeqCst)) / 1000.0;
    clear_handle(shared, handle_slot);
    match sess.spawn_playback_from(pos_ms, speed, Arc::clone(&shared.gain)) {
        Ok(handle) => {
            if let Ok(mut c) = shared.clock.lock() {
                *c = Some(handle.clock());
            }
            *handle_slot.borrow_mut() = Some(handle);
            if let Ok(mut s) = shared.started_at.lock() {
                *s = Some((Instant::now(), pos_ms));
            }
            shared.position_ms.store(pos_ms, Ordering::SeqCst);
            shared.playing.store(true, Ordering::SeqCst);
            ui.set_video_playing(true);
        }
        Err(e) => {
            shared.playing.store(false, Ordering::SeqCst);
            ui.set_video_playing(false);
            ui.set_status_text(tr_fmt("Audio playback error: {}", &[&e]).into());
        }
    }
}

fn open_audio_worker(
    shared: AudioShared,
    cur_gen: u64,
    vault: Arc<Vault>,
    file_id: Uuid,
    fallback_title: String,
    known_duration_ms: u64,
    ui_weak: Weak<MainWindow>,
) {
    let sess = match EncryptedAudioSession::open(vault, file_id) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            shared.playing.store(false, Ordering::SeqCst);
            let msg = e.to_string();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_lightbox_loading(false);
                    ui.set_video_playing(false);
                    ui.set_status_text(tr_fmt("Audio playback error: {}", &[&msg]).into());
                }
            });
            return;
        }
    };

    let probe = sess.probe().clone();
    let dur = if probe.duration_ms > 0 {
        probe.duration_ms
    } else {
        known_duration_ms
    };
    if let Ok(mut g) = shared.session.lock() {
        if shared.session_gen.load(Ordering::SeqCst) != cur_gen {
            return;
        }
        shared.duration_ms.store(dur, Ordering::SeqCst);
        *g = Some(sess);
    } else {
        return;
    }

    let tech = format_audio_tech_meta(&probe);
    let title = probe.title.unwrap_or(fallback_title);
    let artist = probe.artist.unwrap_or_default();
    let album = probe.album.unwrap_or_default();

    let _ = slint::invoke_from_event_loop(move || {
        if shared.session_gen.load(Ordering::SeqCst) != cur_gen {
            return;
        }
        let Some(ui) = ui_weak.upgrade() else { return };
        let mv = ui.global::<MediaViewerState>();
        mv.set_audio_title(title.into());
        mv.set_audio_artist(artist.into());
        mv.set_audio_album(album.into());
        mv.set_audio_tech_meta(tech.into());
        ui.set_lightbox_loading(false);
        ui.set_video_duration_ms(dur as i32);
        ui.set_video_time_label(format_time_pair(0, dur).into());

        let slot = ACTIVE_AUDIO_HANDLE.with(|cell| cell.borrow().clone());
        if let Some(handle_slot) = slot {
            start_playback_on_ui(&shared, &handle_slot, &ui, 0);
        } else {
            ui.set_video_playing(false);
            ui.set_status_text(tr("Audio playback backend unavailable").into());
        }
    });
}

fn tick_audio_progress(
    shared: &AudioShared,
    handle_slot: &Rc<RefCell<Option<AudioPlaybackHandle>>>,
    ui_weak: &Weak<MainWindow>,
) {
    if !shared.playing.load(Ordering::SeqCst) {
        return;
    }
    let Some(ui) = ui_weak.upgrade() else { return };
    if !ui.get_lightbox_open() || ui.global::<MediaViewerState>().get_viewer_kind() != 2 {
        return;
    }
    let dur = shared.duration_ms.load(Ordering::SeqCst);
    let pos = current_audio_pos_ms(shared);
    if dur > 0 && pos >= dur {
        shared.playing.store(false, Ordering::SeqCst);
        shared.position_ms.store(dur, Ordering::SeqCst);
        clear_handle(shared, handle_slot);
        ui.set_video_playing(false);
        ui.set_video_position_ms(dur as i32);
        ui.set_video_time_label(format_time_pair(dur, dur).into());
        if ui.global::<MediaViewerState>().get_auto_next() {
            ui.invoke_lightbox_next();
        }
        return;
    }
    shared.position_ms.store(pos, Ordering::SeqCst);
    ui.set_video_position_ms(pos as i32);
    ui.set_video_time_label(format_time_pair(pos, dur).into());
}

fn current_audio_pos_ms(shared: &AudioShared) -> u64 {
    if let Ok(g) = shared.clock.lock()
        && let Some(clk) = g.as_ref()
        && let Some(ms) = clk.clock_ms()
    {
        return ms;
    }
    if let Ok(g) = shared.started_at.lock()
        && let Some((origin, start_ms)) = *g
    {
        let speed = f64::from(shared.speed_milli.load(Ordering::SeqCst)) / 1000.0;
        let elapsed = (origin.elapsed().as_millis() as f64 * speed).round() as u64;
        return start_ms.saturating_add(elapsed);
    }
    shared.position_ms.load(Ordering::SeqCst)
}

fn clear_handle(shared: &AudioShared, handle_slot: &Rc<RefCell<Option<AudioPlaybackHandle>>>) {
    *handle_slot.borrow_mut() = None;
    if let Ok(mut c) = shared.clock.lock() {
        *c = None;
    }
    if let Ok(mut s) = shared.started_at.lock() {
        *s = None;
    }
}

fn format_audio_tech_meta(probe: &vault_media::AudioFileProbe) -> String {
    let mut parts = Vec::new();
    if !probe.codec.is_empty() {
        parts.push(probe.codec.clone());
    }
    if probe.sample_rate > 0 {
        parts.push(format!("{:.1} kHz", f64::from(probe.sample_rate) / 1000.0));
    }
    if probe.channels > 0 {
        parts.push(format!("{}ch", probe.channels));
    }
    if probe.bit_rate_kbps > 0 {
        parts.push(format!("{} kbps", probe.bit_rate_kbps));
    }
    parts.join(" · ")
}

fn format_time_pair(pos_ms: u64, dur_ms: u64) -> String {
    format!(
        "{} / {}",
        format_duration_ms(pos_ms),
        format_duration_ms(dur_ms)
    )
}
