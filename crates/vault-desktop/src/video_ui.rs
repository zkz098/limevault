use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Rgba8Pixel, SharedPixelBuffer, Weak};
use uuid::Uuid;
use vault_media::{
    AudioGainState, AudioPlaybackHandle, EncryptedVideoSession, FrameSyncAction, RgbaImageBuf,
    VideoStreamConfig, format_duration_ms,
};
use vault_store::Vault;

use crate::{
    MainWindow, MediaViewerState,
    gallery_model::pixel_buf_to_slint_image,
    i18n::{tr, tr_fmt},
    video_subs::VideoSubtitleState,
};

struct PendingVideoFrame {
    pts_ms: u64,
    dur_ms: u64,
    subtitle: String,
    pixel_buf: SharedPixelBuffer<Rgba8Pixel>,
}

#[derive(Clone)]
struct PlaybackShared {
    session: Arc<Mutex<Option<Arc<EncryptedVideoSession>>>>,
    session_gen: Arc<AtomicU64>,
    stream_gen: Arc<AtomicU64>,
    wake_lock: Arc<(Mutex<()>, Condvar)>,
    latest_frame: Arc<Mutex<Option<PendingVideoFrame>>>,
    last_presented_buf: Arc<Mutex<Option<SharedPixelBuffer<Rgba8Pixel>>>>,
    frame_scheduled: Arc<AtomicBool>,
    playing: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    duration_ms: Arc<AtomicU64>,
    fps_milli: Arc<AtomicU32>,
    speed_milli: Arc<AtomicU32>,
    gain: Arc<AudioGainState>,
    max_edge: Arc<AtomicU32>,
    subtitles: VideoSubtitleState,
}

impl PlaybackShared {
    fn bump_stream_gen(&self) -> u64 {
        let next = self.stream_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (lock, cvar) = &*self.wake_lock;
        let _guard = lock.lock();
        cvar.notify_all();
        next
    }

    fn speed(&self) -> f64 {
        (f64::from(self.speed_milli.load(Ordering::SeqCst)) / 1000.0).clamp(0.5, 2.0)
    }
}

/// Manages live encrypted video + audio playback without writing plaintext to disk.
pub struct VideoPlayerController {
    shared: PlaybackShared,
}

impl VideoPlayerController {
    pub fn new() -> Self {
        Self {
            shared: PlaybackShared {
                session: Arc::new(Mutex::new(None)),
                session_gen: Arc::new(AtomicU64::new(0)),
                stream_gen: Arc::new(AtomicU64::new(0)),
                wake_lock: Arc::new((Mutex::new(()), Condvar::new())),
                latest_frame: Arc::new(Mutex::new(None)),
                last_presented_buf: Arc::new(Mutex::new(None)),
                frame_scheduled: Arc::new(AtomicBool::new(false)),
                playing: Arc::new(AtomicBool::new(false)),
                position_ms: Arc::new(AtomicU64::new(0)),
                duration_ms: Arc::new(AtomicU64::new(0)),
                fps_milli: Arc::new(AtomicU32::new(24_000)),
                speed_milli: Arc::new(AtomicU32::new(1000)),
                gain: Arc::new(AudioGainState::default()),
                max_edge: Arc::new(AtomicU32::new(1280)),
                subtitles: VideoSubtitleState::default(),
            },
        }
    }

    pub fn set_max_edge(&self, max_edge: u32) {
        self.shared
            .max_edge
            .store(max_edge.clamp(480, 3840), Ordering::Relaxed);
    }

    pub fn set_speed(&self, ui: &MainWindow, speed: f64) {
        let milli = (speed.clamp(0.5, 2.0) * 1000.0).round() as u32;
        self.shared.speed_milli.store(milli, Ordering::SeqCst);
        if self.shared.playing.load(Ordering::SeqCst) {
            let pos = self.shared.position_ms.load(Ordering::SeqCst);
            self.spawn_from(ui, pos, false);
        }
    }

    pub fn open_video(
        &self,
        ui: &MainWindow,
        vault: Arc<Vault>,
        file_id: Uuid,
        known_duration_ms: u64,
    ) {
        self.stop();
        let cur_session = self.shared.session_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.shared.position_ms.store(0, Ordering::SeqCst);
        self.shared
            .duration_ms
            .store(known_duration_ms, Ordering::SeqCst);
        self.shared.playing.store(true, Ordering::SeqCst);

        ui.set_lightbox_loading(true);
        ui.set_video_playing(true);
        ui.set_video_muted(self.shared.gain.is_muted());
        ui.set_video_volume(self.shared.gain.volume());
        ui.set_video_position_ms(0);
        ui.set_video_duration_ms(known_duration_ms as i32);
        ui.set_video_time_label(format_time_pair(0, known_duration_ms).into());

        let shared = self.shared.clone();
        let ui_weak = ui.as_weak();
        thread::spawn(move || {
            open_and_start_session(
                shared,
                cur_session,
                vault,
                file_id,
                known_duration_ms,
                ui_weak,
            );
        });
    }

    pub fn toggle_play(&self, ui: &MainWindow) {
        if self.shared.playing.load(Ordering::SeqCst) {
            self.shared.playing.store(false, Ordering::SeqCst);
            self.shared.bump_stream_gen();
            ui.set_video_playing(false);
            ui.set_lightbox_loading(false);
            return;
        }
        let dur = self.shared.duration_ms.load(Ordering::SeqCst);
        let mut pos = self.shared.position_ms.load(Ordering::SeqCst);
        if dur > 0 && pos + 200 >= dur {
            pos = 0;
        }
        self.shared.playing.store(true, Ordering::SeqCst);
        ui.set_video_playing(true);
        self.spawn_from(ui, pos, false);
    }

    pub fn step_frame(&self, ui: &MainWindow, delta_frames: i32) {
        if self.shared.playing.load(Ordering::SeqCst) {
            self.shared.playing.store(false, Ordering::SeqCst);
            self.shared.bump_stream_gen();
            ui.set_video_playing(false);
        }
        let fps = (f64::from(self.shared.fps_milli.load(Ordering::Relaxed)) / 1000.0).max(1.0);
        let frame_ms = (1000.0 / fps).round().max(16.0) as i64;
        let cur = self.shared.position_ms.load(Ordering::SeqCst) as i64;
        let dur = self.shared.duration_ms.load(Ordering::SeqCst) as i64;
        let target = (cur + i64::from(delta_frames) * frame_ms).clamp(0, dur.max(0)) as u64;
        self.seek_to_ms(ui, target);
    }

    /// Snapshot the currently displayed video frame as an owned `RgbaImageBuf` in RAM.
    pub fn snapshot_current_frame(&self) -> Option<(RgbaImageBuf, u64)> {
        let buf = self
            .shared
            .last_presented_buf
            .lock()
            .ok()
            .and_then(|g| g.clone())?;
        let pos = self.shared.position_ms.load(Ordering::Relaxed);
        Some((
            RgbaImageBuf {
                width: buf.width(),
                height: buf.height(),
                pixels: buf.as_bytes().to_vec(),
            },
            pos,
        ))
    }

    pub fn cycle_subtitle_track(&self, ui: &MainWindow) {
        let sess = self.shared.session.lock().ok().and_then(|g| g.clone());
        let pos = self.shared.position_ms.load(Ordering::Relaxed);
        self.shared.subtitles.cycle_track(ui, sess, pos);
    }

    pub fn toggle_mute(&self, ui: &MainWindow) {
        let next_muted = !self.shared.gain.is_muted();
        self.shared.gain.set_muted(next_muted);
        ui.set_video_muted(next_muted);
        self.restart_if_non_live_gain(ui);
    }

    pub fn set_volume(&self, ui: &MainWindow, volume: f32) {
        let clamped = volume.clamp(0.0, 1.0);
        self.shared.gain.set_volume(clamped);
        if clamped > 0.0 && self.shared.gain.is_muted() {
            self.shared.gain.set_muted(false);
            ui.set_video_muted(false);
        }
        ui.set_video_volume(clamped);
        self.restart_if_non_live_gain(ui);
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
        let cur = self.shared.position_ms.load(Ordering::SeqCst) as i64;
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

        let is_playing = self.shared.playing.load(Ordering::SeqCst);
        self.spawn_from(ui, clamped, !is_playing);
    }

    pub fn stop(&self) {
        self.shared.session_gen.fetch_add(1, Ordering::SeqCst);
        self.shared.bump_stream_gen();
        self.shared.playing.store(false, Ordering::SeqCst);
        clear_opt(&self.shared.latest_frame);
        clear_opt(&self.shared.last_presented_buf);
        clear_opt(&self.shared.session);
        self.shared.subtitles.clear();
    }

    fn restart_if_non_live_gain(&self, ui: &MainWindow) {
        if !AudioPlaybackHandle::supports_live_gain() && self.shared.playing.load(Ordering::SeqCst)
        {
            let pos = self.shared.position_ms.load(Ordering::SeqCst);
            self.spawn_from(ui, pos, false);
        }
    }

    fn spawn_from(&self, ui: &MainWindow, start_ms: u64, single_frame_only: bool) {
        let Some(sess) = self.shared.session.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let expected_gen = self.shared.bump_stream_gen();
        let shared = self.shared.clone();
        let ui_weak = ui.as_weak();

        ui.set_lightbox_loading(true);
        thread::spawn(move || {
            run_frame_loop(
                sess,
                start_ms,
                single_frame_only,
                expected_gen,
                shared,
                ui_weak,
            );
        });
    }
}

fn open_and_start_session(
    shared: PlaybackShared,
    cur_session: u64,
    vault: Arc<Vault>,
    file_id: Uuid,
    known_duration_ms: u64,
    ui_weak: Weak<MainWindow>,
) {
    let opened = EncryptedVideoSession::open(vault, file_id);
    if shared.session_gen.load(Ordering::SeqCst) != cur_session {
        return;
    }

    let sess = match opened {
        Ok(s) => s,
        Err(err) => {
            notify_open_error(&shared, ui_weak, err.to_string());
            return;
        }
    };

    let probe = sess.probe();
    let dur = if probe.duration_ms > 0 {
        probe.duration_ms
    } else {
        known_duration_ms
    };
    let fps_milli = (probe.fps * 1000.0).round() as u32;
    let tracks = sess.subtitle_tracks();
    let sub_count = tracks.len() as i32;
    let arc_sess = Arc::new(sess);

    if let Ok(mut guard) = shared.session.lock() {
        if shared.session_gen.load(Ordering::SeqCst) != cur_session {
            return;
        }
        shared.duration_ms.store(dur, Ordering::SeqCst);
        shared.fps_milli.store(fps_milli, Ordering::Relaxed);
        shared.subtitles.set_tracks(tracks);
        *guard = Some(Arc::clone(&arc_sess));
    } else {
        return;
    }

    let ui_dur = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_dur.upgrade() {
            ui.set_video_duration_ms(dur as i32);
            ui.set_video_time_label(format_time_pair(0, dur).into());
            ui.global::<MediaViewerState>()
                .set_subtitle_count(sub_count);
        }
    });

    let expected_gen = shared.bump_stream_gen();
    if shared.session_gen.load(Ordering::SeqCst) != cur_session {
        return;
    }
    run_frame_loop(arc_sess, 0, false, expected_gen, shared, ui_weak);
}

fn notify_open_error(shared: &PlaybackShared, ui_weak: Weak<MainWindow>, err: String) {
    shared.playing.store(false, Ordering::SeqCst);
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_lightbox_loading(false);
            ui.set_video_playing(false);
            ui.set_status_text(tr_fmt("Video playback error: {}", &[&err]).into());
        }
    });
}

fn run_frame_loop(
    session: Arc<EncryptedVideoSession>,
    start_ms: u64,
    single_frame_only: bool,
    expected_gen: u64,
    shared: PlaybackShared,
    ui_weak: Weak<MainWindow>,
) {
    let speed = shared.speed();
    let stream_cfg = VideoStreamConfig {
        max_edge: shared.max_edge.load(Ordering::Relaxed),
        playback_speed: if single_frame_only { 1.0 } else { speed },
        ..VideoStreamConfig::default()
    };
    let Ok(mut reader) = session.spawn_stream_from(start_ms, stream_cfg) else {
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_lightbox_loading(false);
                ui.set_video_playing(false);
                ui.set_status_text(tr("Video decode stream failed").into());
            }
        });
        return;
    };

    let audio = if single_frame_only {
        None
    } else {
        session.spawn_audio_from_with_speed(start_ms, speed, Arc::clone(&shared.gain))
    };

    let (width, height) = reader.dimensions();
    let mut pacing_origin: Option<Instant> = None;

    while shared.stream_gen.load(Ordering::SeqCst) == expected_gen {
        let mut pixel_buf = SharedPixelBuffer::<Rgba8Pixel>::new(width, height);
        let Some(pts_ms) = reader.read_frame_into(pixel_buf.make_mut_bytes()) else {
            if !single_frame_only && shared.stream_gen.load(Ordering::SeqCst) == expected_gen {
                handle_stream_eof(&shared, &ui_weak);
            }
            break;
        };

        if !pace_frame(
            &audio,
            pts_ms,
            start_ms,
            speed,
            &mut pacing_origin,
            expected_gen,
            &shared,
        ) {
            continue;
        }
        if shared.stream_gen.load(Ordering::SeqCst) != expected_gen {
            break;
        }

        push_frame_to_ui(pts_ms, pixel_buf, &shared, &ui_weak);
        if single_frame_only {
            break;
        }
    }
    drop(audio);
}

fn pace_frame(
    audio: &Option<AudioPlaybackHandle>,
    frame_pts_ms: u64,
    start_ms: u64,
    speed: f64,
    pacing_origin: &mut Option<Instant>,
    expected_gen: u64,
    shared: &PlaybackShared,
) -> bool {
    if let Some(action) = audio
        .as_ref()
        .and_then(|a| a.clock().sync_decision(frame_pts_ms))
    {
        return match action {
            FrameSyncAction::PresentNow => true,
            FrameSyncAction::DropFrame => false,
            FrameSyncAction::Wait(wait) => {
                let scaled = Duration::from_secs_f64(wait.as_secs_f64() / speed.max(0.5));
                wait_until_interruptible(Instant::now() + scaled, expected_gen, shared)
            }
        };
    }

    let origin = *pacing_origin.get_or_insert_with(Instant::now);
    let media_delta = frame_pts_ms.saturating_sub(start_ms) as f64;
    let wall_ms = (media_delta / speed.max(0.5)).round() as u64;
    wait_until_interruptible(
        origin + Duration::from_millis(wall_ms),
        expected_gen,
        shared,
    )
}

fn handle_stream_eof(shared: &PlaybackShared, ui_weak: &Weak<MainWindow>) {
    shared.playing.store(false, Ordering::SeqCst);
    let dur = shared.duration_ms.load(Ordering::SeqCst);
    shared.position_ms.store(dur, Ordering::SeqCst);
    let ui_end = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_end.upgrade() {
            ui.set_video_playing(false);
            ui.set_lightbox_loading(false);
            ui.set_video_position_ms(dur as i32);
            ui.set_video_time_label(format_time_pair(dur, dur).into());
            ui.global::<MediaViewerState>()
                .set_active_subtitle_text("".into());
            if ui.global::<MediaViewerState>().get_auto_next() {
                ui.invoke_lightbox_next();
            }
        }
    });
}

fn push_frame_to_ui(
    pts_ms: u64,
    pixel_buf: SharedPixelBuffer<Rgba8Pixel>,
    shared: &PlaybackShared,
    ui_weak: &Weak<MainWindow>,
) {
    let dur_ms = shared.duration_ms.load(Ordering::SeqCst);
    shared.position_ms.store(pts_ms, Ordering::SeqCst);
    let subtitle = shared.subtitles.active_text_at(pts_ms);

    if let Ok(mut slot) = shared.latest_frame.lock() {
        *slot = Some(PendingVideoFrame {
            pts_ms,
            dur_ms,
            subtitle,
            pixel_buf,
        });
    }
    if shared.frame_scheduled.swap(true, Ordering::SeqCst) {
        return;
    }

    let latest_slot = Arc::clone(&shared.latest_frame);
    let presented_slot = Arc::clone(&shared.last_presented_buf);
    let scheduled = Arc::clone(&shared.frame_scheduled);
    let ui_frame = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        scheduled.store(false, Ordering::SeqCst);
        let frame = latest_slot.lock().ok().and_then(|mut g| g.take());
        if let (Some(f), Some(ui)) = (frame, ui_frame.upgrade())
            && ui.get_lightbox_open()
            && ui.get_lightbox_is_video()
        {
            if let Ok(mut g) = presented_slot.lock() {
                *g = Some(f.pixel_buf.clone());
            }
            ui.set_lightbox_image(pixel_buf_to_slint_image(f.pixel_buf));
            ui.set_lightbox_loading(false);
            ui.set_video_position_ms(f.pts_ms as i32);
            ui.set_video_time_label(format_time_pair(f.pts_ms, f.dur_ms).into());
            ui.global::<MediaViewerState>()
                .set_active_subtitle_text(f.subtitle.into());
        }
    });
}

fn wait_until_interruptible(deadline: Instant, expected_gen: u64, shared: &PlaybackShared) -> bool {
    let (lock, cvar) = &*shared.wake_lock;
    let Ok(mut guard) = lock.lock() else {
        return false;
    };
    loop {
        if shared.stream_gen.load(Ordering::SeqCst) != expected_gen {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let remaining = deadline.saturating_duration_since(now);
        match cvar.wait_timeout(guard, remaining) {
            Ok((next_guard, _)) => guard = next_guard,
            Err(_) => return false,
        }
    }
}

fn clear_opt<T>(slot: &Arc<Mutex<Option<T>>>) {
    if let Ok(mut g) = slot.lock() {
        *g = None;
    }
}

fn format_time_pair(pos_ms: u64, dur_ms: u64) -> String {
    format!(
        "{} / {}",
        format_duration_ms(pos_ms),
        format_duration_ms(dur_ms)
    )
}
