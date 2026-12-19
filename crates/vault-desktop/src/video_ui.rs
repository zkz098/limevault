use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Weak};
use uuid::Uuid;
use vault_media::{
    AudioGainState, AudioPlaybackHandle, EncryptedVideoSession, FrameSyncAction, VideoFrame,
    VideoStreamConfig, format_duration_ms,
};
use vault_store::Vault;

use crate::{MainWindow, gallery_model::rgba_to_slint_image, i18n::tr_fmt};

#[derive(Clone)]
struct PlaybackShared {
    session: Arc<Mutex<Option<Arc<EncryptedVideoSession>>>>,
    session_gen: Arc<AtomicU64>,
    stream_gen: Arc<AtomicU64>,
    playing: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    duration_ms: Arc<AtomicU64>,
    gain: Arc<AudioGainState>,
    max_edge: Arc<AtomicU32>,
}

/// Manages live encrypted video + audio playback without writing plaintext to disk.
///
/// Uses an ephemeral loopback `EncryptedVideoSession` with Audio Master Clock A/V sync
/// (when `audio-cpal` is active) and automatic wall-clock fallback for silent videos.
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
                playing: Arc::new(AtomicBool::new(false)),
                position_ms: Arc::new(AtomicU64::new(0)),
                duration_ms: Arc::new(AtomicU64::new(0)),
                gain: Arc::new(AudioGainState::default()),
                max_edge: Arc::new(AtomicU32::new(1280)),
            },
        }
    }

    pub fn set_max_edge(&self, max_edge: u32) {
        self.shared
            .max_edge
            .store(max_edge.clamp(480, 3840), Ordering::Relaxed);
    }

    /// Open an encrypted video and immediately begin streaming from 0ms.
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
            self.shared.stream_gen.fetch_add(1, Ordering::SeqCst);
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
        let target = (cur + delta_ms as i64).clamp(0, dur.max(0)) as u64;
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

    /// Stop active decoding, kill audio/video streams, and shut down the loopback Range server.
    pub fn stop(&self) {
        self.shared.session_gen.fetch_add(1, Ordering::SeqCst);
        self.shared.stream_gen.fetch_add(1, Ordering::SeqCst);
        self.shared.playing.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.shared.session.lock() {
            *guard = None;
        }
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
        let expected_gen = self.shared.stream_gen.fetch_add(1, Ordering::SeqCst) + 1;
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

    let probed = sess.probe().duration_ms;
    let dur = if probed > 0 {
        probed
    } else {
        known_duration_ms
    };
    shared.duration_ms.store(dur, Ordering::SeqCst);

    let arc_sess = Arc::new(sess);
    if let Ok(mut guard) = shared.session.lock() {
        *guard = Some(Arc::clone(&arc_sess));
    }

    let ui_dur = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_dur.upgrade() {
            ui.set_video_duration_ms(dur as i32);
            ui.set_video_time_label(format_time_pair(0, dur).into());
        }
    });

    let expected_gen = shared.stream_gen.fetch_add(1, Ordering::SeqCst) + 1;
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
    let stream_cfg = VideoStreamConfig {
        max_edge: shared.max_edge.load(Ordering::Relaxed),
        ..VideoStreamConfig::default()
    };
    let Ok(mut reader) = session.spawn_stream_from(start_ms, stream_cfg) else {
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_lightbox_loading(false);
                ui.set_video_playing(false);
            }
        });
        return;
    };

    let audio = if single_frame_only {
        None
    } else {
        session.spawn_audio_from(start_ms, Arc::clone(&shared.gain))
    };

    let mut pacing_origin: Option<Instant> = None;

    while shared.stream_gen.load(Ordering::SeqCst) == expected_gen {
        let Some(frame) = reader.next_frame() else {
            if !single_frame_only && shared.stream_gen.load(Ordering::SeqCst) == expected_gen {
                handle_stream_eof(&shared, &ui_weak);
            }
            break;
        };

        if !pace_frame(
            &audio,
            frame.pts_ms,
            start_ms,
            &mut pacing_origin,
            expected_gen,
            &shared.stream_gen,
        ) {
            continue;
        }
        if shared.stream_gen.load(Ordering::SeqCst) != expected_gen {
            break;
        }

        push_frame_to_ui(frame, &shared, &ui_weak);
        if single_frame_only {
            break;
        }
    }
    drop(audio);
}

/// Returns `true` if frame should be presented, `false` if frame should be dropped or aborted.
fn pace_frame(
    audio: &Option<AudioPlaybackHandle>,
    frame_pts_ms: u64,
    start_ms: u64,
    pacing_origin: &mut Option<Instant>,
    expected_gen: u64,
    stream_gen: &AtomicU64,
) -> bool {
    if let Some(action) = audio
        .as_ref()
        .and_then(|a| a.clock().sync_decision(frame_pts_ms))
    {
        return match action {
            FrameSyncAction::PresentNow => true,
            FrameSyncAction::DropFrame => false,
            FrameSyncAction::Wait(wait) => {
                sleep_until_interruptible(Instant::now() + wait, expected_gen, stream_gen)
            }
        };
    }

    let origin = *pacing_origin.get_or_insert_with(Instant::now);
    let target_offset = Duration::from_millis(frame_pts_ms.saturating_sub(start_ms));
    sleep_until_interruptible(origin + target_offset, expected_gen, stream_gen)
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
        }
    });
}

fn push_frame_to_ui(frame: VideoFrame, shared: &PlaybackShared, ui_weak: &Weak<MainWindow>) {
    let pts = frame.pts_ms;
    let dur = shared.duration_ms.load(Ordering::SeqCst);
    shared.position_ms.store(pts, Ordering::SeqCst);

    let rgba = Arc::new(frame.rgba);
    let ui_frame = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_frame.upgrade()
            && ui.get_lightbox_open()
            && ui.get_lightbox_is_video()
        {
            ui.set_lightbox_image(rgba_to_slint_image(&rgba));
            ui.set_lightbox_loading(false);
            ui.set_video_position_ms(pts as i32);
            ui.set_video_time_label(format_time_pair(pts, dur).into());
        }
    });
}

fn sleep_until_interruptible(deadline: Instant, expected_gen: u64, stream_gen: &AtomicU64) -> bool {
    loop {
        if stream_gen.load(Ordering::SeqCst) != expected_gen {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(Duration::from_millis(12)));
    }
}

fn format_time_pair(pos_ms: u64, dur_ms: u64) -> String {
    format!(
        "{} / {}",
        format_duration_ms(pos_ms),
        format_duration_ms(dur_ms)
    )
}
