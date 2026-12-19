use std::io::Read;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;

use serde::Deserialize;
use uuid::Uuid;
use vault_store::Vault;

use crate::{
    MediaError,
    audio::AudioGainState,
    audio_player::AudioPlaybackHandle,
    image_pipe::{RgbaImageBuf, fit_dimensions},
    range_server::EncryptedRangeServer,
    subtitles::{
        SubtitleCue, SubtitleTrackInfo, extract_subtitle_cues_from_url,
        probe_subtitle_tracks_from_url,
    },
};

/// Returns true if `mime` is a supported video container/codec family.
pub fn is_supported_video_mime(mime: &str) -> bool {
    matches!(
        mime,
        "video/mp4" | "video/quicktime" | "video/x-matroska" | "video/webm" | "video/x-msvideo"
    )
}

/// Video stream metadata discovered via `ffprobe`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VideoProbe {
    pub width: u32,
    pub height: u32,
    pub duration_ms: u64,
    pub fps: f64,
    pub has_audio: bool,
}

/// Configuration controlling decoded playback frame size, cadence, and speed.
#[derive(Debug, Clone, Copy)]
pub struct VideoStreamConfig {
    pub max_edge: u32,
    pub max_fps: f64,
    pub playback_speed: f64,
}

impl Default for VideoStreamConfig {
    fn default() -> Self {
        Self {
            max_edge: 1280,
            max_fps: 30.0,
            playback_speed: 1.0,
        }
    }
}

/// A single decoded video frame ready for rendering in Slint.
#[derive(Debug, Clone)]
pub struct VideoFrame {
    pub pts_ms: u64,
    pub rgba: RgbaImageBuf,
}

/// Live encrypted video playback session.
///
/// Serves decrypted byte ranges purely in RAM over a 256-bit authenticated loopback socket
/// and spawns seeking `ffmpeg` pipelines on demand with zero plaintext written to disk.
pub struct EncryptedVideoSession {
    server: EncryptedRangeServer,
    probe: VideoProbe,
}

impl EncryptedVideoSession {
    /// Open an encrypted video from `vault` and probe its dimensions, FPS, and duration.
    pub fn open(vault: Arc<Vault>, file_id: Uuid) -> Result<Self, MediaError> {
        let server = EncryptedRangeServer::start(vault, file_id)?;
        let probe = probe_video_input(&server.url())?;
        Ok(Self { server, probe })
    }

    pub fn probe(&self) -> VideoProbe {
        self.probe
    }

    pub fn stream_url(&self) -> String {
        self.server.url()
    }

    /// Start audio accompaniment synchronized to `start_ms` if the video contains an audio track.
    pub fn spawn_audio_from(
        &self,
        start_ms: u64,
        gain: Arc<AudioGainState>,
    ) -> Option<AudioPlaybackHandle> {
        self.spawn_audio_from_with_speed(start_ms, 1.0, gain)
    }

    /// Start audio accompaniment at `speed` (0.5x–2.0x) synchronized to `start_ms`.
    pub fn spawn_audio_from_with_speed(
        &self,
        start_ms: u64,
        speed: f64,
        gain: Arc<AudioGainState>,
    ) -> Option<AudioPlaybackHandle> {
        if !self.probe.has_audio {
            return None;
        }
        AudioPlaybackHandle::start_with_speed(&self.server.url(), start_ms, speed, gain).ok()
    }

    /// Discover embedded subtitle tracks in this encrypted video container.
    pub fn subtitle_tracks(&self) -> Vec<SubtitleTrackInfo> {
        probe_subtitle_tracks_from_url(&self.server.url())
    }

    /// Extract timed text subtitle cues for `track_index` purely in RAM.
    pub fn load_subtitle_cues(&self, track_index: usize) -> Result<Vec<SubtitleCue>, MediaError> {
        extract_subtitle_cues_from_url(&self.server.url(), track_index)
    }

    /// Start streaming decoded RGBA frames starting from `start_ms` (instant random seek).
    pub fn spawn_stream_from(
        &self,
        start_ms: u64,
        cfg: VideoStreamConfig,
    ) -> Result<VideoFrameReader, MediaError> {
        let (raw_w, raw_h) = fit_dimensions(self.probe.width, self.probe.height, cfg.max_edge);
        // Ensure even dimensions for clean scaling across codecs
        let out_w = (raw_w / 2 * 2).max(2);
        let out_h = (raw_h / 2 * 2).max(2);
        let fps = self.probe.fps.clamp(1.0, cfg.max_fps);
        let speed = cfg.playback_speed.clamp(0.5, 2.0);
        let start_secs = (start_ms as f64) / 1000.0;

        let vf = if (speed - 1.0).abs() > 0.01 {
            format!("setpts=PTS/{speed:.4},scale={out_w}:{out_h}:flags=fast_bilinear,fps={fps:.3}")
        } else {
            format!("scale={out_w}:{out_h}:flags=fast_bilinear,fps={fps:.3}")
        };
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-hwaccel",
            "auto",
            "-multiple_requests",
            "1",
            "-ss",
            &format!("{start_secs:.3}"),
            "-i",
            &self.server.url(),
            "-an",
            "-sn",
            "-vf",
            &vf,
            "-pix_fmt",
            "rgba",
            "-f",
            "rawvideo",
            "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        crate::no_window(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| MediaError::Video(format!("failed to spawn ffmpeg: {e}")))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| MediaError::Video("ffmpeg stdout pipe unavailable".into()))?;

        Ok(VideoFrameReader {
            child,
            stdout,
            width: out_w,
            height: out_h,
            fps,
            speed,
            start_ms,
            frame_index: 0,
        })
    }
}

/// Pull-based reader yielding decoded RGBA video frames; terminates and reaps `ffmpeg` on drop.
pub struct VideoFrameReader {
    child: Child,
    stdout: ChildStdout,
    width: u32,
    height: u32,
    fps: f64,
    speed: f64,
    start_ms: u64,
    frame_index: u64,
}

impl VideoFrameReader {
    pub fn fps(&self) -> f64 {
        self.fps
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Read the next decoded RGBA frame directly into caller-provided `dst` (`width * height * 4` bytes),
    /// returning its presentation timestamp in milliseconds. Avoids intermediate frame allocations.
    pub fn read_frame_into(&mut self, dst: &mut [u8]) -> Option<u64> {
        let byte_len = (self.width as usize) * (self.height as usize) * 4;
        if dst.len() != byte_len {
            return None;
        }
        if self.stdout.read_exact(dst).is_err() {
            return None;
        }
        let pts_ms = self.start_ms
            + ((self.frame_index as f64) * 1000.0 * self.speed / self.fps).round() as u64;
        self.frame_index += 1;
        Some(pts_ms)
    }

    pub fn next_frame(&mut self) -> Option<VideoFrame> {
        let byte_len = (self.width as usize) * (self.height as usize) * 4;
        let mut pixels = vec![0u8; byte_len];
        let pts_ms = self.read_frame_into(&mut pixels)?;
        Some(VideoFrame {
            pts_ms,
            rgba: RgbaImageBuf {
                width: self.width,
                height: self.height,
                pixels,
            },
        })
    }
}

impl Drop for VideoFrameReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Probe a local video file prior to import (width, height, duration, fps).
pub fn probe_video_path(path: &Path) -> Result<VideoProbe, MediaError> {
    probe_video_input(&path.to_string_lossy())
}

/// Extract a single PNG keyframe poster from a local video file directly into memory.
pub fn extract_video_poster_path(path: &Path, seek_secs: f64) -> Result<Vec<u8>, MediaError> {
    extract_video_poster_input(&path.to_string_lossy(), seek_secs)
}

/// Format milliseconds as `MM:SS` or `HH:MM:SS` for gallery badges and player controls.
pub fn format_duration_ms(ms: u64) -> String {
    let total_secs = ms / 1000;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

#[derive(Debug, Deserialize)]
struct FfprobeJson {
    #[serde(default)]
    streams: Vec<FfprobeStream>,
    format: Option<FfprobeFormat>,
}

#[derive(Debug, Deserialize)]
struct FfprobeStream {
    codec_type: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    r_frame_rate: Option<String>,
    duration: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FfprobeFormat {
    duration: Option<String>,
}

fn probe_video_input(input: &str) -> Result<VideoProbe, MediaError> {
    let mut cmd = Command::new("ffprobe");
    cmd.args(["-v", "error"]);
    if input.starts_with("http://") {
        cmd.args(["-multiple_requests", "1"]);
    }
    cmd.args([
        "-show_entries",
        "stream=codec_type,width,height,r_frame_rate,duration:format=duration",
        "-of",
        "json",
        input,
    ]);
    crate::no_window(&mut cmd);
    let output = cmd
        .output()
        .map_err(|e| MediaError::Video(format!("failed to run ffprobe: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(MediaError::Video(format!("ffprobe failed: {stderr}")));
    }

    let parsed: FfprobeJson = serde_json::from_slice(&output.stdout)
        .map_err(|e| MediaError::Video(format!("invalid ffprobe json: {e}")))?;
    let stream = parsed
        .streams
        .iter()
        .find(|s| s.codec_type.as_deref() == Some("video"))
        .or_else(|| parsed.streams.first())
        .ok_or_else(|| MediaError::Video("no video stream found".into()))?;
    let has_audio = parsed
        .streams
        .iter()
        .any(|s| s.codec_type.as_deref() == Some("audio"));

    let width = stream.width.unwrap_or(640).max(2);
    let height = stream.height.unwrap_or(360).max(2);
    let fps = stream
        .r_frame_rate
        .as_deref()
        .and_then(parse_fraction)
        .unwrap_or(24.0)
        .clamp(1.0, 120.0);

    let dur_secs = parsed
        .format
        .as_ref()
        .and_then(|f| f.duration.as_deref())
        .or(stream.duration.as_deref())
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
        .max(0.0);

    Ok(VideoProbe {
        width,
        height,
        duration_ms: (dur_secs * 1000.0).round() as u64,
        fps,
        has_audio,
    })
}

fn extract_video_poster_input(input: &str, seek_secs: f64) -> Result<Vec<u8>, MediaError> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-ss",
        &format!("{:.3}", seek_secs.max(0.0)),
        "-i",
        input,
        "-frames:v",
        "1",
        "-f",
        "image2pipe",
        "-vcodec",
        "png",
        "pipe:1",
    ]);
    crate::no_window(&mut cmd);
    let output = cmd
        .output()
        .map_err(|e| MediaError::Video(format!("failed to run ffmpeg poster extract: {e}")))?;

    if !output.status.success() || output.stdout.is_empty() {
        return Err(MediaError::Video("ffmpeg produced no poster frame".into()));
    }
    Ok(output.stdout)
}

fn parse_fraction(raw: &str) -> Option<f64> {
    if let Some((num, den)) = raw.split_once('/') {
        let n: f64 = num.trim().parse().ok()?;
        let d: f64 = den.trim().parse().ok()?;
        if d > 0.0 && n > 0.0 {
            return Some(n / d);
        }
        return None;
    }
    raw.trim().parse::<f64>().ok().filter(|v| *v > 0.0)
}
