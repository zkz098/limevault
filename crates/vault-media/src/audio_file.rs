//! Zero-disk-plaintext standalone encrypted audio file probing, cover art extraction,
//! and streaming playback over `EncryptedRangeServer` + `AudioPlaybackHandle`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use serde::Deserialize;
use uuid::Uuid;
use vault_store::Vault;

use crate::{
    MediaError, audio::AudioGainState, audio_player::AudioPlaybackHandle,
    range_server::EncryptedRangeServer,
};

/// Returns true if `mime` is a supported standalone audio format.
pub fn is_supported_audio_mime(mime: &str) -> bool {
    matches!(
        mime,
        "audio/mpeg"
            | "audio/flac"
            | "audio/ogg"
            | "audio/wav"
            | "audio/mp4"
            | "audio/aac"
            | "audio/x-ms-wma"
            | "audio/webm"
    )
}

/// Audio metadata discovered via `ffprobe`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudioFileProbe {
    pub duration_ms: u64,
    pub codec: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub bit_rate_kbps: u32,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
}

/// Live encrypted standalone audio playback session (zero plaintext written to disk).
pub struct EncryptedAudioSession {
    server: EncryptedRangeServer,
    probe: AudioFileProbe,
}

impl EncryptedAudioSession {
    pub fn open(vault: Arc<Vault>, file_id: Uuid) -> Result<Self, MediaError> {
        let server = EncryptedRangeServer::start(vault, file_id)?;
        let probe = probe_audio_input(&server.url()).unwrap_or_default();
        Ok(Self { server, probe })
    }

    pub fn probe(&self) -> &AudioFileProbe {
        &self.probe
    }

    pub fn spawn_playback_from(
        &self,
        start_ms: u64,
        speed: f64,
        gain: Arc<AudioGainState>,
    ) -> Result<AudioPlaybackHandle, MediaError> {
        AudioPlaybackHandle::start_with_speed(&self.server.url(), start_ms, speed, gain)
    }
}

/// Probe a local audio file prior to import.
pub fn probe_audio_path(path: &Path) -> Result<AudioFileProbe, MediaError> {
    probe_audio_input(&path.to_string_lossy())
}

/// Extract embedded album artwork from a local audio file as PNG bytes in memory.
pub fn extract_audio_cover_path(path: &Path) -> Result<Vec<u8>, MediaError> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-i",
        &path.to_string_lossy(),
        "-an",
        "-frames:v",
        "1",
        "-f",
        "image2pipe",
        "-vcodec",
        "png",
        "pipe:1",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    crate::no_window(&mut cmd);

    let output = cmd
        .output()
        .map_err(|e| MediaError::Video(format!("failed to extract audio cover: {e}")))?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(MediaError::Video("no embedded cover art".into()));
    }
    Ok(output.stdout)
}

#[derive(Debug, Deserialize)]
struct FfprobeAudioJson {
    #[serde(default)]
    streams: Vec<FfprobeAudioStream>,
    format: Option<FfprobeAudioFormat>,
}

#[derive(Debug, Deserialize)]
struct FfprobeAudioStream {
    codec_type: Option<String>,
    codec_name: Option<String>,
    sample_rate: Option<String>,
    channels: Option<u16>,
    duration: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FfprobeAudioFormat {
    duration: Option<String>,
    bit_rate: Option<String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

fn probe_audio_input(input: &str) -> Result<AudioFileProbe, MediaError> {
    let mut cmd = Command::new("ffprobe");
    cmd.args(["-v", "error"]);
    if input.starts_with("http://") {
        cmd.args(["-multiple_requests", "1"]);
    }
    cmd.args([
        "-show_entries",
        "stream=codec_type,codec_name,sample_rate,channels,duration:format=duration,bit_rate:format_tags=title,artist,album",
        "-of",
        "json",
        input,
    ]);
    crate::no_window(&mut cmd);
    let output = cmd
        .output()
        .map_err(|e| MediaError::Video(format!("ffprobe audio failed: {e}")))?;
    if !output.status.success() {
        return Err(MediaError::Video("ffprobe audio stream unreadable".into()));
    }

    let parsed: FfprobeAudioJson = serde_json::from_slice(&output.stdout)
        .map_err(|e| MediaError::Video(format!("invalid audio ffprobe json: {e}")))?;
    let stream = parsed
        .streams
        .iter()
        .find(|s| s.codec_type.as_deref() == Some("audio"));

    let dur_secs = parsed
        .format
        .as_ref()
        .and_then(|f| f.duration.as_deref())
        .or_else(|| stream.and_then(|s| s.duration.as_deref()))
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
        .max(0.0);

    let bit_rate_kbps = parsed
        .format
        .as_ref()
        .and_then(|f| f.bit_rate.as_deref())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|bps| (bps / 1000) as u32)
        .unwrap_or(0);

    let tags = parsed
        .format
        .as_ref()
        .map(|f| &f.tags)
        .cloned()
        .unwrap_or_default();

    Ok(AudioFileProbe {
        duration_ms: (dur_secs * 1000.0).round() as u64,
        codec: stream
            .and_then(|s| s.codec_name.clone())
            .unwrap_or_default()
            .to_uppercase(),
        sample_rate: stream
            .and_then(|s| s.sample_rate.as_deref())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0),
        channels: stream.and_then(|s| s.channels).unwrap_or(0),
        bit_rate_kbps,
        title: find_tag_ci(&tags, "title"),
        artist: find_tag_ci(&tags, "artist"),
        album: find_tag_ci(&tags, "album"),
    })
}

fn find_tag_ci(tags: &BTreeMap<String, String>, key: &str) -> Option<String> {
    tags.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| !s.is_empty())
}
