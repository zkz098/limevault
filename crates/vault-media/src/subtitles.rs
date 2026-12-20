//! Zero-disk-plaintext embedded subtitle probing, RAM-only SRT extraction, and cue lookup.

use std::process::{Command, Stdio};

use serde::Deserialize;

use crate::MediaError;

/// Metadata describing an embedded subtitle track inside a video container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubtitleTrackInfo {
    /// Zero-based index among subtitle streams (`-map 0:s:<index>`).
    pub index: usize,
    /// Human-readable label (e.g. `"Track 1 · eng"` or `"Track 1 · zh · Chinese"`).
    pub label: String,
}

/// A single timed subtitle cue extracted purely in RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubtitleCue {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

#[derive(Debug, Deserialize)]
struct FfprobeSubJson {
    #[serde(default)]
    streams: Vec<FfprobeSubStream>,
}

#[derive(Debug, Deserialize)]
struct FfprobeSubStream {
    codec_name: Option<String>,
    #[serde(default)]
    tags: std::collections::BTreeMap<String, String>,
}

/// Probe embedded subtitle tracks from an encrypted loopback stream URL.
pub fn probe_subtitle_tracks_from_url(stream_url: &str) -> Vec<SubtitleTrackInfo> {
    let mut cmd = Command::new("ffprobe");
    cmd.args([
        "-v",
        "error",
        "-multiple_requests",
        "1",
        "-select_streams",
        "s",
        "-show_entries",
        "stream=codec_name:stream_tags=language,title",
        "-of",
        "json",
        stream_url,
    ]);
    crate::no_window(&mut cmd);
    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_slice::<FfprobeSubJson>(&output.stdout) else {
        return Vec::new();
    };

    parsed
        .streams
        .into_iter()
        .enumerate()
        .map(|(index, st)| {
            let mut parts = vec![format!("#{}", index + 1)];
            if let Some(lang) = st.tags.get("language").filter(|s| !s.trim().is_empty()) {
                parts.push(lang.trim().to_string());
            }
            if let Some(title) = st.tags.get("title").filter(|s| !s.trim().is_empty()) {
                parts.push(title.trim().to_string());
            } else if let Some(codec) = st.codec_name.filter(|s| !s.trim().is_empty()) {
                parts.push(codec);
            }
            SubtitleTrackInfo {
                index,
                label: parts.join(" · "),
            }
        })
        .collect()
}

/// Extract text subtitle track `track_index` as SRT purely in RAM (zero disk plaintext).
pub fn extract_subtitle_cues_from_url(
    stream_url: &str,
    track_index: usize,
) -> Result<Vec<SubtitleCue>, MediaError> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-multiple_requests",
        "1",
        "-i",
        stream_url,
        "-map",
        &format!("0:s:{track_index}"),
        "-f",
        "srt",
        "pipe:1",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    crate::no_window(&mut cmd);

    let output = cmd
        .output()
        .map_err(|e| MediaError::Video(format!("failed to extract subtitle track: {e}")))?;
    if !output.status.success() {
        return Err(MediaError::Video(
            "subtitle track is bitmap-based or unreadable as text".into(),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_srt(&text))
}

/// Parse SubRip (`.srt`) content into sorted timed cues, stripping simple markup tags.
pub fn parse_srt(raw: &str) -> Vec<SubtitleCue> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut cues = Vec::new();
    for block in normalized.split("\n\n") {
        if let Some(cue) = parse_srt_block(block) {
            cues.push(cue);
        }
    }
    cues.sort_by_key(|c| c.start_ms);
    cues
}

fn parse_srt_block(block: &str) -> Option<SubtitleCue> {
    let mut lines = block.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next()?;
    let timing_line = if first.contains("-->") {
        first
    } else {
        lines.next()?
    };
    let (start_str, end_str) = timing_line.split_once("-->")?;
    let start_ms = parse_srt_timestamp(start_str.trim())?;
    let end_ms = parse_srt_timestamp(end_str.split_whitespace().next()?.trim())?;
    if end_ms < start_ms {
        return None;
    }
    let body: Vec<String> = lines
        .map(strip_subtitle_markup)
        .filter(|s| !s.is_empty())
        .collect();
    if body.is_empty() {
        return None;
    }
    Some(SubtitleCue {
        start_ms,
        end_ms,
        text: body.join("\n"),
    })
}

fn parse_srt_timestamp(ts: &str) -> Option<u64> {
    let (hms, ms_part) = ts.split_once(',').or_else(|| ts.split_once('.'))?;
    let mut parts = hms.split(':');
    let h: u64 = parts.next()?.trim().parse().ok()?;
    let m: u64 = parts.next()?.trim().parse().ok()?;
    let s: u64 = parts.next()?.trim().parse().ok()?;
    let ms: u64 = ms_part
        .trim()
        .chars()
        .take(3)
        .collect::<String>()
        .parse()
        .ok()?;
    Some(((h * 3600 + m * 60 + s) * 1000) + ms)
}

fn strip_subtitle_markup(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_angle = false;
    let mut in_brace = false;
    for ch in line.chars() {
        match ch {
            '<' => in_angle = true,
            '>' if in_angle => in_angle = false,
            '{' => in_brace = true,
            '}' if in_brace => in_brace = false,
            _ if !in_angle && !in_brace => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

/// Find the active subtitle text at playback position `pos_ms`.
///
/// Assumes `cues` is sorted ascending by `start_ms` (as returned by `parse_srt`),
/// using binary search with a small backward window for slightly overlapping cues.
pub fn find_active_cue(cues: &[SubtitleCue], pos_ms: u64) -> Option<&str> {
    let idx = cues.partition_point(|c| c.start_ms <= pos_ms);
    cues[..idx]
        .iter()
        .rev()
        .take(8)
        .find(|c| pos_ms >= c.start_ms && pos_ms <= c.end_ms)
        .map(|c| c.text.as_str())
}
