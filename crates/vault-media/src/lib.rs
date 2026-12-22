//! Photo & encrypted zero-disk-plaintext video streaming pipeline for LimeVault.
//!
//! - Photos: pure-Rust EXIF parsing, orientation correction, SIMD `fast_image_resize`
//!   320px thumbnail / 1600px preview generation, and `ThumbHash` placeholders.
//! - Videos: `ffprobe` metadata + poster keyframe thumbnail extraction on import, and
//!   memory-only `EncryptedRangeServer` + seeking `EncryptedVideoSession` playback.

pub mod animation;
pub mod audio;
#[cfg(feature = "audio-cpal")]
pub mod audio_cpal;
pub mod audio_file;
pub mod audio_player;
pub mod batch;
pub mod batch_scan;
pub mod exif_meta;
pub mod image_pipe;
pub mod pdf_pipe;
mod pdf_writer;
pub mod perceptual;
mod proc_util;
pub mod qr;
pub mod range_server;
pub mod recovery_pdf;
pub mod subtitles;
pub mod video;

use std::fs;
use std::path::Path;

use thiserror::Error;
use vault_store::{FileRecord, ImportOptions, StoreError, Vault, guess_mime};

pub use animation::{
    AnimatedFrame, decode_animation_frames, encode_rgba_as_png, flip_rgba_horizontal,
    rotate_rgba_cw,
};
pub use audio::{
    AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AudioGainState, AudioMasterClock, FrameSyncAction,
    PcmAudioFeeder,
};
pub use audio_file::{
    AudioFileProbe, EncryptedAudioSession, extract_audio_cover_path, is_supported_audio_mime,
    probe_audio_path,
};
pub use audio_player::AudioPlaybackHandle;
pub use batch::{
    BatchAlbumMode, BatchImportOptions, BatchImportSummary, BatchProgress, PostImportAction,
    ScanOptions, ScanResult, ScannedImportItem, SourceScanSummary, cleanup_source_file,
    compute_file_blake3, default_batch_concurrency, is_media_path, parse_tag_list,
    run_batch_import, scan_import_sources,
};
pub use exif_meta::{ExifDetails, extract_exif_details};
pub use image_pipe::{
    PREVIEW_MAX_EDGE, ProcessedImage, RgbaImageBuf, THUMBNAIL_MAX_EDGE, decode_rgba_for_display,
    decode_rgba_no_exif, decode_thumbhash_rgba, fit_dimensions, is_supported_image_mime,
    process_image_bytes,
};
pub use pdf_pipe::{
    PdfInfo, extract_pdf_preview_text, has_pdftoppm, inspect_pdf_bytes, render_pdf_page_rgba,
};
pub use perceptual::{
    SimilarScanReport, compute_perceptual_hash_bytes, compute_perceptual_hash_rgba,
    scan_similar_photos,
};
pub use qr::{
    decode_otpauth_from_image_bytes, decode_otpauth_from_rgba, decode_qr_from_image_bytes,
    decode_qr_from_rgba, render_qr_png, render_qr_rgba,
};
pub use range_server::EncryptedRangeServer;
pub use recovery_pdf::{
    MfaBackupItem, RecoveryKitPdfOptions, generate_mfa_backup_pdf, generate_recovery_kit_pdf,
    generate_shamir_shares_pdf, mfa_backup_items_from_secrets,
};
pub use subtitles::{
    SubtitleCue, SubtitleTrackInfo, extract_subtitle_cues_from_url, find_active_cue, parse_srt,
    probe_subtitle_tracks_from_url,
};
pub use video::{
    EncryptedVideoSession, VideoFrame, VideoFrameReader, VideoProbe, VideoStreamConfig,
    extract_video_poster_path, format_duration_ms, is_supported_video_mime, probe_video_path,
};

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("image decode/encode error: {0}")]
    Image(#[from] image::ImageError),

    #[error("resize error: {0}")]
    Resize(String),

    #[error("video pipeline error: {0}")]
    Video(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("vault store error: {0}")]
    Store(Box<StoreError>),
}

impl From<StoreError> for MediaError {
    fn from(e: StoreError) -> Self {
        Self::Store(Box::new(e))
    }
}

pub(crate) fn no_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

/// Import a local file into `vault`, automatically preprocessing photos (EXIF + ThumbHash
/// + encrypted thumbnail/preview) and videos (duration + dimensions + encrypted keyframe poster).
pub fn import_media_file(
    vault: &Vault,
    source_path: impl AsRef<Path>,
    virtual_path: Option<&str>,
) -> Result<FileRecord, MediaError> {
    let rec = prepare_media_file(vault, source_path, virtual_path)?;
    vault.commit_file_records(std::slice::from_ref(&rec))?;
    Ok(rec)
}

/// Preprocess and encrypt a local file into CAS without committing the `redb` index entry.
/// Safe to execute in parallel across worker threads; finalize with [`Vault::commit_file_records`].
pub fn prepare_media_file(
    vault: &Vault,
    source_path: impl AsRef<Path>,
    virtual_path: Option<&str>,
) -> Result<FileRecord, MediaError> {
    let src = source_path.as_ref();
    let mime = guess_mime(src);

    if is_supported_image_mime(&mime) {
        let meta = fs::metadata(src)?;
        if meta.len() > 256 * 1024 * 1024 {
            return Err(MediaError::Video(
                "image file exceeds 256 MiB import memory limit".into(),
            ));
        }
        let bytes = fs::read(src)?;
        return prepare_image_from_bytes(vault, src, virtual_path, mime, &bytes);
    }

    if is_supported_video_mime(&mime) {
        let options = build_video_import_options(src);
        let rec = vault.prepare_file_with_options(src, virtual_path, options)?;
        return Ok(rec);
    }

    if is_supported_audio_mime(&mime) {
        let options = build_audio_import_options(src);
        let rec = vault.prepare_file_with_options(src, virtual_path, options)?;
        return Ok(rec);
    }

    let rec = vault.prepare_file_with_options(src, virtual_path, ImportOptions::default())?;
    Ok(rec)
}

/// Encode an in-memory RGBA8 video frame as PNG, generate encrypted thumbnails/ThumbHash,
/// and commit it directly into `vault` with zero plaintext written to disk.
pub fn import_rgba_frame_to_vault(
    vault: &Vault,
    virtual_path: &str,
    frame: &RgbaImageBuf,
) -> Result<FileRecord, MediaError> {
    let png = encode_rgba_as_png(frame)?;
    let mut options = process_image_bytes(&png)
        .map(ProcessedImage::into_import_options)
        .unwrap_or_default();
    options.size_hint = Some(png.len() as u64);
    let rec = vault.prepare_reader_with_options(
        virtual_path.to_string(),
        "image/png".to_string(),
        png.as_slice(),
        options,
    )?;
    vault.commit_file_records(std::slice::from_ref(&rec))?;
    Ok(rec)
}

/// Encrypt and commit arbitrary in-memory file bytes directly into `vault` with zero plaintext
/// written to disk. Automatically generates EXIF/ThumbHash/thumbnails when `mime_type` is an image.
pub fn import_bytes_to_vault(
    vault: &Vault,
    virtual_path: &str,
    mime_type: &str,
    bytes: &[u8],
) -> Result<FileRecord, MediaError> {
    let mut options = if is_supported_image_mime(mime_type) {
        process_image_bytes(bytes)
            .map(ProcessedImage::into_import_options)
            .unwrap_or_default()
    } else {
        ImportOptions::default()
    };
    options.size_hint = Some(bytes.len() as u64);
    let rec = vault.prepare_reader_with_options(
        virtual_path.to_string(),
        mime_type.to_string(),
        bytes,
        options,
    )?;
    vault.commit_file_records(std::slice::from_ref(&rec))?;
    Ok(rec)
}

pub(crate) fn prepare_image_from_bytes(
    vault: &Vault,
    src: &Path,
    virtual_path: Option<&str>,
    mime: String,
    bytes: &[u8],
) -> Result<FileRecord, MediaError> {
    let options = process_image_bytes(bytes)
        .map(ProcessedImage::into_import_options)
        .unwrap_or_default();
    prepare_with_default_vpath(vault, src, virtual_path, mime, bytes, options)
}

fn prepare_with_default_vpath(
    vault: &Vault,
    src: &Path,
    virtual_path: Option<&str>,
    mime: String,
    bytes: &[u8],
    mut options: ImportOptions,
) -> Result<FileRecord, MediaError> {
    let default_name = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed");
    let vpath = virtual_path
        .map(str::to_string)
        .unwrap_or_else(|| format!("/{default_name}"));
    if options.size_hint.is_none() {
        options.size_hint = Some(bytes.len() as u64);
    }
    Ok(vault.prepare_reader_with_options(vpath, mime, bytes, options)?)
}

fn build_video_import_options(src: &Path) -> ImportOptions {
    let Ok(probe) = probe_video_path(src) else {
        return ImportOptions::default();
    };
    let seek_secs = ((probe.duration_ms as f64) / 1000.0 * 0.1).min(2.0);
    let poster_opts = extract_video_poster_path(src, seek_secs)
        .or_else(|_| extract_video_poster_path(src, 0.0))
        .ok()
        .and_then(|png| process_image_bytes(&png).ok());

    let mut opts = poster_opts
        .map(ProcessedImage::into_import_options)
        .unwrap_or_default();
    opts.media_dimensions = Some((probe.width, probe.height));
    opts.duration_ms = Some(probe.duration_ms);
    opts
}

fn build_audio_import_options(src: &Path) -> ImportOptions {
    let probe = probe_audio_path(src).ok();
    let cover_opts = extract_audio_cover_path(src)
        .ok()
        .and_then(|png| process_image_bytes(&png).ok());

    let mut opts = cover_opts
        .map(ProcessedImage::into_import_options)
        .unwrap_or_default();
    if let Some(p) = probe
        && p.duration_ms > 0
    {
        opts.duration_ms = Some(p.duration_ms);
    }
    opts
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};
    use std::net::TcpStream;
    use std::process::Command;
    use std::sync::Arc;

    use image::{DynamicImage, ImageFormat, RgbImage};
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    fn synthetic_png(w: u32, h: u32) -> Vec<u8> {
        let img = RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([
                ((x * 255) / w.max(1)) as u8,
                ((y * 255) / h.max(1)) as u8,
                160,
            ])
        });
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn process_large_image_generates_thumbhash_thumbnail_and_preview() {
        let png = synthetic_png(2000, 1000);
        let processed = process_image_bytes(&png).unwrap();

        assert_eq!(processed.width, 2000);
        assert_eq!(processed.height, 1000);
        assert!(!processed.thumbhash.is_empty());

        let placeholder = decode_thumbhash_rgba(&processed.thumbhash).expect("decode thumbhash");
        assert!(placeholder.width > 0 && placeholder.height > 0);
        assert_eq!(
            placeholder.pixels.len(),
            (placeholder.width * placeholder.height * 4) as usize
        );

        assert_eq!(processed.thumbnail.width, 320);
        assert_eq!(processed.thumbnail.height, 160);
        let thumb_rgba = decode_rgba_for_display(&processed.thumbnail.bytes, None).unwrap();
        assert_eq!((thumb_rgba.width, thumb_rgba.height), (320, 160));

        let prev = processed.preview.expect("preview should be generated");
        assert_eq!((prev.width, prev.height), (1600, 800));
    }

    #[test]
    fn import_media_file_integrates_end_to_end_with_vault() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("sunset.png");
        fs::write(&src_path, synthetic_png(800, 600)).unwrap();

        let vault_dir = dir.path().join("vault");
        let (vault, _) =
            Vault::init(&vault_dir, b"media-pw", Argon2Params::fast_for_tests()).unwrap();

        let rec = import_media_file(&vault, &src_path, None).unwrap();
        assert_eq!(rec.mime_type, "image/png");
        let media = rec.media.as_ref().expect("media meta");
        assert_eq!((media.width, media.height), (800, 600));
        assert!(media.thumbhash.is_some());
        assert!(media.thumbnail.is_some());
        assert!(media.preview.is_none());

        let thumb_bytes = vault
            .read_asset_bytes(media.thumbnail.as_ref().unwrap())
            .unwrap();
        let rgba = decode_rgba_for_display(&thumb_bytes, None).unwrap();
        assert_eq!((rgba.width, rgba.height), (320, 240));
        assert!(vault.verify_all().unwrap().is_ok());
    }

    #[test]
    fn exif_datetime_parser_handles_standard_formats() {
        assert_eq!(
            image_pipe::parse_exif_datetime("2026:05:10 14:30:00"),
            image_pipe::parse_exif_datetime("2026-05-10 14:30:00")
        );
        assert!(image_pipe::parse_exif_datetime("2026:05:10 14:30:00").is_some());
        assert!(image_pipe::parse_exif_datetime("invalid").is_none());
    }

    #[test]
    fn encrypted_range_server_serves_exact_ranges_and_blocks_bad_tokens() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"range-pw", Argon2Params::fast_for_tests()).unwrap();
        let vault = Arc::new(vault);

        let payload: Vec<u8> = (0..(600 * 1024u32))
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();
        let rec = vault
            .import_reader("/clip.mp4", "video/mp4", payload.as_slice())
            .unwrap();

        let server = EncryptedRangeServer::start(Arc::clone(&vault), rec.uuid()).unwrap();
        let path = server
            .url()
            .strip_prefix(&format!("http://{}", server.addr()))
            .unwrap()
            .to_string();

        // 1. Authenticated Range request across chunk boundary returns exact decrypted slice
        let mut conn = TcpStream::connect(server.addr()).unwrap();
        write!(
            conn,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nRange: bytes=300000-304095\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).unwrap();
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = String::from_utf8_lossy(&resp[..split]);
        assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
        assert_eq!(&resp[split + 4..], &payload[300_000..304_096]);

        // 2. Unauthorized path token receives 403 Forbidden
        let mut bad = TcpStream::connect(server.addr()).unwrap();
        write!(
            bad,
            "GET /wrong-token/stream HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut bad_resp = String::new();
        bad.read_to_string(&mut bad_resp).unwrap();
        assert!(bad_resp.starts_with("HTTP/1.1 403 Forbidden"));
    }

    #[test]
    fn encrypted_video_import_stream_and_seek_end_to_end() {
        // Skip gracefully only if ffmpeg binary is absent in a minimal CI container
        if Command::new("ffmpeg").arg("-version").output().is_err() {
            return;
        }

        let dir = tempdir().unwrap();
        let mp4_path = dir.path().join("sample.mp4");
        let status = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=duration=2:size=320x240:rate=15",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                "-y",
            ])
            .arg(&mp4_path)
            .status()
            .unwrap();
        assert!(status.success(), "failed to generate synthetic mp4");

        let vault_dir = dir.path().join("vault");
        let (vault, _) =
            Vault::init(&vault_dir, b"vid-pw", Argon2Params::fast_for_tests()).unwrap();
        let vault = Arc::new(vault);

        // Import extracts duration, dimensions, ThumbHash, and encrypted poster thumbnail
        let rec = import_media_file(&vault, &mp4_path, None).unwrap();
        assert_eq!(rec.mime_type, "video/mp4");
        let media = rec.media.as_ref().expect("video media metadata");
        assert_eq!((media.width, media.height), (320, 240));
        assert!(media.duration_ms.unwrap_or(0) >= 1800);
        assert!(media.thumbhash.is_some());
        assert!(media.thumbnail.is_some());

        // Stream directly from encrypted chunks (zero plaintext on disk)
        let session = EncryptedVideoSession::open(Arc::clone(&vault), rec.uuid()).unwrap();
        assert_eq!(session.probe().width, 320);
        assert_eq!(session.probe().height, 240);

        let mut reader = session
            .spawn_stream_from(0, VideoStreamConfig::default())
            .unwrap();
        let f0 = reader.next_frame().expect("first video frame");
        let f1 = reader.next_frame().expect("second video frame");
        assert_eq!((f0.rgba.width, f0.rgba.height), (320, 240));
        assert!(f1.pts_ms > f0.pts_ms);
        drop(reader);

        // Seek to 1000ms and decode directly from middle of encrypted video
        let mut seek_reader = session
            .spawn_stream_from(1000, VideoStreamConfig::default())
            .unwrap();
        let fs = seek_reader.next_frame().expect("seeked frame");
        assert!(fs.pts_ms >= 1000);
        assert_eq!((fs.rgba.width, fs.rgba.height), (320, 240));
    }

    #[test]
    fn audio_master_clock_and_pcm_feeder_stream_from_encrypted_video() {
        // 1. Unit-test AudioMasterClock A/V sync decisions & gain state
        let clock = AudioMasterClock::new(48_000, 2);
        assert!(clock.clock_ms().is_none());
        clock.reset(1000, true);
        assert_eq!(clock.clock_ms(), Some(1000));
        // Advance 0.5 seconds (48000 stereo frames * 2 channels / 2 = 48000 interleaved samples)
        clock.advance_samples(48_000);
        assert_eq!(clock.clock_ms(), Some(1500));
        assert_eq!(clock.sync_decision(1502), Some(FrameSyncAction::PresentNow));
        assert!(matches!(
            clock.sync_decision(1550),
            Some(FrameSyncAction::Wait(_))
        ));
        assert_eq!(clock.sync_decision(1400), Some(FrameSyncAction::DropFrame));

        let gain = AudioGainState::new(0.75, false);
        assert!((gain.effective_gain() - 0.75).abs() < 1e-6);
        gain.set_muted(true);
        assert_eq!(gain.effective_gain(), 0.0);

        // 2. End-to-end PCM audio feeder test over an encrypted MP4 with 440Hz sine audio track
        if Command::new("ffmpeg").arg("-version").output().is_err() {
            return;
        }
        let dir = tempdir().unwrap();
        let mp4_path = dir.path().join("av_sample.mp4");
        let status = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=duration=1:size=160x120:rate=10",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=1",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-movflags",
                "+faststart",
                "-y",
            ])
            .arg(&mp4_path)
            .status()
            .unwrap();
        assert!(status.success());

        let (vault, _) = Vault::init(
            dir.path().join("vault"),
            b"av-pw",
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let vault = Arc::new(vault);
        let rec = import_media_file(&vault, &mp4_path, None).unwrap();

        let session = EncryptedVideoSession::open(Arc::clone(&vault), rec.uuid()).unwrap();
        assert!(session.probe().has_audio, "audio stream should be detected");

        let (_feeder, mut cons) = PcmAudioFeeder::spawn(&session.stream_url(), 0).unwrap();
        use ringbuf::traits::Consumer;
        let mut collected = Vec::new();
        for _ in 0..200 {
            while let Some(s) = cons.try_pop() {
                collected.push(s);
            }
            if collected.len() >= 4096 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            collected.len() >= 4096,
            "expected decoded PCM samples from encrypted stream, got {}",
            collected.len()
        );
        assert!(
            collected.iter().any(|s| s.abs() > 0.01),
            "expected non-silent 440Hz sine PCM waveform"
        );
    }
}
