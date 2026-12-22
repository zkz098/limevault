use std::cell::RefCell;
use std::io::{Cursor, Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use chrono::NaiveDateTime;
use exif::{In, Reader as ExifReader, Tag};
use fast_image_resize::{
    FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer,
    images::{Image as FirImage, ImageRef as FirImageRef},
};
use image::{
    DynamicImage, ImageEncoder, ImageReader, Limits, RgbImage, RgbaImage, codecs::jpeg::JpegEncoder,
};
use vault_store::{DerivativeInput, ImportOptions};

use crate::{MediaError, proc_util::trusted_cmd};

/// Maximum edge (pixels) for gallery grid thumbnails.
pub const THUMBNAIL_MAX_EDGE: u32 = 320;
/// Maximum edge (pixels) for fast lightbox previews.
pub const PREVIEW_MAX_EDGE: u32 = 1600;
/// Maximum edge (pixels) fed into ThumbHash encoder (spec limit is 100x100).
const THUMBHASH_MAX_EDGE: u32 = 100;
const MAX_IMAGE_DECODE_EDGE: u32 = 32_768;
const MAX_IMAGE_DECODE_ALLOC: u64 = 256 * 1024 * 1024;
const MAX_FFMPEG_PNG_BYTES: usize = 64 * 1024 * 1024;

thread_local! {
    static RESIZER: RefCell<Resizer> = RefCell::new(Resizer::new());
}

/// Decoded RGBA8 pixel buffer ready to upload into Slint `SharedPixelBuffer`.
#[derive(Debug, Clone)]
pub struct RgbaImageBuf {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Result of preprocessing an original image prior to encrypted vault storage.
#[derive(Debug, Clone)]
pub struct ProcessedImage {
    pub width: u32,
    pub height: u32,
    pub captured_at_unix: Option<i64>,
    pub thumbhash: Vec<u8>,
    pub thumbnail: DerivativeInput,
    pub preview: Option<DerivativeInput>,
}

impl ProcessedImage {
    pub fn into_import_options(self) -> ImportOptions {
        ImportOptions {
            captured_at_unix: self.captured_at_unix,
            media_dimensions: Some((self.width, self.height)),
            duration_ms: None,
            thumbhash: Some(self.thumbhash),
            thumbnail: Some(self.thumbnail),
            preview: self.preview,
            ..ImportOptions::default()
        }
    }
}

/// Returns true if `mime` is a supported still or animated image format (including HEIC/AVIF/RAW).
pub fn is_supported_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/jpeg"
            | "image/png"
            | "image/webp"
            | "image/gif"
            | "image/bmp"
            | "image/tiff"
            | "image/heic"
            | "image/heif"
            | "image/avif"
            | "image/jxl"
            | "image/x-icon"
            | "image/x-adobe-dng"
            | "image/x-raw"
    )
}

/// Parse EXIF metadata, correct orientation, and generate ThumbHash + 320px thumbnail
/// (+ 1600px preview when the source exceeds 1600px on either side).
///
/// Uses cascading downscale (`original -> 1600px -> 320px -> 100px`), a thread-local
/// `fast_image_resize::Resizer`, and an RGB8 fast path for opaque images (JPEG, etc.).
pub fn process_image_bytes(bytes: &[u8]) -> Result<ProcessedImage, MediaError> {
    let exif_info = parse_exif(bytes);
    let (decoded, orientation_applied) = decode_dynamic_image_memory(bytes)?;
    let oriented = if orientation_applied {
        decoded
    } else {
        apply_orientation(decoded, exif_info.orientation)
    };

    if oriented.color().has_alpha() {
        process_rgba_image(oriented.to_rgba8(), exif_info.captured_at_unix)
    } else {
        process_rgb_image(oriented.to_rgb8(), exif_info.captured_at_unix)
    }
}

fn process_rgb_image(
    rgb: RgbImage,
    captured_at_unix: Option<i64>,
) -> Result<ProcessedImage, MediaError> {
    let (width, height) = rgb.dimensions();

    let (preview_rgb, preview) = if width.max(height) > PREVIEW_MAX_EDGE {
        let (pw, ph) = fit_dimensions(width, height, PREVIEW_MAX_EDGE);
        let scaled = resize_rgb_raw(rgb.as_raw(), width, height, pw, ph, FilterType::Lanczos3)?;
        let jpeg = encode_rgb_as_jpeg(&scaled, pw, ph, 88)?;
        (
            Some((scaled, pw, ph)),
            Some(DerivativeInput {
                mime_type: "image/jpeg".into(),
                width: pw,
                height: ph,
                bytes: jpeg,
            }),
        )
    } else {
        (None, None)
    };

    let (src_bytes, src_w, src_h) = match &preview_rgb {
        Some((buf, pw, ph)) => (buf.as_slice(), *pw, *ph),
        None => (rgb.as_raw().as_slice(), width, height),
    };

    let (thumb_w, thumb_h) = fit_dimensions(width, height, THUMBNAIL_MAX_EDGE);
    let thumb_rgb = resize_rgb_raw(
        src_bytes,
        src_w,
        src_h,
        thumb_w,
        thumb_h,
        FilterType::Lanczos3,
    )?;
    let thumb_jpeg = encode_rgb_as_jpeg(&thumb_rgb, thumb_w, thumb_h, 82)?;
    let thumbnail = DerivativeInput {
        mime_type: "image/jpeg".into(),
        width: thumb_w,
        height: thumb_h,
        bytes: thumb_jpeg,
    };

    let (th_w, th_h) = fit_dimensions(width, height, THUMBHASH_MAX_EDGE);
    let th_rgb = resize_rgb_raw(
        &thumb_rgb,
        thumb_w,
        thumb_h,
        th_w,
        th_h,
        FilterType::Bilinear,
    )?;
    let th_rgba = rgb_to_opaque_rgba(&th_rgb);
    let thumbhash = thumbhash::rgba_to_thumb_hash(th_w as usize, th_h as usize, &th_rgba);

    Ok(ProcessedImage {
        width,
        height,
        captured_at_unix,
        thumbhash,
        thumbnail,
        preview,
    })
}

fn process_rgba_image(
    rgba: RgbaImage,
    captured_at_unix: Option<i64>,
) -> Result<ProcessedImage, MediaError> {
    let (width, height) = rgba.dimensions();

    let (preview_buf, preview) = if width.max(height) > PREVIEW_MAX_EDGE {
        let (pw, ph) = fit_dimensions(width, height, PREVIEW_MAX_EDGE);
        let scaled = resize_rgba_raw(rgba.as_raw(), width, height, pw, ph, FilterType::Lanczos3)?;
        let jpeg = encode_rgba_as_jpeg(&scaled, 88)?;
        (
            Some(scaled),
            Some(DerivativeInput {
                mime_type: "image/jpeg".into(),
                width: pw,
                height: ph,
                bytes: jpeg,
            }),
        )
    } else {
        (None, None)
    };

    let (src_bytes, src_w, src_h) = match &preview_buf {
        Some(buf) => (buf.pixels.as_slice(), buf.width, buf.height),
        None => (rgba.as_raw().as_slice(), width, height),
    };

    let (thumb_w, thumb_h) = fit_dimensions(width, height, THUMBNAIL_MAX_EDGE);
    let thumb_rgba = resize_rgba_raw(
        src_bytes,
        src_w,
        src_h,
        thumb_w,
        thumb_h,
        FilterType::Lanczos3,
    )?;
    let thumb_jpeg = encode_rgba_as_jpeg(&thumb_rgba, 82)?;
    let thumbnail = DerivativeInput {
        mime_type: "image/jpeg".into(),
        width: thumb_w,
        height: thumb_h,
        bytes: thumb_jpeg,
    };

    let (th_w, th_h) = fit_dimensions(width, height, THUMBHASH_MAX_EDGE);
    let th_rgba = resize_rgba_raw(
        &thumb_rgba.pixels,
        thumb_w,
        thumb_h,
        th_w,
        th_h,
        FilterType::Bilinear,
    )?;
    let thumbhash = thumbhash::rgba_to_thumb_hash(th_w as usize, th_h as usize, &th_rgba.pixels);

    Ok(ProcessedImage {
        width,
        height,
        captured_at_unix,
        thumbhash,
        thumbnail,
        preview,
    })
}

/// Decode an image from memory into RGBA8 pixels, honoring EXIF orientation and
/// optionally downscaling with SIMD `fast_image_resize`.
///
/// Supports JPEG/PNG/WebP/GIF/BMP/TIFF via pure Rust, plus HEIC/HEIF/AVIF/JXL/RAW
/// via zero-disk-plaintext `ffmpeg` stdin-pipe or embedded RAW JPEG extraction.
pub fn decode_rgba_for_display(
    bytes: &[u8],
    max_edge: Option<u32>,
) -> Result<RgbaImageBuf, MediaError> {
    let exif_info = parse_exif(bytes);
    let (decoded, orientation_applied) = decode_dynamic_image_memory(bytes)?;
    let oriented = if orientation_applied {
        decoded
    } else {
        apply_orientation(decoded, exif_info.orientation)
    };
    finish_rgba_display(oriented, max_edge)
}

fn load_bounded_image(bytes: &[u8]) -> Result<DynamicImage, image::ImageError> {
    let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DECODE_EDGE);
    limits.max_image_height = Some(MAX_IMAGE_DECODE_EDGE);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC);
    reader.limits(limits);
    reader.decode()
}

fn decode_dynamic_image_memory(bytes: &[u8]) -> Result<(DynamicImage, bool), MediaError> {
    let primary_err = match load_bounded_image(bytes) {
        Ok(img) => return Ok((img, false)),
        Err(e) => e,
    };
    if let Ok(img) = decode_via_ffmpeg_pipe(bytes) {
        return Ok((img, true));
    }
    if let Some(jpeg_slice) = find_largest_embedded_jpeg(bytes)
        && let Ok(img) = load_bounded_image(jpeg_slice)
    {
        return Ok((img, false));
    }
    Err(MediaError::Image(primary_err))
}

fn decode_via_ffmpeg_pipe(bytes: &[u8]) -> Result<DynamicImage, MediaError> {
    let mut cmd = trusted_cmd("ffmpeg")?;
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-i",
        "pipe:0",
        "-frames:v",
        "1",
        "-f",
        "image2pipe",
        "-vcodec",
        "png",
        "pipe:1",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| MediaError::Video(format!("ffmpeg image pipe unavailable: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| MediaError::Video("ffmpeg stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| MediaError::Video("ffmpeg stdout unavailable".into()))?;

    let mut png_bytes = Vec::new();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let _ = stdin.write_all(bytes);
            drop(stdin);
        });
        let _ = stdout
            .take((MAX_FFMPEG_PNG_BYTES + 1) as u64)
            .read_to_end(&mut png_bytes);
    });
    if png_bytes.len() > MAX_FFMPEG_PNG_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(MediaError::Video(
            "ffmpeg decoded image exceeds size cap".into(),
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MediaError::Video("ffmpeg image pipe timed out".into()));
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    };
    if !status.success() || png_bytes.is_empty() {
        return Err(MediaError::Video("ffmpeg failed to decode image".into()));
    }
    Ok(load_bounded_image(&png_bytes)?)
}

/// Pure-Rust fallback for camera RAW containers (CR2/CR3/NEF/ARW/DNG): locates the largest
/// embedded JPEG preview stream (`FF D8 FF ... FF D9`) in memory without touching disk.
fn find_largest_embedded_jpeg(bytes: &[u8]) -> Option<&[u8]> {
    const MIN_PREVIEW_LEN: usize = 8 * 1024;
    let mut best: Option<&[u8]> = None;
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == 0xFF && bytes[i + 1] == 0xD8 && bytes[i + 2] == 0xFF {
            if let Some(end_rel) = bytes[i + 3..].windows(2).position(|w| w == [0xFF, 0xD9]) {
                let end = i + 3 + end_rel + 2;
                let candidate = &bytes[i..end];
                if candidate.len() >= MIN_PREVIEW_LEN
                    && best.is_none_or(|b| candidate.len() > b.len())
                {
                    best = Some(candidate);
                }
                i = end;
                continue;
            }
            break;
        }
        i += 1;
    }
    best
}

/// Fast-path display decoder for internal orientation-normalized derivatives (thumbnails/previews)
/// that do not carry EXIF metadata.
pub fn decode_rgba_no_exif(
    bytes: &[u8],
    max_edge: Option<u32>,
) -> Result<RgbaImageBuf, MediaError> {
    let decoded = load_bounded_image(bytes)?;
    finish_rgba_display(decoded, max_edge)
}

fn finish_rgba_display(
    img: DynamicImage,
    max_edge: Option<u32>,
) -> Result<RgbaImageBuf, MediaError> {
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();

    if let Some(limit) = max_edge
        && w.max(h) > limit
    {
        let (tw, th) = fit_dimensions(w, h, limit);
        return resize_rgba_raw(rgba.as_raw(), w, h, tw, th, FilterType::Lanczos3);
    }

    Ok(RgbaImageBuf {
        width: w,
        height: h,
        pixels: rgba.into_raw(),
    })
}

/// Decode a compact `ThumbHash` byte slice into a small RGBA placeholder buffer.
pub fn decode_thumbhash_rgba(hash: &[u8]) -> Option<RgbaImageBuf> {
    let (w, h, pixels) = thumbhash::thumb_hash_to_rgba(hash).ok()?;
    Some(RgbaImageBuf {
        width: w as u32,
        height: h as u32,
        pixels,
    })
}

/// Compute scaled `(width, height)` fitting within `max_edge` while preserving aspect ratio.
pub fn fit_dimensions(width: u32, height: u32, max_edge: u32) -> (u32, u32) {
    if width == 0 || height == 0 {
        return (1, 1);
    }
    let max_dim = width.max(height);
    if max_dim <= max_edge {
        return (width, height);
    }
    let scale = (max_edge as f64) / (max_dim as f64);
    let new_w = ((width as f64) * scale).round().max(1.0) as u32;
    let new_h = ((height as f64) * scale).round().max(1.0) as u32;
    (new_w, new_h)
}

#[derive(Debug, Default)]
struct ExifInfo {
    orientation: u32,
    captured_at_unix: Option<i64>,
}

fn parse_exif(bytes: &[u8]) -> ExifInfo {
    let mut cursor = Cursor::new(bytes);
    let Ok(exif) = ExifReader::new().read_from_container(&mut cursor) else {
        return ExifInfo {
            orientation: 1,
            captured_at_unix: None,
        };
    };

    let orientation = exif
        .get_field(Tag::Orientation, In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .unwrap_or(1);

    let captured_at_unix = [Tag::DateTimeOriginal, Tag::DateTimeDigitized, Tag::DateTime]
        .into_iter()
        .find_map(|tag| {
            let field = exif.get_field(tag, In::PRIMARY)?;
            let raw = field.display_value().to_string();
            parse_exif_datetime(&raw)
        });

    ExifInfo {
        orientation,
        captured_at_unix,
    }
}

pub fn parse_exif_datetime(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_matches('"');
    NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y:%m:%d %H:%M:%S"))
        .ok()
        .map(|dt| dt.and_utc().timestamp())
}

fn apply_orientation(img: DynamicImage, orientation: u32) -> DynamicImage {
    match orientation {
        2 => img.fliph(),
        3 => img.rotate180(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        6 => img.rotate90(),
        7 => img.rotate270().fliph(),
        8 => img.rotate270(),
        _ => img,
    }
}

fn resize_pixels(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    pixel_type: PixelType,
    filter: FilterType,
) -> Result<Vec<u8>, MediaError> {
    if src_w == dst_w && src_h == dst_h {
        return Ok(src.to_vec());
    }
    let src_view = FirImageRef::new(src_w, src_h, src, pixel_type)
        .map_err(|e| MediaError::Resize(e.to_string()))?;
    let mut dst_image = FirImage::new(dst_w, dst_h, pixel_type);
    let options = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(filter));
    RESIZER.with(|cell| {
        cell.borrow_mut()
            .resize(&src_view, &mut dst_image, &options)
            .map_err(|e| MediaError::Resize(e.to_string()))
    })?;
    Ok(dst_image.into_vec())
}

fn resize_rgb_raw(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    filter: FilterType,
) -> Result<Vec<u8>, MediaError> {
    resize_pixels(src, src_w, src_h, dst_w, dst_h, PixelType::U8x3, filter)
}

pub(crate) fn resize_rgba_buf(
    buf: &RgbaImageBuf,
    dst_w: u32,
    dst_h: u32,
) -> Result<RgbaImageBuf, MediaError> {
    resize_rgba_raw(
        &buf.pixels,
        buf.width,
        buf.height,
        dst_w,
        dst_h,
        FilterType::Lanczos3,
    )
}

fn resize_rgba_raw(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    filter: FilterType,
) -> Result<RgbaImageBuf, MediaError> {
    let pixels = resize_pixels(src, src_w, src_h, dst_w, dst_h, PixelType::U8x4, filter)?;
    Ok(RgbaImageBuf {
        width: dst_w,
        height: dst_h,
        pixels,
    })
}

fn rgb_to_opaque_rgba(rgb: &[u8]) -> Vec<u8> {
    let mut rgba = Vec::with_capacity((rgb.len() / 3) * 4);
    for px in rgb.as_chunks::<3>().0 {
        rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
    }
    rgba
}

fn encode_rgb_as_jpeg(
    rgb: &[u8],
    width: u32,
    height: u32,
    quality: u8,
) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::new();
    let encoder = JpegEncoder::new_with_quality(&mut out, quality);
    encoder.write_image(rgb, width, height, image::ExtendedColorType::Rgb8)?;
    Ok(out)
}

fn encode_rgba_as_jpeg(buf: &RgbaImageBuf, quality: u8) -> Result<Vec<u8>, MediaError> {
    let pixel_count = (buf.width as usize)
        .checked_mul(buf.height as usize)
        .ok_or_else(|| MediaError::Video("image dimensions overflow".into()))?;
    let rgb_len = pixel_count
        .checked_mul(3)
        .ok_or_else(|| MediaError::Video("RGB buffer size overflow".into()))?;
    let rgba_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| MediaError::Video("RGBA buffer size overflow".into()))?;
    if buf.pixels.len() < rgba_len {
        return Err(MediaError::Video("truncated RGBA pixel buffer".into()));
    }
    let mut rgb = Vec::with_capacity(rgb_len);
    for px in buf.pixels[..rgba_len].as_chunks::<4>().0 {
        let a = px[3] as u16;
        let inv = 255 - a;
        let bg = 24u16;
        rgb.push(((px[0] as u16 * a + bg * inv) / 255) as u8);
        rgb.push(((px[1] as u16 * a + bg * inv) / 255) as u8);
        rgb.push(((px[2] as u16 * a + bg * inv) / 255) as u8);
    }
    encode_rgb_as_jpeg(&rgb, buf.width, buf.height, quality)
}
