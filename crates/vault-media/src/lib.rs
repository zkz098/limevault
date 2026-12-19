//! Pure-Rust photo processing & display decoding pipeline for Private Vault.
//!
//! Responsibilities:
//! - EXIF parsing (`DateTimeOriginal` capture timestamp + `Orientation` auto-correction)
//! - High-speed SIMD resizing (`fast_image_resize`)
//! - 320px encrypted thumbnail & 1600px encrypted display preview generation
//! - Compact ~25-byte `ThumbHash` generation & instant RGBA placeholder decoding
//! - Zero-disk-plaintext memory RGBA decoding for Slint UI rendering

use std::fs;
use std::io::Cursor;
use std::path::Path;

use chrono::NaiveDateTime;
use exif::{In, Reader as ExifReader, Tag};
use fast_image_resize::{
    FilterType, ResizeAlg, ResizeOptions, Resizer,
    images::{Image as FirImage, ImageRef as FirImageRef},
};
use image::{DynamicImage, ImageEncoder, RgbaImage, codecs::jpeg::JpegEncoder};
use thiserror::Error;
use vault_store::{DerivativeInput, FileRecord, ImportOptions, StoreError, Vault, guess_mime};

/// Maximum edge (pixels) for gallery grid thumbnails.
pub const THUMBNAIL_MAX_EDGE: u32 = 320;
/// Maximum edge (pixels) for fast lightbox previews.
pub const PREVIEW_MAX_EDGE: u32 = 1600;
/// Maximum edge (pixels) fed into ThumbHash encoder (spec limit is 100x100).
const THUMBHASH_MAX_EDGE: u32 = 100;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("image decode/encode error: {0}")]
    Image(#[from] image::ImageError),

    #[error("resize error: {0}")]
    Resize(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("vault store error: {0}")]
    Store(#[from] StoreError),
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
            thumbhash: Some(self.thumbhash),
            thumbnail: Some(self.thumbnail),
            preview: self.preview,
        }
    }
}

/// Returns true if `mime` is an image format supported by the pure-Rust decoder.
pub fn is_supported_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/jpeg" | "image/png" | "image/webp" | "image/gif" | "image/bmp" | "image/tiff"
    )
}

/// Parse EXIF metadata, correct orientation, and generate ThumbHash + 320px thumbnail
/// (+ 1600px preview when the source exceeds 1600px on either side).
pub fn process_image_bytes(bytes: &[u8]) -> Result<ProcessedImage, MediaError> {
    let exif_info = parse_exif(bytes);
    let decoded = image::load_from_memory(bytes)?;
    let oriented = apply_orientation(decoded, exif_info.orientation);
    let rgba = oriented.to_rgba8();
    let (width, height) = rgba.dimensions();

    // 1. ThumbHash (~25 bytes, decoded in <0.1ms as instant blur placeholder)
    let (th_w, th_h) = fit_dimensions(width, height, THUMBHASH_MAX_EDGE);
    let th_rgba = resize_rgba(&rgba, th_w, th_h, FilterType::Bilinear)?;
    let thumbhash = thumbhash::rgba_to_thumb_hash(th_w as usize, th_h as usize, &th_rgba.pixels);

    // 2. 320px JPEG thumbnail (quality 82)
    let (thumb_w, thumb_h) = fit_dimensions(width, height, THUMBNAIL_MAX_EDGE);
    let thumb_rgba = resize_rgba(&rgba, thumb_w, thumb_h, FilterType::Lanczos3)?;
    let thumb_jpeg = encode_rgba_as_jpeg(&thumb_rgba, 82)?;
    let thumbnail = DerivativeInput {
        mime_type: "image/jpeg".into(),
        width: thumb_w,
        height: thumb_h,
        bytes: thumb_jpeg,
    };

    // 3. 1600px JPEG display preview (only for large images)
    let preview = if width.max(height) > PREVIEW_MAX_EDGE {
        let (prev_w, prev_h) = fit_dimensions(width, height, PREVIEW_MAX_EDGE);
        let prev_rgba = resize_rgba(&rgba, prev_w, prev_h, FilterType::Lanczos3)?;
        let prev_jpeg = encode_rgba_as_jpeg(&prev_rgba, 88)?;
        Some(DerivativeInput {
            mime_type: "image/jpeg".into(),
            width: prev_w,
            height: prev_h,
            bytes: prev_jpeg,
        })
    } else {
        None
    };

    Ok(ProcessedImage {
        width,
        height,
        captured_at_unix: exif_info.captured_at_unix,
        thumbhash,
        thumbnail,
        preview,
    })
}

/// Decode an image from memory into RGBA8 pixels, honoring EXIF orientation and
/// optionally downscaling with SIMD `fast_image_resize`.
pub fn decode_rgba_for_display(
    bytes: &[u8],
    max_edge: Option<u32>,
) -> Result<RgbaImageBuf, MediaError> {
    let exif_info = parse_exif(bytes);
    let decoded = image::load_from_memory(bytes)?;
    let oriented = apply_orientation(decoded, exif_info.orientation);
    let rgba = oriented.to_rgba8();
    let (w, h) = rgba.dimensions();

    if let Some(limit) = max_edge {
        if w.max(h) > limit {
            let (tw, th) = fit_dimensions(w, h, limit);
            return resize_rgba(&rgba, tw, th, FilterType::Lanczos3);
        }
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

/// Import a local file into `vault`, automatically running the image preprocessing pipeline
/// (EXIF + ThumbHash + encrypted thumbnail + encrypted preview) when it is a supported photo.
pub fn import_media_file(
    vault: &Vault,
    source_path: impl AsRef<Path>,
    virtual_path: Option<&str>,
) -> Result<FileRecord, MediaError> {
    let src = source_path.as_ref();
    let mime = guess_mime(src);

    if is_supported_image_mime(&mime) {
        let bytes = fs::read(src)?;
        let options = match process_image_bytes(&bytes) {
            Ok(processed) => processed.into_import_options(),
            // Fall back to raw import if the image bytes are non-standard or partially malformed
            Err(_) => ImportOptions::default(),
        };
        let default_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed");
        let vpath = virtual_path
            .map(str::to_string)
            .unwrap_or_else(|| format!("/{default_name}"));
        let rec = vault.import_reader_with_options(vpath, mime, bytes.as_slice(), options)?;
        Ok(rec)
    } else {
        let rec = vault.import_file(src, virtual_path)?;
        Ok(rec)
    }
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

fn parse_exif_datetime(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_matches('"');
    // Standard EXIF format: "YYYY-MM-DD HH:MM:SS" (kamadak-exif display_value) or "YYYY:MM:DD HH:MM:SS"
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

fn fit_dimensions(width: u32, height: u32, max_edge: u32) -> (u32, u32) {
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

fn resize_rgba(
    src: &RgbaImage,
    dst_w: u32,
    dst_h: u32,
    filter: FilterType,
) -> Result<RgbaImageBuf, MediaError> {
    let (src_w, src_h) = src.dimensions();
    if src_w == dst_w && src_h == dst_h {
        return Ok(RgbaImageBuf {
            width: src_w,
            height: src_h,
            pixels: src.as_raw().clone(),
        });
    }

    let src_view = FirImageRef::new(
        src_w,
        src_h,
        src.as_raw(),
        fast_image_resize::PixelType::U8x4,
    )
    .map_err(|e| MediaError::Resize(e.to_string()))?;

    let mut dst_image = FirImage::new(dst_w, dst_h, fast_image_resize::PixelType::U8x4);
    let mut resizer = Resizer::new();
    let options = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(filter));
    resizer
        .resize(&src_view, &mut dst_image, &options)
        .map_err(|e| MediaError::Resize(e.to_string()))?;

    Ok(RgbaImageBuf {
        width: dst_w,
        height: dst_h,
        pixels: dst_image.into_vec(),
    })
}

fn encode_rgba_as_jpeg(buf: &RgbaImageBuf, quality: u8) -> Result<Vec<u8>, MediaError> {
    // Convert RGBA -> RGB (compositing over dark neutral background for transparent PNGs/WebPs)
    let mut rgb = Vec::with_capacity((buf.width * buf.height * 3) as usize);
    for px in buf.pixels.chunks_exact(4) {
        let a = px[3] as u16;
        let inv = 255 - a;
        let bg = 24u16;
        rgb.push(((px[0] as u16 * a + bg * inv) / 255) as u8);
        rgb.push(((px[1] as u16 * a + bg * inv) / 255) as u8);
        rgb.push(((px[2] as u16 * a + bg * inv) / 255) as u8);
    }

    let mut out = Vec::new();
    let encoder = JpegEncoder::new_with_quality(&mut out, quality);
    encoder.write_image(&rgb, buf.width, buf.height, image::ExtendedColorType::Rgb8)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use image::{ImageFormat, RgbImage};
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

        // ThumbHash decodes cleanly to a small RGBA buffer
        let placeholder = decode_thumbhash_rgba(&processed.thumbhash).expect("decode thumbhash");
        assert!(placeholder.width > 0 && placeholder.height > 0);
        assert_eq!(
            placeholder.pixels.len(),
            (placeholder.width * placeholder.height * 4) as usize
        );

        // Thumbnail preserves 2:1 aspect ratio at 320x160
        assert_eq!(processed.thumbnail.width, 320);
        assert_eq!(processed.thumbnail.height, 160);
        let thumb_rgba = decode_rgba_for_display(&processed.thumbnail.bytes, None).unwrap();
        assert_eq!((thumb_rgba.width, thumb_rgba.height), (320, 160));

        // Preview generated because 2000 > 1600, preserves 2:1 aspect ratio at 1600x800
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
        assert!(media.preview.is_none()); // 800 <= 1600

        // Decrypt thumbnail in memory and decode to RGBA
        let thumb_bytes = vault
            .read_asset_bytes(media.thumbnail.as_ref().unwrap())
            .unwrap();
        let rgba = decode_rgba_for_display(&thumb_bytes, None).unwrap();
        assert_eq!((rgba.width, rgba.height), (320, 240));

        // Full vault verification passes
        assert!(vault.verify_all().unwrap().is_ok());
    }

    #[test]
    fn exif_datetime_parser_handles_standard_formats() {
        assert_eq!(
            parse_exif_datetime("2026:05:10 14:30:00"),
            parse_exif_datetime("2026-05-10 14:30:00")
        );
        assert!(parse_exif_datetime("2026:05:10 14:30:00").is_some());
        assert!(parse_exif_datetime("invalid").is_none());
    }
}
