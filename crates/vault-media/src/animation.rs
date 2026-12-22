//! Pure-Rust animated GIF / animated WebP frame decoding, non-destructive RGBA rotation/flip,
//! and in-memory PNG encoding (for video frame capture into the vault).

use std::io::Cursor;

use image::{
    AnimationDecoder, Frame, ImageDecoder, ImageEncoder, Limits,
    codecs::{gif::GifDecoder, png::PngEncoder, webp::WebPDecoder},
};

use crate::{
    MediaError,
    image_pipe::{RgbaImageBuf, fit_dimensions, resize_rgba_buf},
};

const MIN_FRAME_DELAY_MS: u64 = 20;
const DEFAULT_FRAME_DELAY_MS: u64 = 100;
const MAX_ANIMATION_MEMORY_BYTES: usize = 128 * 1024 * 1024;
const MAX_ANIMATION_EDGE: u32 = 16_384;

fn animation_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_ANIMATION_EDGE);
    limits.max_image_height = Some(MAX_ANIMATION_EDGE);
    limits.max_alloc = Some(MAX_ANIMATION_MEMORY_BYTES as u64);
    limits
}

/// A single decoded frame of an animated GIF or animated WebP image.
#[derive(Debug, Clone)]
pub struct AnimatedFrame {
    pub rgba: RgbaImageBuf,
    pub delay_ms: u64,
}

/// Decode multi-frame animated GIF or animated WebP from memory into bounded RGBA8 frames.
///
/// Returns `Ok(None)` when the image is static (1 or fewer frames) or not an animated format.
pub fn decode_animation_frames(
    bytes: &[u8],
    mime: &str,
    max_edge: u32,
    max_frames: usize,
) -> Result<Option<Vec<AnimatedFrame>>, MediaError> {
    let cap = max_frames.clamp(2, 240);
    let limits = animation_limits();
    match mime {
        "image/gif" => {
            let mut decoder = GifDecoder::new(Cursor::new(bytes))?;
            decoder.set_limits(limits)?;
            collect_frames(decoder.into_frames(), max_edge, cap)
        }
        "image/webp" => {
            let mut decoder = WebPDecoder::new(Cursor::new(bytes))?;
            decoder.set_limits(limits)?;
            if !decoder.has_animation() {
                return Ok(None);
            }
            collect_frames(decoder.into_frames(), max_edge, cap)
        }
        _ => Ok(None),
    }
}

fn collect_frames(
    frames: image::Frames<'_>,
    max_edge: u32,
    max_frames: usize,
) -> Result<Option<Vec<AnimatedFrame>>, MediaError> {
    let mut out = Vec::new();
    let mut total_bytes: usize = 0;
    for frame_res in frames.take(max_frames) {
        let frame = frame_res?;
        let converted = convert_frame(frame, max_edge)?;
        let next_bytes = total_bytes.saturating_add(converted.rgba.pixels.len());
        if next_bytes > MAX_ANIMATION_MEMORY_BYTES {
            break;
        }
        total_bytes = next_bytes;
        out.push(converted);
    }
    if out.len() <= 1 {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn convert_frame(frame: Frame, max_edge: u32) -> Result<AnimatedFrame, MediaError> {
    let (numer, denom) = frame.delay().numer_denom_ms();
    let raw_ms = if denom == 0 {
        DEFAULT_FRAME_DELAY_MS
    } else {
        u64::from(numer) / u64::from(denom)
    };
    let delay_ms = if raw_ms < MIN_FRAME_DELAY_MS {
        DEFAULT_FRAME_DELAY_MS
    } else {
        raw_ms.min(5_000)
    };

    let img = frame.into_buffer();
    let (w, h) = img.dimensions();
    let expected = (w as usize)
        .checked_mul(h as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| MediaError::Video("animation frame dimensions overflow".into()))?;
    let raw = img.into_raw();
    if raw.len() != expected {
        return Err(MediaError::Video(
            "invalid animation frame buffer length".into(),
        ));
    }
    let raw_buf = RgbaImageBuf {
        width: w,
        height: h,
        pixels: raw,
    };
    let rgba = if max_edge > 0 && w.max(h) > max_edge {
        let (tw, th) = fit_dimensions(w, h, max_edge);
        resize_rgba_buf(&raw_buf, tw, th)?
    } else {
        raw_buf
    };
    Ok(AnimatedFrame { rgba, delay_ms })
}

/// Non-destructively rotate an RGBA8 pixel buffer clockwise by `quarter_turns * 90°`.
pub fn rotate_rgba_cw(buf: &RgbaImageBuf, quarter_turns: u8) -> RgbaImageBuf {
    let turns = quarter_turns % 4;
    if turns == 0 || buf.width == 0 || buf.height == 0 {
        return buf.clone();
    }
    let w = buf.width as usize;
    let h = buf.height as usize;
    let Some(expected_len) = w.checked_mul(h).and_then(|n| n.checked_mul(4)) else {
        return buf.clone();
    };
    if buf.pixels.len() < expected_len {
        return buf.clone();
    }
    let (out_w, out_h) = if turns == 2 { (w, h) } else { (h, w) };
    let mut pixels = vec![0u8; expected_len];

    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = match turns {
                1 => (h - 1 - y, x),
                2 => (w - 1 - x, h - 1 - y),
                _ => (y, w - 1 - x),
            };
            let src = (y * w + x) * 4;
            let dst = (dy * out_w + dx) * 4;
            pixels[dst..dst + 4].copy_from_slice(&buf.pixels[src..src + 4]);
        }
    }
    RgbaImageBuf {
        width: out_w as u32,
        height: out_h as u32,
        pixels,
    }
}

/// Non-destructively flip an RGBA8 pixel buffer horizontally (mirror left <-> right).
pub fn flip_rgba_horizontal(buf: &RgbaImageBuf) -> RgbaImageBuf {
    if buf.width == 0 || buf.height == 0 {
        return buf.clone();
    }
    let w = buf.width as usize;
    let h = buf.height as usize;
    let Some(expected_len) = w.checked_mul(h).and_then(|n| n.checked_mul(4)) else {
        return buf.clone();
    };
    if buf.pixels.len() < expected_len {
        return buf.clone();
    }
    let mut pixels = vec![0u8; expected_len];
    for y in 0..h {
        for x in 0..w {
            let src = (y * w + x) * 4;
            let dst = (y * w + (w - 1 - x)) * 4;
            pixels[dst..dst + 4].copy_from_slice(&buf.pixels[src..src + 4]);
        }
    }
    RgbaImageBuf {
        width: buf.width,
        height: buf.height,
        pixels,
    }
}

/// Encode an RGBA8 pixel buffer into PNG bytes purely in memory (zero plaintext on disk).
pub fn encode_rgba_as_png(buf: &RgbaImageBuf) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    encoder.write_image(
        &buf.pixels,
        buf.width,
        buf.height,
        image::ExtendedColorType::Rgba8,
    )?;
    Ok(out)
}
