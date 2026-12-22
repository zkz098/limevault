//! Pure-Rust QR code decoding (`rqrr`) and rendering (`qrcode`) for TOTP/MFA `otpauth://` URIs.

use std::io::Cursor;

use image::{GrayImage, ImageReader, Limits};
use qrcode::{Color as QrColor, QrCode};
use vault_crypto::{OtpConfig, parse_otpauth_uri};

use crate::{MediaError, RgbaImageBuf, encode_rgba_as_png};

/// Render `content` into a crisp square RGBA8 QR code bitmap with a 4-module quiet zone.
pub fn render_qr_rgba(content: &str, module_px: u32) -> Result<RgbaImageBuf, MediaError> {
    let code = QrCode::new(content.as_bytes())
        .map_err(|e| MediaError::Resize(format!("QR encode failed: {e}")))?;
    let modules = code.width() as u32;
    let quiet = 4u32;
    let total_modules = modules.saturating_add(quiet * 2);
    let scale = module_px.clamp(2, 64);
    let size = total_modules
        .checked_mul(scale)
        .ok_or_else(|| MediaError::Resize("QR dimensions overflow".into()))?;
    let buf_len = (size as usize)
        .checked_mul(size as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| MediaError::Resize("QR buffer size overflow".into()))?;
    let mut pixels = vec![255u8; buf_len];

    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx as usize, my as usize)] == QrColor::Dark {
                let x0 = (mx + quiet) * scale;
                let y0 = (my + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        let idx = (((y0 + dy) * size + (x0 + dx)) * 4) as usize;
                        pixels[idx..idx + 4].copy_from_slice(&[18, 22, 26, 255]);
                    }
                }
            }
        }
    }

    Ok(RgbaImageBuf {
        width: size,
        height: size,
        pixels,
    })
}

/// Render `content` into a PNG-encoded QR code image.
pub fn render_qr_png(content: &str, module_px: u32) -> Result<Vec<u8>, MediaError> {
    let rgba = render_qr_rgba(content, module_px)?;
    encode_rgba_as_png(&rgba)
}

/// Decode all QR code payloads found in an in-memory RGBA8 image (e.g. clipboard screenshot).
pub fn decode_qr_from_rgba(rgba: &RgbaImageBuf) -> Result<Vec<String>, MediaError> {
    let expected_len = (rgba.width as usize)
        .checked_mul(rgba.height as usize)
        .and_then(|n| n.checked_mul(4));
    if rgba.width == 0 || rgba.height == 0 || expected_len.is_none_or(|len| rgba.pixels.len() < len)
    {
        return Err(MediaError::Resize("invalid RGBA buffer dimensions".into()));
    }
    let mut gray = GrayImage::new(rgba.width, rgba.height);
    for (i, pixel) in gray.pixels_mut().enumerate() {
        let base = i * 4;
        let r = rgba.pixels[base] as u32;
        let g = rgba.pixels[base + 1] as u32;
        let b = rgba.pixels[base + 2] as u32;
        let a = rgba.pixels[base + 3] as u32;
        // Composite semi-transparent pixels onto white background so transparent QR PNGs decode cleanly
        let luma = (299 * r + 587 * g + 114 * b) / 1000;
        let blended = (luma * a + 255 * (255 - a)) / 255;
        pixel.0[0] = blended as u8;
    }
    Ok(decode_qr_from_gray(&gray))
}

/// Decode all QR code payloads found in encoded image bytes (PNG, JPEG, WebP, BMP, GIF, TIFF).
pub fn decode_qr_from_image_bytes(bytes: &[u8]) -> Result<Vec<String>, MediaError> {
    let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(128 * 1024 * 1024);
    reader.limits(limits);
    let dyn_img = reader.decode()?;
    let rgba = dyn_img.to_rgba8();
    let buf = RgbaImageBuf {
        width: rgba.width(),
        height: rgba.height(),
        pixels: rgba.into_raw(),
    };
    decode_qr_from_rgba(&buf)
}

/// Decode the first valid `otpauth://` TOTP/HOTP configuration from an RGBA8 image.
pub fn decode_otpauth_from_rgba(rgba: &RgbaImageBuf) -> Result<(String, OtpConfig), MediaError> {
    let payloads = decode_qr_from_rgba(rgba)?;
    extract_first_otpauth(&payloads)
}

/// Decode the first valid `otpauth://` TOTP/HOTP configuration from encoded image bytes.
pub fn decode_otpauth_from_image_bytes(bytes: &[u8]) -> Result<(String, OtpConfig), MediaError> {
    let payloads = decode_qr_from_image_bytes(bytes)?;
    extract_first_otpauth(&payloads)
}

fn decode_qr_from_gray(gray: &GrayImage) -> Vec<String> {
    let mut prepared = rqrr::PreparedImage::prepare(gray.clone());
    let mut out = decode_grids(&mut prepared);
    if !out.is_empty() {
        return out;
    }
    // Retry with inverted luminance for dark-mode screenshots (white QR on dark background)
    let mut inverted = gray.clone();
    for p in inverted.pixels_mut() {
        p.0[0] = 255u8.saturating_sub(p.0[0]);
    }
    let mut prepared_inv = rqrr::PreparedImage::prepare(inverted);
    out = decode_grids(&mut prepared_inv);
    out
}

fn decode_grids(prepared: &mut rqrr::PreparedImage<GrayImage>) -> Vec<String> {
    let mut results = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode()
            && !content.trim().is_empty()
        {
            results.push(content);
        }
    }
    results
}

fn extract_first_otpauth(payloads: &[String]) -> Result<(String, OtpConfig), MediaError> {
    if payloads.is_empty() {
        return Err(MediaError::Resize(
            "no QR code detected in the image".into(),
        ));
    }
    for payload in payloads {
        if let Ok(cfg) = parse_otpauth_uri(payload) {
            return Ok((payload.clone(), cfg));
        }
    }
    Err(MediaError::Resize(
        "QR code detected, but it is not a valid otpauth:// TOTP/HOTP URI".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_encode_and_decode_otpauth_roundtrip_normal_and_inverted() {
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        let png = render_qr_png(uri, 6).unwrap();
        let (decoded_uri, cfg) = decode_otpauth_from_image_bytes(&png).unwrap();
        assert_eq!(decoded_uri, uri);
        assert_eq!(cfg.issuer, "GitHub");
        assert_eq!(cfg.account_name, "alice@example.com");
        assert_eq!(cfg.digits, 6);
        assert_eq!(cfg.period, 30);

        // Dark-mode inverted QR screenshot should also decode cleanly
        let mut rgba = render_qr_rgba(uri, 6).unwrap();
        for px in rgba.pixels.as_chunks_mut::<4>().0 {
            px[0] = 255 - px[0];
            px[1] = 255 - px[1];
            px[2] = 255 - px[2];
        }
        let (inv_uri, _) = decode_otpauth_from_rgba(&rgba).unwrap();
        assert_eq!(inv_uri, uri);
    }
}
