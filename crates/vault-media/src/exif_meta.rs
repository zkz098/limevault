//! Rich EXIF metadata extraction (camera, lens, exposure triangle, capture time, GPS)
//! powered by pure-Rust `kamadak-exif`.

use std::io::Cursor;

use exif::{Exif, In, Reader as ExifReader, Tag, Value};

/// Structured camera & photo metadata extracted from EXIF headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExifDetails {
    pub camera: Option<String>,
    pub lens: Option<String>,
    pub exposure: Option<String>,
    pub captured_at: Option<String>,
    pub software: Option<String>,
    pub orientation: u32,
    pub gps_coords: Option<String>,
}

impl ExifDetails {
    pub fn has_details(&self) -> bool {
        self.camera.is_some()
            || self.lens.is_some()
            || self.exposure.is_some()
            || self.captured_at.is_some()
            || self.software.is_some()
            || self.gps_coords.is_some()
    }
}

/// Extract structured EXIF details from raw image bytes (JPEG, TIFF, HEIC, DNG, WebP, PNG).
pub fn extract_exif_details(bytes: &[u8]) -> ExifDetails {
    let mut cursor = Cursor::new(bytes);
    let Ok(exif) = ExifReader::new().read_from_container(&mut cursor) else {
        return ExifDetails {
            orientation: 1,
            ..ExifDetails::default()
        };
    };

    let orientation = exif
        .get_field(Tag::Orientation, In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .unwrap_or(1);

    let make = clean_field(&exif, Tag::Make);
    let model = clean_field(&exif, Tag::Model);
    let camera = combine_make_model(make, model);
    let lens = clean_field(&exif, Tag::LensModel);
    let software = clean_field(&exif, Tag::Software);
    let captured_at = [Tag::DateTimeOriginal, Tag::DateTimeDigitized, Tag::DateTime]
        .into_iter()
        .find_map(|tag| clean_field(&exif, tag));

    let exposure = build_exposure_summary(&exif);
    let gps_coords = extract_gps(&exif);

    ExifDetails {
        camera,
        lens,
        exposure,
        captured_at,
        software,
        orientation,
        gps_coords,
    }
}

fn clean_field(exif: &Exif, tag: Tag) -> Option<String> {
    let field = exif.get_field(tag, In::PRIMARY)?;
    let raw = field.display_value().with_unit(exif).to_string();
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn combine_make_model(make: Option<String>, model: Option<String>) -> Option<String> {
    match (make, model) {
        (Some(mk), Some(md)) => {
            if md.to_lowercase().starts_with(&mk.to_lowercase()) {
                Some(md)
            } else {
                Some(format!("{mk} {md}"))
            }
        }
        (Some(mk), None) => Some(mk),
        (None, Some(md)) => Some(md),
        (None, None) => None,
    }
}

fn build_exposure_summary(exif: &Exif) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(fl) = clean_field(exif, Tag::FocalLength) {
        parts.push(fl);
    }
    if let Some(ap) = clean_field(exif, Tag::FNumber) {
        parts.push(ap);
    }
    if let Some(exp) = clean_field(exif, Tag::ExposureTime) {
        parts.push(exp);
    }
    if let Some(iso) = exif
        .get_field(Tag::PhotographicSensitivity, In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
    {
        parts.push(format!("ISO {iso}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

fn extract_gps(exif: &Exif) -> Option<String> {
    let lat = dms_to_decimal(exif.get_field(Tag::GPSLatitude, In::PRIMARY)?)?;
    let lon = dms_to_decimal(exif.get_field(Tag::GPSLongitude, In::PRIMARY)?)?;
    let lat_ref = clean_field(exif, Tag::GPSLatitudeRef).unwrap_or_else(|| "N".into());
    let lon_ref = clean_field(exif, Tag::GPSLongitudeRef).unwrap_or_else(|| "E".into());
    let lat_dir = if lat_ref.starts_with('S') { "S" } else { "N" };
    let lon_dir = if lon_ref.starts_with('W') { "W" } else { "E" };
    Some(format!(
        "{:.4}° {lat_dir}, {:.4}° {lon_dir}",
        lat.abs(),
        lon.abs()
    ))
}

fn dms_to_decimal(field: &exif::Field) -> Option<f64> {
    let Value::Rational(vals) = &field.value else {
        return None;
    };
    if vals.len() < 3 {
        return None;
    }
    let deg = vals[0].to_f64();
    let min = vals[1].to_f64();
    let sec = vals[2].to_f64();
    if !deg.is_finite() || !min.is_finite() || !sec.is_finite() {
        return None;
    }
    Some(deg + min / 60.0 + sec / 3600.0)
}
