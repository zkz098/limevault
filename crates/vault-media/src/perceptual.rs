//! Pure-Rust perceptual image hashing (`dHash` + `pHash`) and similar-photo scanning.
//!
//! Uses `fast_image_resize` SIMD downsampling and separable 32x32 2D-DCT with zero extra
//! dependencies. Works even in On-Demand/Sparse mode by deriving fingerprints from local
//! 320px encrypted thumbnails whenever available.

use std::cell::RefCell;
use std::f32::consts::PI;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};

use fast_image_resize::{
    FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer,
    images::{Image as FirImage, ImageRef as FirImageRef},
};
use foldhash::{HashMap, HashMapExt};
use uuid::Uuid;
use vault_store::{FileRecord, PerceptualHash, SimilarPhotoGroup, Vault, cluster_similar_hashes};

use crate::{
    MediaError,
    image_pipe::{RgbaImageBuf, decode_rgba_no_exif},
};

thread_local! {
    static PERCEPTUAL_RESIZER: RefCell<Resizer> = RefCell::new(Resizer::new());
}

static PHASH_COS_TABLE: OnceLock<[[f32; 32]; 8]> = OnceLock::new();

fn phash_cos_table() -> &'static [[f32; 32]; 8] {
    PHASH_COS_TABLE.get_or_init(|| {
        let mut table = [[0.0f32; 32]; 8];
        for (u, row) in table.iter_mut().enumerate() {
            for (x, cell) in row.iter_mut().enumerate() {
                *cell = (PI * ((2 * x + 1) as f32) * (u as f32) / 64.0).cos();
            }
        }
        table
    })
}

/// Result of backfilling perceptual hashes and clustering visually similar photos in a vault.
#[derive(Debug, Clone, Default)]
pub struct SimilarScanReport {
    pub scanned_images: usize,
    pub newly_hashed: usize,
    pub groups: Vec<SimilarPhotoGroup>,
    pub reclaimable_bytes: u64,
}

impl SimilarScanReport {
    pub fn duplicate_file_count(&self) -> usize {
        self.groups.iter().map(|g| g.duplicate_ids().len()).sum()
    }
}

/// Compute both 64-bit `dHash` (9x8 horizontal gradient) and 64-bit `pHash` (32x32 2D-DCT)
/// from an in-memory RGBA8 buffer.
pub fn compute_perceptual_hash_rgba(rgba: &RgbaImageBuf) -> PerceptualHash {
    if rgba.width == 0 || rgba.height == 0 {
        return PerceptualHash::default();
    }
    let dhash = compute_dhash(rgba);
    let phash = compute_phash(rgba);
    PerceptualHash { dhash, phash }
}

/// Decode encoded image bytes (JPEG/PNG/WebP/GIF/BMP/TIFF) and compute `PerceptualHash`.
pub fn compute_perceptual_hash_bytes(bytes: &[u8]) -> Result<PerceptualHash, MediaError> {
    let rgba = decode_rgba_no_exif(bytes, Some(256))?;
    Ok(compute_perceptual_hash_rgba(&rgba))
}

fn resize_to_luma(rgba: &RgbaImageBuf, dst_w: u32, dst_h: u32) -> Vec<f32> {
    let Ok(src) = FirImageRef::new(rgba.width, rgba.height, &rgba.pixels, PixelType::U8x4) else {
        return vec![0.0; (dst_w * dst_h) as usize];
    };
    let mut dst = FirImage::new(dst_w, dst_h, PixelType::U8x4);
    let opts = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(FilterType::Bilinear));
    PERCEPTUAL_RESIZER.with(|resizer| {
        let _ = resizer.borrow_mut().resize(&src, &mut dst, Some(&opts));
    });

    dst.buffer()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|px| 0.299 * (px[0] as f32) + 0.587 * (px[1] as f32) + 0.114 * (px[2] as f32))
        .collect()
}

fn compute_dhash(rgba: &RgbaImageBuf) -> u64 {
    let luma = resize_to_luma(rgba, 9, 8);
    let mut bits = 0u64;
    let mut bit_idx = 0u32;
    for y in 0..8usize {
        let row = &luma[y * 9..(y + 1) * 9];
        for x in 0..8usize {
            if row[x] < row[x + 1] {
                bits |= 1u64 << bit_idx;
            }
            bit_idx += 1;
        }
    }
    bits
}

fn compute_phash(rgba: &RgbaImageBuf) -> u64 {
    const N: usize = 32;
    let luma = resize_to_luma(rgba, N as u32, N as u32);
    let cos_table = phash_cos_table();

    // 1D DCT along rows (only need first 8 frequencies)
    let mut temp = [0.0f32; N * 8];
    for y in 0..N {
        let src_row = &luma[y * N..(y + 1) * N];
        for u in 0..8 {
            let mut sum = 0.0f32;
            for x in 0..N {
                sum += src_row[x] * cos_table[u][x];
            }
            temp[y * 8 + u] = sum;
        }
    }

    // 1D DCT along columns for top-left 8x8 low-frequency block
    let mut coeffs = [0.0f32; 64];
    for v in 0..8 {
        for u in 0..8 {
            let mut sum = 0.0f32;
            for y in 0..N {
                sum += temp[y * 8 + u] * cos_table[v][y];
            }
            coeffs[v * 8 + u] = sum;
        }
    }

    // Compare 63 AC coefficients (skip DC at index 0) against their median
    let mut ac: Vec<f32> = coeffs[1..].to_vec();
    ac.sort_by(|a, b| a.total_cmp(b));
    let median = ac[ac.len() / 2];

    let mut bits = 0u64;
    for (i, &c) in coeffs.iter().enumerate().skip(1) {
        if c > median {
            bits |= 1u64 << i;
        }
    }
    bits
}

/// Quality score used to rank which photo in a similar group should be kept as the best original.
/// Prioritizes total pixel count, then plaintext file size.
fn photo_quality_score(rec: &FileRecord) -> u64 {
    let pixels = rec
        .media
        .as_ref()
        .map(|m| (m.width as u64).saturating_mul(m.height as u64))
        .unwrap_or(0);
    pixels
        .saturating_mul(1024)
        .saturating_add(rec.plain_size / 1024)
}

/// Backfill missing perceptual hashes for all active images in `vault` (preferring encrypted
/// thumbnails so cloud-only sparse files work offline) and return clustered similar groups.
pub fn scan_similar_photos(
    vault: &Vault,
    max_dhash: u32,
    max_phash: u32,
) -> Result<SimilarScanReport, MediaError> {
    let active_images: Vec<FileRecord> = vault
        .list_files()?
        .into_iter()
        .filter(|r| r.is_image())
        .collect();
    if active_images.is_empty() {
        return Ok(SimilarScanReport::default());
    }

    let mut existing = vault.all_perceptual_hashes()?;
    let missing: Vec<&FileRecord> = active_images
        .iter()
        .filter(|r| !existing.contains_key(&r.uuid()))
        .collect();

    let newly_hashed_entries = compute_missing_hashes_parallel(vault, &missing);
    let newly_hashed = newly_hashed_entries.len();
    if !newly_hashed_entries.is_empty() {
        vault.batch_set_perceptual_hashes(&newly_hashed_entries)?;
        for (fid, h) in newly_hashed_entries {
            existing.insert(fid, h);
        }
    }

    let mut size_by_id: HashMap<Uuid, u64> = HashMap::with_capacity(active_images.len());
    let mut cluster_inputs = Vec::with_capacity(active_images.len());
    for rec in &active_images {
        let fid = rec.uuid();
        size_by_id.insert(fid, rec.plain_size);
        if let Some(&hash) = existing.get(&fid) {
            cluster_inputs.push((fid, hash, photo_quality_score(rec)));
        }
    }

    let groups = cluster_similar_hashes(&cluster_inputs, max_dhash, max_phash);
    let reclaimable_bytes: u64 = groups
        .iter()
        .flat_map(|g| g.duplicate_ids().iter())
        .filter_map(|id| size_by_id.get(id))
        .sum();

    Ok(SimilarScanReport {
        scanned_images: active_images.len(),
        newly_hashed,
        groups,
        reclaimable_bytes,
    })
}

fn compute_missing_hashes_parallel(
    vault: &Vault,
    missing: &[&FileRecord],
) -> Vec<(Uuid, PerceptualHash)> {
    if missing.is_empty() {
        return Vec::new();
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 6)
        .min(missing.len());
    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<(Uuid, PerceptualHash)>> = Mutex::new(Vec::with_capacity(missing.len()));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let next_ref = &next_idx;
            let results_ref = &results;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= missing.len() {
                        break;
                    }
                    let rec = missing[idx];
                    if let Some(hash) = hash_record_from_vault(vault, rec)
                        && let Ok(mut guard) = results_ref.lock()
                    {
                        guard.push((rec.uuid(), hash));
                    }
                }
            });
        }
    });

    results.into_inner().unwrap_or_default()
}

fn hash_record_from_vault(vault: &Vault, rec: &FileRecord) -> Option<PerceptualHash> {
    if let Some(thumb) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref())
        && let Ok(bytes) = vault.read_asset_bytes(thumb)
        && let Ok(h) = compute_perceptual_hash_bytes(&bytes)
    {
        return Some(h);
    }
    if vault.is_record_hydrated(rec)
        && let Ok(bytes) = vault.read_file_bytes(rec.uuid())
        && let Ok(h) = compute_perceptual_hash_bytes(&bytes)
    {
        return Some(h);
    }
    None
}

#[cfg(test)]
mod tests {
    use image::{ImageBuffer, Rgba};
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;
    use vault_store::{DEFAULT_MAX_DHASH_DISTANCE, DEFAULT_MAX_PHASH_DISTANCE};

    use super::*;
    use crate::animation::encode_rgba_as_png;
    use crate::import_bytes_to_vault;

    fn make_pattern_rgba(w: u32, h: u32, variant: u8) -> RgbaImageBuf {
        let mut pixels = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let (r, g, b) = match variant {
                    0 => {
                        // Diagonal gradient + bright circle in top-left
                        let dx = (x as f32) / (w as f32) - 0.3;
                        let dy = (y as f32) / (h as f32) - 0.3;
                        let spot = if dx * dx + dy * dy < 0.06 { 220 } else { 30 };
                        (
                            ((x * 255) / w.max(1)) as u8,
                            ((y * 255) / h.max(1)) as u8,
                            spot,
                        )
                    }
                    _ => {
                        // Distinct high-contrast checkerboard
                        let c = if ((x / 16) + (y / 16)).is_multiple_of(2) {
                            240
                        } else {
                            15
                        };
                        (c, 255 - c, c / 2)
                    }
                };
                pixels.extend_from_slice(&[r, g, b, 255]);
            }
        }
        RgbaImageBuf {
            width: w,
            height: h,
            pixels,
        }
    }

    fn encode_jpeg_quality(rgba: &RgbaImageBuf, quality: u8) -> Vec<u8> {
        let img =
            ImageBuffer::<Rgba<u8>, _>::from_raw(rgba.width, rgba.height, rgba.pixels.clone())
                .unwrap();
        let rgb = image::DynamicImage::ImageRgba8(img).to_rgb8();
        let mut out = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
        enc.encode_image(&rgb).unwrap();
        out
    }

    #[test]
    fn resized_and_recompressed_photo_clusters_together_while_distinct_stays_separate() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"dedupe-pw", Argon2Params::fast_for_tests()).unwrap();

        let orig = make_pattern_rgba(320, 240, 0);
        let small = make_pattern_rgba(160, 120, 0);
        let other = make_pattern_rgba(320, 240, 1);

        let png_orig = encode_rgba_as_png(&orig).unwrap();
        let jpg_small = encode_jpeg_quality(&small, 70);
        let png_other = encode_rgba_as_png(&other).unwrap();

        let rec_orig =
            import_bytes_to_vault(&vault, "/photos/orig.png", "image/png", &png_orig).unwrap();
        let rec_small =
            import_bytes_to_vault(&vault, "/photos/wechat_copy.jpg", "image/jpeg", &jpg_small)
                .unwrap();
        let _rec_other =
            import_bytes_to_vault(&vault, "/photos/other.png", "image/png", &png_other).unwrap();

        let report = scan_similar_photos(
            &vault,
            DEFAULT_MAX_DHASH_DISTANCE,
            DEFAULT_MAX_PHASH_DISTANCE,
        )
        .unwrap();
        assert_eq!(report.scanned_images, 3);
        assert_eq!(report.newly_hashed, 3);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].best_file_id, rec_orig.uuid());
        assert_eq!(report.groups[0].duplicate_ids(), &[rec_small.uuid()]);

        // Second scan reuses persisted hashes (newly_hashed == 0)
        let report2 = scan_similar_photos(
            &vault,
            DEFAULT_MAX_DHASH_DISTANCE,
            DEFAULT_MAX_PHASH_DISTANCE,
        )
        .unwrap();
        assert_eq!(report2.newly_hashed, 0);
        assert_eq!(report2.groups.len(), 1);
    }
}
