//! UniFFI media, EXIF, ThumbHash, QR decoding, text editing, and multi-tag helpers.

use std::collections::HashSet;
use std::io::Read;

use uuid::Uuid;

use crate::error::MobileError;
use crate::session::VaultSession;
use crate::types::{ExifDetailsDto, FileItem, ThumbHashRgbaDto};

/// Decode a compact ThumbHash byte sequence into an RGBA image buffer for instant placeholders.
#[uniffi::export]
pub fn decode_thumbhash(hash: Vec<u8>) -> Option<ThumbHashRgbaDto> {
    let img = vault_media::decode_thumbhash_rgba(&hash)?;
    Some(ThumbHashRgbaDto {
        width: img.width,
        height: img.height,
        rgba: img.pixels,
    })
}

/// Decode all QR code payloads from an encoded image (JPEG/PNG/WebP), e.g. LAN Drop or TOTP QR.
#[uniffi::export]
pub fn decode_qr_from_image(image_bytes: Vec<u8>) -> Result<Vec<String>, MobileError> {
    vault_media::decode_qr_from_image_bytes(&image_bytes).map_err(|e| {
        MobileError::InvalidArgument {
            reason: e.to_string(),
        }
    })
}

#[uniffi::export]
impl VaultSession {
    /// Extract structured EXIF camera, exposure, and GPS metadata from an image file.
    pub fn extract_file_exif(&self, file_id: String) -> Result<ExifDetailsDto, MobileError> {
        const MAX_EXIF_READ_BYTES: u64 = 16 * 1024 * 1024;
        let uuid = parse_uuid(&file_id)?;
        let rec = self
            .vault_ref()
            .get_file(uuid)?
            .ok_or_else(|| MobileError::NotFound {
                reason: format!("file not found: {file_id}"),
            })?;
        let to_read = rec.plain_size.min(MAX_EXIF_READ_BYTES) as usize;
        let stream = self.vault_ref().open_stream(uuid)?;
        let mut buf = Vec::with_capacity(to_read);
        stream.take(MAX_EXIF_READ_BYTES).read_to_end(&mut buf)?;
        let details = vault_media::extract_exif_details(&buf);
        let has_details = details.has_details();
        Ok(ExifDetailsDto {
            camera: details.camera,
            lens: details.lens,
            exposure: details.exposure,
            captured_at: details.captured_at,
            software: details.software,
            orientation: details.orientation,
            gps_coords: details.gps_coords,
            has_details,
        })
    }

    /// Atomically replace a text or Markdown file's encrypted content in-place.
    pub fn update_text_content(
        &self,
        file_id: String,
        content: String,
    ) -> Result<FileItem, MobileError> {
        let uuid = parse_uuid(&file_id)?;
        let rec = self
            .vault_ref()
            .update_file_content(uuid, content.as_bytes())?
            .ok_or_else(|| MobileError::NotFound {
                reason: format!("file not found: {file_id}"),
            })?;
        let ann = self.vault_ref().get_annotation(uuid)?;
        Ok(FileItem::from_record(&rec, &ann))
    }

    /// List files matching ALL provided tags (multi-tag AND filter).
    pub fn list_files_for_tags(&self, tags: Vec<String>) -> Result<Vec<FileItem>, MobileError> {
        let cleaned: Vec<String> = tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let ids: HashSet<Uuid> = if cleaned.is_empty() {
            return Ok(Vec::new());
        } else {
            self.vault_ref()
                .list_file_ids_with_all_tags(&cleaned)?
                .into_iter()
                .collect()
        };
        let anns = self.vault_ref().all_annotations()?;
        let mut items: Vec<FileItem> = self
            .vault_ref()
            .list_files()?
            .into_iter()
            .filter(|rec| ids.contains(&rec.uuid()))
            .map(|rec| {
                let ann = anns.get(&rec.uuid()).cloned().unwrap_or_default();
                FileItem::from_record(&rec, &ann)
            })
            .collect();
        items.sort_by_key(|item| std::cmp::Reverse(item.sort_timestamp));
        Ok(items)
    }
}

fn parse_uuid(raw: &str) -> Result<Uuid, MobileError> {
    Uuid::parse_str(raw.trim()).map_err(|_| MobileError::InvalidArgument {
        reason: format!("invalid UUID: {raw}"),
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;
    use vault_store::Vault;

    use super::*;

    #[test]
    fn text_edit_multi_tag_verify_and_qr_roundtrip() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"test-pw", Argon2Params::fast_for_tests()).unwrap();
        let session = VaultSession::new(std::sync::Arc::new(vault)).unwrap();

        let item = session
            .import_bytes(
                "journal.md".into(),
                Some("text/markdown".into()),
                b"# Initial".to_vec(),
                None,
            )
            .unwrap();
        let updated = session
            .update_text_content(item.id.clone(), "# Updated Content".into())
            .unwrap();
        assert_eq!(updated.plain_size, "# Updated Content".len() as u64);
        let read_back = session.read_display_bytes(item.id.clone()).unwrap();
        assert_eq!(read_back, b"# Updated Content");

        // Multi-tag AND filter
        session.add_tag(item.id.clone(), "Work".into()).unwrap();
        session.add_tag(item.id.clone(), "Notes".into()).unwrap();
        let matched = session
            .list_files_for_tags(vec!["work".into(), "notes".into()])
            .unwrap();
        assert_eq!(matched.len(), 1);
        let unmatched = session
            .list_files_for_tags(vec!["work".into(), "missing".into()])
            .unwrap();
        assert!(unmatched.is_empty());

        // Integrity verification
        let report = session.verify_all_integrity().unwrap();
        assert_eq!(report.files_checked, 1);
        assert_eq!(report.failed_count, 0);

        // QR encode + decode roundtrip (LAN Drop URL)
        let url = "http://192.168.1.42:8765/?s=0123456789abcdef0123456789abcdef#testkey";
        let qr_png = vault_media::render_qr_png(url, 6).unwrap();
        let decoded = decode_qr_from_image(qr_png).unwrap();
        assert_eq!(decoded, vec![url.to_string()]);
    }
}
