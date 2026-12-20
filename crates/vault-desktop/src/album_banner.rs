//! Active virtual album banner refresh & cover thumbnail loading (leaf module, no cycle with `state`).

use slint::{ComponentHandle, Image};
use uuid::Uuid;
use vault_media::{
    RgbaImageBuf, decode_rgba_for_display, decode_rgba_no_exif, decode_thumbhash_rgba,
};
use vault_store::{FileAnnotation, FileRecord, Vault};

use crate::{
    MainWindow, VaultExtras,
    cache::{CacheKey, ImageTier, RgbaCache},
    gallery_model::{
        format_bytes, format_timestamp, pixel_buf_to_slint_image, rgba_to_slint_image,
    },
};

pub fn refresh_active_album_banner(
    ui: &MainWindow,
    cache: &RgbaCache,
    vault: &Vault,
    selected_album: Option<Uuid>,
    in_trash: bool,
) {
    let ex = ui.global::<VaultExtras>();
    if in_trash {
        ex.set_has_active_album(false);
        ex.set_editing_album(false);
        return;
    }

    let Some(aid) = selected_album else {
        ex.set_has_active_album(false);
        ex.set_editing_album(false);
        ex.set_active_album_has_cover(false);
        ex.set_active_album_cover(Image::default());
        return;
    };

    let Ok(Some(album)) = vault.get_album(aid) else {
        ex.set_has_active_album(false);
        return;
    };

    ex.set_has_active_album(true);
    ex.set_active_album_id(aid.to_string().into());
    ex.set_active_album_name(album.name.into());
    ex.set_active_album_desc(album.description.into());

    if let Some(cover_bytes) = album.cover_file_id {
        let cover_id = Uuid::from_bytes(cover_bytes);
        if let Some(img) = load_album_cover_image(cache, vault, cover_id) {
            ex.set_active_album_cover(img);
            ex.set_active_album_has_cover(true);
            return;
        }
    }
    ex.set_active_album_cover(Image::default());
    ex.set_active_album_has_cover(false);
}

fn load_album_cover_image(cache: &RgbaCache, vault: &Vault, file_id: Uuid) -> Option<Image> {
    if let Some(buf) = cache.get(CacheKey {
        file_id,
        tier: ImageTier::Thumbnail,
    }) {
        return Some(pixel_buf_to_slint_image(buf));
    }
    let rec = vault.get_file(file_id).ok().flatten()?;
    if let Some(thumb) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref())
        && let Ok(bytes) = vault.read_asset_bytes(thumb)
        && let Ok(rgba) = decode_rgba_for_display(&bytes, Some(320))
    {
        let buf = cache.insert_rgba_buf(
            CacheKey {
                file_id,
                tier: ImageTier::Thumbnail,
            },
            &rgba,
        );
        return Some(pixel_buf_to_slint_image(buf));
    }
    rec.media
        .as_ref()
        .and_then(|m| m.thumbhash.as_deref())
        .and_then(decode_thumbhash_rgba)
        .map(|b| rgba_to_slint_image(&b))
}

pub fn load_image_tier(
    vault: &Vault,
    rec: &FileRecord,
    tier: ImageTier,
) -> Result<RgbaImageBuf, String> {
    match tier {
        ImageTier::ThumbHash => rec
            .media
            .as_ref()
            .and_then(|m| m.thumbhash.as_deref())
            .and_then(decode_thumbhash_rgba)
            .ok_or_else(|| "missing thumbhash".to_string()),
        ImageTier::Thumbnail => {
            if let Some(asset) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()) {
                let bytes = vault.read_asset_bytes(asset).map_err(|e| e.to_string())?;
                decode_rgba_no_exif(&bytes, None).map_err(|e| e.to_string())
            } else {
                let bytes = vault
                    .read_file_bytes_for_record(rec)
                    .map_err(|e| e.to_string())?;
                decode_rgba_for_display(&bytes, Some(vault_media::THUMBNAIL_MAX_EDGE))
                    .map_err(|e| e.to_string())
            }
        }
        ImageTier::Preview => {
            if let Some(asset) = rec.media.as_ref().and_then(|m| m.preview.as_ref()) {
                let bytes = vault.read_asset_bytes(asset).map_err(|e| e.to_string())?;
                decode_rgba_no_exif(&bytes, None).map_err(|e| e.to_string())
            } else {
                let bytes = vault
                    .read_file_bytes_for_record(rec)
                    .map_err(|e| e.to_string())?;
                decode_rgba_for_display(&bytes, Some(vault_media::PREVIEW_MAX_EDGE))
                    .map_err(|e| e.to_string())
            }
        }
        ImageTier::Original => {
            let bytes = vault
                .read_file_bytes_for_record(rec)
                .map_err(|e| e.to_string())?;
            decode_rgba_for_display(&bytes, None).map_err(|e| e.to_string())
        }
    }
}

pub fn matches_filter(
    rec: &FileRecord,
    ann: Option<&FileAnnotation>,
    query_lower: &str,
    media_filter: i32,
) -> bool {
    let matches_kind = match media_filter {
        1 => rec.is_image(),
        2 => rec.is_video(),
        4 => rec.is_audio(),
        3 => !rec.is_image() && !rec.is_video() && !rec.is_audio(),
        _ => true,
    };
    if !matches_kind {
        return false;
    }
    if query_lower.is_empty() {
        return true;
    }
    if rec.name.to_lowercase().contains(query_lower)
        || rec.virtual_path.to_lowercase().contains(query_lower)
    {
        return true;
    }
    if let Some(a) = ann {
        if a.note.to_lowercase().contains(query_lower) {
            return true;
        }
        if a.tags.iter().any(|(norm, disp)| {
            norm.contains(query_lower) || disp.to_lowercase().contains(query_lower)
        }) {
            return true;
        }
    }
    false
}

pub fn configure_lightbox_header(ui: &MainWindow, rec: &FileRecord, index: i32) {
    ui.set_lightbox_open(true);
    ui.set_lightbox_index(index);
    ui.set_lightbox_title(rec.name.clone().into());
    ui.set_lightbox_is_image(rec.is_image());
    ui.set_lightbox_is_video(rec.is_video());
    ui.set_video_playing(false);
    ui.set_video_position_ms(0);
    ui.set_video_duration_ms(0);
    ui.set_lightbox_zoom(1.0);

    let dims = rec
        .media
        .as_ref()
        .filter(|m| m.width > 0 && m.height > 0)
        .map(|m| format!("{}x{} · ", m.width, m.height))
        .unwrap_or_default();
    ui.set_lightbox_meta(
        format!(
            "{}{} · {} · {} chunks · {}",
            dims,
            format_bytes(rec.plain_size),
            format_timestamp(rec.sort_timestamp()),
            rec.chunks.len(),
            rec.virtual_path
        )
        .into(),
    );
}

pub(crate) fn intersect_opt(
    prev: Option<foldhash::HashSet<uuid::Uuid>>,
    next: foldhash::HashSet<uuid::Uuid>,
) -> foldhash::HashSet<uuid::Uuid> {
    match prev {
        None => next,
        Some(p) => p.intersection(&next).copied().collect(),
    }
}

pub(crate) fn pick_target_tier(rec: &FileRecord, load_original: bool) -> ImageTier {
    let has_preview = rec
        .media
        .as_ref()
        .and_then(|m| m.preview.as_ref())
        .is_some();
    if load_original || !has_preview {
        ImageTier::Original
    } else {
        ImageTier::Preview
    }
}
