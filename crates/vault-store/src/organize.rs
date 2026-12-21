use std::collections::BTreeMap;

use foldhash::{HashSet, HashSetExt};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use uuid::Uuid;

use crate::{
    error::StoreError,
    model::{AlbumRecord, FileAnnotation, FileRecord, TagSummary},
    tables::{
        ALBUM_ITEMS_TABLE, ALBUMS_TABLE, ANNOTATIONS_TABLE, FAVORITES_TABLE, FILE_ALBUMS_TABLE,
        FILES_TABLE, TAG_FILES_TABLE, TRASH_TABLE, load_annotation_in_txn, lookup_neg_ts_in_txn,
        write_annotation_in_txn,
    },
    util::{normalize_tag_inner, unix_now},
    vault::Vault,
};

/// Normalize a user-entered tag into `(normalized_lowercase, display_label)`.
pub fn normalize_tag(raw: &str) -> Option<(String, String)> {
    normalize_tag_inner(raw)
}

impl Vault {
    pub fn create_album(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
    ) -> Result<AlbumRecord, StoreError> {
        let name = name.into().trim().to_string();
        if name.is_empty() {
            return Err(StoreError::Serialization(
                "album name cannot be empty".into(),
            ));
        }
        let now = unix_now();
        let record = AlbumRecord {
            album_id: *Uuid::now_v7().as_bytes(),
            name,
            description: description.into().trim().to_string(),
            cover_file_id: None,
            created_at_unix: now,
            updated_at_unix: now,
        };
        self.upsert_synced_album(&record)?;
        Ok(record)
    }

    pub fn rename_album(&self, album_id: Uuid, new_name: &str) -> Result<bool, StoreError> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let aid = album_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        let updated = {
            let mut table = write_txn.open_table(ALBUMS_TABLE)?;
            let existing = table
                .get(aid)?
                .map(|val| {
                    postcard::from_bytes::<AlbumRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            let Some(mut album) = existing else {
                return Ok(false);
            };
            album.name = trimmed.to_string();
            album.updated_at_unix = unix_now();
            let encoded = postcard::to_allocvec(&album)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            table.insert(aid, encoded.as_slice())?;
            true
        };
        write_txn.commit()?;
        Ok(updated)
    }

    /// Update an album's name and description atomically.
    pub fn update_album(
        &self,
        album_id: Uuid,
        name: &str,
        description: &str,
    ) -> Result<Option<AlbumRecord>, StoreError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(StoreError::Serialization(
                "album name cannot be empty".into(),
            ));
        }
        let aid = album_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        let album = {
            let mut table = write_txn.open_table(ALBUMS_TABLE)?;
            let existing = table
                .get(aid)?
                .map(|val| {
                    postcard::from_bytes::<AlbumRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            let Some(mut album) = existing else {
                return Ok(None);
            };
            album.name = trimmed_name.to_string();
            album.description = description.trim().to_string();
            album.updated_at_unix = unix_now();
            let encoded = postcard::to_allocvec(&album)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            table.insert(aid, encoded.as_slice())?;
            album
        };
        write_txn.commit()?;
        Ok(Some(album))
    }

    /// Set or clear the custom cover file for a virtual album.
    pub fn set_album_cover(
        &self,
        album_id: Uuid,
        cover_file_id: Option<Uuid>,
    ) -> Result<Option<AlbumRecord>, StoreError> {
        let aid = album_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        let album = {
            if let Some(fid) = cover_file_id {
                let files = write_txn.open_table(FILES_TABLE)?;
                if files.get(fid.as_bytes())?.is_none() {
                    return Err(StoreError::FileNotFound(fid.to_string()));
                }
            }
            let mut table = write_txn.open_table(ALBUMS_TABLE)?;
            let existing = table
                .get(aid)?
                .map(|val| {
                    postcard::from_bytes::<AlbumRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            let Some(mut album) = existing else {
                return Ok(None);
            };
            album.cover_file_id = cover_file_id.map(|u| *u.as_bytes());
            album.updated_at_unix = unix_now();
            let encoded = postcard::to_allocvec(&album)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            table.insert(aid, encoded.as_slice())?;
            album
        };
        write_txn.commit()?;
        Ok(Some(album))
    }

    pub fn get_album(&self, album_id: Uuid) -> Result<Option<AlbumRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(ALBUMS_TABLE)?;
        let Some(val) = table.get(album_id.as_bytes())? else {
            return Ok(None);
        };
        let album: AlbumRecord = postcard::from_bytes(val.value())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(Some(album))
    }

    /// Delete a virtual album and its membership links (never deletes underlying files).
    pub fn delete_album(&self, album_id: Uuid) -> Result<bool, StoreError> {
        let aid = album_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut albums = write_txn.open_table(ALBUMS_TABLE)?;
            if albums.remove(aid)?.is_none() {
                return Ok(false);
            }

            let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
            let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
            let to_remove: Vec<(i64, [u8; 16])> = album_items
                .range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
                .map(|e| e.map(|(k, _)| (k.value().1, *k.value().2)))
                .collect::<Result<_, _>>()?;
            for (neg_ts, fid) in to_remove {
                album_items.remove((aid, neg_ts, &fid))?;
                file_albums.remove((&fid, aid))?;
            }
            true
        };
        write_txn.commit()?;
        Ok(removed)
    }

    /// List all albums along with their current active (non-trashed) member counts.
    pub fn list_albums(&self) -> Result<Vec<(AlbumRecord, u64)>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let albums = read_txn.open_table(ALBUMS_TABLE)?;
        let album_items = read_txn.open_table(ALBUM_ITEMS_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let has_trash = trash.len()? > 0;

        let mut out = Vec::new();
        for entry in albums.iter()? {
            let (_, val) = entry?;
            let rec: AlbumRecord = postcard::from_bytes(val.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let aid = &rec.album_id;
            let mut count = 0u64;
            for item in
                album_items.range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
            {
                let (k, _) = item?;
                if !has_trash || trash.get(k.value().2)?.is_none() {
                    count += 1;
                }
            }
            out.push((rec, count));
        }
        out.sort_by_key(|a| a.0.name.to_lowercase());
        Ok(out)
    }

    pub fn add_file_to_album(&self, album_id: Uuid, file_id: Uuid) -> Result<bool, StoreError> {
        let aid = album_id.as_bytes();
        let fid = file_id.as_bytes();

        let write_txn = self.db.begin_write()?;
        let inserted = {
            {
                let albums = write_txn.open_table(ALBUMS_TABLE)?;
                if albums.get(aid)?.is_none() {
                    return Ok(false);
                }
            }
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                return Ok(false);
            };
            let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
            let existed = file_albums.get((fid, aid))?.is_some();
            if !existed {
                file_albums.insert((fid, aid), ())?;
                let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
                album_items.insert((aid, neg_ts, fid), ())?;
            }
            !existed
        };
        write_txn.commit()?;
        Ok(inserted)
    }

    pub fn remove_file_from_album(
        &self,
        album_id: Uuid,
        file_id: Uuid,
    ) -> Result<bool, StoreError> {
        let aid = album_id.as_bytes();
        let fid = file_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
            let existed = file_albums.remove((fid, aid))?.is_some();
            if existed {
                let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
                let mut removed_direct = false;
                let files = write_txn.open_table(FILES_TABLE)?;
                if let Some(val) = files.get(fid)? {
                    let rec: FileRecord = postcard::from_bytes(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))?;
                    let neg_ts = rec.sort_timestamp().saturating_neg();
                    removed_direct = album_items.remove((aid, neg_ts, fid))?.is_some();
                }
                if !removed_direct {
                    let mut keys = Vec::new();
                    for entry in album_items
                        .range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
                    {
                        let (k, _) = entry?;
                        if k.value().2 == fid {
                            keys.push(k.value().1);
                        }
                    }
                    for neg_ts in keys {
                        album_items.remove((aid, neg_ts, fid))?;
                    }
                }
            }
            existed
        };
        write_txn.commit()?;
        Ok(removed)
    }

    pub fn list_album_file_ids(&self, album_id: Uuid) -> Result<Vec<Uuid>, StoreError> {
        let aid = album_id.as_bytes();
        let read_txn = self.db.begin_read()?;
        let album_items = read_txn.open_table(ALBUM_ITEMS_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let mut out = Vec::new();
        for entry in
            album_items.range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
        {
            let (k, _) = entry?;
            let fid = k.value().2;
            if trash.get(fid)?.is_none() {
                out.push(Uuid::from_bytes(*fid));
            }
        }
        Ok(out)
    }

    pub fn list_file_album_ids(&self, file_id: Uuid) -> Result<Vec<Uuid>, StoreError> {
        let fid = file_id.as_bytes();
        let read_txn = self.db.begin_read()?;
        let file_albums = read_txn.open_table(FILE_ALBUMS_TABLE)?;
        let mut out = Vec::new();
        for entry in file_albums.range((fid, &[0u8; 16])..=(fid, &[0xffu8; 16]))? {
            let (k, _) = entry?;
            out.push(Uuid::from_bytes(*k.value().1));
        }
        Ok(out)
    }

    pub fn all_album_memberships(&self) -> Result<Vec<(Uuid, Uuid)>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let file_albums = read_txn.open_table(FILE_ALBUMS_TABLE)?;
        let mut out = Vec::new();
        for entry in file_albums.iter()? {
            let (k, _) = entry?;
            let (fid, aid) = k.value();
            out.push((Uuid::from_bytes(*aid), Uuid::from_bytes(*fid)));
        }
        Ok(out)
    }

    pub fn get_annotation(&self, file_id: Uuid) -> Result<FileAnnotation, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(ANNOTATIONS_TABLE)?;
        let Some(val) = table.get(file_id.as_bytes())? else {
            return Ok(FileAnnotation::default());
        };
        let ann: FileAnnotation = postcard::from_bytes(val.value())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(ann)
    }

    pub fn set_favorite(&self, file_id: Uuid, favorite: bool) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write()?;
        let updated = {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                return Ok(false);
            };
            let prev = load_annotation_in_txn(&write_txn, file_id)?;
            if prev.favorite != favorite {
                let mut next = prev.clone();
                next.favorite = favorite;
                write_annotation_in_txn(&write_txn, file_id, neg_ts, &prev, &next)?;
            }
            true
        };
        write_txn.commit()?;
        Ok(updated)
    }

    pub fn set_note(
        &self,
        file_id: Uuid,
        note: impl Into<String>,
    ) -> Result<FileAnnotation, StoreError> {
        let trimmed = note.into().trim().to_string();
        let write_txn = self.db.begin_write()?;
        let next = {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                return Ok(FileAnnotation::default());
            };
            let prev = load_annotation_in_txn(&write_txn, file_id)?;
            let mut next = prev.clone();
            next.note = trimmed;
            if prev != next {
                write_annotation_in_txn(&write_txn, file_id, neg_ts, &prev, &next)?;
            }
            next
        };
        write_txn.commit()?;
        Ok(next)
    }

    pub fn add_tag(&self, file_id: Uuid, tag: &str) -> Result<FileAnnotation, StoreError> {
        let Some((norm, display)) = normalize_tag(tag) else {
            return self.get_annotation(file_id);
        };
        let write_txn = self.db.begin_write()?;
        let next = {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                return Ok(FileAnnotation::default());
            };
            let prev = load_annotation_in_txn(&write_txn, file_id)?;
            let mut next = prev.clone();
            next.tags.insert(norm, display);
            if prev != next {
                write_annotation_in_txn(&write_txn, file_id, neg_ts, &prev, &next)?;
            }
            next
        };
        write_txn.commit()?;
        Ok(next)
    }

    pub fn remove_tag(&self, file_id: Uuid, tag: &str) -> Result<FileAnnotation, StoreError> {
        let Some((norm, _)) = normalize_tag(tag) else {
            return self.get_annotation(file_id);
        };
        let write_txn = self.db.begin_write()?;
        let next = {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                return Ok(FileAnnotation::default());
            };
            let prev = load_annotation_in_txn(&write_txn, file_id)?;
            let mut next = prev.clone();
            if next.tags.remove(&norm).is_some() {
                write_annotation_in_txn(&write_txn, file_id, neg_ts, &prev, &next)?;
            }
            next
        };
        write_txn.commit()?;
        Ok(next)
    }

    pub fn list_favorite_ids(&self) -> Result<Vec<Uuid>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let favs = read_txn.open_table(FAVORITES_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let has_trash = trash.len()? > 0;
        let mut out = Vec::new();
        for entry in favs.iter()? {
            let (k, _) = entry?;
            let fid = k.value().1;
            if !has_trash || trash.get(fid)?.is_none() {
                out.push(Uuid::from_bytes(*fid));
            }
        }
        Ok(out)
    }

    pub fn list_tags(&self) -> Result<Vec<TagSummary>, StoreError> {
        let trashed = self.trashed_file_map()?;
        let anns = self.all_annotations()?;
        let mut counts: BTreeMap<String, (String, u64)> = BTreeMap::new();
        for (fid, ann) in anns {
            if trashed.contains_key(&fid) {
                continue;
            }
            for (norm, display) in &ann.tags {
                let entry = counts
                    .entry(norm.clone())
                    .or_insert_with(|| (display.clone(), 0));
                entry.1 += 1;
            }
        }
        let mut out: Vec<TagSummary> = counts
            .into_iter()
            .map(|(normalized, (display_name, file_count))| TagSummary {
                normalized,
                display_name,
                file_count,
            })
            .collect();
        out.sort_by(|a, b| {
            b.file_count
                .cmp(&a.file_count)
                .then_with(|| a.normalized.cmp(&b.normalized))
        });
        Ok(out)
    }

    /// Return file UUIDs matching ALL normalized tags (AND intersection).
    pub fn list_file_ids_with_all_tags(&self, tags: &[String]) -> Result<Vec<Uuid>, StoreError> {
        let norms: Vec<String> = tags
            .iter()
            .filter_map(|t| normalize_tag(t).map(|(n, _)| n))
            .collect();
        if norms.is_empty() {
            return Ok(Vec::new());
        }

        let read_txn = self.db.begin_read()?;
        let tag_files = read_txn.open_table(TAG_FILES_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let has_trash = trash.len()? > 0;

        let mut iter = norms.iter();
        let first_tag = iter.next().map(String::as_str).unwrap_or("");
        let mut ordered_first = Vec::new();
        let mut allowed = HashSet::new();

        for entry in tag_files
            .range((first_tag, i64::MIN, &[0u8; 16])..=(first_tag, i64::MAX, &[0xffu8; 16]))?
        {
            let (k, _) = entry?;
            let fid = k.value().2;
            if has_trash && trash.get(fid)?.is_some() {
                continue;
            }
            let id = Uuid::from_bytes(*fid);
            ordered_first.push(id);
            allowed.insert(id);
        }

        for tag in iter {
            let mut next_set = HashSet::new();
            for entry in tag_files.range(
                (tag.as_str(), i64::MIN, &[0u8; 16])..=(tag.as_str(), i64::MAX, &[0xffu8; 16]),
            )? {
                let (k, _) = entry?;
                let id = Uuid::from_bytes(*k.value().2);
                if allowed.contains(&id) {
                    next_set.insert(id);
                }
            }
            allowed = next_set;
        }

        Ok(ordered_first
            .into_iter()
            .filter(|id| allowed.contains(id))
            .collect())
    }

    pub fn all_annotations(&self) -> Result<BTreeMap<Uuid, FileAnnotation>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(ANNOTATIONS_TABLE)?;
        let mut out = BTreeMap::new();
        for entry in table.iter()? {
            let (k, v) = entry?;
            let ann: FileAnnotation = postcard::from_bytes(v.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            if !ann.is_empty() {
                out.insert(Uuid::from_bytes(*k.value()), ann);
            }
        }
        Ok(out)
    }

    /// Upsert an album record (used locally and during CRDT sync projection).
    pub fn upsert_synced_album(&self, album: &AlbumRecord) -> Result<bool, StoreError> {
        let encoded =
            postcard::to_allocvec(album).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let write_txn = self.db.begin_write()?;
        let changed = {
            let mut table = write_txn.open_table(ALBUMS_TABLE)?;
            let existing = table
                .get(&album.album_id)?
                .map(|val| {
                    postcard::from_bytes::<AlbumRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            if existing.as_ref() == Some(album) {
                return Ok(false);
            }
            table.insert(&album.album_id, encoded.as_slice())?;
            true
        };
        write_txn.commit()?;
        Ok(changed)
    }

    /// Upsert a file's annotation & rebuild its secondary tag/favorite indices atomically.
    pub fn upsert_synced_annotation(
        &self,
        file_id: Uuid,
        ann: &FileAnnotation,
    ) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write()?;
        let changed = {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                return Ok(false);
            };
            let prev = load_annotation_in_txn(&write_txn, file_id)?;
            if &prev == ann {
                return Ok(false);
            }
            write_annotation_in_txn(&write_txn, file_id, neg_ts, &prev, ann)?;
            true
        };
        write_txn.commit()?;
        Ok(changed)
    }
}
