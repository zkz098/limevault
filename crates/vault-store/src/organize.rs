use std::collections::BTreeMap;

use foldhash::{HashSet, HashSetExt};
use redb::ReadableTable;
use uuid::Uuid;

use crate::{
    error::StoreError,
    model::{AlbumRecord, FileAnnotation, FileRecord, TagSummary},
    tables::{
        ALBUM_ITEMS_TABLE, ALBUMS_TABLE, ANNOTATIONS_TABLE, CHUNK_REFCOUNT_TABLE, FAVORITES_TABLE,
        FILE_ALBUMS_TABLE, FILES_TABLE, TAG_FILES_TABLE, TIMELINE_TABLE, TRASH_TABLE,
    },
    util::unix_now,
    vault::Vault,
};

/// A CAS-prepared [`FileRecord`] bundled with optional album & tag assignments for
/// single-transaction atomic batch commit via [`Vault::commit_batch_entries`].
pub struct BatchCommitEntry<'a> {
    pub record: &'a FileRecord,
    pub album_id: Option<Uuid>,
    pub tags: &'a [(String, String)],
}

/// Normalize a user-entered tag into `(normalized_lowercase, display_label)`.
pub fn normalize_tag(raw: &str) -> Option<(String, String)> {
    let display = raw.trim();
    if display.is_empty() {
        return None;
    }
    Some((display.to_lowercase(), display.to_string()))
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
        let Some(mut album) = self.get_album(album_id)? else {
            return Ok(false);
        };
        album.name = trimmed.to_string();
        album.updated_at_unix = unix_now();
        self.upsert_synced_album(&album)?;
        Ok(true)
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
        let Some(mut album) = self.get_album(album_id)? else {
            return Ok(None);
        };
        album.name = trimmed_name.to_string();
        album.description = description.trim().to_string();
        album.updated_at_unix = unix_now();
        self.upsert_synced_album(&album)?;
        Ok(Some(album))
    }

    /// Set or clear the custom cover file for a virtual album.
    pub fn set_album_cover(
        &self,
        album_id: Uuid,
        cover_file_id: Option<Uuid>,
    ) -> Result<Option<AlbumRecord>, StoreError> {
        let Some(mut album) = self.get_album(album_id)? else {
            return Ok(None);
        };
        if let Some(fid) = cover_file_id
            && self.get_file(fid)?.is_none()
        {
            return Err(StoreError::FileNotFound(fid.to_string()));
        }
        album.cover_file_id = cover_file_id.map(|u| *u.as_bytes());
        album.updated_at_unix = unix_now();
        self.upsert_synced_album(&album)?;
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
        if self.get_album(album_id)?.is_none() {
            return Ok(false);
        }
        let aid = album_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        {
            let mut albums = write_txn.open_table(ALBUMS_TABLE)?;
            albums.remove(aid)?;

            let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
            let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
            let to_remove: Vec<(i64, [u8; 16])> = album_items
                .range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
                .filter_map(|e| e.ok().map(|(k, _)| (k.value().1, *k.value().2)))
                .collect();
            for (neg_ts, fid) in to_remove {
                album_items.remove((aid, neg_ts, &fid))?;
                file_albums.remove((&fid, aid))?;
            }
        }
        write_txn.commit()?;
        Ok(true)
    }

    /// List all albums along with their current active (non-trashed) member counts.
    pub fn list_albums(&self) -> Result<Vec<(AlbumRecord, u64)>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let albums = read_txn.open_table(ALBUMS_TABLE)?;
        let album_items = read_txn.open_table(ALBUM_ITEMS_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;

        let mut out = Vec::new();
        for entry in albums.iter()? {
            let (_, val) = entry?;
            let rec: AlbumRecord = postcard::from_bytes(val.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let aid = &rec.album_id;
            let count = album_items
                .range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
                .filter(|e| {
                    e.as_ref()
                        .ok()
                        .and_then(|(k, _)| trash.get(k.value().2).ok())
                        .is_none_or(|v| v.is_none())
                })
                .count() as u64;
            out.push((rec, count));
        }
        out.sort_by_key(|a| a.0.name.to_lowercase());
        Ok(out)
    }

    pub fn add_file_to_album(&self, album_id: Uuid, file_id: Uuid) -> Result<bool, StoreError> {
        if self.get_album(album_id)?.is_none() {
            return Ok(false);
        }
        let Some(file) = self.get_file(file_id)? else {
            return Ok(false);
        };
        let aid = album_id.as_bytes();
        let fid = file_id.as_bytes();
        let neg_ts = -file.sort_timestamp();

        let write_txn = self.db.begin_write()?;
        let inserted = {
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
                if let Some(val) = files.get(fid)?
                    && let Ok(rec) = postcard::from_bytes::<FileRecord>(val.value())
                {
                    let neg_ts = -rec.sort_timestamp();
                    removed_direct = album_items.remove((aid, neg_ts, fid))?.is_some();
                }
                if !removed_direct {
                    let keys: Vec<i64> = album_items
                        .range((aid, i64::MIN, &[0u8; 16])..=(aid, i64::MAX, &[0xffu8; 16]))?
                        .filter_map(|e| {
                            let (k, _) = e.ok()?;
                            (k.value().2 == fid).then_some(k.value().1)
                        })
                        .collect();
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
        if self.get_file(file_id)?.is_none() {
            return Ok(false);
        }
        let mut ann = self.get_annotation(file_id)?;
        ann.favorite = favorite;
        self.upsert_synced_annotation(file_id, &ann)?;
        Ok(true)
    }

    pub fn set_note(
        &self,
        file_id: Uuid,
        note: impl Into<String>,
    ) -> Result<FileAnnotation, StoreError> {
        let mut ann = self.get_annotation(file_id)?;
        ann.note = note.into().trim().to_string();
        self.upsert_synced_annotation(file_id, &ann)?;
        Ok(ann)
    }

    pub fn add_tag(&self, file_id: Uuid, tag: &str) -> Result<FileAnnotation, StoreError> {
        let mut ann = self.get_annotation(file_id)?;
        if let Some((norm, display)) = normalize_tag(tag) {
            ann.tags.insert(norm, display);
            self.upsert_synced_annotation(file_id, &ann)?;
        }
        Ok(ann)
    }

    pub fn remove_tag(&self, file_id: Uuid, tag: &str) -> Result<FileAnnotation, StoreError> {
        let mut ann = self.get_annotation(file_id)?;
        if let Some((norm, _)) = normalize_tag(tag)
            && ann.tags.remove(&norm).is_some()
        {
            self.upsert_synced_annotation(file_id, &ann)?;
        }
        Ok(ann)
    }

    pub fn list_favorite_ids(&self) -> Result<Vec<Uuid>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let favs = read_txn.open_table(FAVORITES_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let mut out = Vec::new();
        for entry in favs.iter()? {
            let (k, _) = entry?;
            let fid = k.value().1;
            if trash.get(fid)?.is_none() {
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

        let mut iter = norms.iter();
        let first_tag = iter.next().map(String::as_str).unwrap_or("");
        let mut ordered_first = Vec::new();
        let mut allowed = HashSet::new();

        for entry in tag_files
            .range((first_tag, i64::MIN, &[0u8; 16])..=(first_tag, i64::MAX, &[0xffu8; 16]))?
        {
            let (k, _) = entry?;
            let fid = k.value().2;
            if trash.get(fid)?.is_some() {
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
        let existing = self.get_album(album.uuid())?;
        if existing.as_ref() == Some(album) {
            return Ok(false);
        }
        let encoded =
            postcard::to_allocvec(album).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(ALBUMS_TABLE)?;
            table.insert(&album.album_id, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(true)
    }

    /// Upsert a file's annotation & rebuild its secondary tag/favorite indices atomically.
    pub fn upsert_synced_annotation(
        &self,
        file_id: Uuid,
        ann: &FileAnnotation,
    ) -> Result<bool, StoreError> {
        let Some(file) = self.get_file(file_id)? else {
            return Ok(false);
        };
        let prev = self.get_annotation(file_id)?;
        if &prev == ann {
            return Ok(false);
        }

        let fid = file_id.as_bytes();
        let neg_ts = -file.sort_timestamp();
        let encoded =
            postcard::to_allocvec(ann).map_err(|e| StoreError::Serialization(e.to_string()))?;

        let write_txn = self.db.begin_write()?;
        {
            let mut anns = write_txn.open_table(ANNOTATIONS_TABLE)?;
            let mut favs = write_txn.open_table(FAVORITES_TABLE)?;
            let mut tag_files = write_txn.open_table(TAG_FILES_TABLE)?;

            if prev.favorite {
                favs.remove((neg_ts, fid))?;
            }
            for old_tag in prev.tags.keys() {
                tag_files.remove((old_tag.as_str(), neg_ts, fid))?;
            }

            if ann.is_empty() {
                anns.remove(fid)?;
            } else {
                anns.insert(fid, encoded.as_slice())?;
                if ann.favorite {
                    favs.insert((neg_ts, fid), ())?;
                }
                for new_tag in ann.tags.keys() {
                    tag_files.insert((new_tag.as_str(), neg_ts, fid), ())?;
                }
            }
        }
        write_txn.commit()?;
        Ok(true)
    }

    /// Atomically commit a batch of CAS-prepared [`FileRecord`]s together with their
    /// album memberships and tag annotations in a single `redb` write transaction.
    pub fn commit_batch_entries(&self, entries: &[BatchCommitEntry<'_>]) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let encoded_records: Vec<Vec<u8>> = entries
            .iter()
            .map(|e| {
                postcard::to_allocvec(e.record)
                    .map_err(|err| StoreError::Serialization(err.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let encoded_anns: Vec<Option<Vec<u8>>> = entries
            .iter()
            .map(|e| encode_batch_tags(e.tags))
            .collect::<Result<_, _>>()?;

        let write_txn = self.db.begin_write()?;
        {
            let mut files = write_txn.open_table(FILES_TABLE)?;
            let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
            let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
            let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
            let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
            let mut anns = write_txn.open_table(ANNOTATIONS_TABLE)?;
            let mut tag_files = write_txn.open_table(TAG_FILES_TABLE)?;

            for ((entry, rec_bytes), ann_bytes) in entries
                .iter()
                .zip(encoded_records.iter())
                .zip(encoded_anns.iter())
            {
                let fid = &entry.record.file_id;
                let neg_ts = -entry.record.sort_timestamp();

                files.insert(fid, rec_bytes.as_slice())?;
                timeline.insert((neg_ts, fid), ())?;
                for cid in entry.record.all_chunk_ids() {
                    let prev = refs.get(&cid)?.map(|v| v.value()).unwrap_or(0);
                    refs.insert(&cid, prev + 1)?;
                }

                if let Some(aid) = entry.album_id {
                    let aid_bytes = aid.as_bytes();
                    file_albums.insert((fid, aid_bytes), ())?;
                    album_items.insert((aid_bytes, neg_ts, fid), ())?;
                }

                if let Some(bytes) = ann_bytes {
                    anns.insert(fid, bytes.as_slice())?;
                    for (norm, _) in entry.tags {
                        tag_files.insert((norm.as_str(), neg_ts, fid), ())?;
                    }
                }
            }
        }
        write_txn.commit()?;
        Ok(())
    }
}

fn encode_batch_tags(tags: &[(String, String)]) -> Result<Option<Vec<u8>>, StoreError> {
    if tags.is_empty() {
        return Ok(None);
    }
    let mut ann = FileAnnotation::default();
    for (norm, display) in tags {
        ann.tags.insert(norm.clone(), display.clone());
    }
    let bytes =
        postcard::to_allocvec(&ann).map_err(|e| StoreError::Serialization(e.to_string()))?;
    Ok(Some(bytes))
}
