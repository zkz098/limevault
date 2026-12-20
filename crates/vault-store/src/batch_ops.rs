//! Single-transaction batch mutation APIs for organization and cross-device CRDT sync projection.

use std::collections::BTreeMap;

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use redb::{ReadableTable, WriteTransaction};
use uuid::Uuid;

use crate::{
    error::StoreError,
    model::{AlbumRecord, FileAnnotation, FileRecord},
    tables::{
        ALBUM_ITEMS_TABLE, ALBUMS_TABLE, ANNOTATIONS_TABLE, CHUNK_REFCOUNT_TABLE,
        FILE_ALBUMS_TABLE, FILES_TABLE, SYNC_META_TABLE, SYNC_PEER_CURSOR_TABLE, TAG_FILES_TABLE,
        TIMELINE_TABLE, TRASH_TABLE, cleanup_file_org_in_txn, load_annotation_in_txn,
        lookup_neg_ts_in_txn, write_annotation_in_txn,
    },
    util::normalize_tag_inner,
    vault::Vault,
};

const KEY_CRDT_SNAPSHOT: &str = "crdt_snapshot";

/// A CAS-prepared [`FileRecord`] bundled with optional album & tag assignments for
/// single-transaction atomic batch commit via [`Vault::commit_batch_entries`].
pub struct BatchCommitEntry<'a> {
    pub record: &'a FileRecord,
    pub album_id: Option<Uuid>,
    pub tags: &'a [(String, String)],
}

/// Converged CRDT state to apply atomically to the local encrypted `redb` database.
pub struct SyncedProjection<'a> {
    pub files: &'a HashMap<Uuid, FileRecord>,
    pub albums: &'a HashMap<Uuid, AlbumRecord>,
    pub album_members: &'a HashSet<(Uuid, Uuid)>,
    pub annotations: &'a BTreeMap<Uuid, FileAnnotation>,
    pub trashed: &'a BTreeMap<Uuid, i64>,
    pub crdt_snapshot: Option<&'a [u8]>,
    pub peer_cursors: &'a BTreeMap<[u8; 16], u64>,
}

/// Counts of file mutations applied by [`Vault::apply_synced_projection`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncProjectionCounts {
    pub upserted_files: u64,
    pub deleted_files: u64,
}

impl Vault {
    /// Load all peer sync cursors in a single read transaction.
    pub fn load_all_peer_sync_cursors(&self) -> Result<HashMap<[u8; 16], u64>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SYNC_PEER_CURSOR_TABLE)?;
        let mut out = HashMap::new();
        for entry in table.iter()? {
            let (k, v) = entry?;
            out.insert(*k.value(), v.value());
        }
        Ok(out)
    }

    /// Persist CRDT snapshot and/or peer cursors inside a single write transaction.
    pub fn save_sync_state_batch(
        &self,
        crdt_snapshot: Option<&[u8]>,
        peer_cursors: &BTreeMap<[u8; 16], u64>,
    ) -> Result<(), StoreError> {
        if crdt_snapshot.is_none() && peer_cursors.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write()?;
        write_sync_meta_in_txn(&write_txn, crdt_snapshot, peer_cursors)?;
        write_txn.commit()?;
        Ok(())
    }

    /// Mark or unmark a batch of files as favorite inside a single write transaction.
    pub fn batch_set_favorite(
        &self,
        file_ids: &[Uuid],
        favorite: bool,
    ) -> Result<usize, StoreError> {
        if file_ids.is_empty() {
            return Ok(0);
        }
        let write_txn = self.db.begin_write()?;
        let mut changed = 0usize;
        for &fid in file_ids {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, fid)? else {
                continue;
            };
            let mut ann = load_annotation_in_txn(&write_txn, fid)?;
            if ann.favorite == favorite {
                continue;
            }
            let prev = ann.clone();
            ann.favorite = favorite;
            write_annotation_in_txn(&write_txn, fid, neg_ts, &prev, &ann)?;
            changed += 1;
        }
        write_txn.commit()?;
        Ok(changed)
    }

    /// Add a tag to a batch of files inside a single write transaction.
    pub fn batch_add_tag(&self, file_ids: &[Uuid], tag: &str) -> Result<usize, StoreError> {
        let Some((norm, display)) = normalize_tag_inner(tag) else {
            return Ok(0);
        };
        if file_ids.is_empty() {
            return Ok(0);
        }
        let write_txn = self.db.begin_write()?;
        let mut changed = 0usize;
        for &fid in file_ids {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, fid)? else {
                continue;
            };
            let prev = load_annotation_in_txn(&write_txn, fid)?;
            if prev.tags.get(&norm).map(String::as_str) == Some(display.as_str()) {
                continue;
            }
            let mut next = prev.clone();
            next.tags.insert(norm.clone(), display.clone());
            write_annotation_in_txn(&write_txn, fid, neg_ts, &prev, &next)?;
            changed += 1;
        }
        write_txn.commit()?;
        Ok(changed)
    }

    /// Add a batch of files to an existing virtual album inside a single write transaction.
    pub fn batch_add_files_to_album(
        &self,
        album_id: Uuid,
        file_ids: &[Uuid],
    ) -> Result<usize, StoreError> {
        if file_ids.is_empty() {
            return Ok(0);
        }
        let aid = album_id.as_bytes();
        let write_txn = self.db.begin_write()?;
        {
            let albums = write_txn.open_table(ALBUMS_TABLE)?;
            if albums.get(aid)?.is_none() {
                return Ok(0);
            }
        }
        let mut inserted = 0usize;
        for &file_id in file_ids {
            let Some(neg_ts) = lookup_neg_ts_in_txn(&write_txn, file_id)? else {
                continue;
            };
            let fid = file_id.as_bytes();
            let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
            if file_albums.get((fid, aid))?.is_none() {
                file_albums.insert((fid, aid), ())?;
                let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
                album_items.insert((aid, neg_ts, fid), ())?;
                inserted += 1;
            }
        }
        write_txn.commit()?;
        Ok(inserted)
    }

    /// Atomically project converged CRDT state (files, albums, memberships, annotations,
    /// snapshot, and peer cursors) into the local encrypted `redb` database in a single
    /// write transaction, then delete any unreferenced CAS chunks on disk.
    pub fn apply_synced_projection(
        &self,
        proj: &SyncedProjection<'_>,
    ) -> Result<SyncProjectionCounts, StoreError> {
        let mut counts = SyncProjectionCounts::default();
        let mut chunks_to_delete: Vec<[u8; 32]> = Vec::new();
        let mut active_chunk_refs: HashSet<[u8; 32]> = HashSet::new();

        let write_txn = self.db.begin_write()?;
        let neg_ts_map = apply_synced_files_in_txn(
            &write_txn,
            proj.files,
            &mut counts,
            &mut chunks_to_delete,
            &mut active_chunk_refs,
        )?;
        apply_synced_albums_in_txn(&write_txn, proj.albums)?;
        apply_synced_members_in_txn(&write_txn, proj.album_members, &neg_ts_map)?;
        apply_synced_annotations_in_txn(&write_txn, proj.annotations, &neg_ts_map)?;
        apply_synced_trash_in_txn(&write_txn, proj.trashed, &neg_ts_map)?;
        write_sync_meta_in_txn(&write_txn, proj.crdt_snapshot, proj.peer_cursors)?;
        write_txn.commit()?;

        for cid in chunks_to_delete {
            if !active_chunk_refs.contains(&cid) {
                self.chunks.delete_chunk(&cid)?;
            }
        }
        Ok(counts)
    }

    /// Atomically commit a batch of CAS-prepared [`FileRecord`]s together with their
    /// album memberships and tag annotations in a single `redb` write transaction.
    pub fn commit_batch_entries(&self, entries: &[BatchCommitEntry<'_>]) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let all_chunk_ids: Vec<[u8; 32]> = entries
            .iter()
            .flat_map(|e| e.record.all_chunk_ids())
            .collect();
        self.chunks.sync_chunks(&all_chunk_ids)?;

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
                let neg_ts = entry.record.sort_timestamp().saturating_neg();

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

fn write_sync_meta_in_txn(
    write_txn: &WriteTransaction,
    crdt_snapshot: Option<&[u8]>,
    peer_cursors: &BTreeMap<[u8; 16], u64>,
) -> Result<(), StoreError> {
    if let Some(snap) = crdt_snapshot {
        let mut meta = write_txn.open_table(SYNC_META_TABLE)?;
        meta.insert(KEY_CRDT_SNAPSHOT, snap)?;
    }
    if !peer_cursors.is_empty() {
        let mut cursors = write_txn.open_table(SYNC_PEER_CURSOR_TABLE)?;
        for (peer_id, &seq) in peer_cursors {
            cursors.insert(peer_id, seq)?;
        }
    }
    Ok(())
}

fn apply_synced_files_in_txn(
    write_txn: &WriteTransaction,
    target_files: &HashMap<Uuid, FileRecord>,
    counts: &mut SyncProjectionCounts,
    chunks_to_delete: &mut Vec<[u8; 32]>,
    active_chunk_refs: &mut HashSet<[u8; 32]>,
) -> Result<HashMap<Uuid, i64>, StoreError> {
    let mut local_files: HashMap<Uuid, FileRecord> = HashMap::new();
    {
        let files = write_txn.open_table(FILES_TABLE)?;
        for entry in files.iter()? {
            let (k, v) = entry?;
            let rec: FileRecord = postcard::from_bytes(v.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            local_files.insert(Uuid::from_bytes(*k.value()), rec);
        }
    }

    let mut neg_ts_map = HashMap::with_capacity(target_files.len());
    for (&fid, rec) in target_files {
        neg_ts_map.insert(fid, -rec.sort_timestamp());
        if local_files.get(&fid) == Some(rec) {
            continue;
        }
        upsert_file_in_txn(
            write_txn,
            rec,
            local_files.get(&fid),
            chunks_to_delete,
            active_chunk_refs,
        )?;
        counts.upserted_files += 1;
    }

    for (fid, old_rec) in &local_files {
        if !target_files.contains_key(fid) {
            delete_file_in_txn(write_txn, old_rec, chunks_to_delete)?;
            counts.deleted_files += 1;
        }
    }
    Ok(neg_ts_map)
}

fn upsert_file_in_txn(
    write_txn: &WriteTransaction,
    record: &FileRecord,
    existing: Option<&FileRecord>,
    chunks_to_delete: &mut Vec<[u8; 32]>,
    active_chunk_refs: &mut HashSet<[u8; 32]>,
) -> Result<(), StoreError> {
    let encoded =
        postcard::to_allocvec(record).map_err(|e| StoreError::Serialization(e.to_string()))?;
    let new_chunks = record.all_chunk_ids();

    let mut files = write_txn.open_table(FILES_TABLE)?;
    let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
    let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;

    if let Some(old) = existing {
        timeline.remove((-old.sort_timestamp(), &old.file_id))?;
        for cid in old.all_chunk_ids() {
            decrement_ref(&mut refs, &cid, chunks_to_delete)?;
        }
    }

    files.insert(&record.file_id, encoded.as_slice())?;
    timeline.insert((-record.sort_timestamp(), &record.file_id), ())?;
    for cid in &new_chunks {
        let prev = refs.get(cid)?.map(|v| v.value()).unwrap_or(0);
        refs.insert(cid, prev + 1)?;
        active_chunk_refs.insert(*cid);
    }
    Ok(())
}

fn delete_file_in_txn(
    write_txn: &WriteTransaction,
    record: &FileRecord,
    chunks_to_delete: &mut Vec<[u8; 32]>,
) -> Result<(), StoreError> {
    let neg_ts = -record.sort_timestamp();
    cleanup_file_org_in_txn(write_txn, record.uuid(), neg_ts)?;

    let mut files = write_txn.open_table(FILES_TABLE)?;
    files.remove(&record.file_id)?;

    let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
    timeline.remove((neg_ts, &record.file_id))?;

    let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
    for cid in record.all_chunk_ids() {
        decrement_ref(&mut refs, &cid, chunks_to_delete)?;
    }
    Ok(())
}

fn decrement_ref(
    refs: &mut redb::Table<'_, &[u8; 32], u64>,
    cid: &[u8; 32],
    chunks_to_delete: &mut Vec<[u8; 32]>,
) -> Result<(), StoreError> {
    let cur = refs.get(cid)?.map(|v| v.value()).unwrap_or(0);
    if cur <= 1 {
        refs.remove(cid)?;
        chunks_to_delete.push(*cid);
    } else {
        refs.insert(cid, cur - 1)?;
    }
    Ok(())
}

fn apply_synced_albums_in_txn(
    write_txn: &WriteTransaction,
    target_albums: &HashMap<Uuid, AlbumRecord>,
) -> Result<(), StoreError> {
    let mut local_albums: HashMap<Uuid, AlbumRecord> = HashMap::new();
    {
        let table = write_txn.open_table(ALBUMS_TABLE)?;
        for entry in table.iter()? {
            let (k, v) = entry?;
            let rec: AlbumRecord = postcard::from_bytes(v.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            local_albums.insert(Uuid::from_bytes(*k.value()), rec);
        }
    }

    let mut albums_tbl = write_txn.open_table(ALBUMS_TABLE)?;
    for (&aid, alb) in target_albums {
        if local_albums.get(&aid) == Some(alb) {
            continue;
        }
        let encoded =
            postcard::to_allocvec(alb).map_err(|e| StoreError::Serialization(e.to_string()))?;
        albums_tbl.insert(&alb.album_id, encoded.as_slice())?;
    }

    let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
    let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
    for &aid in local_albums.keys() {
        if target_albums.contains_key(&aid) {
            continue;
        }
        let aid_bytes = aid.as_bytes();
        albums_tbl.remove(aid_bytes)?;
        let to_remove: Vec<(i64, [u8; 16])> = album_items
            .range((aid_bytes, i64::MIN, &[0u8; 16])..=(aid_bytes, i64::MAX, &[0xffu8; 16]))?
            .map(|e| e.map(|(k, _)| (k.value().1, *k.value().2)))
            .collect::<Result<_, _>>()?;
        for (neg_ts, fid) in to_remove {
            album_items.remove((aid_bytes, neg_ts, &fid))?;
            file_albums.remove((&fid, aid_bytes))?;
        }
    }
    Ok(())
}

fn apply_synced_members_in_txn(
    write_txn: &WriteTransaction,
    target_members: &HashSet<(Uuid, Uuid)>,
    neg_ts_map: &HashMap<Uuid, i64>,
) -> Result<(), StoreError> {
    let mut local_members: HashSet<(Uuid, Uuid)> = HashSet::new();
    {
        let file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
        for entry in file_albums.iter()? {
            let (k, _) = entry?;
            let (fid, aid) = k.value();
            local_members.insert((Uuid::from_bytes(*aid), Uuid::from_bytes(*fid)));
        }
    }

    let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
    let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;

    for &(aid, fid) in target_members {
        if local_members.contains(&(aid, fid)) {
            continue;
        }
        let Some(&neg_ts) = neg_ts_map.get(&fid) else {
            continue;
        };
        file_albums.insert((fid.as_bytes(), aid.as_bytes()), ())?;
        album_items.insert((aid.as_bytes(), neg_ts, fid.as_bytes()), ())?;
    }

    for &(aid, fid) in &local_members {
        if target_members.contains(&(aid, fid)) {
            continue;
        }
        let aid_b = aid.as_bytes();
        let fid_b = fid.as_bytes();
        file_albums.remove((fid_b, aid_b))?;
        if let Some(&neg_ts) = neg_ts_map.get(&fid) {
            album_items.remove((aid_b, neg_ts, fid_b))?;
        }
    }
    Ok(())
}

fn apply_synced_annotations_in_txn(
    write_txn: &WriteTransaction,
    target_annotations: &BTreeMap<Uuid, FileAnnotation>,
    neg_ts_map: &HashMap<Uuid, i64>,
) -> Result<(), StoreError> {
    let mut local_anns: HashMap<Uuid, FileAnnotation> = HashMap::new();
    {
        let table = write_txn.open_table(ANNOTATIONS_TABLE)?;
        for entry in table.iter()? {
            let (k, v) = entry?;
            let ann: FileAnnotation = postcard::from_bytes(v.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            local_anns.insert(Uuid::from_bytes(*k.value()), ann);
        }
    }

    let empty = FileAnnotation::default();
    for (&fid, &neg_ts) in neg_ts_map {
        let prev = local_anns.get(&fid).unwrap_or(&empty);
        let next = target_annotations.get(&fid).unwrap_or(&empty);
        if prev != next {
            write_annotation_in_txn(write_txn, fid, neg_ts, prev, next)?;
        }
    }
    Ok(())
}

fn apply_synced_trash_in_txn(
    write_txn: &WriteTransaction,
    target_trashed: &BTreeMap<Uuid, i64>,
    neg_ts_map: &HashMap<Uuid, i64>,
) -> Result<(), StoreError> {
    let mut local_trashed: BTreeMap<Uuid, i64> = BTreeMap::new();
    {
        let table = write_txn.open_table(TRASH_TABLE)?;
        for entry in table.iter()? {
            let (k, v) = entry?;
            local_trashed.insert(Uuid::from_bytes(*k.value()), v.value());
        }
    }

    let mut table = write_txn.open_table(TRASH_TABLE)?;
    for (&fid, &ts) in target_trashed {
        if !neg_ts_map.contains_key(&fid) {
            continue;
        }
        if local_trashed.get(&fid) != Some(&ts) {
            table.insert(fid.as_bytes(), ts)?;
        }
    }
    for &fid in local_trashed.keys() {
        if !target_trashed.contains_key(&fid) || !neg_ts_map.contains_key(&fid) {
            table.remove(fid.as_bytes())?;
        }
    }
    Ok(())
}
