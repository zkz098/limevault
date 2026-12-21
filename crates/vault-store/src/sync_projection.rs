use std::collections::BTreeMap;

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use redb::{ReadableTable, WriteTransaction};
use uuid::Uuid;

use crate::{
    error::StoreError,
    model::{AlbumRecord, FileAnnotation, FileRecord},
    secrets::SecretEntry,
    tables::{
        ALBUM_ITEMS_TABLE, ALBUMS_TABLE, ANNOTATIONS_TABLE, CHUNK_REFCOUNT_TABLE,
        FILE_ALBUMS_TABLE, FILES_TABLE, SECRETS_TABLE, SYNC_META_TABLE, SYNC_PEER_CURSOR_TABLE,
        TIMELINE_TABLE, TRASH_TABLE, cleanup_file_org_in_txn, write_annotation_in_txn,
    },
};

/// Counts of file mutations applied by [`crate::Vault::apply_synced_projection`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncProjectionCounts {
    pub upserted_files: u64,
    pub deleted_files: u64,
}

const KEY_CRDT_SNAPSHOT: &str = "crdt_snapshot";

pub(crate) fn write_sync_meta_in_txn(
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

pub(crate) fn apply_synced_files_in_txn(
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
        neg_ts_map.insert(fid, rec.sort_timestamp().saturating_neg());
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
        timeline.remove((old.sort_timestamp().saturating_neg(), &old.file_id))?;
        for cid in old.all_chunk_ids() {
            decrement_ref(&mut refs, &cid, chunks_to_delete)?;
        }
    }

    files.insert(&record.file_id, encoded.as_slice())?;
    timeline.insert(
        (record.sort_timestamp().saturating_neg(), &record.file_id),
        (),
    )?;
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
    let neg_ts = record.sort_timestamp().saturating_neg();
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

pub(crate) fn apply_synced_albums_in_txn(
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

pub(crate) fn apply_synced_members_in_txn(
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

pub(crate) fn apply_synced_annotations_in_txn(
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

pub(crate) fn apply_synced_trash_in_txn(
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

pub(crate) fn apply_synced_secrets_in_txn(
    write_txn: &WriteTransaction,
    target_secrets: &HashMap<Uuid, SecretEntry>,
) -> Result<(), StoreError> {
    let mut local_secrets: HashMap<Uuid, SecretEntry> = HashMap::new();
    {
        let table = write_txn.open_table(SECRETS_TABLE)?;
        for entry in table.iter()? {
            let (k, v) = entry?;
            let rec: SecretEntry = postcard::from_bytes(v.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            local_secrets.insert(Uuid::from_bytes(*k.value()), rec);
        }
    }

    let mut table = write_txn.open_table(SECRETS_TABLE)?;
    for (&sid, rec) in target_secrets {
        if local_secrets.get(&sid) == Some(rec) {
            continue;
        }
        let encoded =
            postcard::to_allocvec(rec).map_err(|e| StoreError::Serialization(e.to_string()))?;
        table.insert(&rec.secret_id, encoded.as_slice())?;
    }
    for sid in local_secrets.keys() {
        if !target_secrets.contains_key(sid) {
            table.remove(sid.as_bytes())?;
        }
    }
    Ok(())
}
