use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use uuid::Uuid;

use crate::{
    error::StoreError,
    model::{FileAnnotation, FileRecord},
};

/// `file_id (16B) -> postcard(FileRecord)`
pub(crate) const FILES_TABLE: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("files");
/// `(-sort_timestamp, file_id) -> ()` for fast descending timeline scans
pub(crate) const TIMELINE_TABLE: TableDefinition<(i64, &[u8; 16]), ()> =
    TableDefinition::new("timeline_idx");
/// `chunk_id (32B) -> reference count` for safe chunk GC
pub(crate) const CHUNK_REFCOUNT_TABLE: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("chunk_refcount");
/// Encrypted sync metadata (`device_id`, `local_seq`, `crdt_snapshot`, `remote_config`)
pub(crate) const SYNC_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sync_meta");
/// Per-peer sync cursor (`peer_device_id -> last_applied_seq`)
pub(crate) const SYNC_PEER_CURSOR_TABLE: TableDefinition<&[u8; 16], u64> =
    TableDefinition::new("sync_peer_cursor");

/// `album_id (16B) -> postcard(AlbumRecord)`
pub(crate) const ALBUMS_TABLE: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("albums");
/// `(album_id, -sort_ts, file_id) -> ()`
pub(crate) const ALBUM_ITEMS_TABLE: TableDefinition<(&[u8; 16], i64, &[u8; 16]), ()> =
    TableDefinition::new("album_items_idx");
/// `(file_id, album_id) -> ()`
pub(crate) const FILE_ALBUMS_TABLE: TableDefinition<(&[u8; 16], &[u8; 16]), ()> =
    TableDefinition::new("file_albums_idx");
/// `file_id (16B) -> postcard(FileAnnotation)`
pub(crate) const ANNOTATIONS_TABLE: TableDefinition<&[u8; 16], &[u8]> =
    TableDefinition::new("file_annotations");
/// `(tag_norm, -sort_ts, file_id) -> ()`
pub(crate) const TAG_FILES_TABLE: TableDefinition<(&str, i64, &[u8; 16]), ()> =
    TableDefinition::new("tag_files_idx");
/// `(-sort_ts, file_id) -> ()`
pub(crate) const FAVORITES_TABLE: TableDefinition<(i64, &[u8; 16]), ()> =
    TableDefinition::new("favorites_idx");
/// `file_id (16B) -> trashed_at_unix (i64)` for soft-deleted files in Trash
pub(crate) const TRASH_TABLE: TableDefinition<&[u8; 16], i64> = TableDefinition::new("trash");
/// `file_id (16B) -> dhash_be(8B) || phash_be(8B)` for local perceptual-hash deduplication
pub(crate) const PERCEPTUAL_HASH_TABLE: TableDefinition<&[u8; 16], &[u8; 16]> =
    TableDefinition::new("perceptual_hash");
/// `seq (u64) -> postcard(AuditEntry)` for encrypted local security audit log
pub(crate) const AUDIT_LOG_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("audit_log");
/// `secret_id (16B) -> postcard(SecretEntry)` for encrypted passwords & MFA tokens
pub(crate) const SECRETS_TABLE: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("secrets");

pub(crate) fn init_all_tables(db: &Database) -> Result<(), StoreError> {
    let write_txn = db.begin_write()?;
    {
        let _ = write_txn.open_table(FILES_TABLE)?;
        let _ = write_txn.open_table(TIMELINE_TABLE)?;
        let _ = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
        let _ = write_txn.open_table(SYNC_META_TABLE)?;
        let _ = write_txn.open_table(SYNC_PEER_CURSOR_TABLE)?;
        let _ = write_txn.open_table(ALBUMS_TABLE)?;
        let _ = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
        let _ = write_txn.open_table(FILE_ALBUMS_TABLE)?;
        let _ = write_txn.open_table(ANNOTATIONS_TABLE)?;
        let _ = write_txn.open_table(TAG_FILES_TABLE)?;
        let _ = write_txn.open_table(FAVORITES_TABLE)?;
        let _ = write_txn.open_table(TRASH_TABLE)?;
        let _ = write_txn.open_table(PERCEPTUAL_HASH_TABLE)?;
        let _ = write_txn.open_table(AUDIT_LOG_TABLE)?;
        let _ = write_txn.open_table(SECRETS_TABLE)?;
    }
    write_txn.commit()?;
    Ok(())
}

/// Cascade-clean album memberships, favorites, and tag indices inside an active write txn.
pub(crate) fn cleanup_file_org_in_txn(
    write_txn: &WriteTransaction,
    file_id: Uuid,
    neg_ts: i64,
) -> Result<(), StoreError> {
    let fid = file_id.as_bytes();
    let mut anns = write_txn.open_table(ANNOTATIONS_TABLE)?;
    let ann: FileAnnotation = match anns.remove(fid)? {
        Some(v) => {
            postcard::from_bytes(v.value()).map_err(|e| StoreError::Serialization(e.to_string()))?
        }
        None => FileAnnotation::default(),
    };
    if ann.favorite {
        let mut favs = write_txn.open_table(FAVORITES_TABLE)?;
        favs.remove((neg_ts, fid))?;
    }
    if !ann.tags.is_empty() {
        let mut tag_files = write_txn.open_table(TAG_FILES_TABLE)?;
        for t in ann.tags.keys() {
            tag_files.remove((t.as_str(), neg_ts, fid))?;
        }
    }

    let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
    let album_ids: Vec<[u8; 16]> = file_albums
        .range((fid, &[0u8; 16])..=(fid, &[0xffu8; 16]))?
        .map(|e| e.map(|(k, _)| *k.value().1))
        .collect::<Result<_, _>>()?;
    if !album_ids.is_empty() {
        let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
        for aid in &album_ids {
            file_albums.remove((fid, aid))?;
            album_items.remove((aid, neg_ts, fid))?;
        }
    }
    let mut trash = write_txn.open_table(TRASH_TABLE)?;
    trash.remove(fid)?;
    let mut phash = write_txn.open_table(PERCEPTUAL_HASH_TABLE)?;
    phash.remove(fid)?;
    Ok(())
}

pub(crate) fn lookup_neg_ts_in_txn(
    write_txn: &WriteTransaction,
    file_id: Uuid,
) -> Result<Option<i64>, StoreError> {
    let files = write_txn.open_table(FILES_TABLE)?;
    let Some(val) = files.get(file_id.as_bytes())? else {
        return Ok(None);
    };
    let rec: FileRecord =
        postcard::from_bytes(val.value()).map_err(|e| StoreError::Serialization(e.to_string()))?;
    Ok(Some(rec.sort_timestamp().saturating_neg()))
}

pub(crate) fn load_annotation_in_txn(
    write_txn: &WriteTransaction,
    file_id: Uuid,
) -> Result<FileAnnotation, StoreError> {
    let anns = write_txn.open_table(ANNOTATIONS_TABLE)?;
    let Some(val) = anns.get(file_id.as_bytes())? else {
        return Ok(FileAnnotation::default());
    };
    postcard::from_bytes(val.value()).map_err(|e| StoreError::Serialization(e.to_string()))
}

pub(crate) fn write_annotation_in_txn(
    write_txn: &WriteTransaction,
    file_id: Uuid,
    neg_ts: i64,
    prev: &FileAnnotation,
    next: &FileAnnotation,
) -> Result<(), StoreError> {
    let fid = file_id.as_bytes();
    let mut anns = write_txn.open_table(ANNOTATIONS_TABLE)?;
    let mut favs = write_txn.open_table(FAVORITES_TABLE)?;
    let mut tag_files = write_txn.open_table(TAG_FILES_TABLE)?;

    if prev.favorite && !next.favorite {
        favs.remove((neg_ts, fid))?;
    } else if !prev.favorite && next.favorite {
        favs.insert((neg_ts, fid), ())?;
    }

    for old_tag in prev.tags.keys() {
        if !next.tags.contains_key(old_tag) {
            tag_files.remove((old_tag.as_str(), neg_ts, fid))?;
        }
    }
    for new_tag in next.tags.keys() {
        if !prev.tags.contains_key(new_tag) {
            tag_files.insert((new_tag.as_str(), neg_ts, fid), ())?;
        }
    }

    if next.is_empty() {
        anns.remove(fid)?;
    } else {
        let encoded =
            postcard::to_allocvec(next).map_err(|e| StoreError::Serialization(e.to_string()))?;
        anns.insert(fid, encoded.as_slice())?;
    }
    Ok(())
}
