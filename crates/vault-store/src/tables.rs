use redb::{Database, TableDefinition};
use uuid::Uuid;

use crate::{error::StoreError, model::FileAnnotation};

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
    }
    write_txn.commit()?;
    Ok(())
}

/// Cascade-clean album memberships, favorites, and tag indices when deleting a file.
pub(crate) fn cleanup_file_org_tables(
    db: &Database,
    file_id: Uuid,
    neg_ts: i64,
) -> Result<(), StoreError> {
    let fid = file_id.as_bytes();
    let (ann, album_ids) = {
        let read_txn = db.begin_read()?;
        let anns = read_txn.open_table(ANNOTATIONS_TABLE)?;
        let ann: FileAnnotation = match anns.get(fid)? {
            Some(v) => postcard::from_bytes(v.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?,
            None => FileAnnotation::default(),
        };
        let file_albums = read_txn.open_table(FILE_ALBUMS_TABLE)?;
        let mut aids = Vec::new();
        for entry in file_albums.range((fid, &[0u8; 16])..=(fid, &[0xffu8; 16]))? {
            let (k, _) = entry?;
            aids.push(*k.value().1);
        }
        (ann, aids)
    };

    let write_txn = db.begin_write()?;
    {
        let mut anns = write_txn.open_table(ANNOTATIONS_TABLE)?;
        anns.remove(fid)?;
        let mut favs = write_txn.open_table(FAVORITES_TABLE)?;
        if ann.favorite {
            favs.remove((neg_ts, fid))?;
        }
        let mut tag_files = write_txn.open_table(TAG_FILES_TABLE)?;
        for t in ann.tags.keys() {
            tag_files.remove((t.as_str(), neg_ts, fid))?;
        }
        let mut file_albums = write_txn.open_table(FILE_ALBUMS_TABLE)?;
        let mut album_items = write_txn.open_table(ALBUM_ITEMS_TABLE)?;
        for aid in &album_ids {
            file_albums.remove((fid, aid))?;
            album_items.remove((aid, neg_ts, fid))?;
        }
    }
    write_txn.commit()?;
    Ok(())
}
