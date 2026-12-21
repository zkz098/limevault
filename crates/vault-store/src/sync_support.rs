use std::fs;
use std::path::Path;

use redb::{ReadableDatabase, ReadableTable};
use vault_crypto::{VaultHeader, VaultKeys, random_bytes_16};

use crate::{
    cas::ChunkStore,
    error::StoreError,
    model::FileRecord,
    tables::{
        CHUNK_REFCOUNT_TABLE, FILES_TABLE, SYNC_META_TABLE, SYNC_PEER_CURSOR_TABLE, TIMELINE_TABLE,
    },
    util::write_atomic,
    vault::{HEADER_FILENAME, Vault},
};

const KEY_DEVICE_ID: &str = "device_id";
const KEY_LOCAL_SEQ: &str = "local_seq";
const KEY_CRDT_SNAPSHOT: &str = "crdt_snapshot";

impl Vault {
    /// Bootstrap a local replica from a remote `vault.header` byte blob and unlock it.
    pub fn open_from_remote_header(
        root: impl AsRef<Path>,
        header_bytes: &[u8],
        password: &[u8],
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        let header_path = root.join(HEADER_FILENAME);
        if header_path.exists() {
            return Err(StoreError::VaultAlreadyExists(root.display().to_string()));
        }

        let header = VaultHeader::from_bytes(header_bytes)?;
        let keys = header.unlock_with_password(password)?;
        fs::create_dir_all(&root)?;
        write_atomic(&header_path, header_bytes)?;
        Self::finish_open(root, header, keys)
    }

    /// Serialized `vault.header` bytes for uploading to a freshly initialized remote.
    pub fn header_bytes(&self) -> Result<Vec<u8>, StoreError> {
        Ok(self.current_header()?.to_bytes()?)
    }

    /// Access active unlocked key set (used by `vault-sync` for `MetaLogKey` & `ChunkIdKey`).
    pub fn keys(&self) -> &VaultKeys {
        &self.keys
    }

    /// Access local content-addressed encrypted chunk store.
    pub fn chunk_store(&self) -> &ChunkStore {
        &self.chunks
    }

    /// Return this local device's persistent random 16-byte ID, creating one on first call.
    pub fn device_id(&self) -> Result<[u8; 16], StoreError> {
        if let Some(bytes) = self.load_sync_meta_blob(KEY_DEVICE_ID)?
            && let Ok(arr) = <[u8; 16]>::try_from(bytes.as_slice())
        {
            return Ok(arr);
        }
        let id = random_bytes_16();
        self.save_sync_meta_blob(KEY_DEVICE_ID, &id)?;
        Ok(id)
    }

    pub fn local_sync_seq(&self) -> Result<u64, StoreError> {
        let Some(bytes) = self.load_sync_meta_blob(KEY_LOCAL_SEQ)? else {
            return Ok(0);
        };
        let arr: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Serialization("invalid local_seq bytes".into()))?;
        Ok(u64::from_le_bytes(arr))
    }

    pub fn set_local_sync_seq(&self, seq: u64) -> Result<(), StoreError> {
        self.save_sync_meta_blob(KEY_LOCAL_SEQ, &seq.to_le_bytes())
    }

    pub fn peer_sync_cursor(&self, peer_device_id: &[u8; 16]) -> Result<u64, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SYNC_PEER_CURSOR_TABLE)?;
        Ok(table.get(peer_device_id)?.map(|v| v.value()).unwrap_or(0))
    }

    pub fn set_peer_sync_cursor(
        &self,
        peer_device_id: &[u8; 16],
        seq: u64,
    ) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(SYNC_PEER_CURSOR_TABLE)?;
            table.insert(peer_device_id, seq)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn load_crdt_snapshot(&self) -> Result<Option<Vec<u8>>, StoreError> {
        self.load_sync_meta_blob(KEY_CRDT_SNAPSHOT)
    }

    pub fn save_crdt_snapshot(&self, snapshot: &[u8]) -> Result<(), StoreError> {
        self.save_sync_meta_blob(KEY_CRDT_SNAPSHOT, snapshot)
    }

    /// Read an encrypted key-value blob from the local `redb` sync metadata table.
    pub fn load_sync_meta_blob(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SYNC_META_TABLE)?;
        Ok(table.get(key)?.map(|v| v.value().to_vec()))
    }

    /// Persist an encrypted key-value blob into the local `redb` sync metadata table.
    pub fn save_sync_meta_blob(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(SYNC_META_TABLE)?;
            table.insert(key, value)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Delete an encrypted key-value blob from the local `redb` sync metadata table.
    pub fn delete_sync_meta_blob(&self, key: &str) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut table = write_txn.open_table(SYNC_META_TABLE)?;
            table.remove(key)?.is_some()
        };
        write_txn.commit()?;
        Ok(removed)
    }

    /// Atomically upsert a remotely synced `FileRecord` into the local encrypted index,
    /// maintaining timeline ordering and chunk reference counts. Returns `true` if changed.
    pub fn upsert_synced_record(&self, record: &FileRecord) -> Result<bool, StoreError> {
        let encoded =
            postcard::to_allocvec(record).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let new_chunks = record.all_chunk_ids();
        let mut chunks_to_delete = Vec::new();

        let write_txn = self.db.begin_write()?;
        let changed = {
            let mut files = write_txn.open_table(FILES_TABLE)?;
            let existing = files
                .get(&record.file_id)?
                .map(|val| {
                    postcard::from_bytes::<FileRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            if existing.as_ref() == Some(record) {
                return Ok(false);
            }

            let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
            let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;

            if let Some(old) = &existing {
                timeline.remove((old.sort_timestamp().saturating_neg(), &old.file_id))?;
                for cid in old.all_chunk_ids() {
                    let cur = refs.get(&cid)?.map(|v| v.value()).unwrap_or(0);
                    if cur <= 1 {
                        refs.remove(&cid)?;
                        chunks_to_delete.push(cid);
                    } else {
                        refs.insert(&cid, cur - 1)?;
                    }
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
            }
            true
        };
        write_txn.commit()?;

        for cid in chunks_to_delete {
            if !new_chunks.contains(&cid) {
                let _ = self.chunks.delete_chunk(&cid);
            }
        }
        Ok(changed)
    }
}
