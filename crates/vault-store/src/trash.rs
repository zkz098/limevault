//! Soft-delete Recycle Bin (`TRASH_TABLE`), restoration, purging, and file renaming.

use std::collections::BTreeMap;

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use uuid::Uuid;

use crate::{
    error::StoreError,
    model::FileRecord,
    tables::{
        CHUNK_REFCOUNT_TABLE, FILES_TABLE, TIMELINE_TABLE, TRASH_TABLE, cleanup_file_org_in_txn,
    },
    util::{normalize_virtual_path, unix_now},
    vault::Vault,
};

const KEY_TRASH_RETENTION_DAYS: &str = "trash_retention_days_v1";

impl Vault {
    /// List ALL files (both active and trashed), ordered by descending capture/creation time.
    /// Used by integrity verification and cross-device CRDT sync.
    pub fn list_all_files_including_trashed(&self) -> Result<Vec<FileRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let timeline = read_txn.open_table(TIMELINE_TABLE)?;
        let files = read_txn.open_table(FILES_TABLE)?;

        let mut out = Vec::new();
        for entry in timeline.iter()? {
            let (key, _) = entry?;
            let (_, file_id) = key.value();
            if let Some(val) = files.get(file_id)? {
                let record: FileRecord = postcard::from_bytes(val.value())
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                out.push(record);
            }
        }
        Ok(out)
    }

    /// Return `true` if `file_id` is currently in the Recycle Bin / Trash.
    pub fn is_trashed(&self, file_id: Uuid) -> Result<bool, StoreError> {
        let read_txn = self.db.begin_read()?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        Ok(trash.get(file_id.as_bytes())?.is_some())
    }

    /// O(1) count of files currently in Trash.
    pub fn trashed_count(&self) -> Result<u64, StoreError> {
        let read_txn = self.db.begin_read()?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        Ok(trash.len()?)
    }

    /// Map of all trashed `file_id -> trashed_at_unix` (for CRDT sync & lookups).
    pub fn trashed_file_map(&self) -> Result<BTreeMap<Uuid, i64>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let mut out = BTreeMap::new();
        for entry in trash.iter()? {
            let (k, v) = entry?;
            out.insert(Uuid::from_bytes(*k.value()), v.value());
        }
        Ok(out)
    }

    /// List all trashed files along with their deletion timestamp (most recently trashed first).
    pub fn list_trashed_files(&self) -> Result<Vec<(FileRecord, i64)>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let files = read_txn.open_table(FILES_TABLE)?;

        let mut out = Vec::new();
        for entry in trash.iter()? {
            let (fid_guard, ts_guard) = entry?;
            let fid = fid_guard.value();
            let trashed_at = ts_guard.value();
            if let Some(val) = files.get(fid)? {
                let record: FileRecord = postcard::from_bytes(val.value())
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                out.push((record, trashed_at));
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.1));
        Ok(out)
    }

    /// Move a single file into Trash (soft-delete). Preserves chunks, albums, tags, and notes.
    pub fn trash_file(&self, file_id: Uuid) -> Result<bool, StoreError> {
        Ok(self.batch_trash_files(&[file_id])? > 0)
    }

    /// Move a batch of files into Trash inside a single atomic write transaction.
    pub fn batch_trash_files(&self, file_ids: &[Uuid]) -> Result<usize, StoreError> {
        if file_ids.is_empty() {
            return Ok(0);
        }
        let now = unix_now();
        let write_txn = self.db.begin_write()?;
        let mut trashed = 0usize;
        {
            let files = write_txn.open_table(FILES_TABLE)?;
            let mut trash = write_txn.open_table(TRASH_TABLE)?;
            for &fid in file_ids {
                let key = fid.as_bytes();
                if files.get(key)?.is_some() && trash.get(key)?.is_none() {
                    trash.insert(key, now)?;
                    trashed += 1;
                }
            }
        }
        write_txn.commit()?;
        Ok(trashed)
    }

    /// Restore a single file from Trash back to the active library.
    pub fn restore_file(&self, file_id: Uuid) -> Result<bool, StoreError> {
        Ok(self.batch_restore_files(&[file_id])? > 0)
    }

    /// Restore a batch of files from Trash inside a single atomic write transaction.
    pub fn batch_restore_files(&self, file_ids: &[Uuid]) -> Result<usize, StoreError> {
        if file_ids.is_empty() {
            return Ok(0);
        }
        let write_txn = self.db.begin_write()?;
        let mut restored = 0usize;
        {
            let mut trash = write_txn.open_table(TRASH_TABLE)?;
            for &fid in file_ids {
                if trash.remove(fid.as_bytes())?.is_some() {
                    restored += 1;
                }
            }
        }
        write_txn.commit()?;
        Ok(restored)
    }

    /// Permanently delete a batch of files (whether active or trashed) and GC unreferenced chunks.
    pub fn batch_delete_files(&self, file_ids: &[Uuid]) -> Result<usize, StoreError> {
        if file_ids.is_empty() {
            return Ok(0);
        }
        let mut chunks_to_delete = Vec::new();
        let mut deleted = 0usize;
        let write_txn = self.db.begin_write()?;
        {
            for &fid in file_ids {
                let record = {
                    let files = write_txn.open_table(FILES_TABLE)?;
                    let Some(val) = files.get(fid.as_bytes())? else {
                        continue;
                    };
                    postcard::from_bytes::<FileRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))?
                };
                let neg_ts = -record.sort_timestamp();
                cleanup_file_org_in_txn(&write_txn, fid, neg_ts)?;

                let mut files = write_txn.open_table(FILES_TABLE)?;
                files.remove(&record.file_id)?;

                let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
                timeline.remove((neg_ts, &record.file_id))?;

                let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
                for cid in record.all_chunk_ids() {
                    let cur = refs.get(&cid)?.map(|v| v.value()).unwrap_or(0);
                    if cur <= 1 {
                        refs.remove(&cid)?;
                        chunks_to_delete.push(cid);
                    } else {
                        refs.insert(&cid, cur - 1)?;
                    }
                }
                deleted += 1;
            }
        }
        write_txn.commit()?;

        for cid in chunks_to_delete {
            self.chunks.delete_chunk(&cid)?;
        }
        Ok(deleted)
    }

    /// Permanently delete all files currently in Trash and GC unreferenced chunks.
    pub fn empty_trash(&self) -> Result<usize, StoreError> {
        let ids: Vec<Uuid> = self.trashed_file_map()?.into_keys().collect();
        self.batch_delete_files(&ids)
    }

    /// Permanently delete trashed files older than `retention_days` days.
    pub fn purge_expired_trash(&self, retention_days: u32) -> Result<usize, StoreError> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff = unix_now().saturating_sub(i64::from(retention_days) * 86_400);
        let expired: Vec<Uuid> = self
            .trashed_file_map()?
            .into_iter()
            .filter_map(|(id, ts)| (ts <= cutoff).then_some(id))
            .collect();
        self.batch_delete_files(&expired)
    }

    /// Return the configured automatic trash expiration window in days (`0` = disabled).
    pub fn trash_retention_days(&self) -> Result<u32, StoreError> {
        let Some(bytes) = self.load_sync_meta_blob(KEY_TRASH_RETENTION_DAYS)? else {
            return Ok(0);
        };
        let arr: [u8; 4] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Serialization("invalid trash_retention_days bytes".into()))?;
        Ok(u32::from_le_bytes(arr))
    }

    /// Persist the automatic trash expiration window in days (`0` = disabled).
    pub fn set_trash_retention_days(&self, days: u32) -> Result<(), StoreError> {
        self.save_sync_meta_blob(KEY_TRASH_RETENTION_DAYS, &days.to_le_bytes())
    }

    /// Rename a file (updates `name` and preserves the directory prefix of `virtual_path`).
    pub fn rename_file(
        &self,
        file_id: Uuid,
        new_name: &str,
    ) -> Result<Option<FileRecord>, StoreError> {
        let sanitized = sanitize_filename(new_name);
        if sanitized.is_empty() {
            return Err(StoreError::Serialization(
                "file name cannot be empty".into(),
            ));
        }

        let write_txn = self.db.begin_write()?;
        let updated = {
            let mut files = write_txn.open_table(FILES_TABLE)?;
            let existing = files
                .get(file_id.as_bytes())?
                .map(|val| {
                    postcard::from_bytes::<FileRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            let Some(mut record) = existing else {
                return Ok(None);
            };

            let parent = record
                .virtual_path
                .rsplit_once('/')
                .map(|(dir, _)| dir)
                .unwrap_or("");
            let new_vpath = if parent.is_empty() {
                format!("/{sanitized}")
            } else {
                normalize_virtual_path(&format!("{parent}/{sanitized}"))
            };

            record.name = sanitized;
            record.virtual_path = new_vpath;

            let encoded = postcard::to_allocvec(&record)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            files.insert(&record.file_id, encoded.as_slice())?;
            record
        };
        write_txn.commit()?;
        Ok(Some(updated))
    }

    /// Replace a stored file's plaintext payload in-place with freshly encrypted chunks
    /// (new random DEK & nonce prefix), atomically updating refcounts and GC'ing old chunks.
    pub fn update_file_content(
        &self,
        file_id: Uuid,
        new_bytes: &[u8],
    ) -> Result<Option<FileRecord>, StoreError> {
        let Some(existing) = self.get_file(file_id)? else {
            return Ok(None);
        };
        let size_hint = Some(new_bytes.len() as u64);
        let chunk_size = vault_crypto::select_chunk_size(size_hint, &existing.mime_type);
        let blob = self.encrypt_stream_to_cas(
            *file_id.as_bytes(),
            new_bytes,
            chunk_size,
            size_hint,
            false,
        )?;
        self.chunks.sync_chunks(&blob.chunks)?;

        let mut chunks_to_delete = Vec::new();
        let new_chunks = blob.chunks.clone();
        let write_txn = self.db.begin_write()?;
        let updated = {
            let mut files = write_txn.open_table(FILES_TABLE)?;
            let existing = files
                .get(file_id.as_bytes())?
                .map(|val| {
                    postcard::from_bytes::<FileRecord>(val.value())
                        .map_err(|e| StoreError::Serialization(e.to_string()))
                })
                .transpose()?;
            let Some(old_record) = existing else {
                drop(files);
                drop(write_txn);
                for cid in &new_chunks {
                    let _ = self.chunks.delete_chunk(cid);
                }
                return Ok(None);
            };

            let mut updated = old_record.clone();
            updated.plain_size = blob.plain_size;
            updated.plain_blake3 = blob.plain_blake3;
            updated.chunk_size = blob.chunk_size;
            updated.dek = *blob.dek.as_bytes();
            updated.nonce_prefix = blob.nonce_prefix;
            updated.chunks = blob.chunks;

            let encoded = postcard::to_allocvec(&updated)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            files.insert(&updated.file_id, encoded.as_slice())?;

            let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
            for cid in &new_chunks {
                let prev = refs.get(cid)?.map(|v| v.value()).unwrap_or(0);
                refs.insert(cid, prev + 1)?;
            }
            for cid in &old_record.chunks {
                let cur = refs.get(cid)?.map(|v| v.value()).unwrap_or(0);
                if cur <= 1 {
                    refs.remove(cid)?;
                    chunks_to_delete.push(*cid);
                } else {
                    refs.insert(cid, cur - 1)?;
                }
            }
            updated
        };
        write_txn.commit()?;

        for cid in chunks_to_delete {
            if !new_chunks.contains(&cid) {
                let _ = self.chunks.delete_chunk(&cid);
            }
        }
        Ok(Some(updated))
    }
}

/// Sanitize an untrusted file name into a single safe basename (never `.` or `..` or empty).
pub fn sanitize_filename(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| c != '/' && c != '\\' && c != '\0' && !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}
