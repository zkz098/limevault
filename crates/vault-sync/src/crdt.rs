use std::collections::{HashMap, HashSet};

use loro::{ExportMode, LoroDoc, LoroValue};
use uuid::Uuid;
use vault_store::FileRecord;

use crate::error::SyncError;

const FILES_MAP_NAME: &str = "files";

/// Wrapper around `loro::LoroDoc` modeling the vault's active file catalog as a CRDT map.
pub struct VaultCrdt {
    doc: LoroDoc,
}

impl VaultCrdt {
    /// Load from a previously persisted snapshot, or create a fresh CRDT document bound
    /// to this device's unique peer ID.
    pub fn open(device_id: &[u8; 16], snapshot: Option<&[u8]>) -> Result<Self, SyncError> {
        let doc = LoroDoc::new();
        let peer_id = u64::from_le_bytes([
            device_id[0],
            device_id[1],
            device_id[2],
            device_id[3],
            device_id[4],
            device_id[5],
            device_id[6],
            device_id[7],
        ]);
        doc.set_peer_id(peer_id)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;

        if let Some(bytes) = snapshot {
            if !bytes.is_empty() {
                doc.import(bytes)
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
            }
        }
        Ok(Self { doc })
    }

    /// Reconcile the local `redb` file records into the CRDT map and return any newly
    /// generated incremental update bytes (empty if nothing changed locally since last sync).
    pub fn reconcile_local_and_export_delta(
        &self,
        local_records: &[FileRecord],
    ) -> Result<Option<Vec<u8>>, SyncError> {
        let vv_before = self.doc.oplog_vv();
        let map = self.doc.get_map(FILES_MAP_NAME);
        let existing_state = self.extract_records()?;

        let mut local_ids = HashSet::with_capacity(local_records.len());
        let mut mutated = false;

        for rec in local_records {
            let key = rec.uuid().to_string();
            local_ids.insert(key.clone());

            let needs_insert = existing_state.get(&rec.uuid()) != Some(rec);
            if needs_insert {
                let encoded = postcard::to_allocvec(rec)
                    .map_err(|e| SyncError::Serialization(e.to_string()))?;
                map.insert(&key, encoded)
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
                mutated = true;
            }
        }

        for existing_id in existing_state.keys() {
            let key = existing_id.to_string();
            if !local_ids.contains(&key) {
                map.delete(&key)
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
                mutated = true;
            }
        }

        if !mutated {
            return Ok(None);
        }

        self.doc.commit();
        let delta = self
            .doc
            .export(ExportMode::updates(&vv_before))
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        if delta.is_empty() {
            Ok(None)
        } else {
            Ok(Some(delta))
        }
    }

    /// Merge a decrypted remote CRDT update delta into this document.
    pub fn import_delta(&self, delta: &[u8]) -> Result<(), SyncError> {
        self.doc
            .import(delta)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        Ok(())
    }

    /// Export a full snapshot for local encrypted persistence in `redb`.
    pub fn export_snapshot(&self) -> Result<Vec<u8>, SyncError> {
        self.doc
            .export(ExportMode::Snapshot)
            .map_err(|e| SyncError::Crdt(e.to_string()))
    }

    /// Extract the converged set of active `FileRecord`s currently alive in the CRDT map.
    pub fn extract_records(&self) -> Result<HashMap<Uuid, FileRecord>, SyncError> {
        let map = self.doc.get_map(FILES_MAP_NAME);
        let deep = map.get_deep_value();
        let mut out = HashMap::new();

        let LoroValue::Map(entries) = deep else {
            return Ok(out);
        };

        for (key, value) in entries.iter() {
            let LoroValue::Binary(raw) = value else {
                continue;
            };
            let record: FileRecord = postcard::from_bytes(raw)
                .map_err(|e| SyncError::Serialization(format!("CRDT record {key}: {e}")))?;
            out.insert(record.uuid(), record);
        }
        Ok(out)
    }
}
