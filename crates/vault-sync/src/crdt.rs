use std::collections::BTreeMap;

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use loro::{ExportMode, LoroDoc, LoroValue};
use uuid::Uuid;
use vault_store::{AlbumRecord, FileAnnotation, FileRecord};

use crate::{
    crdt_organize::{
        extract_album_members, extract_albums, extract_annotations, reconcile_organization,
    },
    error::SyncError,
};

const FILES_MAP_NAME: &str = "files";

/// Snapshot of local encrypted database state to reconcile into Loro CRDT.
pub struct LocalVaultState {
    pub files: Vec<FileRecord>,
    pub albums: Vec<AlbumRecord>,
    pub album_members: Vec<(Uuid, Uuid)>,
    pub annotations: BTreeMap<Uuid, FileAnnotation>,
}

/// Converged CRDT state projected back into the local encrypted `redb` database.
pub struct ConvergedVaultState {
    pub files: HashMap<Uuid, FileRecord>,
    pub albums: HashMap<Uuid, AlbumRecord>,
    pub album_members: HashSet<(Uuid, Uuid)>,
    pub annotations: BTreeMap<Uuid, FileAnnotation>,
}

/// Wrapper around `loro::LoroDoc` modeling files, albums, memberships, and per-file
/// tags/favorites/notes as conflict-free replicated containers.
pub struct VaultCrdt {
    doc: LoroDoc,
}

impl VaultCrdt {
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

        if let Some(bytes) = snapshot
            && !bytes.is_empty()
        {
            doc.import(bytes)
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
        }
        Ok(Self { doc })
    }

    /// Reconcile local files + albums + memberships + annotations into Loro CRDT and
    /// return incremental update bytes if anything changed locally since last sync.
    pub fn reconcile_local_and_export_delta(
        &self,
        local: &LocalVaultState,
    ) -> Result<Option<Vec<u8>>, SyncError> {
        let vv_before = self.doc.oplog_vv();
        let mut mutated = self.reconcile_files(&local.files)?;
        mutated |= reconcile_organization(
            &self.doc,
            &local.albums,
            &local.album_members,
            &local.annotations,
        )?;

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

    fn reconcile_files(&self, local_records: &[FileRecord]) -> Result<bool, SyncError> {
        let map = self.doc.get_map(FILES_MAP_NAME);
        let existing_state = self.extract_file_records()?;
        let mut local_ids = HashSet::with_capacity(local_records.len());
        let mut mutated = false;

        for rec in local_records {
            let key = rec.uuid().to_string();
            local_ids.insert(key.clone());

            if existing_state.get(&rec.uuid()) != Some(rec) {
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
        Ok(mutated)
    }

    pub fn import_delta(&self, delta: &[u8]) -> Result<(), SyncError> {
        self.doc
            .import(delta)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        Ok(())
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, SyncError> {
        self.doc
            .export(ExportMode::Snapshot)
            .map_err(|e| SyncError::Crdt(e.to_string()))
    }

    pub fn extract_state(&self) -> Result<ConvergedVaultState, SyncError> {
        Ok(ConvergedVaultState {
            files: self.extract_file_records()?,
            albums: extract_albums(&self.doc)?,
            album_members: extract_album_members(&self.doc)?,
            annotations: extract_annotations(&self.doc)?,
        })
    }

    fn extract_file_records(&self) -> Result<HashMap<Uuid, FileRecord>, SyncError> {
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
