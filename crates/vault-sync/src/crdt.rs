use std::collections::BTreeMap;

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use loro::{ExportMode, LoroDoc, LoroValue, VersionVector};
use uuid::Uuid;
use vault_store::{AlbumRecord, FileAnnotation, FileRecord, SecretEntry, encode_hex};

use crate::{
    crdt_organize::{
        extract_album_members, extract_albums, extract_annotations, extract_trashed,
        reconcile_organization,
    },
    error::SyncError,
    packfile::PackManifest,
};

const FILES_MAP_NAME: &str = "files";
const SECRETS_MAP_NAME: &str = "secrets";
const PACKS_MAP_NAME: &str = "packs";

/// Snapshot of local encrypted database state to reconcile into Loro CRDT.
pub struct LocalVaultState {
    pub files: Vec<FileRecord>,
    pub albums: Vec<AlbumRecord>,
    pub album_members: Vec<(Uuid, Uuid)>,
    pub annotations: BTreeMap<Uuid, FileAnnotation>,
    pub trashed: BTreeMap<Uuid, i64>,
    pub secrets: Vec<SecretEntry>,
}

/// Converged CRDT state projected back into the local encrypted `redb` database.
pub struct ConvergedVaultState {
    pub files: HashMap<Uuid, FileRecord>,
    pub albums: HashMap<Uuid, AlbumRecord>,
    pub album_members: HashSet<(Uuid, Uuid)>,
    pub annotations: BTreeMap<Uuid, FileAnnotation>,
    pub trashed: BTreeMap<Uuid, i64>,
    pub secrets: HashMap<Uuid, SecretEntry>,
    pub packs: HashMap<[u8; 32], PackManifest>,
}

/// Result of reconciling local vault state into Loro CRDT.
pub struct LocalSyncDelta {
    /// Incremental CRDT update bytes to encrypt and append to remote log.
    pub delta_bytes: Vec<u8>,
    /// Chunk IDs belonging to newly added or modified `FileRecord`s in this delta.
    pub changed_chunks: Vec<[u8; 32]>,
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
        Ok(self
            .reconcile_local_and_export_delta_with_chunks(local)?
            .map(|d| d.delta_bytes))
    }

    /// Reconcile local state into Loro CRDT, returning both the incremental delta and the
    /// exact set of chunk IDs referenced by newly added or modified `FileRecord`s.
    pub fn reconcile_local_and_export_delta_with_chunks(
        &self,
        local: &LocalVaultState,
    ) -> Result<Option<LocalSyncDelta>, SyncError> {
        let vv_before = self.doc.oplog_vv();
        let (files_mutated, changed_chunks) = self.reconcile_files(&local.files)?;
        let org_mutated = reconcile_organization(
            &self.doc,
            &local.albums,
            &local.album_members,
            &local.annotations,
            &local.trashed,
        )?;
        let secrets_mutated = self.reconcile_secrets(&local.secrets)?;

        if !files_mutated && !org_mutated && !secrets_mutated {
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
            Ok(Some(LocalSyncDelta {
                delta_bytes: delta,
                changed_chunks,
            }))
        }
    }

    fn reconcile_files(
        &self,
        local_records: &[FileRecord],
    ) -> Result<(bool, Vec<[u8; 32]>), SyncError> {
        let map = self.doc.get_map(FILES_MAP_NAME);
        let existing_state = self.extract_file_records()?;
        let mut local_ids = HashSet::with_capacity(local_records.len());
        let mut changed_chunks = Vec::new();
        let mut mutated = false;

        for rec in local_records {
            let key = rec.uuid().to_string();
            local_ids.insert(key.clone());

            let prev = existing_state.get(&rec.uuid());
            if prev != Some(rec) {
                let encoded = postcard::to_allocvec(rec)
                    .map_err(|e| SyncError::Serialization(e.to_string()))?;
                map.insert(&key, encoded)
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
                if let Some(old) = prev {
                    let old_chunks: HashSet<[u8; 32]> = old.all_chunk_ids().into_iter().collect();
                    for cid in rec.all_chunk_ids() {
                        if !old_chunks.contains(&cid) {
                            changed_chunks.push(cid);
                        }
                    }
                } else {
                    changed_chunks.extend(rec.all_chunk_ids());
                }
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
        Ok((mutated, changed_chunks))
    }

    pub fn import_delta(&self, delta: &[u8]) -> Result<(), SyncError> {
        let _ = self.import_delta_checked(delta)?;
        Ok(())
    }

    /// Import a Loro snapshot or delta, returning `true` if causal prerequisites are still missing (`pending`).
    pub fn import_delta_checked(&self, delta: &[u8]) -> Result<bool, SyncError> {
        let status = self
            .doc
            .import(delta)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        Ok(status.pending.is_some())
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, SyncError> {
        self.doc
            .export(ExportMode::Snapshot)
            .map_err(|e| SyncError::Crdt(e.to_string()))
    }

    pub fn oplog_vv(&self) -> VersionVector {
        self.doc.oplog_vv()
    }

    pub fn export_updates_since(&self, vv: &VersionVector) -> Result<Vec<u8>, SyncError> {
        self.doc
            .export(ExportMode::updates(vv))
            .map_err(|e| SyncError::Crdt(e.to_string()))
    }

    pub fn export_version_vector(&self) -> Vec<u8> {
        self.doc.oplog_vv().encode()
    }

    pub fn export_delta_for_peer_vv(&self, peer_vv_bytes: &[u8]) -> Result<Vec<u8>, SyncError> {
        if peer_vv_bytes.is_empty() {
            return self.export_snapshot();
        }
        let Ok(peer_vv) = VersionVector::decode(peer_vv_bytes) else {
            return self.export_snapshot();
        };
        if peer_vv.is_empty() {
            return self.export_snapshot();
        }
        match self.doc.export(ExportMode::updates(&peer_vv)) {
            Ok(delta) => Ok(delta),
            Err(_) => self.export_snapshot(),
        }
    }

    pub fn extract_state(&self) -> Result<ConvergedVaultState, SyncError> {
        Ok(ConvergedVaultState {
            files: self.extract_file_records()?,
            albums: extract_albums(&self.doc)?,
            album_members: extract_album_members(&self.doc)?,
            annotations: extract_annotations(&self.doc)?,
            trashed: extract_trashed(&self.doc)?,
            secrets: self.extract_secrets()?,
            packs: self.extract_packs()?,
        })
    }

    pub fn extract_packs(&self) -> Result<HashMap<[u8; 32], PackManifest>, SyncError> {
        let map = self.doc.get_map(PACKS_MAP_NAME);
        let deep = map.get_deep_value();
        let mut out = HashMap::new();
        let LoroValue::Map(entries) = deep else {
            return Ok(out);
        };
        for (key, value) in entries.iter() {
            let LoroValue::Binary(raw) = value else {
                continue;
            };
            let manifest: PackManifest = postcard::from_bytes(raw)
                .map_err(|e| SyncError::Serialization(format!("CRDT pack {key}: {e}")))?;
            out.insert(manifest.pack_id, manifest);
        }
        Ok(out)
    }

    pub fn upsert_packs(&self, manifests: &[PackManifest]) -> Result<bool, SyncError> {
        if manifests.is_empty() {
            return Ok(false);
        }
        let existing = self.extract_packs()?;
        let map = self.doc.get_map(PACKS_MAP_NAME);
        let mut mutated = false;
        for manifest in manifests {
            if existing.get(&manifest.pack_id) == Some(manifest) {
                continue;
            }
            let key = encode_hex(&manifest.pack_id);
            let encoded = postcard::to_allocvec(manifest)
                .map_err(|e| SyncError::Serialization(e.to_string()))?;
            map.insert(&key, encoded)
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
        if mutated {
            self.doc.commit();
        }
        Ok(mutated)
    }

    pub fn prune_dead_packs(&self, live_chunks: &HashSet<[u8; 32]>) -> Result<u64, SyncError> {
        let existing = self.extract_packs()?;
        if existing.is_empty() {
            return Ok(0);
        }
        let map = self.doc.get_map(PACKS_MAP_NAME);
        let mut pruned = 0u64;
        for (pack_id, manifest) in existing {
            let has_live = manifest
                .entries
                .iter()
                .any(|e| live_chunks.contains(&e.chunk_id));
            if !has_live {
                map.delete(&encode_hex(&pack_id))
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
                pruned += 1;
            }
        }
        if pruned > 0 {
            self.doc.commit();
        }
        Ok(pruned)
    }

    fn reconcile_secrets(&self, local_secrets: &[SecretEntry]) -> Result<bool, SyncError> {
        let map = self.doc.get_map(SECRETS_MAP_NAME);
        let existing = self.extract_secrets()?;
        let mut local_ids = HashSet::with_capacity(local_secrets.len());
        let mut mutated = false;

        for rec in local_secrets {
            let sid = rec.id();
            let key = sid.to_string();
            local_ids.insert(sid);
            if existing.get(&sid) != Some(rec) {
                let encoded = postcard::to_allocvec(rec)
                    .map_err(|e| SyncError::Serialization(e.to_string()))?;
                map.insert(&key, encoded)
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
                mutated = true;
            }
        }
        for existing_id in existing.keys() {
            if !local_ids.contains(existing_id) {
                map.delete(&existing_id.to_string())
                    .map_err(|e| SyncError::Crdt(e.to_string()))?;
                mutated = true;
            }
        }
        Ok(mutated)
    }

    fn extract_secrets(&self) -> Result<HashMap<Uuid, SecretEntry>, SyncError> {
        let map = self.doc.get_map(SECRETS_MAP_NAME);
        let deep = map.get_deep_value();
        let mut out = HashMap::new();
        let LoroValue::Map(entries) = deep else {
            return Ok(out);
        };
        for (key, value) in entries.iter() {
            let LoroValue::Binary(raw) = value else {
                continue;
            };
            let entry: SecretEntry = postcard::from_bytes(raw)
                .map_err(|e| SyncError::Serialization(format!("CRDT secret {key}: {e}")))?;
            out.insert(entry.id(), entry);
        }
        Ok(out)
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
