use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use foldhash::HashSet;
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{EntryMode, Operator};
use vault_crypto::VaultHeader;
use vault_store::{FileRecord, Vault, encode_hex};

use crate::{
    config::RemoteConfig,
    crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt},
    crypto_log::{decrypt_log_blob, encrypt_log_blob},
    error::SyncError,
};

const REMOTE_HEADER_PATH: &str = "vault.header";
const REMOTE_LOGS_PREFIX: &str = "meta/logs/";
const CHUNK_TRANSFER_CONCURRENCY: usize = 6;

/// Summary of actions performed during a sync cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub pushed_logs: u64,
    pub pulled_logs: u64,
    pub uploaded_chunks: u64,
    pub downloaded_chunks: u64,
    pub upserted_files: u64,
    pub deleted_files: u64,
}

impl SyncReport {
    pub fn is_noop(&self) -> bool {
        self.pushed_logs == 0
            && self.pulled_logs == 0
            && self.uploaded_chunks == 0
            && self.downloaded_chunks == 0
            && self.upserted_files == 0
            && self.deleted_files == 0
    }
}

/// Zero-knowledge cross-device sync engine over OpenDAL + Loro CRDT.
pub struct SyncEngine {
    vault: Arc<Vault>,
    op: Operator,
}

impl SyncEngine {
    pub fn new(vault: Arc<Vault>, op: Operator) -> Self {
        Self { vault, op }
    }

    pub fn from_config(vault: Arc<Vault>, cfg: &RemoteConfig) -> Result<Self, SyncError> {
        let op = cfg.build_operator()?;
        Ok(Self::new(vault, op))
    }

    /// Execute a full bidirectional zero-knowledge sync:
    /// 1. Verify or bootstrap remote `vault.header`
    /// 2. Reconcile local changes into CRDT, upload missing chunks, append encrypted delta
    /// 3. Pull unseen encrypted peer deltas, merge CRDT, download missing chunks, project to `redb`
    pub async fn sync(&self) -> Result<SyncReport, SyncError> {
        self.ensure_remote_header().await?;

        let device_id = self.vault.device_id()?;
        let snapshot = self.vault.load_crdt_snapshot()?;
        let crdt = VaultCrdt::open(&device_id, snapshot.as_deref())?;

        let mut report = SyncReport::default();

        // Phase 1: Push local state (upload chunks first, then publish encrypted delta)
        let local_state = self.collect_local_state()?;
        if let Some(delta) = crdt.reconcile_local_and_export_delta(&local_state)? {
            report.uploaded_chunks += self.upload_missing_chunks(&local_state.files).await?;
            self.push_encrypted_delta(&device_id, &delta).await?;
            report.pushed_logs += 1;
        }

        // Phase 2: Pull unseen peer logs and merge into CRDT
        let peer_logs = self.list_unseen_peer_logs(&device_id).await?;
        let mut applied_cursors: BTreeMap<[u8; 16], u64> = BTreeMap::new();

        for log_entry in peer_logs {
            let blob = self.op.read(&log_entry.path).await?.to_vec();
            let plain_delta = decrypt_log_blob(
                self.vault.keys().meta_log_key(),
                &self.vault.vault_id(),
                &log_entry.device_id,
                log_entry.seq,
                &blob,
            )?;
            crdt.import_delta(&plain_delta)?;
            applied_cursors.insert(log_entry.device_id, log_entry.seq);
            report.pulled_logs += 1;
        }

        // Phase 3: Project converged CRDT state onto local encrypted redb + local CAS
        if report.pulled_logs > 0 {
            let converged = crdt.extract_state()?;
            self.project_converged_state(&converged, &mut report)
                .await?;
        }

        // Phase 4: Persist CRDT snapshot and peer cursors inside encrypted redb
        if report.pushed_logs > 0 || report.pulled_logs > 0 || snapshot.is_none() {
            let new_snapshot = crdt.export_snapshot()?;
            self.vault.save_crdt_snapshot(&new_snapshot)?;
        }
        for (peer_id, seq) in applied_cursors {
            self.vault.set_peer_sync_cursor(&peer_id, seq)?;
        }

        Ok(report)
    }

    async fn ensure_remote_header(&self) -> Result<(), SyncError> {
        if self.op.exists(REMOTE_HEADER_PATH).await? {
            let remote_bytes = self.op.read(REMOTE_HEADER_PATH).await?.to_vec();
            let remote_header = VaultHeader::from_bytes(&remote_bytes)?;
            if remote_header.vault_id != self.vault.vault_id() {
                return Err(SyncError::VaultMismatch);
            }
        } else {
            let local_bytes = self.vault.header_bytes()?;
            self.op.write(REMOTE_HEADER_PATH, local_bytes).await?;
        }
        Ok(())
    }

    async fn upload_missing_chunks(&self, records: &[FileRecord]) -> Result<u64, SyncError> {
        let unique_chunks: Vec<[u8; 32]> = records
            .iter()
            .flat_map(FileRecord::all_chunk_ids)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let uploaded: Vec<u64> = stream::iter(unique_chunks)
            .map(|cid| async move {
                let path = remote_chunk_path(&cid);
                if self.op.exists(&path).await? {
                    return Ok::<u64, SyncError>(0);
                }
                let data = self.vault.chunk_store().get_chunk(&cid)?;
                self.op.write(&path, data).await?;
                Ok(1)
            })
            .buffer_unordered(CHUNK_TRANSFER_CONCURRENCY)
            .try_collect()
            .await?;

        Ok(uploaded.into_iter().sum())
    }

    async fn push_encrypted_delta(
        &self,
        device_id: &[u8; 16],
        delta: &[u8],
    ) -> Result<(), SyncError> {
        let next_seq = self.vault.local_sync_seq()? + 1;
        let encrypted = encrypt_log_blob(
            self.vault.keys().meta_log_key(),
            &self.vault.vault_id(),
            device_id,
            next_seq,
            delta,
        )?;
        let path = remote_log_path(device_id, next_seq);
        self.op.write(&path, encrypted).await?;
        self.vault.set_local_sync_seq(next_seq)?;
        Ok(())
    }

    async fn list_unseen_peer_logs(
        &self,
        my_device_id: &[u8; 16],
    ) -> Result<Vec<RemoteLogEntry>, SyncError> {
        if !self.op.exists(REMOTE_LOGS_PREFIX).await? {
            return Ok(Vec::new());
        }

        let entries = self
            .op
            .list_with(REMOTE_LOGS_PREFIX)
            .recursive(true)
            .await?;

        let mut pending = Vec::new();
        for entry in entries {
            if entry.metadata().mode() != EntryMode::FILE {
                continue;
            }
            let Some((peer_id, seq)) = parse_remote_log_path(entry.path()) else {
                continue;
            };
            if &peer_id == my_device_id {
                continue;
            }
            let cursor = self.vault.peer_sync_cursor(&peer_id)?;
            if seq > cursor {
                pending.push(RemoteLogEntry {
                    device_id: peer_id,
                    seq,
                    path: entry.path().to_string(),
                });
            }
        }

        pending.sort_by_key(|e| (e.device_id, e.seq));
        Ok(pending)
    }

    fn collect_local_state(&self) -> Result<LocalVaultState, SyncError> {
        let files = self.vault.list_files()?;
        let albums = self
            .vault
            .list_albums()?
            .into_iter()
            .map(|(a, _)| a)
            .collect();
        let album_members = self.vault.all_album_memberships()?;
        let annotations = self.vault.all_annotations()?;
        Ok(LocalVaultState {
            files,
            albums,
            album_members,
            annotations,
        })
    }

    async fn project_converged_state(
        &self,
        converged: &ConvergedVaultState,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        // 1. Download any missing chunks referenced by converged records before touching redb
        let missing_chunks: Vec<[u8; 32]> = converged
            .files
            .values()
            .flat_map(FileRecord::all_chunk_ids)
            .filter(|cid| !self.vault.chunk_store().has_chunk(cid))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let downloaded: Vec<u64> = stream::iter(missing_chunks)
            .map(|cid| async move {
                let path = remote_chunk_path(&cid);
                let data = self.op.read(&path).await?.to_vec();
                let actual_id = self.vault.keys().compute_chunk_id(&data);
                if actual_id != cid {
                    return Err(SyncError::Integrity(format!(
                        "remote chunk {} failed keyed BLAKE3 hash check",
                        encode_hex(&cid)
                    )));
                }
                let stored = self.vault.chunk_store().put_chunk(&cid, &data)?;
                Ok::<u64, SyncError>(u64::from(stored))
            })
            .buffer_unordered(CHUNK_TRANSFER_CONCURRENCY)
            .try_collect()
            .await?;
        report.downloaded_chunks += downloaded.into_iter().sum::<u64>();

        // 2. Upsert active files & delete tombstoned files
        for rec in converged.files.values() {
            if self.vault.upsert_synced_record(rec)? {
                report.upserted_files += 1;
            }
        }
        for local_rec in self.vault.list_files()? {
            if !converged.files.contains_key(&local_rec.uuid())
                && self.vault.delete_file(local_rec.uuid())?
            {
                report.deleted_files += 1;
            }
        }

        // 3. Project virtual albums, memberships, and per-file annotations (tags/favorites)
        self.project_organization(converged)?;
        Ok(())
    }

    fn project_organization(&self, converged: &ConvergedVaultState) -> Result<(), SyncError> {
        for album in converged.albums.values() {
            self.vault.upsert_synced_album(album)?;
        }
        for (local_album, _) in self.vault.list_albums()? {
            if !converged.albums.contains_key(&local_album.uuid()) {
                self.vault.delete_album(local_album.uuid())?;
            }
        }

        let local_members: HashSet<(uuid::Uuid, uuid::Uuid)> =
            self.vault.all_album_memberships()?.into_iter().collect();
        for &(aid, fid) in &converged.album_members {
            if !local_members.contains(&(aid, fid)) {
                self.vault.add_file_to_album(aid, fid)?;
            }
        }
        for &(aid, fid) in &local_members {
            if !converged.album_members.contains(&(aid, fid)) {
                self.vault.remove_file_from_album(aid, fid)?;
            }
        }

        for fid in converged.files.keys() {
            let target_ann = converged.annotations.get(fid).cloned().unwrap_or_default();
            self.vault.upsert_synced_annotation(*fid, &target_ann)?;
        }
        Ok(())
    }
}

/// Bootstrap a brand-new local replica from an existing remote vault and perform initial sync.
pub async fn clone_from_remote(
    dest_dir: impl AsRef<Path>,
    password: &[u8],
    cfg: &RemoteConfig,
) -> Result<(Arc<Vault>, SyncReport), SyncError> {
    let op = cfg.build_operator()?;
    if !op.exists(REMOTE_HEADER_PATH).await? {
        return Err(SyncError::Config(
            "remote does not contain vault.header".into(),
        ));
    }
    let header_bytes = op.read(REMOTE_HEADER_PATH).await?.to_vec();
    let vault = Arc::new(Vault::open_from_remote_header(
        dest_dir,
        &header_bytes,
        password,
    )?);
    crate::config::save_remote_config(&vault, cfg)?;

    let engine = SyncEngine::new(Arc::clone(&vault), op);
    let report = engine.sync().await?;
    Ok((vault, report))
}

struct RemoteLogEntry {
    device_id: [u8; 16],
    seq: u64,
    path: String,
}

fn remote_chunk_path(chunk_id: &[u8; 32]) -> String {
    let hex = encode_hex(chunk_id);
    format!("chunks/{}/{hex}", &hex[0..2])
}

fn remote_log_path(device_id: &[u8; 16], seq: u64) -> String {
    format!(
        "{REMOTE_LOGS_PREFIX}{}/{seq:012}.enc",
        encode_hex(device_id)
    )
}

fn parse_remote_log_path(path: &str) -> Option<([u8; 16], u64)> {
    let trimmed = path.trim_start_matches('/');
    let rel = trimmed.strip_prefix(REMOTE_LOGS_PREFIX)?;
    let (dev_hex, filename) = rel.split_once('/')?;
    let seq_str = filename.strip_suffix(".enc")?;
    let device_id = decode_hex_16(dev_hex)?;
    let seq = seq_str.parse::<u64>().ok()?;
    Some((device_id, seq))
}

fn decode_hex_16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let bytes = hex.as_bytes();
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
