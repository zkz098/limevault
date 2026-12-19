use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use foldhash::HashSet;
use futures::stream::{self, StreamExt, TryStreamExt};
use opendal::{EntryMode, Operator};
use vault_crypto::VaultHeader;
use vault_store::{FileRecord, SyncedProjection, Vault, encode_hex};

use crate::{
    config::RemoteConfig,
    crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt},
    crypto_log::{decrypt_log_blob, encrypt_log_blob},
    error::SyncError,
};

const REMOTE_HEADER_PATH: &str = "vault.header";
const REMOTE_LOGS_PREFIX: &str = "meta/logs/";
const CHUNK_TRANSFER_CONCURRENCY: usize = 12;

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
    /// 2. Reconcile local changes into CRDT, upload only newly added/changed chunks, append delta
    /// 3. Pull unseen encrypted peer deltas concurrently, merge CRDT in order
    /// 4. Download missing chunks without per-chunk fsync and project all state in one `redb` txn
    pub async fn sync(&self) -> Result<SyncReport, SyncError> {
        let remote_was_new = self.ensure_remote_header().await?;

        let device_id = self.vault.device_id()?;
        let snapshot = self.vault.load_crdt_snapshot()?;
        let crdt = VaultCrdt::open(&device_id, snapshot.as_deref())?;

        let mut report = SyncReport::default();

        // Phase 1: Push local state (upload only new/changed chunks unless bootstrapping a fresh remote)
        let local_state = self.collect_local_state()?;
        if let Some(local_delta) =
            crdt.reconcile_local_and_export_delta_with_chunks(&local_state)?
        {
            let candidate_chunks: Vec<[u8; 32]> = if remote_was_new {
                local_state
                    .files
                    .iter()
                    .flat_map(FileRecord::all_chunk_ids)
                    .collect()
            } else {
                local_delta.changed_chunks
            };
            if !candidate_chunks.is_empty() {
                report.uploaded_chunks += self.upload_missing_chunk_ids(candidate_chunks).await?;
            }
            self.push_encrypted_delta(&device_id, &local_delta.delta_bytes)
                .await?;
            report.pushed_logs += 1;
        } else if remote_was_new && !local_state.files.is_empty() {
            // Remote was freshly created while local CRDT already had records (e.g. switched remote)
            let all_chunks: Vec<[u8; 32]> = local_state
                .files
                .iter()
                .flat_map(FileRecord::all_chunk_ids)
                .collect();
            report.uploaded_chunks += self.upload_missing_chunk_ids(all_chunks).await?;
            let full_snap = crdt.export_snapshot()?;
            self.push_encrypted_delta(&device_id, &full_snap).await?;
            report.pushed_logs += 1;
        }

        // Phase 2: Pull unseen peer logs concurrently while importing in deterministic order
        let peer_logs = self.list_unseen_peer_logs(&device_id).await?;
        let applied_cursors = self
            .pull_and_merge_peer_logs(&crdt, peer_logs, &mut report)
            .await?;

        // Phase 3 & 4: Project converged CRDT state + persist snapshot & peer cursors atomically
        let need_snapshot = report.pushed_logs > 0 || report.pulled_logs > 0 || snapshot.is_none();
        let new_snapshot = if need_snapshot {
            Some(crdt.export_snapshot()?)
        } else {
            None
        };

        if report.pulled_logs > 0 {
            let converged = crdt.extract_state()?;
            self.project_converged_state(
                &converged,
                new_snapshot.as_deref(),
                &applied_cursors,
                &mut report,
            )
            .await?;
        } else if need_snapshot || !applied_cursors.is_empty() {
            self.vault
                .save_sync_state_batch(new_snapshot.as_deref(), &applied_cursors)?;
        }

        Ok(report)
    }

    async fn ensure_remote_header(&self) -> Result<bool, SyncError> {
        if self.op.exists(REMOTE_HEADER_PATH).await? {
            let remote_bytes = self.op.read(REMOTE_HEADER_PATH).await?.to_vec();
            let remote_header = VaultHeader::from_bytes(&remote_bytes)?;
            if remote_header.vault_id != self.vault.vault_id() {
                return Err(SyncError::VaultMismatch);
            }
            Ok(false)
        } else {
            let local_bytes = self.vault.header_bytes()?;
            self.op.write(REMOTE_HEADER_PATH, local_bytes).await?;
            Ok(true)
        }
    }

    async fn upload_missing_chunk_ids(&self, chunk_ids: Vec<[u8; 32]>) -> Result<u64, SyncError> {
        let unique_chunks: Vec<[u8; 32]> = chunk_ids
            .into_iter()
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
        let cursors = self.vault.load_all_peer_sync_cursors()?;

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
            let cursor = cursors.get(&peer_id).copied().unwrap_or(0);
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

    async fn pull_and_merge_peer_logs(
        &self,
        crdt: &VaultCrdt,
        peer_logs: Vec<RemoteLogEntry>,
        report: &mut SyncReport,
    ) -> Result<BTreeMap<[u8; 16], u64>, SyncError> {
        let mut applied_cursors: BTreeMap<[u8; 16], u64> = BTreeMap::new();
        if peer_logs.is_empty() {
            return Ok(applied_cursors);
        }

        let fetched: Vec<(RemoteLogEntry, Vec<u8>)> = stream::iter(peer_logs)
            .map(|entry| async move {
                let blob = self.op.read(&entry.path).await?.to_vec();
                Ok::<(RemoteLogEntry, Vec<u8>), SyncError>((entry, blob))
            })
            .buffered(CHUNK_TRANSFER_CONCURRENCY)
            .try_collect()
            .await?;

        for (log_entry, blob) in fetched {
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
        Ok(applied_cursors)
    }

    fn collect_local_state(&self) -> Result<LocalVaultState, SyncError> {
        let files = self.vault.list_all_files_including_trashed()?;
        let albums = self
            .vault
            .list_albums()?
            .into_iter()
            .map(|(a, _)| a)
            .collect();
        let album_members = self.vault.all_album_memberships()?;
        let annotations = self.vault.all_annotations()?;
        let trashed = self.vault.trashed_file_map()?;
        Ok(LocalVaultState {
            files,
            albums,
            album_members,
            annotations,
            trashed,
        })
    }

    async fn project_converged_state(
        &self,
        converged: &ConvergedVaultState,
        crdt_snapshot: Option<&[u8]>,
        peer_cursors: &BTreeMap<[u8; 16], u64>,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        // 1. Download missing chunks concurrently (skip per-chunk fsync; redb commit enforces barrier)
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
                let stored = self
                    .vault
                    .chunk_store()
                    .put_chunk_with_sync(&cid, &data, false)?;
                Ok::<u64, SyncError>(u64::from(stored))
            })
            .buffer_unordered(CHUNK_TRANSFER_CONCURRENCY)
            .try_collect()
            .await?;
        report.downloaded_chunks += downloaded.into_iter().sum::<u64>();

        // 2. Apply all files, albums, memberships, annotations, trash, CRDT snapshot, and cursors in ONE redb txn
        let counts = self.vault.apply_synced_projection(&SyncedProjection {
            files: &converged.files,
            albums: &converged.albums,
            album_members: &converged.album_members,
            annotations: &converged.annotations,
            trashed: &converged.trashed,
            crdt_snapshot,
            peer_cursors,
        })?;
        report.upserted_files += counts.upserted_files;
        report.deleted_files += counts.deleted_files;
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
