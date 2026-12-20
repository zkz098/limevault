//! Incremental background silent integrity scrubbing (bit-rot detection).
//!
//! Verifies local encrypted CAS chunks in small bounded batches using a persisted
//! cursor inside the page-encrypted `redb` database, skipping unhydrated cloud-only
//! files in On-Demand/Sparse mode so silent disk corruption is caught without
//! stalling interactive UI workloads.

use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::ReadableTableMetadata;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{error::StoreError, model::FileRecord, tables::FILES_TABLE, vault::Vault};

const SCRUB_PREFS_KEY: &str = "scrub_prefs_v1";
const SCRUB_STATE_KEY: &str = "scrub_state_v1";
const MAX_RECORDED_FAILURES: usize = 50;

/// User preferences for background silent integrity scrubbing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubPreferences {
    /// Interval in seconds between background scrub batches (`0` = disabled).
    pub interval_secs: u32,
    /// Number of hydrated files to verify per background batch.
    pub batch_files: u32,
}

impl Default for ScrubPreferences {
    fn default() -> Self {
        Self {
            interval_secs: 1800, // 30 minutes
            batch_files: 8,
        }
    }
}

/// Persisted record of a file that failed cryptographic verification during scrubbing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubFailureRecord {
    pub file_id: [u8; 16],
    pub virtual_path: String,
    pub reason: String,
    pub detected_at_unix: i64,
}

impl ScrubFailureRecord {
    pub fn uuid(&self) -> Uuid {
        Uuid::from_bytes(self.file_id)
    }
}

/// Persisted cursor and cycle statistics for incremental bit-rot scrubbing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubState {
    /// Last processed `file_id` (sorted ascending) in the current scrub cycle.
    pub last_file_id: Option<[u8; 16]>,
    pub cycle_files_checked: u64,
    pub cycle_chunks_checked: u64,
    pub cycle_skipped_cloud_only: u64,
    pub cycle_failures: Vec<ScrubFailureRecord>,
    pub last_completed_unix: Option<i64>,
    pub last_completed_files: u64,
    pub last_completed_chunks: u64,
    pub last_completed_failures: u64,
    pub total_cycles_completed: u64,
}

/// Summary returned after executing a single incremental scrub batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubBatchReport {
    pub files_checked: u64,
    pub chunks_checked: u64,
    pub skipped_cloud_only: u64,
    pub total_files_in_vault: u64,
    pub failures: Vec<ScrubFailureRecord>,
    pub cycle_completed: bool,
    pub cancelled: bool,
    pub state: ScrubState,
}

impl ScrubBatchReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty() && self.state.cycle_failures.is_empty()
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn load_scrub_window(
    vault: &Vault,
    last_file_id: Option<[u8; 16]>,
    limit: usize,
) -> Result<(u64, Vec<FileRecord>, bool), StoreError> {
    let read_txn = vault.db.begin_read()?;
    let files = read_txn.open_table(FILES_TABLE)?;
    let total_files = files.len()?;
    if total_files == 0 {
        return Ok((0, Vec::new(), false));
    }

    let mut out = Vec::with_capacity(limit.min(total_files as usize));
    let mut has_more_after_last = false;
    let mut iter = match last_file_id {
        Some(ref id) => files.range::<&[u8; 16]>((Bound::Excluded(id), Bound::Unbounded))?,
        None => files.range::<&[u8; 16]>(..)?,
    };

    let mut next_item = iter.next();
    if next_item.is_none() && last_file_id.is_some() {
        iter = files.range::<&[u8; 16]>(..)?;
        next_item = iter.next();
    }

    while let Some(res) = next_item {
        let (_, val) = res?;
        let rec: FileRecord = postcard::from_bytes(val.value())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        out.push(rec);
        next_item = iter.next();
        if out.len() >= limit {
            has_more_after_last = next_item.is_some();
            break;
        }
    }
    Ok((total_files, out, has_more_after_last))
}

impl Vault {
    /// Load persisted background scrub preferences (defaults to 30m / 8 files).
    pub fn load_scrub_preferences(&self) -> Result<ScrubPreferences, StoreError> {
        let Some(bytes) = self.load_sync_meta_blob(SCRUB_PREFS_KEY)? else {
            return Ok(ScrubPreferences::default());
        };
        postcard::from_bytes(&bytes).map_err(|e| StoreError::Serialization(e.to_string()))
    }

    /// Persist background scrub preferences encrypted-at-rest inside `redb`.
    pub fn save_scrub_preferences(&self, prefs: &ScrubPreferences) -> Result<(), StoreError> {
        let bytes =
            postcard::to_allocvec(prefs).map_err(|e| StoreError::Serialization(e.to_string()))?;
        self.save_sync_meta_blob(SCRUB_PREFS_KEY, &bytes)
    }

    /// Load the persisted incremental scrub cursor and statistics.
    pub fn load_scrub_state(&self) -> Result<ScrubState, StoreError> {
        let Some(bytes) = self.load_sync_meta_blob(SCRUB_STATE_KEY)? else {
            return Ok(ScrubState::default());
        };
        postcard::from_bytes(&bytes).map_err(|e| StoreError::Serialization(e.to_string()))
    }

    fn save_scrub_state(&self, state: &ScrubState) -> Result<(), StoreError> {
        let bytes =
            postcard::to_allocvec(state).map_err(|e| StoreError::Serialization(e.to_string()))?;
        self.save_sync_meta_blob(SCRUB_STATE_KEY, &bytes)
    }

    /// Reset the current scrub cursor while preserving historical completion counts.
    pub fn reset_scrub_state(&self) -> Result<ScrubState, StoreError> {
        let mut state = self.load_scrub_state()?;
        state.last_file_id = None;
        state.cycle_files_checked = 0;
        state.cycle_chunks_checked = 0;
        state.cycle_skipped_cloud_only = 0;
        state.cycle_failures.clear();
        self.save_scrub_state(&state)?;
        Ok(state)
    }

    /// Verify up to `max_files` hydrated files starting from the persisted scrub cursor.
    ///
    /// - Cloud-only (unhydrated) records are safely skipped and counted separately.
    /// - Honors cooperative cancellation via `cancel`.
    /// - Persists updated cursor/cycle stats back to `redb` before returning.
    pub fn scrub_batch(
        &self,
        max_files: usize,
        cancel: &AtomicBool,
    ) -> Result<ScrubBatchReport, StoreError> {
        let mut state = self.load_scrub_state()?;
        let limit = max_files.max(1);
        let (total_files, window, has_more) = load_scrub_window(self, state.last_file_id, limit)?;
        if total_files == 0 {
            finalize_empty_scrub_cycle(&mut state);
            self.save_scrub_state(&state)?;
            return Ok(ScrubBatchReport {
                total_files_in_vault: 0,
                cycle_completed: true,
                state,
                ..ScrubBatchReport::default()
            });
        }

        let mut progress = ScrubProgress::default();
        let (cancelled, reached_end) =
            self.run_scrub_windows(&mut state, window, has_more, limit, cancel, &mut progress)?;

        let cycle_completed = !cancelled && reached_end;
        if cycle_completed {
            finalize_completed_scrub_cycle(&mut state);
        }
        self.save_scrub_state(&state)?;

        Ok(ScrubBatchReport {
            files_checked: progress.files,
            chunks_checked: progress.chunks,
            skipped_cloud_only: progress.skipped,
            total_files_in_vault: total_files,
            failures: progress.failures,
            cycle_completed,
            cancelled,
            state,
        })
    }

    fn run_scrub_windows(
        &self,
        state: &mut ScrubState,
        mut window: Vec<FileRecord>,
        mut has_more_after_window: bool,
        limit: usize,
        cancel: &AtomicBool,
        progress: &mut ScrubProgress,
    ) -> Result<(bool, bool), StoreError> {
        loop {
            if window.is_empty() {
                return Ok((false, true));
            }
            for (pos, rec) in window.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return Ok((true, false));
                }
                self.scrub_window_entry(state, rec, progress);
                if (progress.files as usize) >= limit {
                    let at_end = (pos + 1 == window.len()) && !has_more_after_window;
                    return Ok((false, at_end));
                }
            }
            if !has_more_after_window {
                return Ok((false, true));
            }
            let remaining = limit - (progress.files as usize);
            let next = load_scrub_window(self, state.last_file_id, remaining)?;
            window = next.1;
            has_more_after_window = next.2;
        }
    }

    fn scrub_window_entry(
        &self,
        state: &mut ScrubState,
        rec: &FileRecord,
        progress: &mut ScrubProgress,
    ) {
        state.last_file_id = Some(rec.file_id);
        if !self.is_record_hydrated(rec) {
            progress.skipped += 1;
            state.cycle_skipped_cloud_only += 1;
            return;
        }
        let mut local_chunks = 0u64;
        if let Some(fail) = self.verify_single_record(rec, &mut local_chunks) {
            let fail_rec = ScrubFailureRecord {
                file_id: rec.file_id,
                virtual_path: fail.virtual_path,
                reason: fail.reason,
                detected_at_unix: now_unix_secs(),
            };
            if state.cycle_failures.len() < MAX_RECORDED_FAILURES {
                state.cycle_failures.push(fail_rec.clone());
            }
            progress.failures.push(fail_rec);
        }
        progress.files += 1;
        progress.chunks += local_chunks;
        state.cycle_files_checked += 1;
        state.cycle_chunks_checked += local_chunks;
    }
}

#[derive(Default)]
struct ScrubProgress {
    files: u64,
    chunks: u64,
    skipped: u64,
    failures: Vec<ScrubFailureRecord>,
}

fn finalize_empty_scrub_cycle(state: &mut ScrubState) {
    state.last_file_id = None;
    state.last_completed_unix = Some(now_unix_secs());
    state.last_completed_files = 0;
    state.last_completed_chunks = 0;
    state.last_completed_failures = 0;
    state.total_cycles_completed = state.total_cycles_completed.saturating_add(1);
}

fn finalize_completed_scrub_cycle(state: &mut ScrubState) {
    state.last_completed_unix = Some(now_unix_secs());
    state.last_completed_files = state.cycle_files_checked;
    state.last_completed_chunks = state.cycle_chunks_checked;
    state.last_completed_failures = state.cycle_failures.len() as u64;
    state.total_cycles_completed = state.total_cycles_completed.saturating_add(1);
    state.last_file_id = None;
    state.cycle_files_checked = 0;
    state.cycle_chunks_checked = 0;
    state.cycle_skipped_cloud_only = 0;
    state.cycle_failures.clear();
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::sync::atomic::AtomicBool;

    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    #[test]
    fn incremental_scrub_completes_full_cycle_across_batches() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"scrub-pw", Argon2Params::fast_for_tests()).unwrap();

        for i in 0..5 {
            vault
                .import_reader(
                    format!("/photos/p{i}.jpg"),
                    "image/jpeg",
                    format!("payload-{i}").as_bytes(),
                )
                .unwrap();
        }

        let cancel = AtomicBool::new(false);
        let r1 = vault.scrub_batch(2, &cancel).unwrap();
        assert_eq!(r1.files_checked, 2);
        assert!(!r1.cycle_completed);
        assert_eq!(r1.state.cycle_files_checked, 2);
        assert!(r1.is_ok());

        let r2 = vault.scrub_batch(2, &cancel).unwrap();
        assert_eq!(r2.files_checked, 2);
        assert!(!r2.cycle_completed);
        assert_eq!(r2.state.cycle_files_checked, 4);

        let r3 = vault.scrub_batch(2, &cancel).unwrap();
        assert_eq!(r3.files_checked, 1);
        assert!(r3.cycle_completed);
        assert_eq!(r3.state.total_cycles_completed, 1);
        assert_eq!(r3.state.last_completed_files, 5);
        assert_eq!(r3.state.last_completed_failures, 0);
        assert!(r3.state.last_file_id.is_none());
    }

    #[test]
    fn scrub_detects_bitrot_and_skips_unhydrated_cloud_files() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"bitrot-pw", Argon2Params::fast_for_tests()).unwrap();

        let rec_ok = vault
            .import_reader(
                "/a.bin",
                "application/octet-stream",
                &vec![0x11u8; 4096][..],
            )
            .unwrap();
        let rec_rot = vault
            .import_reader(
                "/b.bin",
                "application/octet-stream",
                &vec![0x22u8; 4096][..],
            )
            .unwrap();
        let rec_cloud = vault
            .import_reader(
                "/c.bin",
                "application/octet-stream",
                &vec![0x33u8; 4096][..],
            )
            .unwrap();

        // Simulate bit-rot on rec_rot
        let chunk_path = vault.chunk_store().chunk_path(&rec_rot.chunks[0]);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&chunk_path)
            .unwrap();
        f.seek(SeekFrom::Start(16)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x55;
        f.seek(SeekFrom::Start(16)).unwrap();
        f.write_all(&b).unwrap();

        // Simulate cloud-only evicted file for rec_cloud
        let _ = vault.chunk_store().delete_chunk(&rec_cloud.chunks[0]);
        assert!(!vault.is_record_hydrated(&rec_cloud));
        assert!(vault.is_record_hydrated(&rec_ok));

        let cancel = AtomicBool::new(false);
        let rep = vault.scrub_batch(10, &cancel).unwrap();
        assert!(rep.cycle_completed);
        assert_eq!(rep.files_checked, 2);
        assert_eq!(rep.skipped_cloud_only, 1);
        assert_eq!(rep.failures.len(), 1);
        assert_eq!(rep.failures[0].uuid(), rec_rot.uuid());
        assert_eq!(rep.state.last_completed_failures, 1);
    }

    #[test]
    fn scrub_preferences_and_cancellation_work() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"pref-pw", Argon2Params::fast_for_tests()).unwrap();

        assert_eq!(
            vault.load_scrub_preferences().unwrap(),
            ScrubPreferences::default()
        );
        let custom = ScrubPreferences {
            interval_secs: 300,
            batch_files: 12,
        };
        vault.save_scrub_preferences(&custom).unwrap();
        assert_eq!(vault.load_scrub_preferences().unwrap(), custom);

        vault
            .import_reader("/x.txt", "text/plain", &b"hello"[..])
            .unwrap();
        let cancel = AtomicBool::new(true);
        let rep = vault.scrub_batch(10, &cancel).unwrap();
        assert!(rep.cancelled);
        assert_eq!(rep.files_checked, 0);
        assert!(!rep.cycle_completed);
    }
}
