//! Bounded multi-threaded batch file & folder import pipeline with BLAKE3 deduplication,
//! virtual album mapping, batch tagging, batched `redb` commits, live progress, and cancellation.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use uuid::Uuid;
use vault_store::{BatchCommitEntry, FileRecord, Vault, guess_mime, normalize_tag};

pub use crate::batch_scan::{
    PostImportAction, ScanOptions, ScanResult, ScannedImportItem, SourceScanSummary,
    cleanup_source_file, compute_file_blake3, is_media_path, parse_tag_list, scan_import_sources,
};
use crate::{is_supported_image_mime, prepare_image_from_bytes, prepare_media_file};

/// Maximum records committed per batched `redb` write transaction on the coordinator thread.
const COMMIT_BATCH_LIMIT: usize = 16;

/// Default bounded parallelism for batch imports (`min(cpu_cores, 8)` to balance throughput & RAM).
pub fn default_batch_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
}

/// How imported files should be assigned to virtual albums.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum BatchAlbumMode {
    /// Do not assign imported files to any album.
    #[default]
    None,
    /// Assign all imported files to an existing album by UUID.
    Existing(Uuid),
    /// Find an existing album by name (case-insensitive) or create it, then assign all files.
    CreateOrFindByName(String),
    /// Auto-create/reuse a virtual album per source folder name.
    ByFolderName,
}

/// Configuration for executing a batch import run.
#[derive(Debug, Clone, Default)]
pub struct BatchImportOptions {
    pub skip_duplicates: bool,
    pub album_mode: BatchAlbumMode,
    pub tags: Vec<String>,
    /// Optional explicit worker count (`None` uses [`default_batch_concurrency`]).
    pub concurrency: Option<usize>,
    /// Optional post-import cleanup applied to successfully committed source files.
    pub post_import: PostImportAction,
}

/// Incremental progress snapshot emitted during [`run_batch_import`].
#[derive(Debug, Clone)]
pub struct BatchProgress {
    pub processed: usize,
    pub total: usize,
    pub imported: usize,
    pub skipped: usize,
    pub failed: usize,
    pub bytes_processed: u64,
    pub total_bytes: u64,
    pub current_name: String,
}

/// Final summary returned when [`run_batch_import`] finishes or is cancelled.
#[derive(Debug, Clone, Default)]
pub struct BatchImportSummary {
    pub total: usize,
    pub imported: usize,
    pub skipped: usize,
    pub failed: usize,
    pub bytes_processed: u64,
    pub total_bytes: u64,
    pub cleaned_sources: usize,
    pub albums_created: usize,
    pub cancelled: bool,
    pub errors: Vec<String>,
}

struct ProgressTracker {
    processed: usize,
    bytes_processed: u64,
}

struct AlbumResolver {
    by_lower_name: HashMap<String, Uuid>,
    created_count: usize,
}

impl AlbumResolver {
    fn load(vault: &Vault) -> Self {
        let mut by_lower_name = HashMap::new();
        if let Ok(albums) = vault.list_albums() {
            for (alb, _) in albums {
                by_lower_name.insert(alb.name.to_lowercase(), alb.uuid());
            }
        }
        Self {
            by_lower_name,
            created_count: 0,
        }
    }

    fn resolve_or_create(&mut self, vault: &Vault, name: &str) -> Option<Uuid> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let key = trimmed.to_lowercase();
        if let Some(&id) = self.by_lower_name.get(&key) {
            return Some(id);
        }
        match vault.create_album(trimmed, "") {
            Ok(alb) => {
                let id = alb.uuid();
                self.by_lower_name.insert(key, id);
                self.created_count += 1;
                Some(id)
            }
            Err(_) => None,
        }
    }
}

enum WorkerOutcome {
    Prepared { idx: usize, record: Box<FileRecord> },
    Skipped { idx: usize },
    Failed { idx: usize, error: String },
}

/// Execute a batch import into `vault` using a bounded parallel worker pool for hashing,
/// photo/video preprocessing, chunk encryption, and CAS writes, while a single coordinator
/// batches `redb` index commits, updates albums/tags, and emits ordered progress updates.
pub fn run_batch_import<F>(
    vault: &Vault,
    items: &[ScannedImportItem],
    options: &BatchImportOptions,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> BatchImportSummary
where
    F: FnMut(BatchProgress),
{
    let total = items.len();
    let total_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    let mut summary = BatchImportSummary {
        total,
        total_bytes,
        ..BatchImportSummary::default()
    };
    if total == 0 {
        return summary;
    }

    let dedup = DedupState::build(vault, items, options.skip_duplicates);
    let mut albums = AlbumResolver::load(vault);
    let fixed_album_id = resolve_fixed_album(vault, &options.album_mode, &mut albums);
    let normalized_tags: Vec<(String, String)> = options
        .tags
        .iter()
        .filter_map(|t| normalize_tag(t))
        .collect();

    let worker_count = options
        .concurrency
        .unwrap_or_else(default_batch_concurrency)
        .max(1)
        .min(total);
    let next_idx = AtomicUsize::new(0);
    let mut tracker = ProgressTracker {
        processed: 0,
        bytes_processed: 0,
    };

    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel::<WorkerOutcome>(worker_count * 2);

        for _ in 0..worker_count {
            let tx_worker = tx.clone();
            let next_ref = &next_idx;
            let dedup_ref = &dedup;
            scope.spawn(move || {
                run_worker_loop(
                    vault, items, options, cancel, next_ref, dedup_ref, tx_worker,
                );
            });
        }
        drop(tx);

        while let Ok(first) = rx.recv() {
            let batch = drain_ready_outcomes(first, &rx, COMMIT_BATCH_LIMIT);
            commit_coordinator_batch(
                vault,
                items,
                options,
                fixed_album_id,
                &normalized_tags,
                &mut albums,
                &mut summary,
                batch,
                &mut tracker,
                &mut on_progress,
            );
        }
    });

    if cancel.load(Ordering::Relaxed) {
        summary.cancelled = true;
    }
    summary.bytes_processed = tracker.bytes_processed;
    summary.albums_created = albums.created_count;
    summary
}

/// Size-prefiltered deduplication state: skips upfront full-file BLAKE3 hashing whenever
/// no existing vault file or batch sibling shares the same byte size.
struct DedupState {
    known_hashes: Mutex<HashSet<[u8; 32]>>,
    candidate_sizes: HashSet<u64>,
}

impl DedupState {
    fn build(vault: &Vault, items: &[ScannedImportItem], enabled: bool) -> Self {
        if !enabled {
            return Self {
                known_hashes: Mutex::new(HashSet::new()),
                candidate_sizes: HashSet::new(),
            };
        }
        let existing = vault.list_files().unwrap_or_default();
        let mut known_hashes = HashSet::with_capacity(existing.len());
        let mut candidate_sizes = HashSet::with_capacity(existing.len());
        for rec in existing {
            known_hashes.insert(rec.plain_blake3);
            candidate_sizes.insert(rec.plain_size);
        }

        let mut seen_batch_sizes = HashSet::with_capacity(items.len());
        for item in items {
            if !seen_batch_sizes.insert(item.size_bytes) {
                candidate_sizes.insert(item.size_bytes);
            }
        }
        Self {
            known_hashes: Mutex::new(known_hashes),
            candidate_sizes,
        }
    }

    fn needs_prehash(&self, size_bytes: u64) -> bool {
        self.candidate_sizes.contains(&size_bytes)
    }

    fn claim_digest(&self, digest: [u8; 32]) -> bool {
        self.known_hashes
            .lock()
            .map(|mut guard| guard.insert(digest))
            .unwrap_or(true)
    }

    fn unclaim_digest(&self, digest: [u8; 32]) {
        if let Ok(mut guard) = self.known_hashes.lock() {
            guard.remove(&digest);
        }
    }
}

fn run_worker_loop(
    vault: &Vault,
    items: &[ScannedImportItem],
    options: &BatchImportOptions,
    cancel: &AtomicBool,
    next_idx: &AtomicUsize,
    dedup: &DedupState,
    tx: mpsc::SyncSender<WorkerOutcome>,
) {
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= items.len() {
            break;
        }
        let outcome = execute_worker_item(vault, &items[idx], idx, options, dedup);
        if tx.send(outcome).is_err() {
            break;
        }
    }
}

fn execute_worker_item(
    vault: &Vault,
    item: &ScannedImportItem,
    idx: usize,
    options: &BatchImportOptions,
    dedup: &DedupState,
) -> WorkerOutcome {
    let check_dup = options.skip_duplicates && dedup.needs_prehash(item.size_bytes);
    if check_dup {
        let mime = guess_mime(&item.path);
        if is_supported_image_mime(&mime) {
            return execute_dedup_image_item(vault, item, idx, mime, dedup);
        }
    }

    let claimed_digest = if check_dup {
        match compute_file_blake3(&item.path) {
            Ok(digest) if dedup.claim_digest(digest) => Some(digest),
            Ok(_) => return WorkerOutcome::Skipped { idx },
            Err(e) => {
                return WorkerOutcome::Failed {
                    idx,
                    error: format!("{}: {e}", item.path.display()),
                };
            }
        }
    } else {
        None
    };

    match prepare_media_file(vault, &item.path, Some(&item.virtual_path)) {
        Ok(record) => WorkerOutcome::Prepared {
            idx,
            record: Box::new(record),
        },
        Err(e) => {
            if let Some(digest) = claimed_digest {
                dedup.unclaim_digest(digest);
            }
            WorkerOutcome::Failed {
                idx,
                error: format!("{}: {e}", item.path.display()),
            }
        }
    }
}

fn execute_dedup_image_item(
    vault: &Vault,
    item: &ScannedImportItem,
    idx: usize,
    mime: String,
    dedup: &DedupState,
) -> WorkerOutcome {
    if fs::metadata(&item.path)
        .map(|m| m.len() > 256 * 1024 * 1024)
        .unwrap_or(false)
    {
        return WorkerOutcome::Failed {
            idx,
            error: format!(
                "{}: image exceeds 256 MiB memory limit",
                item.path.display()
            ),
        };
    }
    let bytes = match fs::read(&item.path) {
        Ok(b) => b,
        Err(e) => {
            return WorkerOutcome::Failed {
                idx,
                error: format!("{}: {e}", item.path.display()),
            };
        }
    };
    let digest = *blake3::hash(&bytes).as_bytes();
    if !dedup.claim_digest(digest) {
        return WorkerOutcome::Skipped { idx };
    }
    match prepare_image_from_bytes(vault, &item.path, Some(&item.virtual_path), mime, &bytes) {
        Ok(record) => WorkerOutcome::Prepared {
            idx,
            record: Box::new(record),
        },
        Err(e) => {
            dedup.unclaim_digest(digest);
            WorkerOutcome::Failed {
                idx,
                error: format!("{}: {e}", item.path.display()),
            }
        }
    }
}

fn drain_ready_outcomes(
    first: WorkerOutcome,
    rx: &mpsc::Receiver<WorkerOutcome>,
    limit: usize,
) -> Vec<WorkerOutcome> {
    let mut batch = Vec::with_capacity(limit);
    batch.push(first);
    while batch.len() < limit {
        match rx.try_recv() {
            Ok(next) => batch.push(next),
            Err(_) => break,
        }
    }
    batch
}

#[allow(clippy::too_many_arguments)]
fn commit_coordinator_batch<F>(
    vault: &Vault,
    items: &[ScannedImportItem],
    options: &BatchImportOptions,
    fixed_album_id: Option<Uuid>,
    normalized_tags: &[(String, String)],
    albums: &mut AlbumResolver,
    summary: &mut BatchImportSummary,
    batch: Vec<WorkerOutcome>,
    tracker: &mut ProgressTracker,
    on_progress: &mut F,
) where
    F: FnMut(BatchProgress),
{
    let mut prepared_indices: Vec<usize> = Vec::new();
    let mut prepared_records: Vec<FileRecord> = Vec::new();
    let mut non_prepared: Vec<WorkerOutcome> = Vec::new();

    for outcome in batch {
        match outcome {
            WorkerOutcome::Prepared { idx, record } => {
                prepared_indices.push(idx);
                prepared_records.push(*record);
            }
            other => non_prepared.push(other),
        }
    }

    if !prepared_records.is_empty() {
        let entries: Vec<BatchCommitEntry<'_>> = prepared_indices
            .iter()
            .zip(prepared_records.iter())
            .map(|(&idx, record)| BatchCommitEntry {
                record,
                album_id: resolve_item_album(
                    vault,
                    &items[idx],
                    &options.album_mode,
                    fixed_album_id,
                    albums,
                ),
                tags: normalized_tags,
            })
            .collect();

        match vault.commit_batch_entries(&entries) {
            Ok(()) => finalize_committed_items(
                items,
                &prepared_indices,
                options.post_import,
                summary,
                tracker,
                on_progress,
            ),
            Err(e) => {
                for idx in prepared_indices {
                    summary.failed += 1;
                    summary
                        .errors
                        .push(format!("{}: {e}", items[idx].path.display()));
                    emit_progress(items, idx, tracker, summary, on_progress);
                }
            }
        }
    }

    for outcome in non_prepared {
        match outcome {
            WorkerOutcome::Skipped { idx } => {
                summary.skipped += 1;
                emit_progress(items, idx, tracker, summary, on_progress);
            }
            WorkerOutcome::Failed { idx, error } => {
                summary.failed += 1;
                summary.errors.push(error);
                emit_progress(items, idx, tracker, summary, on_progress);
            }
            WorkerOutcome::Prepared { .. } => {}
        }
    }
}

fn finalize_committed_items<F>(
    items: &[ScannedImportItem],
    indices: &[usize],
    post_import: PostImportAction,
    summary: &mut BatchImportSummary,
    tracker: &mut ProgressTracker,
    on_progress: &mut F,
) where
    F: FnMut(BatchProgress),
{
    for &idx in indices {
        summary.imported += 1;
        if post_import != PostImportAction::Keep {
            match cleanup_source_file(&items[idx].path, post_import) {
                Ok(()) => summary.cleaned_sources += 1,
                Err(e) => summary
                    .errors
                    .push(format!("cleanup {}: {e}", items[idx].path.display())),
            }
        }
        emit_progress(items, idx, tracker, summary, on_progress);
    }
}

fn resolve_item_album(
    vault: &Vault,
    item: &ScannedImportItem,
    mode: &BatchAlbumMode,
    fixed_album_id: Option<Uuid>,
    albums: &mut AlbumResolver,
) -> Option<Uuid> {
    match mode {
        BatchAlbumMode::ByFolderName => item
            .folder_album
            .as_deref()
            .and_then(|name| albums.resolve_or_create(vault, name)),
        _ => fixed_album_id,
    }
}

fn emit_progress<F>(
    items: &[ScannedImportItem],
    idx: usize,
    tracker: &mut ProgressTracker,
    summary: &BatchImportSummary,
    on_progress: &mut F,
) where
    F: FnMut(BatchProgress),
{
    tracker.processed += 1;
    tracker.bytes_processed = tracker
        .bytes_processed
        .saturating_add(items[idx].size_bytes);
    let current_name = items[idx]
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed")
        .to_string();
    on_progress(BatchProgress {
        processed: tracker.processed,
        total: summary.total,
        imported: summary.imported,
        skipped: summary.skipped,
        failed: summary.failed,
        bytes_processed: tracker.bytes_processed,
        total_bytes: summary.total_bytes,
        current_name,
    });
}

fn resolve_fixed_album(
    vault: &Vault,
    mode: &BatchAlbumMode,
    albums: &mut AlbumResolver,
) -> Option<Uuid> {
    match mode {
        BatchAlbumMode::Existing(id) => Some(*id),
        BatchAlbumMode::CreateOrFindByName(name) => albums.resolve_or_create(vault, name),
        BatchAlbumMode::None | BatchAlbumMode::ByFolderName => None,
    }
}
