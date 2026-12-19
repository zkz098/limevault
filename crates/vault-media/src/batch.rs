//! Batch file & folder import pipeline with media filtering, BLAKE3 deduplication,
//! virtual album mapping, batch tagging, live progress reporting, and cancellation.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use uuid::Uuid;
use vault_store::{Vault, guess_mime};

use crate::{import_media_file, is_supported_image_mime, is_supported_video_mime};

/// Options controlling how local files and folders are discovered before import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    /// Recurse into subdirectories when scanning folder sources.
    pub recursive: bool,
    /// Only include supported photo and video files.
    pub media_only: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            media_only: false,
        }
    }
}

/// A single local file discovered and queued for batch import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedImportItem {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub virtual_path: String,
    /// Derived album name when the item originated from a folder source.
    pub folder_album: Option<String>,
}

/// Aggregated result of scanning one or more file/folder paths.
#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub items: Vec<ScannedImportItem>,
    pub total_bytes: u64,
    pub filtered_out: usize,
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
}

/// Incremental progress snapshot emitted during [`run_batch_import`].
#[derive(Debug, Clone)]
pub struct BatchProgress {
    pub processed: usize,
    pub total: usize,
    pub imported: usize,
    pub skipped: usize,
    pub failed: usize,
    pub current_name: String,
}

/// Final summary returned when [`run_batch_import`] finishes or is cancelled.
#[derive(Debug, Clone, Default)]
pub struct BatchImportSummary {
    pub total: usize,
    pub imported: usize,
    pub skipped: usize,
    pub failed: usize,
    pub albums_created: usize,
    pub cancelled: bool,
    pub errors: Vec<String>,
}

/// Check whether `path` has a supported image or video file extension.
pub fn is_media_path(path: &Path) -> bool {
    let mime = guess_mime(path);
    is_supported_image_mime(&mime) || is_supported_video_mime(&mime)
}

/// Parse a user-entered tag string (comma, semicolon, or newline separated) into
/// deduplicated, trimmed tag labels.
pub fn parse_tag_list(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for piece in raw.split([',', '，', ';', '；', '\n', '\r']) {
        let trimmed = piece.trim().trim_start_matches('#').trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = trimmed.to_lowercase();
        if seen.insert(norm) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Stream a local file and compute its BLAKE3 content digest without loading the whole file in RAM.
pub fn compute_file_blake3(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Discover all importable files from a mixed list of file and folder paths.
pub fn scan_import_sources(sources: &[PathBuf], options: ScanOptions) -> ScanResult {
    let mut result = ScanResult::default();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for src in sources {
        if src.is_file() {
            collect_single_file(src, None, None, options, &mut seen_paths, &mut result);
        } else if src.is_dir() {
            let root_name = folder_display_name(src);
            walk_directory(src, src, &root_name, options, &mut seen_paths, &mut result);
        }
    }

    result.items.sort_by(|a, b| a.path.cmp(&b.path));
    result
}

fn walk_directory(
    base_dir: &Path,
    dir: &Path,
    root_name: &str,
    options: ScanOptions,
    seen_paths: &mut HashSet<PathBuf>,
    result: &mut ScanResult,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|de| de.path())).collect();
    paths.sort();

    for path in paths {
        if is_ignored_dir_entry(&path) {
            continue;
        }
        if path.is_dir() {
            if options.recursive {
                walk_directory(base_dir, &path, root_name, options, seen_paths, result);
            }
            continue;
        }
        if path.is_file() {
            let rel_vpath = build_folder_virtual_path(base_dir, &path, root_name);
            let album_name = build_folder_album_name(base_dir, &path, root_name);
            collect_single_file(
                &path,
                Some(rel_vpath),
                Some(album_name),
                options,
                seen_paths,
                result,
            );
        }
    }
}

fn collect_single_file(
    path: &Path,
    virtual_path: Option<String>,
    folder_album: Option<String>,
    options: ScanOptions,
    seen_paths: &mut HashSet<PathBuf>,
    result: &mut ScanResult,
) {
    let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !seen_paths.insert(key) {
        return;
    }
    if options.media_only && !is_media_path(path) {
        result.filtered_out += 1;
        return;
    }
    let size_bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let vpath = virtual_path.unwrap_or_else(|| {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed");
        format!("/{name}")
    });
    result.total_bytes = result.total_bytes.saturating_add(size_bytes);
    result.items.push(ScannedImportItem {
        path: path.to_path_buf(),
        size_bytes,
        virtual_path: vpath,
        folder_album,
    });
}

fn is_ignored_dir_entry(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    if name.starts_with('.') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "thumbs.db" | "desktop.ini")
        || lower.ends_with(".tmp")
        || lower.ends_with(".part")
        || lower.ends_with(".crdownload")
}

fn folder_display_name(dir: &Path) -> String {
    dir.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported Folder")
        .to_string()
}

fn build_folder_virtual_path(base_dir: &Path, file_path: &Path, root_name: &str) -> String {
    let rel = file_path
        .strip_prefix(base_dir)
        .ok()
        .map(|p| {
            p.components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect::<Vec<_>>()
                .join("/")
        })
        .filter(|s| !s.is_empty());
    match rel {
        Some(r) => format!("/{root_name}/{r}"),
        None => format!(
            "/{root_name}/{}",
            file_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unnamed")
        ),
    }
}

fn build_folder_album_name(base_dir: &Path, file_path: &Path, root_name: &str) -> String {
    let rel_parent = file_path
        .parent()
        .and_then(|p| p.strip_prefix(base_dir).ok())
        .map(|p| {
            p.components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect::<Vec<_>>()
                .join(" / ")
        })
        .filter(|s| !s.is_empty());
    match rel_parent {
        Some(sub) => format!("{root_name} / {sub}"),
        None => root_name.to_string(),
    }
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

/// Execute a batch import sequentially into `vault`, honoring deduplication, album mapping,
/// batch tags, cancellation, and invoking `on_progress` after each item.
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
    let mut summary = BatchImportSummary {
        total,
        ..BatchImportSummary::default()
    };

    let mut known_hashes: HashSet<[u8; 32]> = if options.skip_duplicates {
        vault
            .list_files()
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.plain_blake3)
            .collect()
    } else {
        HashSet::new()
    };

    let mut albums = AlbumResolver::load(vault);
    let fixed_album_id = resolve_fixed_album(vault, &options.album_mode, &mut albums);

    for (idx, item) in items.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            summary.cancelled = true;
            break;
        }
        let current_name = item
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed")
            .to_string();

        process_one_item(
            vault,
            item,
            options,
            fixed_album_id,
            &mut known_hashes,
            &mut albums,
            &mut summary,
        );

        on_progress(BatchProgress {
            processed: idx + 1,
            total,
            imported: summary.imported,
            skipped: summary.skipped,
            failed: summary.failed,
            current_name,
        });
    }

    summary.albums_created = albums.created_count;
    summary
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

fn process_one_item(
    vault: &Vault,
    item: &ScannedImportItem,
    options: &BatchImportOptions,
    fixed_album_id: Option<Uuid>,
    known_hashes: &mut HashSet<[u8; 32]>,
    albums: &mut AlbumResolver,
    summary: &mut BatchImportSummary,
) {
    if options.skip_duplicates {
        match compute_file_blake3(&item.path) {
            Ok(digest) if known_hashes.contains(&digest) => {
                summary.skipped += 1;
                return;
            }
            Ok(_) => {}
            Err(e) => {
                summary.failed += 1;
                summary.errors.push(format!("{}: {e}", item.path.display()));
                return;
            }
        }
    }

    match import_media_file(vault, &item.path, Some(&item.virtual_path)) {
        Ok(rec) => {
            summary.imported += 1;
            if options.skip_duplicates {
                known_hashes.insert(rec.plain_blake3);
            }
            apply_post_import_org(vault, rec.uuid(), item, options, fixed_album_id, albums);
        }
        Err(e) => {
            summary.failed += 1;
            summary.errors.push(format!("{}: {e}", item.path.display()));
        }
    }
}

fn apply_post_import_org(
    vault: &Vault,
    file_id: Uuid,
    item: &ScannedImportItem,
    options: &BatchImportOptions,
    fixed_album_id: Option<Uuid>,
    albums: &mut AlbumResolver,
) {
    let target_album = match &options.album_mode {
        BatchAlbumMode::ByFolderName => item
            .folder_album
            .as_deref()
            .and_then(|name| albums.resolve_or_create(vault, name)),
        _ => fixed_album_id,
    };
    if let Some(aid) = target_album {
        let _ = vault.add_file_to_album(aid, file_id);
    }
    for tag in &options.tags {
        let _ = vault.add_tag(file_id, tag);
    }
}
