//! File and folder discovery, media filtering, tag parsing, and streaming BLAKE3 hashing
//! for batch import pipelines.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use foldhash::{HashSet, HashSetExt};
use vault_store::guess_mime;

use crate::{is_supported_audio_mime, is_supported_image_mime, is_supported_video_mime};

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

/// Per-source aggregate stats captured during a single scan pass so UI layers never re-scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceScanSummary {
    pub path: PathBuf,
    pub is_dir: bool,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Aggregated result of scanning one or more file/folder paths.
#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub items: Vec<ScannedImportItem>,
    pub total_bytes: u64,
    pub filtered_out: usize,
    pub source_summaries: Vec<SourceScanSummary>,
}

/// Check whether `path` has a supported image or video file extension.
pub fn is_media_path(path: &Path) -> bool {
    let mime = guess_mime(path);
    is_supported_image_mime(&mime)
        || is_supported_video_mime(&mime)
        || is_supported_audio_mime(&mime)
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

/// Discover all importable files from a mixed list of file and folder paths in a single pass.
pub fn scan_import_sources(sources: &[PathBuf], options: ScanOptions) -> ScanResult {
    let mut result = ScanResult {
        source_summaries: Vec::with_capacity(sources.len()),
        ..ScanResult::default()
    };
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    for src in sources {
        let before_count = result.items.len();
        let before_bytes = result.total_bytes;

        let Ok(meta) = fs::metadata(src) else {
            result.source_summaries.push(SourceScanSummary {
                path: src.clone(),
                is_dir: false,
                file_count: 0,
                total_bytes: 0,
            });
            continue;
        };

        let is_dir = meta.is_dir();
        if meta.is_file() {
            let key = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
            collect_single_file(
                src,
                key,
                meta.len(),
                None,
                None,
                options,
                &mut seen_paths,
                &mut result,
            );
        } else if is_dir {
            let root_name = folder_display_name(src);
            let canon_root = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
            walk_directory(
                &canon_root,
                &canon_root,
                &root_name,
                options,
                &mut seen_paths,
                &mut visited_dirs,
                0,
                &mut result,
            );
        }

        result.source_summaries.push(SourceScanSummary {
            path: src.clone(),
            is_dir,
            file_count: result.items.len() - before_count,
            total_bytes: result.total_bytes.saturating_sub(before_bytes),
        });
    }

    result.items.sort_by(|a, b| a.path.cmp(&b.path));
    result
}

const MAX_WALK_DEPTH: usize = 64;

#[allow(clippy::too_many_arguments)]
fn walk_directory(
    base_dir: &Path,
    dir: &Path,
    root_name: &str,
    options: ScanOptions,
    seen_paths: &mut HashSet<PathBuf>,
    visited_dirs: &mut HashSet<PathBuf>,
    depth: usize,
    result: &mut ScanResult,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited_dirs.insert(canon_dir) {
        return;
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<fs::DirEntry> = read_dir.filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let path = entry.path();
        if is_ignored_dir_entry(&path) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };

        let (is_dir, is_file, is_symlink) = (ft.is_dir(), ft.is_file(), ft.is_symlink());
        if is_dir {
            if options.recursive {
                walk_directory(
                    base_dir,
                    &path,
                    root_name,
                    options,
                    seen_paths,
                    visited_dirs,
                    depth + 1,
                    result,
                );
            }
            continue;
        }

        if is_file {
            let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let rel_vpath = build_folder_virtual_path(base_dir, &path, root_name);
            let album_name = build_folder_album_name(base_dir, &path, root_name);
            collect_single_file(
                &path,
                path.clone(),
                size_bytes,
                Some(rel_vpath),
                Some(album_name),
                options,
                seen_paths,
                result,
            );
        } else if is_symlink && let Ok(meta) = fs::metadata(&path) {
            if meta.is_dir() && options.recursive {
                walk_directory(
                    base_dir,
                    &path,
                    root_name,
                    options,
                    seen_paths,
                    visited_dirs,
                    depth + 1,
                    result,
                );
            } else if meta.is_file() {
                let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                let rel_vpath = build_folder_virtual_path(base_dir, &path, root_name);
                let album_name = build_folder_album_name(base_dir, &path, root_name);
                collect_single_file(
                    &path,
                    key,
                    meta.len(),
                    Some(rel_vpath),
                    Some(album_name),
                    options,
                    seen_paths,
                    result,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_single_file(
    path: &Path,
    dedup_key: PathBuf,
    size_bytes: u64,
    virtual_path: Option<String>,
    folder_album: Option<String>,
    options: ScanOptions,
    seen_paths: &mut HashSet<PathBuf>,
    result: &mut ScanResult,
) {
    if !seen_paths.insert(dedup_key) {
        return;
    }
    if options.media_only && !is_media_path(path) {
        result.filtered_out += 1;
        return;
    }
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

/// Optional cleanup action applied to original source files ONLY after they are encrypted
/// and durably committed into the vault. Skipped duplicates and failed files are never touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostImportAction {
    /// Keep original files untouched on disk (default).
    #[default]
    Keep,
    /// Delete the original source file after verified vault commit.
    Delete,
    /// Overwrite the original source file with zeros, sync to disk, then delete it.
    ShredAndDelete,
}

/// Safely delete or zero-overwrite + delete `path` according to `action`.
pub fn cleanup_source_file(path: &Path, action: PostImportAction) -> io::Result<()> {
    match action {
        PostImportAction::Keep => Ok(()),
        PostImportAction::Delete => fs::remove_file(path),
        PostImportAction::ShredAndDelete => {
            shred_file_contents(path)?;
            fs::remove_file(path)
        }
    }
}

fn shred_file_contents(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Ok(());
    }
    let total_len = meta.len();
    if total_len == 0 {
        return Ok(());
    }
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(0))?;
    let zeros = [0u8; 64 * 1024];
    let mut remaining = total_len;
    while remaining > 0 {
        let to_write = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..to_write])?;
        remaining -= to_write as u64;
    }
    file.sync_all()?;
    file.set_len(0)?;
    Ok(())
}
