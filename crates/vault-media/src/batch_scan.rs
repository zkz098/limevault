//! File and folder discovery, media filtering, tag parsing, and streaming BLAKE3 hashing
//! for batch import pipelines.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use foldhash::{HashSet, HashSetExt};
use vault_store::guess_mime;

use crate::{is_supported_image_mime, is_supported_video_mime};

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
