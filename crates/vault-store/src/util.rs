use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_crypto::{MAX_CHUNK_SIZE, random_bytes_16, select_chunk_size};

pub(crate) fn resolve_chunk_size(
    size_hint: Option<u64>,
    mime_type: &str,
    override_size: Option<u32>,
) -> u32 {
    match override_size {
        Some(sz) => sz.clamp(16 * 1024, MAX_CHUNK_SIZE),
        None => select_chunk_size(size_hint, mime_type),
    }
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if !dir.as_os_str().is_empty() {
            let dir_file = File::open(dir)?;
            dir_file.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp_suffix = encode_hex(&random_bytes_16());
    let tmp_path = path.with_extension(format!("tmp.{tmp_suffix}"));
    {
        let mut file = File::create(&tmp_path)?;
        if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn read_chunk_into<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    const INITIAL_STEP: usize = 64 * 1024;
    if max_len == 0 {
        buf.clear();
        return Ok(0);
    }
    if buf.capacity() >= max_len {
        buf.resize(max_len, 0);
        let mut filled = 0usize;
        while filled < max_len {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    buf.truncate(filled);
                    return Err(e);
                }
            }
        }
        buf.truncate(filled);
        return Ok(filled);
    }

    let mut filled = 0usize;
    buf.clear();
    while filled < max_len {
        let next_cap = if filled == 0 {
            INITIAL_STEP.min(max_len)
        } else {
            (buf.len().saturating_mul(2)).min(max_len)
        };
        if buf.len() < next_cap {
            buf.resize(next_cap, 0);
        }
        while filled < next_cap {
            match reader.read(&mut buf[filled..next_cap]) {
                Ok(0) => {
                    buf.truncate(filled);
                    return Ok(filled);
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    buf.truncate(filled);
                    return Err(e);
                }
            }
        }
    }
    buf.truncate(filled);
    Ok(filled)
}

pub(crate) fn normalize_virtual_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "/unnamed".into();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn normalize_tag_inner(raw: &str) -> Option<(String, String)> {
    let display = raw.trim();
    if display.is_empty() {
        return None;
    }
    Some((display.to_lowercase(), display.to_string()))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Infer MIME type from file extension for media pipeline & gallery categorization.
pub fn guess_mime(path: &Path) -> String {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("bmp") => "image/bmp",
        Some("tif" | "tiff") => "image/tiff",
        Some("heic" | "heif") => "image/heic",
        Some("avif") => "image/avif",
        Some("jxl") => "image/jxl",
        Some("ico") => "image/x-icon",
        Some("dng") => "image/x-adobe-dng",
        Some("cr2" | "cr3" | "nef" | "arw" | "orf" | "rw2" | "raf" | "pef" | "srw") => {
            "image/x-raw"
        }
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("webm") => "video/webm",
        Some("avi") => "video/x-msvideo",
        Some("mp3") => "audio/mpeg",
        Some("flac") => "audio/flac",
        Some("ogg" | "oga" | "opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("m4a" | "aac") => "audio/mp4",
        Some("wma") => "audio/x-ms-wma",
        Some("pdf") => "application/pdf",
        Some("md" | "markdown") => "text/markdown",
        Some("json") => "application/json",
        Some("toml") => "application/toml",
        Some("yaml" | "yml") => "text/yaml",
        Some("xml") => "application/xml",
        Some("csv") => "text/csv",
        Some(
            "txt" | "log" | "ini" | "conf" | "cfg" | "rs" | "py" | "js" | "ts" | "tsx" | "jsx"
            | "c" | "cpp" | "h" | "hpp" | "java" | "go" | "sh" | "sql" | "html" | "css",
        ) => "text/plain",
        _ => "application/octet-stream",
    }
    .into()
}
