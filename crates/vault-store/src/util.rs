use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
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

/// Create a new private file (`0o600` on Unix) for writing sensitive outputs.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Atomically write `data` to `path` with owner-only (`0o600` on Unix) permissions.
pub fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    write_atomic(path, data)
}

/// Resolve an external executable strictly from trusted absolute `PATH` / OS system directories
/// (never from the current working directory or relative `PATH` entries).
pub fn resolve_trusted_executable(name: &str) -> io::Result<PathBuf> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid executable name",
        ));
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.is_absolute() && dir != Path::new("") {
                dirs.push(dir);
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            dirs.push(PathBuf::from(&sys_root).join("System32"));
            dirs.push(PathBuf::from(&sys_root));
        }
    }
    #[cfg(unix)]
    {
        for sys in ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"] {
            dirs.push(PathBuf::from(sys));
        }
    }

    for dir in dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
        #[cfg(windows)]
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Ok(exe);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable '{name}' not found in trusted paths"),
    ))
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp_suffix = encode_hex(&random_bytes_16());
    let tmp_path = path.with_extension(format!("tmp.{tmp_suffix}"));
    {
        let mut file = create_private_file(&tmp_path)?;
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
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
    let segments: Vec<&str> = path
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|seg| {
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !seg.chars().any(|c| c == '\0' || c.is_control())
        })
        .collect();
    if segments.is_empty() {
        "/unnamed".into()
    } else {
        format!("/{}", segments.join("/"))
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
