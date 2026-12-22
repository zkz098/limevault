//! Zero-disk-plaintext PDF inspection, pure-Rust fallback text preview, and optional
//! stdin-piped `pdftoppm` graphical page rendering (never writes plaintext PDF to disk).

use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::{
    MediaError,
    image_pipe::{RgbaImageBuf, decode_rgba_no_exif},
    proc_util::trusted_cmd,
};

/// Basic metadata extracted from an encrypted PDF decrypted in RAM.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PdfInfo {
    pub page_count: u32,
    pub pdf_version: Option<String>,
    pub title: Option<String>,
    pub can_render_pages: bool,
}

/// Returns `true` if `pdftoppm` (poppler-utils) is available for zero-disk-plaintext page rendering.
pub fn has_pdftoppm() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let Ok(mut cmd) = trusted_cmd("pdftoppm") else {
            return false;
        };
        cmd.arg("-v")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.status().is_ok()
    })
}

/// Inspect PDF bytes in RAM to determine version, page count, and title without touching disk.
pub fn inspect_pdf_bytes(bytes: &[u8]) -> PdfInfo {
    let pdf_version = parse_pdf_version(bytes);
    let page_count = count_pdf_pages(bytes).max(1);
    let title = extract_pdf_title(bytes);
    PdfInfo {
        page_count,
        pdf_version,
        title,
        can_render_pages: has_pdftoppm(),
    }
}

/// Render a single 1-indexed PDF page into an RGBA8 pixel buffer via stdin-piped `pdftoppm`.
/// Zero plaintext PDF or PNG bytes ever touch disk.
pub fn render_pdf_page_rgba(
    pdf_bytes: &[u8],
    page_one_based: u32,
    dpi: u32,
    max_edge: u32,
) -> Result<RgbaImageBuf, MediaError> {
    let page = page_one_based.max(1);
    let dpi_clamped = dpi.clamp(72, 240);

    let mut cmd = trusted_cmd("pdftoppm")?;
    cmd.args([
        "-png",
        "-r",
        &dpi_clamped.to_string(),
        "-f",
        &page.to_string(),
        "-l",
        &page.to_string(),
        "-singlefile",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| MediaError::Video(format!("pdftoppm unavailable: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| MediaError::Video("pdftoppm stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| MediaError::Video("pdftoppm stdout unavailable".into()))?;

    const MAX_PDF_PNG_BYTES: usize = 64 * 1024 * 1024;
    let mut png_bytes = Vec::new();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let _ = stdin.write_all(pdf_bytes);
            drop(stdin);
        });
        let _ = stdout
            .take((MAX_PDF_PNG_BYTES + 1) as u64)
            .read_to_end(&mut png_bytes);
    });
    if png_bytes.len() > MAX_PDF_PNG_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(MediaError::Video("pdftoppm output exceeds size cap".into()));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MediaError::Video("pdftoppm timed out".into()));
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    };
    if !status.success() || png_bytes.is_empty() {
        return Err(MediaError::Video(
            "pdftoppm failed to render PDF page".into(),
        ));
    }
    decode_rgba_no_exif(&png_bytes, Some(max_edge))
}

/// Pure-Rust fallback text extractor for PDFs when `pdftoppm` is not installed.
/// Extracts printable ASCII/UTF-8 text literals from uncompressed PDF streams.
pub fn extract_pdf_preview_text(bytes: &[u8], max_chars: usize) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < max_chars {
        if bytes[i] == b'('
            && let Some((literal, next_i)) = read_pdf_literal(bytes, i + 1)
        {
            if literal.len() >= 2 && is_mostly_readable(&literal) {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push(' ');
                }
                out.push_str(&literal);
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    out.chars().take(max_chars).collect()
}

fn parse_pdf_version(bytes: &[u8]) -> Option<String> {
    let head = bytes.get(..16)?;
    let s = std::str::from_utf8(head).ok()?;
    let rest = s.strip_prefix("%PDF-")?;
    let ver: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if ver.is_empty() { None } else { Some(ver) }
}

fn count_pdf_pages(bytes: &[u8]) -> u32 {
    let needle = b"/Type";
    let mut count = 0u32;
    let mut i = 0usize;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j..j + 5) == Some(b"/Page") {
                let next_byte = bytes.get(j + 5).copied().unwrap_or(b' ');
                if !next_byte.is_ascii_alphabetic() {
                    count = count.saturating_add(1);
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    count
}

fn extract_pdf_title(bytes: &[u8]) -> Option<String> {
    let needle = b"/Title";
    let pos = bytes.windows(needle.len()).position(|w| w == needle)?;
    let mut j = pos + needle.len();
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if bytes.get(j) == Some(&b'(') {
        let (lit, _) = read_pdf_literal(bytes, j + 1)?;
        let trimmed = lit.trim().to_string();
        if !trimmed.is_empty() && is_mostly_readable(&trimmed) {
            return Some(trimmed);
        }
    }
    None
}

fn read_pdf_literal(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut buf = Vec::new();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() && buf.len() < 512 {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                buf.push(bytes[i + 1]);
                i += 2;
            }
            b'(' => {
                depth += 1;
                buf.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    return Some((text, i));
                }
                buf.push(b')');
            }
            b => {
                buf.push(b);
                i += 1;
            }
        }
    }
    None
}

fn is_mostly_readable(s: &str) -> bool {
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .count();
    printable * 10 >= total * 9
}
