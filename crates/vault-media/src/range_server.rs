use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};

use uuid::Uuid;
use vault_crypto::random_bytes_32;
use vault_store::{Vault, encode_hex};
use zeroize::Zeroizing;

use crate::MediaError;

const STREAM_BUF_SIZE: usize = 64 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADERS: usize = 64;

/// Ephemeral loopback-only HTTP/1.1 Range server backed directly by `Vault::open_stream`.
///
/// Serves decrypted byte ranges strictly over `127.0.0.1:<ephemeral_port>` behind a
/// per-session 256-bit random path token. Zero plaintext is ever written to disk.
pub struct EncryptedRangeServer {
    addr: SocketAddr,
    expected_path: String,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EncryptedRangeServer {
    pub fn start(vault: Arc<Vault>, file_id: Uuid) -> Result<Self, MediaError> {
        let rec = vault
            .get_file(file_id)?
            .ok_or_else(|| MediaError::Video(format!("file not found: {file_id}")))?;
        let mime_type = rec.mime_type.clone();
        let plain_size = rec.plain_size;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let token = encode_hex(&random_bytes_32());
        let expected_path = format!("/{token}/stream");
        let shutdown = Arc::new(AtomicBool::new(false));

        let srv_shutdown = Arc::clone(&shutdown);
        let srv_path = expected_path.clone();

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if srv_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else { continue };
                let v = Arc::clone(&vault);
                let p = srv_path.clone();
                let m = mime_type.clone();
                thread::spawn(move || {
                    let _ = handle_connection(stream, &v, file_id, plain_size, &p, &m);
                });
            }
        });

        Ok(Self {
            addr,
            expected_path,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}{}", self.addr, self.expected_path)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for EncryptedRangeServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(
    mut socket: TcpStream,
    vault: &Vault,
    file_id: Uuid,
    plain_size: u64,
    expected_path: &str,
    mime_type: &str,
) -> std::io::Result<()> {
    let (method, path, range_header) = read_http_request(&socket)?;

    if !constant_time_eq(path.as_bytes(), expected_path.as_bytes()) {
        socket.write_all(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(());
    }

    if method != "GET" && method != "HEAD" {
        socket.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(());
    }

    let (status_line, start, end) = match range_header.as_deref() {
        Some(hdr) => match parse_byte_range(hdr, plain_size) {
            Some((s, e)) => ("HTTP/1.1 206 Partial Content", s, e),
            None => {
                let resp = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{plain_size}\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(resp.as_bytes())?;
                return Ok(());
            }
        },
        None => {
            if plain_size == 0 {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {mime_type}\r\nContent-Length: 0\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(resp.as_bytes())?;
                return Ok(());
            }
            ("HTTP/1.1 200 OK", 0, plain_size - 1)
        }
    };

    let content_len = end - start + 1;
    let mut header = format!(
        "{status_line}\r\nContent-Type: {mime_type}\r\nAccept-Ranges: bytes\r\nContent-Length: {content_len}\r\nConnection: close\r\n"
    );
    if range_header.is_some() {
        header.push_str(&format!(
            "Content-Range: bytes {start}-{end}/{plain_size}\r\n"
        ));
    }
    header.push_str("\r\n");
    socket.write_all(header.as_bytes())?;

    if method == "HEAD" {
        return Ok(());
    }

    stream_encrypted_range(&mut socket, vault, file_id, start, content_len)
}

fn read_http_request(socket: &TcpStream) -> std::io::Result<(String, String, Option<String>)> {
    let mut reader = BufReader::new(socket);
    parse_http_request(&mut reader)
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> std::io::Result<Option<String>> {
    let mut raw = Vec::new();
    let n = reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP header line exceeds limit",
        ));
    }
    let line = String::from_utf8(raw)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 HTTP line"))?;
    Ok(Some(line))
}

/// Parse a minimal HTTP/1.1 request line and optional `Range` header with strict bounds.
pub fn parse_http_request<R: BufRead>(
    reader: &mut R,
) -> std::io::Result<(String, String, Option<String>)> {
    let Some(request_line) = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)? else {
        return Ok((String::new(), String::new(), None));
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();

    let mut range_header = None;
    for _ in 0..MAX_HTTP_HEADERS {
        let Some(line) = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)? else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("range")
        {
            range_header = Some(v.trim().to_string());
        }
    }
    Ok((method, path, range_header))
}

fn stream_encrypted_range(
    socket: &mut TcpStream,
    vault: &Vault,
    file_id: Uuid,
    start: u64,
    mut remaining: u64,
) -> std::io::Result<()> {
    let mut enc_stream = vault
        .open_stream(file_id)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    enc_stream.seek(SeekFrom::Start(start))?;

    let mut buf = Zeroizing::new(vec![0u8; STREAM_BUF_SIZE]);
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = enc_stream.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        socket.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// Parse an HTTP `Range: bytes=...` header value against a resource of `total` bytes.
pub fn parse_byte_range(header: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = header.strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_str, end_str) = first.split_once('-')?;

    if start_str.is_empty() {
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }

    let start: u64 = start_str.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_str.is_empty() {
        total - 1
    } else {
        end_str.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
