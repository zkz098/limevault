use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use uuid::Uuid;
use vault_crypto::{FileChunkCipher, VaultKeys, cache_chunks_for_budget, random_bytes_32};
use vault_store::{ChunkStore, FileRecord, Vault, encode_hex};
use zeroize::Zeroizing;

use crate::MediaError;

const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const SHARED_CHUNK_CACHE_BUDGET_BYTES: usize = 8 * 1024 * 1024;
const SHARED_CHUNK_CACHE_MIN_CHUNKS: usize = 2;
const SHARED_CHUNK_CACHE_MAX_CHUNKS: usize = 16;
const INITIAL_READ_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RANGE_CONNECTIONS: usize = 32;

type SharedPlainChunk = Arc<Zeroizing<Vec<u8>>>;

struct SharedRangeSource {
    cipher: FileChunkCipher,
    chunks: ChunkStore,
    keys: VaultKeys,
    chunk_ids: Vec<[u8; 32]>,
    chunk_count: u64,
    plain_size: u64,
    mime_type: String,
    expected_path: String,
    cache_cap: usize,
    cache: Mutex<VecDeque<(u64, SharedPlainChunk)>>,
}

impl SharedRangeSource {
    fn new(vault: &Vault, rec: &FileRecord, expected_path: String) -> Result<Self, MediaError> {
        let ctx = rec.crypto_context(vault.vault_id());
        let cache_cap = cache_chunks_for_budget(
            ctx.chunk_size,
            SHARED_CHUNK_CACHE_BUDGET_BYTES,
            SHARED_CHUNK_CACHE_MIN_CHUNKS,
            SHARED_CHUNK_CACHE_MAX_CHUNKS,
        );
        let chunk_count = ctx
            .chunk_count()
            .map_err(|e| MediaError::Video(e.to_string()))?;
        Ok(Self {
            cipher: FileChunkCipher::new(ctx),
            chunks: vault.chunk_store().clone(),
            keys: vault.keys().clone(),
            chunk_ids: rec.chunks.clone(),
            chunk_count,
            plain_size: rec.plain_size,
            mime_type: rec.mime_type.clone(),
            expected_path,
            cache_cap,
            cache: Mutex::new(VecDeque::with_capacity(cache_cap)),
        })
    }

    fn get_or_decrypt_chunk(&self, chunk_index: u64) -> io::Result<SharedPlainChunk> {
        if let Ok(mut guard) = self.cache.lock()
            && let Some(pos) = guard.iter().position(|(idx, _)| *idx == chunk_index)
        {
            if pos + 1 != guard.len()
                && let Some(entry) = guard.remove(pos)
            {
                guard.push_back(entry);
            }
            return Ok(Arc::clone(&guard.back().expect("cache non-empty").1));
        }

        let expected_id = self.chunk_ids.get(chunk_index as usize).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "chunk index out of range")
        })?;
        let ciphertext = self
            .chunks
            .get_chunk(expected_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if &self.keys.compute_chunk_id(&ciphertext) != expected_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk hash mismatch",
            ));
        }
        let is_final = chunk_index + 1 == self.chunk_count;
        let plain = self
            .cipher
            .decrypt_in_place(chunk_index, is_final, ciphertext)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let expected_len = self
            .cipher
            .context()
            .expected_chunk_plain_len(chunk_index)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if plain.len() != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted chunk length mismatch",
            ));
        }

        let arc_plain = Arc::new(plain);
        if let Ok(mut guard) = self.cache.lock()
            && !guard.iter().any(|(idx, _)| *idx == chunk_index)
        {
            if guard.len() >= self.cache_cap {
                guard.pop_front();
            }
            guard.push_back((chunk_index, Arc::clone(&arc_plain)));
        }
        Ok(arc_plain)
    }

    fn write_range(
        &self,
        socket: &mut TcpStream,
        start: u64,
        mut remaining: u64,
    ) -> io::Result<()> {
        let chunk_size = self.cipher.context().chunk_size as u64;
        let mut pos = start;
        while remaining > 0 && pos < self.plain_size {
            let chunk_index = pos / chunk_size;
            let offset_in_chunk = (pos % chunk_size) as usize;
            let chunk = self.get_or_decrypt_chunk(chunk_index)?;
            let available = &chunk[offset_in_chunk..];
            let to_write = (remaining as usize).min(available.len());
            if to_write == 0 {
                break;
            }
            socket.write_all(&available[..to_write])?;
            pos += to_write as u64;
            remaining -= to_write as u64;
        }
        Ok(())
    }
}

/// Ephemeral loopback-only HTTP/1.1 Range server backed directly by in-memory chunk decryption.
///
/// Serves decrypted byte ranges strictly over `127.0.0.1:<ephemeral_port>` behind a
/// per-session 256-bit random path token, sharing a bounded zeroizing chunk LRU cache across
/// connections with optional HTTP/1.1 Keep-Alive. Zero plaintext is ever written to disk.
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

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let token = encode_hex(&random_bytes_32());
        let expected_path = format!("/{token}/stream");
        let shutdown = Arc::new(AtomicBool::new(false));
        let source = Arc::new(SharedRangeSource::new(&vault, &rec, expected_path.clone())?);

        let srv_shutdown = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if srv_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else { continue };
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_RANGE_CONNECTIONS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let _ = stream.set_nodelay(true);
                let src = Arc::clone(&source);
                let stop = Arc::clone(&srv_shutdown);
                let counter = Arc::clone(&active_conns);
                thread::spawn(move || {
                    struct Guard(Arc<AtomicUsize>);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = Guard(counter);
                    let _ = handle_connection(stream, &src, &stop);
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
    source: &SharedRangeSource,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let _ = socket.set_read_timeout(Some(INITIAL_READ_TIMEOUT));
    let _ = socket.set_write_timeout(Some(WRITE_TIMEOUT));
    let reader_sock = socket.try_clone()?;
    let mut reader = BufReader::new(reader_sock);

    while !shutdown.load(Ordering::Relaxed) {
        if !handle_single_request(&mut reader, &mut socket, source)? {
            break;
        }
        let _ = reader
            .get_ref()
            .set_read_timeout(Some(KEEP_ALIVE_READ_TIMEOUT));
    }
    Ok(())
}

/// Handle one HTTP/1.1 request on `socket`. Returns `Ok(true)` if the connection should stay open.
fn handle_single_request<R: BufRead>(
    reader: &mut R,
    socket: &mut TcpStream,
    source: &SharedRangeSource,
) -> io::Result<bool> {
    let (method, path, range_header, keep_alive) = match parse_http_request_full(reader) {
        Ok(parsed) => parsed,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            let status = if e.to_string().contains("header") {
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .as_slice()
            };
            let _ = socket.write_all(status);
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    if method.is_empty() {
        return Ok(false);
    }

    if !constant_time_eq(path.as_bytes(), source.expected_path.as_bytes()) {
        socket.write_all(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(false);
    }

    if method != "GET" && method != "HEAD" {
        socket.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(false);
    }

    serve_validated_request(socket, source, &method, range_header.as_deref(), keep_alive)?;
    Ok(keep_alive)
}

fn serve_validated_request(
    socket: &mut TcpStream,
    source: &SharedRangeSource,
    method: &str,
    range_header: Option<&str>,
    keep_alive: bool,
) -> io::Result<()> {
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let plain_size = source.plain_size;
    let mime_type = &source.mime_type;

    let (status_line, start, end) = match range_header {
        Some(hdr) => match parse_byte_range(hdr, plain_size) {
            Some((s, e)) => ("HTTP/1.1 206 Partial Content", s, e),
            None => {
                let resp = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{plain_size}\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                socket.write_all(resp.as_bytes())?;
                return Ok(());
            }
        },
        None => {
            if plain_size == 0 {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {mime_type}\r\nContent-Length: 0\r\nAccept-Ranges: bytes\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                socket.write_all(resp.as_bytes())?;
                return Ok(());
            }
            ("HTTP/1.1 200 OK", 0, plain_size - 1)
        }
    };

    let content_len = end - start + 1;
    let mut header = format!(
        "{status_line}\r\nContent-Type: {mime_type}\r\nAccept-Ranges: bytes\r\nContent-Length: {content_len}\r\nConnection: {conn_hdr}\r\n"
    );
    if range_header.is_some() {
        header.push_str(&format!(
            "Content-Range: bytes {start}-{end}/{plain_size}\r\n"
        ));
    }
    header.push_str("\r\n");
    socket.write_all(header.as_bytes())?;

    if method != "HEAD" {
        source.write_range(socket, start, content_len)?;
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<Option<String>> {
    let mut raw = Vec::new();
    let n = reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP header line exceeds limit",
        ));
    }
    let line = String::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP line"))?;
    Ok(Some(line))
}

/// Parse a minimal HTTP/1.1 request line and optional `Range` header with strict bounds.
pub fn parse_http_request<R: BufRead>(
    reader: &mut R,
) -> io::Result<(String, String, Option<String>)> {
    let (method, path, range, _) = parse_http_request_full(reader)?;
    Ok((method, path, range))
}

fn parse_http_request_full<R: BufRead>(
    reader: &mut R,
) -> io::Result<(String, String, Option<String>, bool)> {
    let Some(request_line) = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)? else {
        return Ok((String::new(), String::new(), None, false));
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();

    let mut range_header = None;
    let mut keep_alive = true;
    for count in 0..=MAX_HTTP_HEADERS {
        let Some(line) = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)? else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            return Ok((method, path, range_header, keep_alive));
        }
        if count == MAX_HTTP_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many HTTP headers",
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("range") {
                range_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("connection") && val.eq_ignore_ascii_case("close") {
                keep_alive = false;
            }
        }
    }
    Ok((method, path, range_header, keep_alive))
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

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::{Argon2Params, DEFAULT_CHUNK_SIZE, LARGE_CHUNK_SIZE, MAX_CHUNK_SIZE};
    use vault_store::ImportOptions;

    use super::*;

    #[test]
    fn range_server_uses_byte_budgeted_cache_for_large_chunks() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"range-dyn-pw", Argon2Params::fast_for_tests()).unwrap();
        let vault = Arc::new(vault);

        let payload: Vec<u8> = (0..2_300_000u32)
            .map(|i| (i.wrapping_mul(41) & 0xff) as u8)
            .collect();
        let rec = vault
            .import_reader_with_options(
                "/big.mp4",
                "video/mp4",
                payload.as_slice(),
                ImportOptions {
                    size_hint: Some(payload.len() as u64),
                    chunk_size_override: Some(LARGE_CHUNK_SIZE),
                    ..ImportOptions::default()
                },
            )
            .unwrap();
        assert_eq!(rec.chunk_size, LARGE_CHUNK_SIZE);
        assert_eq!(rec.chunks.len(), 2);

        let src_2m = SharedRangeSource::new(&vault, &rec, "/p/stream".into()).unwrap();
        assert_eq!(src_2m.cache_cap, 4); // 8 MiB / 2 MiB = 4 chunks

        let mut rec_4m = rec.clone();
        rec_4m.chunk_size = MAX_CHUNK_SIZE;
        let src_4m = SharedRangeSource::new(&vault, &rec_4m, "/p/stream".into()).unwrap();
        assert_eq!(src_4m.cache_cap, 2); // 8 MiB / 4 MiB = 2 chunks

        let mut rec_256k = rec.clone();
        rec_256k.chunk_size = DEFAULT_CHUNK_SIZE;
        let src_256k = SharedRangeSource::new(&vault, &rec_256k, "/p/stream".into()).unwrap();
        assert_eq!(src_256k.cache_cap, SHARED_CHUNK_CACHE_MAX_CHUNKS);

        let server = EncryptedRangeServer::start(Arc::clone(&vault), rec.uuid()).unwrap();
        let path = server
            .url()
            .strip_prefix(&format!("http://{}", server.addr()))
            .unwrap()
            .to_string();
        let mut conn = TcpStream::connect(server.addr()).unwrap();
        write!(
            conn,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2097000-2097511\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).unwrap();
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(&resp[split + 4..], &payload[2_097_000..2_097_512]);
    }
}
