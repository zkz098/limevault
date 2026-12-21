//! Loopback HTTP/1.1 WebDAV server exposing an unlocked `Vault` as a virtual drive.

use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use uuid::Uuid;
use vault_store::{AuditEvent, Vault, guess_mime};

use crate::{
    config::{MountConfig, MountError},
    http_io::{
        BodyEncoding, ChunkedReader, ExactBodyReader, HttpRequestHead, MAX_PUT_BYTES,
        ReadHeadOutcome, b64_encode, body_encoding, constant_time_eq, drain_control_body,
        expect_100_continue, parse_range, read_request_head, send_empty, send_simple,
        send_simple_close,
    },
    vfs::{
        ALBUMS_ROOT, VfsNode, normalize_dav_path, propfind_nodes, resolve_node,
        sanitize_album_folder,
    },
    webdav_xml::{build_lock_response, build_multistatus, format_http_date},
};

const MAX_CONNECTIONS: usize = 32;
const IO_READ_TIMEOUT: Duration = Duration::from_secs(15);
const IO_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Running loopback WebDAV virtual encrypted drive handle.
pub struct MountHandle {
    addr: SocketAddr,
    config: MountConfig,
    vault: Arc<Vault>,
    stop: Arc<AtomicBool>,
    unmounted: AtomicBool,
    worker: Option<JoinHandle<()>>,
}

impl MountHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn username(&self) -> &str {
        &self.config.username
    }

    pub fn password(&self) -> &str {
        &self.config.password
    }

    pub fn read_only(&self) -> bool {
        self.config.read_only
    }

    pub fn mount_command_hint(&self) -> String {
        let port = self.addr.port();
        if cfg!(windows) {
            format!(
                "net use V: http://127.0.0.1:{port}/ /user:{} {}",
                self.config.username, self.config.password
            )
        } else if cfg!(target_os = "macos") {
            format!(
                "open 'http://{}:{}@127.0.0.1:{port}/'",
                self.config.username, self.config.password
            )
        } else {
            format!("gio mount dav://{}@127.0.0.1:{port}/", self.config.username)
        }
    }

    /// Stop the loopback WebDAV server cleanly and record `MountStopped` in the audit log.
    pub fn unmount(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.unmounted.swap(true, Ordering::AcqRel) {
            return;
        }
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let _ = self.vault.record_audit(
            AuditEvent::MountStopped,
            "mount",
            format!("Stopped WebDAV virtual drive at {}", self.url()),
        );
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Entrypoint for mounting an unlocked `Vault` over authenticated loopback WebDAV.
pub struct VaultMountServer;

impl VaultMountServer {
    pub fn start(vault: Arc<Vault>, config: MountConfig) -> Result<MountHandle, MountError> {
        if config.username.is_empty() || config.password.is_empty() {
            return Err(MountError::Config(
                "mount credentials cannot be empty".into(),
            ));
        }
        let listener = TcpListener::bind(("127.0.0.1", config.port))?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let vault_bg = Arc::clone(&vault);
        let expected_auth = format!(
            "Basic {}",
            b64_encode(format!("{}:{}", config.username, config.password).as_bytes())
        );
        let read_only = config.read_only;

        let worker = thread::Builder::new()
            .name("vault-webdav-mount".into())
            .spawn(move || accept_loop(listener, stop_bg, vault_bg, expected_auth, read_only))
            .map_err(MountError::Io)?;

        let _ = vault.record_audit(
            AuditEvent::MountStarted,
            "mount",
            format!(
                "Mounted WebDAV virtual drive at http://127.0.0.1:{} ({})",
                addr.port(),
                if read_only { "read-only" } else { "read-write" }
            ),
        );

        Ok(MountHandle {
            addr,
            config,
            vault,
            stop,
            unmounted: AtomicBool::new(false),
            worker: Some(worker),
        })
    }
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    vault: Arc<Vault>,
    expected_auth: String,
    read_only: bool,
) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Acquire) {
        let Ok((mut stream, _)) = listener.accept() else {
            break;
        };
        if stop.load(Ordering::Acquire) {
            break;
        }
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::AcqRel);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = send_simple_close(
                &mut stream,
                "503 Service Unavailable",
                b"Too many active WebDAV connections",
            );
            continue;
        }
        let guard = ConnGuard(Arc::clone(&active));
        let v = Arc::clone(&vault);
        let auth = expected_auth.clone();
        let st = Arc::clone(&stop);
        thread::spawn(move || {
            let _guard = guard;
            handle_connection(stream, v, &auth, read_only, &st);
        });
    }
}

fn handle_connection(
    mut stream: TcpStream,
    vault: Arc<Vault>,
    expected_auth: &str,
    read_only: bool,
    stop: &AtomicBool,
) {
    let _ = stream.set_read_timeout(Some(IO_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_WRITE_TIMEOUT));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);

    while !stop.load(Ordering::Acquire) {
        let req = match read_request_head(&mut reader) {
            Ok(ReadHeadOutcome::Head(req)) => req,
            Ok(ReadHeadOutcome::Error { status, message }) => {
                let _ = send_simple_close(&mut stream, status, message.as_bytes());
                break;
            }
            Ok(ReadHeadOutcome::Eof) | Err(_) => break,
        };
        let keep_alive = !req
            .headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let keep_open = dispatch_request(
            &mut stream,
            &mut reader,
            &vault,
            &req,
            expected_auth,
            read_only,
        );
        if !keep_open || !keep_alive {
            break;
        }
    }
}

fn dispatch_request(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    vault: &Vault,
    req: &HttpRequestHead,
    expected_auth: &str,
    read_only: bool,
) -> bool {
    let provided = req
        .headers
        .get("authorization")
        .map(String::as_str)
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), expected_auth.as_bytes()) {
        let _ = send_unauthorized(stream);
        return false;
    }

    let path = match normalize_dav_path(&req.target) {
        Ok(p) => p,
        Err(_) => {
            let _ = send_simple_close(stream, "400 Bad Request", b"Bad Request");
            return false;
        }
    };

    if req.method == "PUT" {
        return handle_put(stream, reader, vault, &path, req, read_only);
    }

    let Ok(enc) = body_encoding(&req.headers) else {
        let _ = send_simple_close(stream, "400 Bad Request", b"Invalid body framing");
        return false;
    };
    let can_keep_alive = match drain_control_body(reader, enc) {
        Ok(ok) => ok,
        Err(_) => return false,
    };

    let res = match req.method.as_str() {
        "OPTIONS" => send_options(stream, read_only),
        "PROPFIND" => handle_propfind(stream, vault, &path, req),
        "GET" => handle_get_head(stream, vault, &path, req, false),
        "HEAD" => handle_get_head(stream, vault, &path, req, true),
        "DELETE" => handle_delete(stream, vault, &path, read_only),
        "MKCOL" => handle_mkcol(stream, vault, &path, read_only),
        "MOVE" => handle_move(stream, vault, &path, req, read_only),
        "LOCK" => handle_lock(stream),
        "UNLOCK" => send_empty(stream, "204 No Content"),
        _ => send_simple(stream, "405 Method Not Allowed", b"Method Not Allowed"),
    };
    res.is_ok() && can_keep_alive
}

fn send_unauthorized(stream: &mut TcpStream) -> io::Result<()> {
    let hdr = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"LimeVault\"\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
    stream.write_all(hdr.as_bytes())
}

fn send_options(stream: &mut TcpStream, read_only: bool) -> io::Result<()> {
    let allow = if read_only {
        "OPTIONS, PROPFIND, GET, HEAD, LOCK, UNLOCK"
    } else {
        "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL, MOVE, LOCK, UNLOCK"
    };
    let resp = format!(
        "HTTP/1.1 200 OK\r\nDAV: 1, 2\r\nMS-Author-Via: DAV\r\nAllow: {allow}\r\nAccept-Ranges: bytes\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(resp.as_bytes())
}

fn handle_propfind(
    stream: &mut TcpStream,
    vault: &Vault,
    path: &str,
    req: &HttpRequestHead,
) -> io::Result<()> {
    let depth = req.headers.get("depth").map(String::as_str).unwrap_or("1");
    let nodes = match propfind_nodes(vault, path, depth) {
        Ok(Some(nodes)) => nodes,
        Ok(None) => return send_simple(stream, "404 Not Found", b"Not Found"),
        Err(e) => {
            return send_simple(
                stream,
                "500 Internal Server Error",
                e.to_string().as_bytes(),
            );
        }
    };
    let xml = build_multistatus(&nodes);
    let resp = format!(
        "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        xml.len(),
        xml
    );
    stream.write_all(resp.as_bytes())
}

fn handle_get_head(
    stream: &mut TcpStream,
    vault: &Vault,
    path: &str,
    req: &HttpRequestHead,
    head_only: bool,
) -> io::Result<()> {
    let Ok(Some(VfsNode::File { record, .. })) = resolve_node(vault, path) else {
        return send_simple(stream, "404 Not Found", b"Not Found");
    };
    let total = record.plain_size;
    let last_mod = format_http_date(record.sort_timestamp());
    let (start, end, is_partial) = match req
        .headers
        .get("range")
        .and_then(|r| parse_range(r, total))
    {
        Some(Some((s, e))) => (s, e, true),
        Some(None) => {
            let resp = format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\n\r\n"
            );
            return stream.write_all(resp.as_bytes());
        }
        None => (0, total.saturating_sub(1), false),
    };
    let len = if total == 0 { 0 } else { end - start + 1 };
    let mut header = if is_partial {
        format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\n")
    } else {
        String::from("HTTP/1.1 200 OK\r\n")
    };
    header.push_str(&format!(
        "Content-Type: {}\r\nContent-Length: {len}\r\nAccept-Ranges: bytes\r\nLast-Modified: {last_mod}\r\n\r\n",
        record.mime_type
    ));
    stream.write_all(header.as_bytes())?;
    if head_only || len == 0 {
        return Ok(());
    }

    let mut dec = vault
        .open_stream(record.uuid())
        .map_err(|e| io::Error::other(e.to_string()))?;
    dec.seek(SeekFrom::Start(start))?;
    let mut remaining = len;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = dec.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "decrypted stream ended before Content-Length",
            ));
        }
        stream.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn handle_put(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    vault: &Vault,
    path: &str,
    req: &HttpRequestHead,
    read_only: bool,
) -> bool {
    if read_only
        || path == "/"
        || path == ALBUMS_ROOT
        || path.starts_with(&format!("{ALBUMS_ROOT}/"))
    {
        let _ = send_simple_close(stream, "403 Forbidden", b"Read-only or protected path");
        return false;
    }
    let enc = match body_encoding(&req.headers) {
        Ok(enc) => enc,
        Err(msg) => {
            let _ = send_simple_close(stream, "400 Bad Request", msg.as_bytes());
            return false;
        }
    };
    if let BodyEncoding::ContentLength(len) = enc
        && len > MAX_PUT_BYTES
    {
        let _ = send_simple_close(
            stream,
            "413 Payload Too Large",
            b"Payload exceeds 2 GiB cap",
        );
        return false;
    }
    if expect_100_continue(&req.headers)
        && stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err()
    {
        return false;
    }

    let existing = resolve_node(vault, path).ok().flatten();
    let mime = guess_mime(std::path::Path::new(path)).to_string();
    let import_res = match enc {
        BodyEncoding::Empty => vault.import_reader(path, mime, io::empty()),
        BodyEncoding::ContentLength(len) => {
            let body = ExactBodyReader::new(reader, len);
            let opts = vault_store::ImportOptions {
                size_hint: Some(len),
                ..vault_store::ImportOptions::default()
            };
            vault.import_reader_with_options(path, mime, body, opts)
        }
        BodyEncoding::Chunked => {
            let body = ChunkedReader::new(reader, MAX_PUT_BYTES);
            vault.import_reader(path, mime, body)
        }
    };
    if let Err(e) = import_res {
        let _ = send_simple_close(
            stream,
            "500 Internal Server Error",
            e.to_string().as_bytes(),
        );
        return false;
    }
    if let Some(VfsNode::File { ref record, .. }) = existing
        && let Err(e) = vault.delete_file(record.uuid())
    {
        let _ = send_simple(
            stream,
            "500 Internal Server Error",
            e.to_string().as_bytes(),
        );
        return false;
    }
    let status = if existing.is_some() {
        "204 No Content"
    } else {
        "201 Created"
    };
    send_empty(stream, status).is_ok()
}

fn handle_delete(
    stream: &mut TcpStream,
    vault: &Vault,
    path: &str,
    read_only: bool,
) -> io::Result<()> {
    if read_only || path == "/" || path.starts_with(ALBUMS_ROOT) {
        return send_simple(stream, "403 Forbidden", b"Read-only or protected path");
    }
    let Ok(Some(VfsNode::File { record, .. })) = resolve_node(vault, path) else {
        return send_simple(stream, "404 Not Found", b"Not Found");
    };
    if let Err(e) = vault.trash_file(record.uuid()) {
        return send_simple(
            stream,
            "500 Internal Server Error",
            e.to_string().as_bytes(),
        );
    }
    send_empty(stream, "204 No Content")
}

fn handle_mkcol(
    stream: &mut TcpStream,
    vault: &Vault,
    path: &str,
    read_only: bool,
) -> io::Result<()> {
    if read_only {
        return send_simple(stream, "403 Forbidden", b"Read-only mount");
    }
    let Some(name) = path.strip_prefix(&format!("{ALBUMS_ROOT}/")) else {
        return send_simple(
            stream,
            "405 Method Not Allowed",
            b"Collections only supported under /_Albums",
        );
    };
    if name.is_empty() || name.contains('/') {
        return send_simple(
            stream,
            "405 Method Not Allowed",
            b"Invalid album collection path",
        );
    }
    if let Err(e) = vault.create_album(sanitize_album_folder(name), "") {
        return send_simple(
            stream,
            "500 Internal Server Error",
            e.to_string().as_bytes(),
        );
    }
    send_empty(stream, "201 Created")
}

fn handle_move(
    stream: &mut TcpStream,
    vault: &Vault,
    path: &str,
    req: &HttpRequestHead,
    read_only: bool,
) -> io::Result<()> {
    if read_only || path == "/" || path.starts_with(ALBUMS_ROOT) {
        return send_simple(stream, "403 Forbidden", b"Read-only or protected path");
    }
    let Ok(Some(VfsNode::File { record, .. })) = resolve_node(vault, path) else {
        return send_simple(stream, "404 Not Found", b"Not Found");
    };
    let Some(dest_raw) = req.headers.get("destination") else {
        return send_simple(stream, "400 Bad Request", b"Missing Destination");
    };
    let Ok(dest) = normalize_dav_path(dest_raw) else {
        return send_simple(stream, "400 Bad Request", b"Invalid Destination");
    };
    let new_name = dest.rsplit('/').next().unwrap_or(&record.name);
    if let Err(e) = vault.rename_file(record.uuid(), new_name) {
        return send_simple(
            stream,
            "500 Internal Server Error",
            e.to_string().as_bytes(),
        );
    }
    send_empty(stream, "201 Created")
}

fn handle_lock(stream: &mut TcpStream) -> io::Result<()> {
    let token = format!("urn:uuid:{}", Uuid::now_v7());
    let xml = build_lock_response(&token, 3600);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nLock-Token: <{token}>\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        xml.len(),
        xml
    );
    stream.write_all(resp.as_bytes())
}
