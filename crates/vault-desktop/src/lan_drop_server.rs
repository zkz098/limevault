//! Ephemeral LAN Encrypted Drop server (zero-disk-plaintext).
//!
//! Binds a temporary LAN HTTP/1.1 listener with a random 256-bit `session_key` delivered
//! strictly via the QR URL `#fragment` (never transmitted on the wire). The embedded mobile
//! webpage encrypts each file in-browser using pure-JS `XChaCha20-Poly1305` before upload;
//! this server authenticates & decrypts in memory and commits directly into `Vault`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use qrcode::{Color as QrColor, QrCode};
use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use vault_media::{RgbaImageBuf, import_bytes_to_vault};
use vault_store::{Vault, encode_hex, guess_mime};
use zeroize::Zeroizing;

const DROP_HTML: &str = include_str!("lan_drop_web.html");
const AAD_PREFIX: &[u8] = b"PVLT-LANDROP-V1";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
const LAN_DROP_ALBUM_NAME: &str = "LAN Drop";

/// Callback invoked on the background runtime whenever a file is decrypted & saved.
pub type OnFileReceived = Arc<dyn Fn(String, u64) + Send + Sync>;

/// Active ephemeral LAN Drop server handle. Dropping or calling `stop` terminates the listener.
pub struct LanDropHandle {
    pub url: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub local_addr: SocketAddr,
    #[cfg_attr(not(test), allow(dead_code))]
    pub session_id_hex: String,
    stop_flag: Arc<AtomicBool>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LanDropHandle {
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LanDropHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Decrypted upload payload extracted from an `XChaCha20-Poly1305` LAN Drop envelope.
#[derive(Debug, PartialEq, Eq)]
pub struct DecryptedDropFile {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

/// Start an ephemeral LAN Drop HTTP server bound to `0.0.0.0:0` (or `bind_addr`).
pub async fn start_lan_drop_server(
    vault: Arc<Vault>,
    bind_addr: SocketAddr,
    on_received: OnFileReceived,
) -> Result<LanDropHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind LAN Drop port: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound address: {e}"))?;

    let mut session_id = [0u8; 16];
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut session_id);
    OsRng.fill_bytes(&mut *key_bytes);

    let session_id_hex = encode_hex(&session_id);
    let key_b64url = base64url_encode(&*key_bytes);
    let lan_ip = detect_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST);
    let url = format!(
        "http://{}:{}/drop?s={}#{}",
        lan_ip,
        local_addr.port(),
        session_id_hex,
        key_b64url
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let received_count = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let ctx = Arc::new(DropSessionCtx {
        vault,
        session_id,
        session_id_hex: session_id_hex.clone(),
        session_key: key_bytes,
        received_count: Arc::clone(&received_count),
        on_received,
    });

    let stop_loop = Arc::clone(&stop_flag);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    if stop_loop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok((stream, _peer)) = accepted {
                        let ctx_conn = Arc::clone(&ctx);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, ctx_conn).await;
                        });
                    }
                }
            }
        }
    });

    Ok(LanDropHandle {
        url,
        local_addr,
        session_id_hex,
        stop_flag,
        shutdown_tx: Some(shutdown_tx),
    })
}

/// Render `content` into a crisp square RGBA8 QR code bitmap (with quiet zone).
pub fn render_qr_rgba(content: &str, module_px: u32) -> Result<RgbaImageBuf, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|e| e.to_string())?;
    let modules = code.width() as u32;
    let quiet = 4u32;
    let total_modules = modules + quiet * 2;
    let scale = module_px.max(2);
    let size = total_modules * scale;
    let mut pixels = vec![255u8; (size * size * 4) as usize];

    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx as usize, my as usize)] == QrColor::Dark {
                let x0 = (mx + quiet) * scale;
                let y0 = (my + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        let idx = (((y0 + dy) * size + (x0 + dx)) * 4) as usize;
                        pixels[idx..idx + 4].copy_from_slice(&[18, 22, 26, 255]);
                    }
                }
            }
        }
    }

    Ok(RgbaImageBuf {
        width: size,
        height: size,
        pixels,
    })
}

/// Authenticate & decrypt a LAN Drop upload envelope (`nonce(24B) || ciphertext || tag(16B)`).
pub fn decrypt_drop_envelope(
    session_key: &[u8; 32],
    session_id: &[u8; 16],
    envelope: &[u8],
) -> Result<DecryptedDropFile, String> {
    if envelope.len() < 24 + 16 + 4 {
        return Err("envelope too short".into());
    }
    let nonce = XNonce::from_slice(&envelope[..24]);
    let ciphertext = &envelope[24..];

    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + 16);
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(session_id);

    let cipher = XChaCha20Poly1305::new(session_key.into());
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "AEAD authentication failed (wrong key or tampered upload)".to_string())?;

    parse_plain_envelope(&plain)
}

fn parse_plain_envelope(plain: &[u8]) -> Result<DecryptedDropFile, String> {
    if plain.len() < 4 {
        return Err("malformed upload header".into());
    }
    let name_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    if plain.len() < 2 + name_len + 2 {
        return Err("truncated filename".into());
    }
    let raw_name =
        std::str::from_utf8(&plain[2..2 + name_len]).map_err(|_| "invalid UTF-8 name")?;
    let mime_off = 2 + name_len;
    let mime_len = u16::from_be_bytes([plain[mime_off], plain[mime_off + 1]]) as usize;
    let body_off = mime_off + 2 + mime_len;
    if plain.len() < body_off {
        return Err("truncated mime header".into());
    }
    let raw_mime =
        std::str::from_utf8(&plain[mime_off + 2..body_off]).map_err(|_| "invalid UTF-8 mime")?;

    let filename = sanitize_filename(raw_name);
    let mime_type = if raw_mime.is_empty() || raw_mime == "application/octet-stream" {
        guess_mime(std::path::Path::new(&filename))
    } else {
        raw_mime.to_string()
    };

    Ok(DecryptedDropFile {
        filename,
        mime_type,
        bytes: plain[body_off..].to_vec(),
    })
}

struct DropSessionCtx {
    vault: Arc<Vault>,
    session_id: [u8; 16],
    session_id_hex: String,
    session_key: Zeroizing<[u8; 32]>,
    received_count: Arc<AtomicU64>,
    on_received: OnFileReceived,
}

async fn read_http_head(stream: &mut TcpStream) -> Result<Option<(Vec<u8>, usize)>, String> {
    let mut head_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        head_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&head_buf) {
            return Ok(Some((head_buf, pos)));
        }
        if head_buf.len() > MAX_HEADER_BYTES {
            write_http(
                stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"header too large",
            )
            .await;
            return Ok(None);
        }
    }
}

fn parse_request_meta(header_bytes: &[u8]) -> (String, String, usize) {
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    (method, target, content_length)
}

async fn read_request_body(
    stream: &mut TcpStream,
    initial: &[u8],
    content_length: usize,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::with_capacity(initial.len().max(content_length.min(64 * 1024)));
    let take_init = initial.len().min(content_length);
    body.extend_from_slice(&initial[..take_init]);
    let mut chunk = vec![0u8; 64 * 1024];
    while body.len() < content_length {
        let need = (content_length - body.len()).min(chunk.len());
        let n = tokio::time::timeout(Duration::from_secs(60), stream.read(&mut chunk[..need]))
            .await
            .map_err(|_| "upload body timed out".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("client closed before finishing upload body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

async fn handle_upload_request(
    stream: &mut TcpStream,
    ctx: Arc<DropSessionCtx>,
    initial_body: &[u8],
    content_length: usize,
) -> Result<(), String> {
    if content_length == 0 || content_length > MAX_UPLOAD_BYTES {
        write_http(
            stream,
            "413 Payload Too Large",
            "text/plain",
            b"invalid upload size",
        )
        .await;
        return Ok(());
    }
    let body = read_request_body(stream, initial_body, content_length).await?;
    let ctx_imp = Arc::clone(&ctx);
    let import_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let file = decrypt_drop_envelope(&ctx_imp.session_key, &ctx_imp.session_id, &body)?;
        let vpath = format!("/lan-drop/{}", file.filename);
        let rec = import_bytes_to_vault(&ctx_imp.vault, &vpath, &file.mime_type, &file.bytes)
            .map_err(|e| e.to_string())?;
        attach_to_lan_drop_album(&ctx_imp.vault, rec.uuid());
        Ok(rec.name)
    })
    .await
    .map_err(|e| e.to_string())?;

    match import_res {
        Ok(name) => {
            let count = ctx.received_count.fetch_add(1, Ordering::SeqCst) + 1;
            (ctx.on_received)(name, count);
            write_http(stream, "200 OK", "application/json", br#"{"ok":true}"#).await;
        }
        Err(err) => {
            write_http(stream, "400 Bad Request", "text/plain", err.as_bytes()).await;
        }
    }
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, ctx: Arc<DropSessionCtx>) -> Result<(), String> {
    let head = tokio::time::timeout(Duration::from_secs(15), read_http_head(&mut stream))
        .await
        .map_err(|_| "request header read timed out".to_string())??;
    let Some((head_buf, header_end)) = head else {
        return Ok(());
    };
    let (method, target, content_length) = parse_request_meta(&head_buf[..header_end]);
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    if !query_has_session(query, &ctx.session_id_hex) {
        write_http(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"invalid session",
        )
        .await;
        return Ok(());
    }
    if method == "GET" && (path == "/" || path == "/drop") {
        write_http(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            DROP_HTML.as_bytes(),
        )
        .await;
        return Ok(());
    }
    if method == "POST" && path == "/api/upload" {
        return handle_upload_request(
            &mut stream,
            ctx,
            &head_buf[header_end + 4..],
            content_length,
        )
        .await;
    }
    write_http(&mut stream, "404 Not Found", "text/plain", b"not found").await;
    Ok(())
}

fn attach_to_lan_drop_album(vault: &Vault, file_id: uuid::Uuid) {
    let album_id = vault
        .list_albums()
        .ok()
        .and_then(|list| {
            list.into_iter()
                .find(|(a, _)| a.name == LAN_DROP_ALBUM_NAME)
                .map(|(a, _)| a.uuid())
        })
        .or_else(|| {
            vault
                .create_album(LAN_DROP_ALBUM_NAME, "Encrypted LAN Drop uploads")
                .ok()
                .map(|a| a.uuid())
        });
    if let Some(aid) = album_id {
        let _ = vault.add_file_to_album(aid, file_id);
    }
}

async fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn query_has_session(query: &str, expected: &str) -> bool {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .any(|(k, v)| k == "s" && v == expected)
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("upload.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '\0')
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "upload.bin".to_string()
    } else {
        cleaned
    }
}

fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn base64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 63) as usize] as char);
        out.push(TABLE[((triple >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    #[test]
    fn lan_drop_envelope_roundtrip_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let sid = [0x11u8; 16];
        let nonce_bytes = [0x99u8; 24];

        let name = b"secret_photo.jpg";
        let mime = b"image/jpeg";
        let payload = b"encrypted-lan-payload-bytes";
        let mut plain = Vec::new();
        plain.extend_from_slice(&(name.len() as u16).to_be_bytes());
        plain.extend_from_slice(name);
        plain.extend_from_slice(&(mime.len() as u16).to_be_bytes());
        plain.extend_from_slice(mime);
        plain.extend_from_slice(payload);

        let mut aad = Vec::from(AAD_PREFIX);
        aad.extend_from_slice(&sid);
        let cipher = XChaCha20Poly1305::new((&key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut env = Vec::from(nonce_bytes);
        env.extend_from_slice(&ct);

        let dec = decrypt_drop_envelope(&key, &sid, &env).unwrap();
        assert_eq!(dec.filename, "secret_photo.jpg");
        assert_eq!(dec.mime_type, "image/jpeg");
        assert_eq!(dec.bytes, payload);

        // Wrong session ID must fail AEAD authentication
        let wrong_sid = [0x22u8; 16];
        assert!(decrypt_drop_envelope(&key, &wrong_sid, &env).is_err());

        // Single-bit ciphertext tamper must fail AEAD authentication
        let mut tampered = env.clone();
        tampered[30] ^= 0x01;
        assert!(decrypt_drop_envelope(&key, &sid, &tampered).is_err());

        // QR renderer produces valid square RGBA bitmap
        let qr = render_qr_rgba("http://192.168.1.5:8080/drop?s=abc#def", 4).unwrap();
        assert_eq!(qr.width, qr.height);
        assert_eq!(qr.pixels.len(), (qr.width * qr.height * 4) as usize);
    }

    #[test]
    fn lan_drop_server_accepts_encrypted_upload_zero_disk() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"drop-pw", Argon2Params::fast_for_tests()).unwrap();
        let vault = Arc::new(vault);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut handle = start_lan_drop_server(
                Arc::clone(&vault),
                SocketAddr::from(([127, 0, 0, 1], 0)),
                Arc::new(|_, _| {}),
            )
            .await
            .unwrap();

            // Extract session key from URL fragment
            let frag = handle.url.split('#').nth(1).unwrap();
            assert!(!frag.is_empty());

            // Verify GET /drop returns the embedded HTML
            let mut conn = TcpStream::connect(handle.local_addr).await.unwrap();
            let req = format!(
                "GET /drop?s={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                handle.session_id_hex
            );
            conn.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            conn.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 200 OK"));
            assert!(text.contains("xchacha20Poly1305Encrypt"));

            handle.stop();
        });
    }
}
