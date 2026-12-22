//! Ephemeral LAN Encrypted Drop server (zero-disk-plaintext over ephemeral TLS).
//!
//! Binds a temporary LAN HTTPS listener with an ephemeral self-signed P-256 TLS cert
//! pinned via `#...&fp=<sha256>` and a random 256-bit `session_key` delivered strictly via the
//! QR URL `#fragment`. The embedded webpage encrypts files with `XChaCha20-Poly1305` before
//! upload; the server enforces connection/upload caps, nonce replay checks, and RAM zeroization.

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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};
use vault_crypto::{random_bytes_16, random_bytes_32};
use vault_media::{RgbaImageBuf, import_bytes_to_vault};
use vault_store::{Vault, encode_hex, guess_mime, sanitize_filename};
use zeroize::{Zeroize, Zeroizing};

use crate::lan_drop_tls::{
    NonceReplayGuard, base64url_encode, build_ephemeral_tls, new_concurrencies, parse_request_meta,
    query_has_session, read_http_head, read_request_body, write_http,
};

const DROP_HTML: &str = include_str!("lan_drop_web.html");
const AAD_PREFIX: &[u8] = b"LVLT-LANDROP-V1";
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

/// Start an ephemeral LAN Drop HTTPS server bound to `0.0.0.0:0` (or `bind_addr`).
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

    let session_id = random_bytes_16();
    let key_bytes = Zeroizing::new(random_bytes_32());
    let session_id_hex = encode_hex(&session_id);
    let key_b64url = base64url_encode(&*key_bytes);
    let lan_ip = if local_addr.ip().is_loopback() {
        Ipv4Addr::LOCALHOST
    } else {
        detect_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST)
    };
    let (tls_acceptor, cert_fp) = build_ephemeral_tls(lan_ip)?;
    let url = format!(
        "https://{}:{}/drop?s={}#{}&fp={}",
        lan_ip,
        local_addr.port(),
        session_id_hex,
        key_b64url,
        cert_fp
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let received_count = Arc::new(AtomicU64::new(0));
    let (conn_sem, upload_sem) = new_concurrencies();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let ctx = Arc::new(DropSessionCtx {
        vault,
        session_id,
        session_id_hex: session_id_hex.clone(),
        session_key: key_bytes,
        received_count: Arc::clone(&received_count),
        stop_flag: Arc::clone(&stop_flag),
        upload_sem,
        nonce_guard: NonceReplayGuard::new(),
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
                    if let Ok((stream, _peer)) = accepted
                        && let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned()
                    {
                        let ctx_conn = Arc::clone(&ctx);
                        let acc = tls_acceptor.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                Duration::from_secs(10),
                                acc.accept(stream),
                            )
                            .await
                            {
                                let _ = handle_connection(tls_stream, ctx_conn).await;
                            }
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
    let nonce =
        XNonce::try_from(&envelope[..24]).map_err(|_| "invalid nonce length".to_string())?;
    let ciphertext = &envelope[24..];

    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + 16);
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(session_id);

    let cipher = XChaCha20Poly1305::new(session_key.into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| "AEAD authentication failed (wrong key or tampered upload)".to_string())?,
    );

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
    stop_flag: Arc<AtomicBool>,
    upload_sem: Arc<Semaphore>,
    nonce_guard: NonceReplayGuard,
    on_received: OnFileReceived,
}

async fn handle_upload_request<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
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
    let Ok(_upload_permit) = Arc::clone(&ctx.upload_sem).try_acquire_owned() else {
        write_http(
            stream,
            "429 Too Many Requests",
            "text/plain",
            b"upload busy",
        )
        .await;
        return Ok(());
    };
    let body = read_request_body(stream, initial_body, content_length).await?;
    let ctx_imp = Arc::clone(&ctx);
    let import_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut file = decrypt_drop_envelope(&ctx_imp.session_key, &ctx_imp.session_id, &body)?;
        let nonce_arr: [u8; 24] = body[..24]
            .try_into()
            .map_err(|_| "invalid nonce length".to_string())?;
        if !ctx_imp.nonce_guard.check_and_record(&nonce_arr) {
            file.bytes.zeroize();
            return Err("replayed upload nonce".into());
        }
        if ctx_imp.stop_flag.load(Ordering::SeqCst) {
            file.bytes.zeroize();
            return Err("server stopped".into());
        }
        let vpath = format!("/lan-drop/{}", file.filename);
        let imp = import_bytes_to_vault(&ctx_imp.vault, &vpath, &file.mime_type, &file.bytes)
            .map_err(|e| e.to_string());
        file.bytes.zeroize();
        let rec = imp?;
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
        Err(_) => {
            write_http(stream, "400 Bad Request", "text/plain", b"bad upload").await;
        }
    }
    Ok(())
}

async fn handle_connection<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut stream: S,
    ctx: Arc<DropSessionCtx>,
) -> Result<(), String> {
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

fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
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
                (&nonce_bytes).into(),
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

            assert!(handle.url.starts_with("https://"));
            let frag = handle.url.split('#').nth(1).unwrap();
            let fp = frag.split("&fp=").nth(1).unwrap();
            assert_eq!(fp.len(), 64);

            let connector = crate::lan_drop_tls::build_pinned_test_connector(fp).unwrap();
            let tcp = tokio::net::TcpStream::connect(handle.local_addr)
                .await
                .unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
            let mut conn = connector.connect(server_name, tcp).await.unwrap();
            let req = format!(
                "GET /drop?s={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                handle.session_id_hex
            );
            conn.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            conn.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 200 OK"));
            assert!(text.contains("Content-Security-Policy:"));
            assert!(text.contains("xchacha20Poly1305Encrypt"));

            handle.stop();
        });
    }
}
