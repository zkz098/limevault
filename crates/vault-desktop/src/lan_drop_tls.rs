//! Ephemeral self-signed TLS 1.3 setup, connection/upload caps, and nonce replay guard for LAN Drop.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use vault_store::encode_hex;
use zeroize::Zeroizing;

pub(crate) const MAX_CONCURRENT_CONNS: usize = 8;
pub(crate) const MAX_CONCURRENT_UPLOADS: usize = 2;
const MAX_TRACKED_NONCES: usize = 4096;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const UPLOAD_TOTAL_DEADLINE: Duration = Duration::from_secs(120);
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded FIFO replay guard tracking seen 24-byte `XChaCha20-Poly1305` nonces in this session.
pub(crate) struct NonceReplayGuard {
    seen: Mutex<VecDeque<[u8; 24]>>,
}

impl NonceReplayGuard {
    pub(crate) fn new() -> Self {
        Self {
            seen: Mutex::new(VecDeque::with_capacity(256)),
        }
    }

    pub(crate) fn check_and_record(&self, nonce: &[u8; 24]) -> bool {
        let Ok(mut guard) = self.seen.lock() else {
            return false;
        };
        if guard.contains(nonce) {
            return false;
        }
        if guard.len() >= MAX_TRACKED_NONCES {
            guard.pop_front();
        }
        guard.push_back(*nonce);
        true
    }
}

/// Generate an ephemeral ECDSA P-256 self-signed TLS certificate and compute its SHA-256 fingerprint.
pub(crate) fn build_ephemeral_tls(lan_ip: Ipv4Addr) -> Result<(TlsAcceptor, String), String> {
    let san = vec![
        lan_ip.to_string(),
        Ipv4Addr::LOCALHOST.to_string(),
        "localhost".to_string(),
    ];
    let cert = rcgen::generate_simple_self_signed(san)
        .map_err(|e| format!("ephemeral TLS cert generation failed: {e}"))?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let cert_der = CertificateDer::from(cert.cert);
    let fp_hex = encode_hex(&Sha256::digest(cert_der.as_ref()));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .map_err(|e| format!("TLS cert config error: {e}"))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((TlsAcceptor::from(Arc::new(server_cfg)), fp_hex))
}

/// Constant-time equality check using SHA-256 digests + length XOR.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = (a.len() ^ b.len()) as u8;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn new_concurrencies() -> (Arc<Semaphore>, Arc<Semaphore>) {
    (
        Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
        Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOADS)),
    )
}

pub(crate) async fn read_http_head<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Result<Option<(Vec<u8>, usize)>, String> {
    let mut head_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        head_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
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

pub(crate) fn parse_request_meta(header_bytes: &[u8]) -> (String, String, usize) {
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

pub(crate) async fn read_request_body<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    initial: &[u8],
    content_length: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut body = Zeroizing::new(Vec::with_capacity(
        initial.len().max(content_length.min(64 * 1024)),
    ));
    let take_init = initial.len().min(content_length);
    body.extend_from_slice(&initial[..take_init]);
    let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
    tokio::time::timeout(UPLOAD_TOTAL_DEADLINE, async {
        while body.len() < content_length {
            let need = (content_length - body.len()).min(chunk.len());
            let n = tokio::time::timeout(UPLOAD_IDLE_TIMEOUT, stream.read(&mut chunk[..need]))
                .await
                .map_err(|_| "upload body timed out".to_string())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("client closed before finishing upload body".into());
            }
            body.extend_from_slice(&chunk[..n]);
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "upload exceeded maximum duration".to_string())??;
    Ok(body)
}

pub(crate) async fn write_http<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

pub(crate) fn query_has_session(query: &str, expected: &str) -> bool {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .any(|(k, v)| k == "s" && constant_time_eq(v.as_bytes(), expected.as_bytes()))
}

pub(crate) fn base64url_encode(data: &[u8]) -> String {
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
pub(crate) fn build_pinned_test_connector(
    expected_fp_hex: &str,
) -> Result<tokio_rustls::TlsConnector, String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct PinnedCertVerifier {
        provider: Arc<CryptoProvider>,
        expected_fp_hex: String,
    }

    impl ServerCertVerifier for PinnedCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let actual = encode_hex(&Sha256::digest(end_entity.as_ref()));
            if constant_time_eq(actual.as_bytes(), self.expected_fp_hex.as_bytes()) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(
                    "certificate fingerprint mismatch".into(),
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        provider: Arc::clone(&provider),
        expected_fp_hex: expected_fp_hex.to_string(),
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}
