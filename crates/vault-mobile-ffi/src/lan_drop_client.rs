//! Ephemeral LAN Encrypted Drop client with strict literal-IP + TLS SHA-256 pinning.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::AeadInOut};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vault_crypto::random_nonce_24;
use vault_store::Vault;
use zeroize::Zeroizing;

use crate::error::MobileError;

const MAX_LAN_DROP_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HTTP_RESP_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLanDropUrl {
    pub host_port: String,
    pub ip: IpAddr,
    pub port: u16,
    pub sid_hex: String,
    pub key_b64: String,
    pub fp_hex: String,
}

pub fn push_file_to_lan_drop(
    vault: &Vault,
    file_id: Uuid,
    drop_url: &str,
) -> Result<(), MobileError> {
    let parsed = parse_lan_drop_url(drop_url)?;
    let sid = decode_hex_16(&parsed.sid_hex)?;
    let key = Zeroizing::new(decode_b64url_32(&parsed.key_b64)?);
    let expected_fp = decode_hex_32(&parsed.fp_hex)?;

    let rec = vault
        .get_file(file_id)?
        .ok_or_else(|| MobileError::NotFound {
            reason: format!("file not found: {file_id}"),
        })?;
    if rec.plain_size > MAX_LAN_DROP_BYTES {
        return Err(MobileError::InvalidArgument {
            reason: format!(
                "file exceeds LAN Drop 128 MiB limit ({} bytes)",
                rec.plain_size
            ),
        });
    }
    let name_bytes = rec.name.as_bytes();
    let mime_bytes = rec.mime_type.as_bytes();
    if name_bytes.len() > u16::MAX as usize || mime_bytes.len() > u16::MAX as usize {
        return Err(MobileError::InvalidArgument {
            reason: "file metadata too large for LAN Drop envelope".into(),
        });
    }

    let payload: Zeroizing<Vec<u8>> = vault.read_file_bytes(file_id)?;
    let mut ct_buf = Zeroizing::new(Vec::with_capacity(
        4 + name_bytes.len() + mime_bytes.len() + payload.len() + 16,
    ));
    ct_buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    ct_buf.extend_from_slice(name_bytes);
    ct_buf.extend_from_slice(&(mime_bytes.len() as u16).to_be_bytes());
    ct_buf.extend_from_slice(mime_bytes);
    ct_buf.extend_from_slice(&payload);
    drop(payload);

    let mut aad = Vec::from(b"LVLT-LANDROP-V1".as_slice());
    aad.extend_from_slice(&sid);
    let nonce = random_nonce_24();
    let cipher = XChaCha20Poly1305::new((&*key).into());
    cipher
        .encrypt_in_place((&nonce).into(), &aad, &mut *ct_buf)
        .map_err(|_| MobileError::Internal {
            reason: "LAN Drop encryption failed".into(),
        })?;

    let addr = SocketAddr::new(parsed.ip, parsed.port);
    let client_cfg = build_pinned_tls_config(expected_fp)?;
    let server_name = ServerName::IpAddress(parsed.ip.into());
    let conn = rustls::ClientConnection::new(client_cfg, server_name).map_err(|e| {
        MobileError::Internal {
            reason: format!("TLS init failed: {e}"),
        }
    })?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| {
        MobileError::Internal {
            reason: format!("cannot connect to {}: {e}", parsed.host_port),
        }
    })?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));

    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let head = format!(
        "POST /api/upload?s={} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.sid_hex,
        parsed.host_port,
        24 + ct_buf.len()
    );
    tls.write_all(head.as_bytes())?;
    tls.write_all(&nonce)?;
    tls.write_all(&ct_buf)?;
    tls.flush()?;

    let mut resp = String::new();
    let _ = tls.take(MAX_HTTP_RESP_BYTES).read_to_string(&mut resp);
    if !resp.starts_with("HTTP/1.1 200") {
        return Err(MobileError::Internal {
            reason: format!(
                "LAN Drop rejected upload: {}",
                resp.lines().next().unwrap_or("no response")
            ),
        });
    }
    Ok(())
}

pub fn parse_lan_drop_url(raw: &str) -> Result<ParsedLanDropUrl, MobileError> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| MobileError::InvalidArgument {
        reason: "invalid LAN Drop URL".into(),
    })?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MobileError::InvalidArgument {
            reason: "LAN Drop URL must use https:// without userinfo".into(),
        });
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| MobileError::InvalidArgument {
            reason: "LAN Drop URL missing host".into(),
        })?;
    let host_trimmed = host_raw.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = host_trimmed
        .parse()
        .map_err(|_| MobileError::InvalidArgument {
            reason: "LAN Drop host must be a literal LAN IP address".into(),
        })?;
    if !is_private_lan_ip(ip) {
        return Err(MobileError::InvalidArgument {
            reason: "LAN Drop IP must be a private LAN address".into(),
        });
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let sid_hex = parsed
        .query_pairs()
        .find(|(k, _)| k == "s")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| MobileError::InvalidArgument {
            reason: "LAN Drop URL missing ?s= session token".into(),
        })?;
    let frag = parsed.fragment().filter(|s| !s.is_empty()).ok_or_else(|| {
        MobileError::InvalidArgument {
            reason: "LAN Drop URL missing #key fragment".into(),
        }
    })?;
    let mut key_b64 = String::new();
    let mut fp_hex = None;
    for (idx, part) in frag.split('&').enumerate() {
        if let Some(v) = part.strip_prefix("fp=") {
            fp_hex = Some(v.to_string());
        } else if idx == 0 {
            key_b64 = part.to_string();
        }
    }
    let fp_hex = fp_hex.ok_or_else(|| MobileError::InvalidArgument {
        reason: "LAN Drop URL missing TLS certificate fingerprint (&fp=)".into(),
    })?;
    let _ = decode_hex_32(&fp_hex)?;
    if key_b64.is_empty() {
        return Err(MobileError::InvalidArgument {
            reason: "LAN Drop URL missing encryption key".into(),
        });
    }
    let host_port = match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    Ok(ParsedLanDropUrl {
        host_port,
        ip,
        port,
        sid_hex,
        key_b64,
        fp_hex,
    })
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

pub fn decode_hex_16(hex: &str) -> Result<[u8; 16], MobileError> {
    let bytes = decode_hex_fixed(hex, 16)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], MobileError> {
    let bytes = decode_hex_fixed(hex, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_hex_fixed(hex: &str, len_bytes: usize) -> Result<Vec<u8>, MobileError> {
    if hex.len() != len_bytes * 2 {
        return Err(MobileError::InvalidArgument {
            reason: "invalid hex token length".into(),
        });
    }
    let mut out = Vec::with_capacity(len_bytes);
    for c in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(c).map_err(|_| MobileError::InvalidArgument {
            reason: "invalid hex".into(),
        })?;
        let val = u8::from_str_radix(s, 16).map_err(|_| MobileError::InvalidArgument {
            reason: "invalid hex".into(),
        })?;
        out.push(val);
    }
    Ok(out)
}

pub fn decode_b64url_32(input: &str) -> Result<[u8; 32], MobileError> {
    let mut bits = 0u32;
    let mut bit_count = 0u8;
    let mut out = Zeroizing::new(Vec::with_capacity(32));
    for b in input.bytes().filter(|b| *b != b'=') {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => {
                return Err(MobileError::InvalidArgument {
                    reason: "invalid LAN Drop key fragment".into(),
                });
            }
        };
        bits = (bits << 6) | (v as u32);
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xff) as u8);
        }
    }
    let slice: &[u8; 32] = out
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidArgument {
            reason: "LAN Drop key must be 32 bytes".into(),
        })?;
    Ok(*slice)
}

fn build_pinned_tls_config(
    expected_fp: [u8; 32],
) -> Result<Arc<rustls::ClientConfig>, MobileError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedLanCertVerifier {
        provider: Arc::clone(&provider),
        expected_fp,
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| MobileError::Internal {
            reason: format!("TLS config error: {e}"),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedLanCertVerifier {
    provider: Arc<CryptoProvider>,
    expected_fp: [u8; 32],
}

impl ServerCertVerifier for PinnedLanCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = Sha256::digest(end_entity.as_ref());
        let mut diff = 0u8;
        for (&a, &b) in actual.iter().zip(self.expected_fp.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "LAN Drop TLS certificate fingerprint mismatch".into(),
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

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn lan_drop_url_and_decoders_never_panic_and_roundtrip(
            sid in any::<[u8; 16]>(),
            key in any::<[u8; 32]>(),
            fp in any::<[u8; 32]>(),
            port in 1024u16..65535,
            raw in ".*",
        ) {
            let sid_hex: String = sid.iter().map(|b| format!("{b:02x}")).collect();
            let fp_hex: String = fp.iter().map(|b| format!("{b:02x}")).collect();
            prop_assert_eq!(decode_hex_16(&sid_hex).unwrap(), sid);
            prop_assert_eq!(decode_hex_32(&fp_hex).unwrap(), fp);

            const URL_SAFE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut key_b64 = String::new();
            for chunk in key.chunks(3) {
                let b0 = chunk[0] as usize;
                let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
                let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
                let t = (b0 << 16) | (b1 << 8) | b2;
                key_b64.push(URL_SAFE[(t >> 18) & 0x3f] as char);
                key_b64.push(URL_SAFE[(t >> 12) & 0x3f] as char);
                if chunk.len() > 1 {
                    key_b64.push(URL_SAFE[(t >> 6) & 0x3f] as char);
                }
                if chunk.len() > 2 {
                    key_b64.push(URL_SAFE[t & 0x3f] as char);
                }
            }
            prop_assert_eq!(decode_b64url_32(&key_b64).unwrap(), key);

            let url = format!("https://192.168.1.5:{port}/drop?s={sid_hex}#{key_b64}&fp={fp_hex}");
            let parsed = parse_lan_drop_url(&url).unwrap();
            prop_assert_eq!(parsed.host_port, format!("192.168.1.5:{port}"));
            prop_assert_eq!(parsed.sid_hex, sid_hex.clone());
            prop_assert_eq!(parsed.key_b64, key_b64.clone());
            prop_assert_eq!(parsed.fp_hex, fp_hex.clone());

            let bad_http = format!("http://192.168.1.5:{port}/drop?s={sid_hex}#{key_b64}&fp={fp_hex}");
            let bad_dns = format!("https://evil.example:{port}/drop?s={sid_hex}#{key_b64}&fp={fp_hex}");
            let bad_loop = format!("https://127.0.0.1:{port}/drop?s={sid_hex}#{key_b64}&fp={fp_hex}");
            let bad_pub = format!("https://8.8.8.8:{port}/drop?s={sid_hex}#{key_b64}&fp={fp_hex}");
            prop_assert!(parse_lan_drop_url(&bad_http).is_err());
            prop_assert!(parse_lan_drop_url(&bad_dns).is_err());
            prop_assert!(parse_lan_drop_url(&bad_loop).is_err());
            prop_assert!(parse_lan_drop_url(&bad_pub).is_err());

            let _ = parse_lan_drop_url(&raw);
            let _ = decode_hex_16(&raw);
            let _ = decode_b64url_32(&raw);
        }
    }
}
