use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::runtime::Runtime;
use uuid::Uuid;
use vault_store::Vault;
use vault_sync::{
    RemoteConfig, SyncEngine, SyncMode, SyncPreferences, SyncReport, clone_from_remote,
    discover_lan_peers, load_remote_config, load_sync_preferences, save_remote_config,
    save_sync_preferences, sync_with_p2p_peer,
};

use crate::error::MobileError;
use crate::types::{
    P2pPeerInfo, RemoteSyncConfig, SyncPrefsDto, SyncProgressDto, SyncProgressListener, SyncResult,
};

pub fn to_remote_config(cfg: RemoteSyncConfig) -> RemoteConfig {
    match cfg {
        RemoteSyncConfig::Fs { root } => RemoteConfig::Fs {
            root: PathBuf::from(root),
        },
        RemoteSyncConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        } => RemoteConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        },
        RemoteSyncConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        } => RemoteConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        },
        RemoteSyncConfig::GDrive { access_token, root } => {
            RemoteConfig::GDrive { access_token, root }
        }
        RemoteSyncConfig::OneDrive { access_token, root } => {
            RemoteConfig::OneDrive { access_token, root }
        }
        RemoteSyncConfig::Dropbox { access_token, root } => {
            RemoteConfig::Dropbox { access_token, root }
        }
        RemoteSyncConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        } => RemoteConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        },
        RemoteSyncConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        } => RemoteConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        },
    }
}

pub fn from_remote_config(cfg: RemoteConfig) -> RemoteSyncConfig {
    match cfg {
        RemoteConfig::Fs { root } => RemoteSyncConfig::Fs {
            root: root.to_string_lossy().into_owned(),
        },
        RemoteConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        } => RemoteSyncConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        },
        RemoteConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        } => RemoteSyncConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        },
        RemoteConfig::GDrive { access_token, root } => {
            RemoteSyncConfig::GDrive { access_token, root }
        }
        RemoteConfig::OneDrive { access_token, root } => {
            RemoteSyncConfig::OneDrive { access_token, root }
        }
        RemoteConfig::Dropbox { access_token, root } => {
            RemoteSyncConfig::Dropbox { access_token, root }
        }
        RemoteConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        } => RemoteSyncConfig::B2 {
            application_key_id,
            application_key,
            bucket,
            bucket_id,
            root,
        },
        RemoteConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        } => RemoteSyncConfig::Oss {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            root,
        },
    }
}

pub fn to_sync_result(report: SyncReport) -> SyncResult {
    SyncResult {
        pushed_logs: report.pushed_logs,
        pulled_logs: report.pulled_logs,
        uploaded_chunks: report.uploaded_chunks,
        downloaded_chunks: report.downloaded_chunks,
        upserted_files: report.upserted_files,
        deleted_files: report.deleted_files,
    }
}

pub fn get_saved_remote(vault: &Vault) -> Result<Option<RemoteSyncConfig>, MobileError> {
    Ok(load_remote_config(vault)?.map(from_remote_config))
}

pub fn save_remote(vault: &Vault, cfg: RemoteSyncConfig) -> Result<(), MobileError> {
    let remote = to_remote_config(cfg);
    save_remote_config(vault, &remote)?;
    Ok(())
}

pub(crate) fn shared_runtime() -> Result<&'static Runtime, MobileError> {
    static SHARED_RUNTIME: OnceLock<Runtime> = OnceLock::new();
    if let Some(rt) = SHARED_RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| MobileError::Internal {
            reason: format!("failed to create tokio runtime: {e}"),
        })?;
    Ok(SHARED_RUNTIME.get_or_init(|| rt))
}

pub async fn run_sync(
    vault: Arc<Vault>,
    cancel: Option<Arc<AtomicBool>>,
    listener: Option<Arc<dyn SyncProgressListener>>,
) -> Result<SyncResult, MobileError> {
    let remote = load_remote_config(&vault)?.ok_or_else(|| MobileError::InvalidArgument {
        reason: "remote sync is not configured".into(),
    })?;
    if let Some(ref flag) = cancel {
        flag.store(false, Ordering::SeqCst);
    }
    let engine = SyncEngine::from_config(vault, &remote)?;
    let report = engine
        .sync_with_progress(cancel, move |p| {
            if let Some(ref cb) = listener {
                cb.on_progress(SyncProgressDto::from_progress(None, p));
            }
        })
        .await?;
    Ok(to_sync_result(report))
}

pub fn discover_lan_p2p(vault: &Vault, timeout_secs: u32) -> Result<Vec<P2pPeerInfo>, MobileError> {
    if vault.is_decoy() {
        return Err(MobileError::InvalidArgument {
            reason: "LAN P2P sync is disabled in decoy sessions".into(),
        });
    }
    let vid = vault.vault_id();
    let did = vault.device_id()?;
    let peers = discover_lan_peers(
        &vid,
        &did,
        Duration::from_secs(u64::from(timeout_secs.max(1))),
    )?;
    Ok(peers
        .into_iter()
        .map(|p| P2pPeerInfo {
            device_id_hex: p.device_id_hex,
            addr: p.addr.to_string(),
            instance_name: p.instance_name,
        })
        .collect())
}

pub async fn sync_p2p(vault: Arc<Vault>, peer_addr: String) -> Result<SyncResult, MobileError> {
    if vault.is_decoy() {
        return Err(MobileError::InvalidArgument {
            reason: "LAN P2P sync is disabled in decoy sessions".into(),
        });
    }
    let addr: SocketAddr = peer_addr
        .trim()
        .parse()
        .map_err(|_| MobileError::InvalidArgument {
            reason: format!("invalid peer socket address: {peer_addr}"),
        })?;
    let report = sync_with_p2p_peer(vault, addr).await?;
    Ok(to_sync_result(report))
}

pub async fn clone_remote_vault(
    local_dir: &str,
    password: &str,
    cfg: RemoteSyncConfig,
) -> Result<(Arc<Vault>, SyncResult), MobileError> {
    let remote = to_remote_config(cfg);
    let (vault, report) = clone_from_remote(local_dir, password.as_bytes(), &remote).await?;
    save_remote_config(&vault, &remote)?;
    Ok((vault, to_sync_result(report)))
}

pub fn load_sync_prefs(vault: &Vault) -> Result<SyncPrefsDto, MobileError> {
    let p = load_sync_preferences(vault)?;
    Ok(SyncPrefsDto {
        on_demand: matches!(p.mode, SyncMode::OnDemand),
        auto_sync_interval_secs: p.auto_sync_interval_secs,
        local_cache_limit_mb: p.local_cache_limit_mb,
    })
}

pub fn save_sync_prefs(vault: &Vault, dto: SyncPrefsDto) -> Result<(), MobileError> {
    let prefs = SyncPreferences {
        mode: if dto.on_demand {
            SyncMode::OnDemand
        } else {
            SyncMode::Full
        },
        auto_sync_interval_secs: dto.auto_sync_interval_secs,
        local_cache_limit_mb: dto.local_cache_limit_mb,
    };
    save_sync_preferences(vault, &prefs)?;
    Ok(())
}

pub async fn hydrate_file_from_remote(
    vault: Arc<Vault>,
    file_id: Uuid,
) -> Result<u64, MobileError> {
    let remote = load_remote_config(&vault)?.ok_or_else(|| MobileError::InvalidArgument {
        reason: "remote sync is not configured".into(),
    })?;
    let engine = SyncEngine::from_config(vault, &remote)?;
    Ok(engine.hydrate_file(file_id).await?)
}

pub fn push_file_to_lan_drop(
    vault: &Vault,
    file_id: Uuid,
    drop_url: &str,
) -> Result<(), MobileError> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};

    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::AeadInOut};
    use vault_crypto::random_nonce_24;
    use zeroize::Zeroizing;

    const MAX_LAN_DROP_BYTES: u64 = 128 * 1024 * 1024;
    const MAX_HTTP_RESP_BYTES: u64 = 16 * 1024;

    let (host_port, sid_hex, key_b64) = parse_lan_drop_url(drop_url)?;
    let sid = decode_hex_16(&sid_hex)?;
    let key = Zeroizing::new(decode_b64url_32(&key_b64)?);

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

    let payload = vault.read_file_bytes(file_id)?;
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

    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| MobileError::Internal {
            reason: format!("cannot resolve {host_port}: {e}"),
        })?
        .next()
        .ok_or_else(|| MobileError::Internal {
            reason: format!("no socket address found for {host_port}"),
        })?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| {
        MobileError::Internal {
            reason: format!("cannot connect to {host_port}: {e}"),
        }
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let head = format!(
        "POST /api/upload?s={sid_hex} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        24 + ct_buf.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&nonce)?;
    stream.write_all(&ct_buf)?;
    let mut resp = String::new();
    let _ = stream.take(MAX_HTTP_RESP_BYTES).read_to_string(&mut resp);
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

fn parse_lan_drop_url(url: &str) -> Result<(String, String, String), MobileError> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| MobileError::InvalidArgument {
            reason: "LAN Drop URL must start with http://".into(),
        })?;
    let (before_frag, key_b64) =
        rest.split_once('#')
            .ok_or_else(|| MobileError::InvalidArgument {
                reason: "LAN Drop URL missing #key fragment".into(),
            })?;
    let (host_port, path_q) =
        before_frag
            .split_once('/')
            .ok_or_else(|| MobileError::InvalidArgument {
                reason: "invalid LAN Drop URL".into(),
            })?;
    let query = path_q.split_once('?').map(|(_, q)| q).unwrap_or("");
    let sid_hex = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == "s")
        .map(|(_, v)| v.to_string())
        .ok_or_else(|| MobileError::InvalidArgument {
            reason: "LAN Drop URL missing ?s= session token".into(),
        })?;
    Ok((host_port.to_string(), sid_hex, key_b64.to_string()))
}

fn decode_hex_16(hex: &str) -> Result<[u8; 16], MobileError> {
    if hex.len() != 32 {
        return Err(MobileError::InvalidArgument {
            reason: "invalid session token".into(),
        });
    }
    let mut out = [0u8; 16];
    for (i, c) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(c).map_err(|_| MobileError::InvalidArgument {
            reason: "invalid hex".into(),
        })?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| MobileError::InvalidArgument {
            reason: "invalid hex".into(),
        })?;
    }
    Ok(out)
}

fn decode_b64url_32(input: &str) -> Result<[u8; 32], MobileError> {
    let mut bits = 0u32;
    let mut bit_count = 0u8;
    let mut out = Vec::with_capacity(32);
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
    out.try_into().map_err(|_| MobileError::InvalidArgument {
        reason: "LAN Drop key must be 32 bytes".into(),
    })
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
            port in 1024u16..65535,
            raw in ".*",
        ) {
            let sid_hex: String = sid.iter().map(|b| format!("{b:02x}")).collect();
            prop_assert_eq!(decode_hex_16(&sid_hex).unwrap(), sid);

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

            let url = format!("http://192.168.1.5:{port}/?s={sid_hex}#{key_b64}");
            let (hp, got_sid, got_key) = parse_lan_drop_url(&url).unwrap();
            prop_assert_eq!(hp, format!("192.168.1.5:{port}"));
            prop_assert_eq!(got_sid, sid_hex);
            prop_assert_eq!(got_key, key_b64);

            let _ = parse_lan_drop_url(&raw);
            let _ = decode_hex_16(&raw);
            let _ = decode_b64url_32(&raw);
        }
    }
}
