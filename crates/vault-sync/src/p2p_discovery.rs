//! Privacy-preserving LAN mDNS service advertisement and discovery (`_limevault._udp.local.`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use vault_crypto::random_bytes_16;
use vault_store::encode_hex;

use crate::{error::SyncError, p2p_auth::compute_blind_vault_tag};

pub const MDNS_SERVICE_TYPE: &str = "_limevault._udp.local.";

/// Peer discovered on the local network matching the open vault's blind tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub device_id_hex: String,
    pub addr: SocketAddr,
    pub vault_tag: String,
    pub instance_name: String,
}

/// Active mDNS responder handle advertising this vault's QUIC sync listener on the LAN.
pub struct P2pAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl P2pAdvertiser {
    /// Register an anonymous mDNS service instance for `vault_id` & `device_id` on `port`.
    pub fn start(vault_id: &[u8; 16], device_id: &[u8; 16], port: u16) -> Result<Self, SyncError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| SyncError::Config(format!("failed to start mDNS daemon: {e}")))?;
        let rand_id = random_bytes_16();
        let instance = format!("pv-{}", encode_hex(&rand_id[..4]));
        let host = format!("{instance}.local.");
        let vault_tag = compute_blind_vault_tag(vault_id);
        let peer_hex = encode_hex(device_id);

        let mut props = HashMap::new();
        props.insert("v".to_string(), "1".to_string());
        props.insert("tag".to_string(), vault_tag);
        props.insert("peer".to_string(), peer_hex);
        props.insert("caps".to_string(), "crdt,sparse".to_string());

        let info = ServiceInfo::new(MDNS_SERVICE_TYPE, &instance, &host, "", port, props)
            .map_err(|e| SyncError::Config(format!("invalid mDNS service info: {e}")))?
            .enable_addr_auto();
        let fullname = info.get_fullname().to_string();
        daemon
            .register(info)
            .map_err(|e| SyncError::Config(format!("failed to register mDNS service: {e}")))?;
        Ok(Self { daemon, fullname })
    }
}

impl Drop for P2pAdvertiser {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Browse the local LAN via mDNS for peers sharing `vault_id` (excluding `own_device_id`).
pub fn discover_lan_peers(
    vault_id: &[u8; 16],
    own_device_id: &[u8; 16],
    timeout: Duration,
) -> Result<Vec<DiscoveredPeer>, SyncError> {
    let daemon = ServiceDaemon::new()
        .map_err(|e| SyncError::Config(format!("failed to start mDNS browser: {e}")))?;
    let receiver = daemon
        .browse(MDNS_SERVICE_TYPE)
        .map_err(|e| SyncError::Config(format!("mDNS browse failed: {e}")))?;

    let expected_tag = compute_blind_vault_tag(vault_id);
    let own_hex = encode_hex(own_device_id);
    let deadline =
        Instant::now() + timeout.clamp(Duration::from_millis(200), Duration::from_secs(10));
    let mut found: HashMap<String, DiscoveredPeer> = HashMap::new();

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(250))) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                if let Some(peer) = extract_matching_peer(&info, &expected_tag, &own_hex) {
                    found.insert(peer.device_id_hex.clone(), peer);
                }
            }
            Ok(_) => {}
            Err(_) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
    }

    let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
    let _ = daemon.shutdown();
    let mut list: Vec<DiscoveredPeer> = found.into_values().collect();
    list.sort_by(|a, b| a.device_id_hex.cmp(&b.device_id_hex));
    Ok(list)
}

fn extract_matching_peer(
    info: &ResolvedService,
    expected_tag: &str,
    own_hex: &str,
) -> Option<DiscoveredPeer> {
    let tag = info.get_property_val_str("tag")?;
    if tag != expected_tag {
        return None;
    }
    let peer_hex = info.get_property_val_str("peer")?;
    if peer_hex == own_hex {
        return None;
    }
    let ip = pick_best_ip(info)?;
    let addr = SocketAddr::new(ip, info.get_port());
    Some(DiscoveredPeer {
        device_id_hex: peer_hex.to_string(),
        addr,
        vault_tag: tag.to_string(),
        instance_name: info.get_fullname().to_string(),
    })
}

fn pick_best_ip(info: &ResolvedService) -> Option<IpAddr> {
    let mut fallback = None;
    for ip in info.get_addresses() {
        let addr = ip.to_ip_addr();
        if addr.is_ipv4() && !addr.is_loopback() {
            return Some(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback
}
