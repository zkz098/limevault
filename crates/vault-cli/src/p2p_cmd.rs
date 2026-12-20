use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Subcommand;
use vault_store::Vault;
use vault_sync::{P2pServerHandle, discover_lan_peers, sync_with_p2p_peer};

#[derive(Debug, Subcommand)]
pub(crate) enum P2pAction {
    /// Start a QUIC P2P sync listener (and mDNS LAN advertisement) until Ctrl+C
    Listen {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, default_value_t = false)]
        no_mdns: bool,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Discover same-vault peers on the LAN via mDNS blind tags
    Discover {
        vault_dir: PathBuf,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Bidirectional QUIC P2P sync with a specific peer address or auto-discovered LAN peer
    Sync {
        vault_dir: PathBuf,
        #[arg(long)]
        peer: Option<SocketAddr>,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub(crate) fn run_p2p(action: P2pAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        P2pAction::Listen {
            vault_dir,
            port,
            no_mdns,
            password,
        } => {
            let vault = Arc::new(Vault::open_with_password(&vault_dir, password.as_bytes())?);
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let server = P2pServerHandle::start(vault, port, !no_mdns).await?;
                println!(
                    "QUIC P2P listener active at {} (mDNS={}). Press Ctrl+D / EOF (or Ctrl+C) to stop.",
                    server.local_addr(),
                    !no_mdns
                );
                let _ = tokio::task::spawn_blocking(|| {
                    let mut buf = [0u8; 16];
                    while std::io::stdin().read(&mut buf).unwrap_or(0) > 0 {}
                })
                .await;
                server.stop();
                println!("QUIC P2P listener stopped.");
                Ok::<(), Box<dyn std::error::Error>>(())
            })
        }
        P2pAction::Discover {
            vault_dir,
            timeout_secs,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let peers = discover_lan_peers(
                &vault.vault_id(),
                &vault.device_id()?,
                Duration::from_secs(timeout_secs.max(1)),
            )?;
            if peers.is_empty() {
                println!("No same-vault LAN peers discovered within {timeout_secs}s.");
            } else {
                for peer in &peers {
                    println!(
                        "{}\t{}\t{}",
                        peer.device_id_hex, peer.addr, peer.instance_name
                    );
                }
            }
            Ok(())
        }
        P2pAction::Sync {
            vault_dir,
            peer,
            timeout_secs,
            password,
        } => {
            let vault = Arc::new(Vault::open_with_password(&vault_dir, password.as_bytes())?);
            let target = match peer {
                Some(addr) => addr,
                None => {
                    let peers = discover_lan_peers(
                        &vault.vault_id(),
                        &vault.device_id()?,
                        Duration::from_secs(timeout_secs.max(1)),
                    )?;
                    peers
                        .first()
                        .map(|p| p.addr)
                        .ok_or("no same-vault LAN peer discovered; pass --peer <ip:port>")?
                }
            };
            let rt = tokio::runtime::Runtime::new()?;
            let report = rt.block_on(sync_with_p2p_peer(vault, target))?;
            println!(
                "P2P sync complete ({}): uploaded_chunks={}, downloaded_chunks={}, upserted_files={}, deleted_files={}",
                target,
                report.uploaded_chunks,
                report.downloaded_chunks,
                report.upserted_files,
                report.deleted_files
            );
            Ok(())
        }
    }
}
