//! QUIC/P2P bidirectional end-to-end encrypted vault synchronization.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use foldhash::HashSet;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use vault_crypto::random_bytes_32;
use vault_store::{SyncedProjection, Vault};

use crate::{
    config::{SyncMode, load_sync_preferences},
    crdt::{ConvergedVaultState, VaultCrdt},
    crypto_log::{decrypt_snapshot_blob, encrypt_snapshot_blob},
    engine::SyncReport,
    engine_ops::{collect_local_state_from_vault, vault_sync_mutex},
    error::SyncError,
    p2p_auth::{
        P2P_TLS_BINDING_LABEL, build_quic_client_config, build_quic_server_config,
        compute_auth_proof, derive_p2p_auth_key, verify_auth_proof,
    },
    p2p_discovery::P2pAdvertiser,
    p2p_protocol::{
        P2pFrame, PeerCrdtInit, read_auth_frame, read_crdt_init_frame, read_delta_frame,
        read_done_frame, read_want_frame, write_control_frame,
    },
    p2p_transfer::{receive_requested_chunks, send_requested_chunks},
    transfer::desired_chunks_for_mode,
};

const MAX_CONCURRENT_P2P_PEERS: usize = 8;
const P2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const P2P_SERVER_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const P2P_EPOCH_LEGACY_SNAPSHOT: u64 = 0;
const P2P_EPOCH_VERSION_VECTOR: u64 = 1;
const P2P_EPOCH_DELTA: u64 = 2;

/// Active QUIC P2P listener (plus optional mDNS LAN advertiser) for an unlocked `Vault`.
pub struct P2pServerHandle {
    local_addr: SocketAddr,
    endpoint: Endpoint,
    stop: Arc<AtomicBool>,
    advertiser: Option<P2pAdvertiser>,
    accept_task: Option<JoinHandle<()>>,
}

impl P2pServerHandle {
    /// Start a QUIC P2P sync server bound to `0.0.0.0:<bind_port>` (use `0` for ephemeral).
    pub async fn start(
        vault: Arc<Vault>,
        bind_port: u16,
        advertise_mdns: bool,
    ) -> Result<Self, SyncError> {
        let server_cfg = build_quic_server_config()?;
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port);
        let endpoint = Endpoint::server(server_cfg, bind_addr)
            .map_err(|e| SyncError::Config(format!("failed to bind QUIC endpoint: {e}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| SyncError::Config(e.to_string()))?;

        let advertiser = if advertise_mdns {
            let device_id = vault.device_id()?;
            Some(P2pAdvertiser::start(
                &vault.vault_id(),
                &device_id,
                local_addr.port(),
            )?)
        } else {
            None
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = Arc::clone(&stop);
        let ep_loop = endpoint.clone();
        let vault_loop = Arc::clone(&vault);
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_P2P_PEERS));

        let accept_task = tokio::spawn(async move {
            while !stop_loop.load(Ordering::Acquire) {
                let Ok(permit) = Arc::clone(&conn_sem).acquire_owned().await else {
                    break;
                };
                let Some(incoming) = ep_loop.accept().await else {
                    drop(permit);
                    break;
                };
                let v = Arc::clone(&vault_loop);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(conn)) = tokio::time::timeout(P2P_CONNECT_TIMEOUT, incoming).await
                    {
                        let _ = handle_server_connection(v, conn).await;
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            endpoint,
            stop,
            advertiser,
            accept_task: Some(accept_task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shut down the QUIC endpoint and unregister mDNS advertisement.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        self.advertiser.take();
        self.endpoint.close(0u32.into(), b"vault locked");
        if let Some(h) = self.accept_task.take() {
            h.abort();
        }
    }
}

impl Drop for P2pServerHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Connect to a LAN peer over QUIC, mutually authenticate via `MetaLogKey`,
/// exchange encrypted Loro CRDT state, and transfer missing ciphertext chunks.
pub async fn sync_with_p2p_peer(
    vault: Arc<Vault>,
    peer_addr: SocketAddr,
) -> Result<SyncReport, SyncError> {
    let client_cfg = build_quic_client_config()?;
    let bind = if peer_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let mut endpoint = Endpoint::client(bind)
        .map_err(|e| SyncError::Config(format!("failed to create QUIC client: {e}")))?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(peer_addr, "limevault.local")
        .map_err(|e| SyncError::Config(format!("QUIC connect failed: {e}")))?;
    let conn = tokio::time::timeout(P2P_CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| SyncError::Config("QUIC handshake timed out".into()))?
        .map_err(|e| SyncError::Config(format!("QUIC handshake failed: {e}")))?;

    let result = run_client_session(vault, &conn).await;
    conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    result
}

async fn run_client_session(vault: Arc<Vault>, conn: &Connection) -> Result<SyncReport, SyncError> {
    let tls_binding = export_tls_binding(conn)?;
    let (mut send, mut recv) = tokio::time::timeout(P2P_CONNECT_TIMEOUT, conn.open_bi())
        .await
        .map_err(|_| SyncError::Config("open control stream timed out".into()))?
        .map_err(|e| SyncError::Config(format!("open control stream failed: {e}")))?;

    let device_id = vault.device_id()?;
    let auth_key = derive_p2p_auth_key(vault.keys().meta_log_key());
    let nonce_a = random_bytes_32();
    let proof_a = compute_auth_proof(
        &auth_key,
        b'A',
        &vault.vault_id(),
        &tls_binding,
        &nonce_a,
        &[0u8; 32],
    );
    write_control_frame(
        &mut send,
        &P2pFrame::AuthHello {
            vault_id: vault.vault_id(),
            device_id,
            nonce: nonce_a,
            proof: proof_a,
        },
    )
    .await?;

    let P2pFrame::AuthAck {
        device_id: peer_device_id,
        nonce: nonce_b,
        proof: proof_b,
    } = read_auth_frame(&mut recv).await?
    else {
        return Err(SyncError::Config("expected AuthAck from peer".into()));
    };
    if peer_device_id == device_id {
        return Err(SyncError::Config(
            "refusing P2P sync with self (duplicate device_id)".into(),
        ));
    }
    let expected_b = compute_auth_proof(
        &auth_key,
        b'B',
        &vault.vault_id(),
        &tls_binding,
        &nonce_a,
        &nonce_b,
    );
    if !verify_auth_proof(&expected_b, &proof_b) {
        return Err(SyncError::VaultMismatch);
    }

    let _sync_guard = vault_sync_mutex(vault.root()).lock_owned().await;
    exchange_crdt_and_chunks(vault, conn, &mut send, &mut recv, &device_id, true).await
}

async fn handle_server_connection(
    vault: Arc<Vault>,
    conn: Connection,
) -> Result<SyncReport, SyncError> {
    let tls_binding = export_tls_binding(&conn)?;
    let (mut send, mut recv) = tokio::time::timeout(P2P_CONNECT_TIMEOUT, conn.accept_bi())
        .await
        .map_err(|_| SyncError::Config("accept control stream timed out".into()))?
        .map_err(|e| SyncError::Config(format!("accept control stream failed: {e}")))?;

    let P2pFrame::AuthHello {
        vault_id,
        device_id: peer_device_id,
        nonce: nonce_a,
        proof: proof_a,
    } = read_auth_frame(&mut recv).await?
    else {
        return Err(SyncError::Config("expected AuthHello".into()));
    };
    if vault_id != vault.vault_id() {
        conn.close(401u32.into(), b"vault mismatch");
        return Err(SyncError::VaultMismatch);
    }

    let auth_key = derive_p2p_auth_key(vault.keys().meta_log_key());
    let expected_a = compute_auth_proof(
        &auth_key,
        b'A',
        &vault_id,
        &tls_binding,
        &nonce_a,
        &[0u8; 32],
    );
    if !verify_auth_proof(&expected_a, &proof_a) {
        conn.close(401u32.into(), b"auth failed");
        return Err(SyncError::VaultMismatch);
    }

    let device_id = vault.device_id()?;
    if peer_device_id == device_id {
        conn.close(400u32.into(), b"self connection");
        return Err(SyncError::Config(
            "refusing inbound P2P sync from self".into(),
        ));
    }
    let nonce_b = random_bytes_32();
    let proof_b = compute_auth_proof(&auth_key, b'B', &vault_id, &tls_binding, &nonce_a, &nonce_b);
    write_control_frame(
        &mut send,
        &P2pFrame::AuthAck {
            device_id,
            nonce: nonce_b,
            proof: proof_b,
        },
    )
    .await?;

    let res = {
        let Ok(_sync_guard) = tokio::time::timeout(
            P2P_SERVER_LOCK_TIMEOUT,
            vault_sync_mutex(vault.root()).lock_owned(),
        )
        .await
        else {
            conn.close(429u32.into(), b"sync busy");
            return Err(SyncError::Config(
                "local vault is already running a concurrent sync".into(),
            ));
        };
        exchange_crdt_and_chunks(vault, &conn, &mut send, &mut recv, &device_id, false).await
    };
    if res.is_ok() {
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    } else {
        conn.close(500u32.into(), b"sync error");
    }
    res
}

async fn exchange_crdt_and_chunks(
    vault: Arc<Vault>,
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    device_id: &[u8; 16],
    is_client: bool,
) -> Result<SyncReport, SyncError> {
    let mut report = SyncReport::default();
    let v_prep = Arc::clone(&vault);
    let dev = *device_id;
    let (crdt, enc_vv) = tokio::task::spawn_blocking(move || {
        let crdt = VaultCrdt::open(&dev, v_prep.load_crdt_snapshot()?.as_deref())?;
        let local_state = collect_local_state_from_vault(&v_prep)?;
        let _ = crdt.reconcile_local_and_export_delta_with_chunks(&local_state)?;
        let my_vv = crdt.export_version_vector();
        let enc_vv = encrypt_snapshot_blob(
            v_prep.keys().meta_log_key(),
            &v_prep.vault_id(),
            P2P_EPOCH_VERSION_VECTOR,
            &my_vv,
        )?;
        Ok::<_, SyncError>((Arc::new(crdt), enc_vv))
    })
    .await
    .map_err(|e| SyncError::Config(format!("P2P VV prep panicked: {e}")))??;

    let peer_init = if is_client {
        write_control_frame(
            send,
            &P2pFrame::CrdtVersionVector {
                encrypted_blob: enc_vv,
            },
        )
        .await?;
        read_crdt_init_frame(recv).await?
    } else {
        let init = read_crdt_init_frame(recv).await?;
        if matches!(init, PeerCrdtInit::VersionVector(_)) {
            write_control_frame(
                send,
                &P2pFrame::CrdtVersionVector {
                    encrypted_blob: enc_vv,
                },
            )
            .await?;
        }
        init
    };

    let (merged_snapshot, converged, my_wants) = match peer_init {
        PeerCrdtInit::VersionVector(peer_enc_vv) => {
            let v_delta = Arc::clone(&vault);
            let c_delta = Arc::clone(&crdt);
            let enc_delta = tokio::task::spawn_blocking(move || {
                let (epoch, peer_vv) = decrypt_snapshot_blob(
                    v_delta.keys().meta_log_key(),
                    &v_delta.vault_id(),
                    &peer_enc_vv,
                )?;
                if epoch != P2P_EPOCH_VERSION_VECTOR {
                    return Err(SyncError::Integrity(
                        "unexpected P2P version-vector epoch".into(),
                    ));
                }
                let my_delta = c_delta.export_delta_for_peer_vv(&peer_vv)?;
                Ok::<_, SyncError>(encrypt_snapshot_blob(
                    v_delta.keys().meta_log_key(),
                    &v_delta.vault_id(),
                    P2P_EPOCH_DELTA,
                    &my_delta,
                )?)
            })
            .await
            .map_err(|e| SyncError::Config(format!("P2P delta prep panicked: {e}")))??;

            let peer_enc_delta = if is_client {
                write_control_frame(
                    send,
                    &P2pFrame::CrdtDelta {
                        encrypted_blob: enc_delta,
                    },
                )
                .await?;
                read_delta_frame(recv).await?
            } else {
                let d = read_delta_frame(recv).await?;
                write_control_frame(
                    send,
                    &P2pFrame::CrdtDelta {
                        encrypted_blob: enc_delta,
                    },
                )
                .await?;
                d
            };

            merge_peer_crdt_blob(&vault, &crdt, peer_enc_delta, P2P_EPOCH_DELTA).await?
        }
        PeerCrdtInit::LegacySnapshot(peer_enc_snap) => {
            if !is_client {
                let v_snap = Arc::clone(&vault);
                let c_snap = Arc::clone(&crdt);
                let enc_snap = tokio::task::spawn_blocking(move || {
                    let my_snap = c_snap.export_snapshot()?;
                    Ok::<_, SyncError>(encrypt_snapshot_blob(
                        v_snap.keys().meta_log_key(),
                        &v_snap.vault_id(),
                        P2P_EPOCH_LEGACY_SNAPSHOT,
                        &my_snap,
                    )?)
                })
                .await
                .map_err(|e| SyncError::Config(format!("P2P legacy snap prep panicked: {e}")))??;
                write_control_frame(
                    send,
                    &P2pFrame::CrdtSnapshot {
                        encrypted_blob: enc_snap,
                    },
                )
                .await?;
            }
            merge_peer_crdt_blob(&vault, &crdt, peer_enc_snap, P2P_EPOCH_LEGACY_SNAPSHOT).await?
        }
    };

    let expected_wants: Arc<HashSet<[u8; 32]>> = Arc::new(my_wants.iter().copied().collect());
    let peer_wants = if is_client {
        write_control_frame(
            send,
            &P2pFrame::WantChunks {
                chunk_ids: my_wants,
            },
        )
        .await?;
        read_want_frame(recv).await?
    } else {
        let w = read_want_frame(recv).await?;
        write_control_frame(
            send,
            &P2pFrame::WantChunks {
                chunk_ids: my_wants,
            },
        )
        .await?;
        w
    };

    let (uploaded, downloaded) = tokio::try_join!(
        send_requested_chunks(Arc::clone(&vault), conn, send, peer_wants),
        receive_requested_chunks(Arc::clone(&vault), conn, recv, expected_wants),
    )?;
    report.uploaded_chunks = uploaded;
    report.downloaded_chunks = downloaded;

    let v_proj = Arc::clone(&vault);
    let counts = tokio::task::spawn_blocking(move || {
        v_proj.apply_synced_projection(&SyncedProjection {
            files: &converged.files,
            albums: &converged.albums,
            album_members: &converged.album_members,
            annotations: &converged.annotations,
            trashed: &converged.trashed,
            secrets: &converged.secrets,
            crdt_snapshot: Some(&merged_snapshot),
            peer_cursors: &BTreeMap::new(),
        })
    })
    .await
    .map_err(|e| SyncError::Config(format!("P2P projection panicked: {e}")))??;
    report.upserted_files = counts.upserted_files;
    report.deleted_files = counts.deleted_files;
    if report.upserted_files > 0 || report.deleted_files > 0 {
        report.pulled_logs = 1;
    }

    // Wait until both peers have committed their SQLite projections before closing QUIC.
    if is_client {
        write_control_frame(send, &P2pFrame::Done { streams_sent: 0 }).await?;
        read_done_frame(recv).await?;
    } else {
        read_done_frame(recv).await?;
        write_control_frame(send, &P2pFrame::Done { streams_sent: 0 }).await?;
    }
    Ok(report)
}

async fn merge_peer_crdt_blob(
    vault: &Arc<Vault>,
    crdt: &Arc<VaultCrdt>,
    peer_enc_blob: Vec<u8>,
    expected_epoch: u64,
) -> Result<(Vec<u8>, ConvergedVaultState, Vec<[u8; 32]>), SyncError> {
    let v_merge = Arc::clone(vault);
    let c_merge = Arc::clone(crdt);
    tokio::task::spawn_blocking(move || {
        let (epoch, peer_plain) = decrypt_snapshot_blob(
            v_merge.keys().meta_log_key(),
            &v_merge.vault_id(),
            &peer_enc_blob,
        )?;
        if epoch != expected_epoch {
            return Err(SyncError::Integrity(
                "unexpected P2P CRDT payload epoch".into(),
            ));
        }
        if !peer_plain.is_empty() {
            c_merge.import_delta(&peer_plain)?;
        }
        let merged_snapshot = c_merge.export_snapshot()?;
        let converged = c_merge.extract_state()?;
        let prefs = load_sync_preferences(&v_merge)?;
        let my_wants = collect_missing_chunks(&v_merge, &converged, prefs.mode);
        Ok::<_, SyncError>((merged_snapshot, converged, my_wants))
    })
    .await
    .map_err(|e| SyncError::Config(format!("P2P CRDT merge panicked: {e}")))?
}

fn collect_missing_chunks(
    vault: &Vault,
    converged: &ConvergedVaultState,
    mode: SyncMode,
) -> Vec<[u8; 32]> {
    converged
        .files
        .values()
        .flat_map(|rec| desired_chunks_for_mode(rec, mode))
        .filter(|cid| !vault.chunk_store().has_chunk(cid))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect()
}

fn export_tls_binding(conn: &Connection) -> Result<[u8; 32], SyncError> {
    let mut binding = [0u8; 32];
    conn.export_keying_material(&mut binding, P2P_TLS_BINDING_LABEL, &[])
        .map_err(|_| SyncError::Config("TLS keying material export failed".into()))?;
    Ok(binding)
}
