//! QUIC/P2P bidirectional end-to-end encrypted vault synchronization.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use foldhash::HashSet;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use vault_crypto::random_bytes_32;
use vault_store::{SyncedProjection, Vault, encode_hex};

use crate::{
    config::{SyncMode, load_sync_preferences},
    crdt::{ConvergedVaultState, VaultCrdt},
    crypto_log::{decrypt_snapshot_blob, encrypt_snapshot_blob},
    engine::{SyncReport, collect_local_state_from_vault},
    error::SyncError,
    p2p_auth::{
        P2P_TLS_BINDING_LABEL, build_quic_client_config, build_quic_server_config,
        compute_auth_proof, derive_p2p_auth_key, verify_auth_proof,
    },
    p2p_discovery::P2pAdvertiser,
    p2p_protocol::{P2pFrame, read_frame, read_frame_opt, write_frame},
    transfer::desired_chunks_for_mode,
};

const CHUNK_STREAMS: usize = 4;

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

        let accept_task = tokio::spawn(async move {
            while !stop_loop.load(Ordering::Acquire) {
                let Some(incoming) = ep_loop.accept().await else {
                    break;
                };
                let v = Arc::clone(&vault_loop);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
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
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let mut endpoint = Endpoint::client(bind)
        .map_err(|e| SyncError::Config(format!("failed to create QUIC client: {e}")))?;
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint
        .connect(peer_addr, "private-vault.local")
        .map_err(|e| SyncError::Config(format!("QUIC connect failed: {e}")))?
        .await
        .map_err(|e| SyncError::Config(format!("QUIC handshake failed: {e}")))?;

    let result = run_client_session(vault, &conn).await;
    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    result
}

async fn run_client_session(vault: Arc<Vault>, conn: &Connection) -> Result<SyncReport, SyncError> {
    let tls_binding = export_tls_binding(conn)?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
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
    write_frame(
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
        nonce: nonce_b,
        proof: proof_b,
        ..
    } = read_frame(&mut recv).await?
    else {
        return Err(SyncError::Config("expected AuthAck from peer".into()));
    };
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

    exchange_crdt_and_chunks(vault, conn, &mut send, &mut recv, &device_id, true).await
}

async fn handle_server_connection(
    vault: Arc<Vault>,
    conn: Connection,
) -> Result<SyncReport, SyncError> {
    let tls_binding = export_tls_binding(&conn)?;
    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| SyncError::Config(format!("accept control stream failed: {e}")))?;

    let P2pFrame::AuthHello {
        vault_id,
        nonce: nonce_a,
        proof: proof_a,
        ..
    } = read_frame(&mut recv).await?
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
    let nonce_b = random_bytes_32();
    let proof_b = compute_auth_proof(&auth_key, b'B', &vault_id, &tls_binding, &nonce_a, &nonce_b);
    write_frame(
        &mut send,
        &P2pFrame::AuthAck {
            device_id,
            nonce: nonce_b,
            proof: proof_b,
        },
    )
    .await?;

    let res = exchange_crdt_and_chunks(vault, &conn, &mut send, &mut recv, &device_id, false).await;
    if res.is_ok() {
        let _ = send.finish();
        let _ = conn.closed().await;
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
    let crdt = VaultCrdt::open(device_id, vault.load_crdt_snapshot()?.as_deref())?;
    let local_state = collect_local_state_from_vault(&vault)?;
    let _ = crdt.reconcile_local_and_export_delta_with_chunks(&local_state)?;
    let my_snapshot = crdt.export_snapshot()?;
    let enc_snap = encrypt_snapshot_blob(
        vault.keys().meta_log_key(),
        &vault.vault_id(),
        0,
        &my_snapshot,
    )?;

    let peer_enc_snap = if is_client {
        write_frame(
            send,
            &P2pFrame::CrdtSnapshot {
                encrypted_blob: enc_snap,
            },
        )
        .await?;
        read_snapshot_frame(recv).await?
    } else {
        let s = read_snapshot_frame(recv).await?;
        write_frame(
            send,
            &P2pFrame::CrdtSnapshot {
                encrypted_blob: enc_snap,
            },
        )
        .await?;
        s
    };

    let (_epoch, peer_plain) = decrypt_snapshot_blob(
        vault.keys().meta_log_key(),
        &vault.vault_id(),
        &peer_enc_snap,
    )?;
    crdt.import_delta(&peer_plain)?;
    let merged_snapshot = crdt.export_snapshot()?;
    let converged = crdt.extract_state()?;
    let prefs = load_sync_preferences(&vault)?;
    let my_wants = collect_missing_chunks(&vault, &converged, prefs.mode);

    let peer_wants = if is_client {
        write_frame(
            send,
            &P2pFrame::WantChunks {
                chunk_ids: my_wants,
            },
        )
        .await?;
        read_want_frame(recv).await?
    } else {
        let w = read_want_frame(recv).await?;
        write_frame(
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
        receive_requested_chunks(Arc::clone(&vault), conn, recv),
    )?;
    report.uploaded_chunks = uploaded;
    report.downloaded_chunks = downloaded;

    let counts = vault.apply_synced_projection(&SyncedProjection {
        files: &converged.files,
        albums: &converged.albums,
        album_members: &converged.album_members,
        annotations: &converged.annotations,
        trashed: &converged.trashed,
        crdt_snapshot: Some(&merged_snapshot),
        peer_cursors: &BTreeMap::new(),
    })?;
    report.upserted_files = counts.upserted_files;
    report.deleted_files = counts.deleted_files;
    if report.upserted_files > 0 || report.deleted_files > 0 {
        report.pulled_logs = 1;
    }

    // Wait until both peers have committed their SQLite projections before closing QUIC.
    if is_client {
        write_frame(send, &P2pFrame::Done { streams_sent: 0 }).await?;
        read_done_frame(recv).await?;
    } else {
        read_done_frame(recv).await?;
        write_frame(send, &P2pFrame::Done { streams_sent: 0 }).await?;
    }
    Ok(report)
}

async fn send_requested_chunks(
    vault: Arc<Vault>,
    conn: &Connection,
    control_send: &mut SendStream,
    peer_wants: Vec<[u8; 32]>,
) -> Result<u64, SyncError> {
    let available: Vec<[u8; 32]> = peer_wants
        .into_iter()
        .filter(|cid| vault.chunk_store().has_chunk(cid))
        .collect();
    if available.is_empty() {
        write_frame(control_send, &P2pFrame::Done { streams_sent: 0 }).await?;
        return Ok(0);
    }

    let bucket_size = available.len().div_ceil(CHUNK_STREAMS).max(1);
    let mut handles = Vec::new();
    for bucket in available.chunks(bucket_size) {
        let ids = bucket.to_vec();
        let v = Arc::clone(&vault);
        let mut uni = conn
            .open_uni()
            .await
            .map_err(|e| SyncError::Config(format!("open chunk uni stream failed: {e}")))?;
        handles.push(tokio::spawn(async move {
            let mut count = 0u64;
            for cid in ids {
                let ciphertext = v.chunk_store().get_chunk(&cid)?;
                write_frame(
                    &mut uni,
                    &P2pFrame::ChunkData {
                        chunk_id: cid,
                        ciphertext,
                    },
                )
                .await?;
                count += 1;
            }
            uni.finish()
                .map_err(|e| SyncError::Config(format!("finish chunk stream failed: {e}")))?;
            Ok::<u64, SyncError>(count)
        }));
    }

    let streams_sent = handles.len() as u32;
    let mut total_sent = 0u64;
    for h in handles {
        total_sent += h
            .await
            .map_err(|e| SyncError::Config(format!("chunk sender panicked: {e}")))??;
    }
    write_frame(control_send, &P2pFrame::Done { streams_sent }).await?;
    Ok(total_sent)
}

async fn receive_requested_chunks(
    vault: Arc<Vault>,
    conn: &Connection,
    control_recv: &mut RecvStream,
) -> Result<u64, SyncError> {
    let (expected_tx, mut expected_rx) = oneshot::channel::<u32>();
    let conn_bg = conn.clone();
    let v_bg = Arc::clone(&vault);

    let receiver_task = tokio::spawn(async move {
        let mut expected: Option<u32> = None;
        let mut stream_tasks = Vec::new();
        while expected.is_none_or(|exp| stream_tasks.len() < exp as usize) {
            tokio::select! {
                res = &mut expected_rx, if expected.is_none() => {
                    match res {
                        Ok(exp) => expected = Some(exp),
                        Err(_) => break,
                    }
                }
                res = conn_bg.accept_uni() => {
                    let Ok(mut uni) = res else { break };
                    let v = Arc::clone(&v_bg);
                    stream_tasks.push(tokio::spawn(async move {
                        let mut stored_count = 0u64;
                        while let Some(frame) = read_frame_opt(&mut uni).await? {
                            if let P2pFrame::ChunkData { chunk_id, ciphertext } = frame {
                                if v.keys().compute_chunk_id(&ciphertext) != chunk_id {
                                    return Err(SyncError::Integrity(format!(
                                        "P2P chunk {} failed BLAKE3 check",
                                        encode_hex(&chunk_id)
                                    )));
                                }
                                if v.chunk_store().put_chunk_with_sync(&chunk_id, &ciphertext, false)? {
                                    stored_count += 1;
                                }
                            }
                        }
                        Ok::<u64, SyncError>(stored_count)
                    }));
                }
            }
        }
        let mut total = 0u64;
        for t in stream_tasks {
            total += t
                .await
                .map_err(|e| SyncError::Config(format!("chunk receiver panicked: {e}")))??;
        }
        Ok::<u64, SyncError>(total)
    });

    let expected_streams = read_done_frame(control_recv).await?;
    let _ = expected_tx.send(expected_streams);

    receiver_task
        .await
        .map_err(|e| SyncError::Config(format!("receiver task panicked: {e}")))?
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

async fn read_snapshot_frame(recv: &mut RecvStream) -> Result<Vec<u8>, SyncError> {
    match read_frame(recv).await? {
        P2pFrame::CrdtSnapshot { encrypted_blob } => Ok(encrypted_blob),
        _ => Err(SyncError::Config("expected CrdtSnapshot frame".into())),
    }
}

async fn read_want_frame(recv: &mut RecvStream) -> Result<Vec<[u8; 32]>, SyncError> {
    match read_frame(recv).await? {
        P2pFrame::WantChunks { chunk_ids } => Ok(chunk_ids),
        _ => Err(SyncError::Config("expected WantChunks frame".into())),
    }
}

async fn read_done_frame(recv: &mut RecvStream) -> Result<u32, SyncError> {
    match read_frame(recv).await? {
        P2pFrame::Done { streams_sent } => Ok(streams_sent),
        _ => Err(SyncError::Config(
            "expected Done frame on control stream".into(),
        )),
    }
}
