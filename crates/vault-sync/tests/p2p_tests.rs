use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_store::Vault;
use vault_sync::{
    P2pServerHandle, RemoteConfig, SyncError, clone_from_remote, compute_blind_vault_tag,
    sync_with_p2p_peer,
};

#[tokio::test]
async fn quic_p2p_sync_converges_bidirectional_edits_and_rejects_mismatch() {
    let tmp = tempdir().unwrap();
    let seed_remote = RemoteConfig::Fs {
        root: tmp.path().join("seed-remote"),
    };
    let dir_a = tmp.path().join("peer-a");
    let dir_b = tmp.path().join("peer-b");
    let dir_other = tmp.path().join("other-vault");

    // 1. Bootstrap peer A and clone to peer B via Fs once so both share the same vault_id + VMK
    let (vault_a, _) = Vault::init(&dir_a, b"p2p-secret", Argon2Params::fast_for_tests()).unwrap();
    let vault_a = Arc::new(vault_a);
    let eng_seed = vault_sync::SyncEngine::from_config(Arc::clone(&vault_a), &seed_remote).unwrap();
    eng_seed.sync().await.unwrap();
    let (vault_b, _) = clone_from_remote(&dir_b, b"p2p-secret", &seed_remote)
        .await
        .unwrap();

    assert_eq!(
        compute_blind_vault_tag(&vault_a.vault_id()),
        compute_blind_vault_tag(&vault_b.vault_id())
    );

    // 2. Concurrent offline edits on Peer A and Peer B
    let fa = vault_a
        .import_reader("/from_a/photo.jpg", "image/jpeg", &b"peer-a-jpeg-bytes"[..])
        .unwrap();
    vault_a.add_tag(fa.uuid(), "LAN").unwrap();

    let fb = vault_b
        .import_reader("/from_b/note.txt", "text/plain", &b"peer-b-note-bytes"[..])
        .unwrap();
    let alb = vault_b.create_album("Mobile Captures", "").unwrap();
    vault_b.add_file_to_album(alb.uuid(), fb.uuid()).unwrap();
    vault_b.set_note(fb.uuid(), "Created offline on B").unwrap();

    // 3. Peer B starts QUIC P2P server; Peer A connects over 127.0.0.1 and syncs bidirectionally
    let server = P2pServerHandle::start(Arc::clone(&vault_b), 0, false)
        .await
        .unwrap();
    let connect_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.local_addr().port());

    let rep = sync_with_p2p_peer(Arc::clone(&vault_a), connect_addr)
        .await
        .unwrap();
    assert_eq!(rep.uploaded_chunks, 1);
    assert_eq!(rep.downloaded_chunks, 1);

    // 4. Verify both Peer A and Peer B converged on both files, albums, tags, and notes
    assert_eq!(vault_a.list_files().unwrap().len(), 2);
    assert_eq!(vault_b.list_files().unwrap().len(), 2);
    assert!(vault_a.verify_all().unwrap().is_ok());
    assert!(vault_b.verify_all().unwrap().is_ok());
    assert_eq!(
        vault_a.get_annotation(fb.uuid()).unwrap().note,
        "Created offline on B"
    );
    assert_eq!(vault_b.list_tags().unwrap().len(), 1);

    let mut read_b_on_a = Vec::new();
    vault_a
        .open_stream(fb.uuid())
        .unwrap()
        .read_to_end(&mut read_b_on_a)
        .unwrap();
    assert_eq!(read_b_on_a, b"peer-b-note-bytes");

    // 5. Different vault must be rejected by P2P mutual authentication
    let (vault_other, _) =
        Vault::init(&dir_other, b"other-pw", Argon2Params::fast_for_tests()).unwrap();
    let err = sync_with_p2p_peer(Arc::new(vault_other), connect_addr)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SyncError::VaultMismatch | SyncError::Config(_)
    ));

    server.stop();
}

#[tokio::test]
async fn quic_p2p_sync_handles_multi_chunk_streams_and_sparse_mode() {
    let tmp = tempdir().unwrap();
    let seed_remote = RemoteConfig::Fs {
        root: tmp.path().join("seed-remote"),
    };
    let dir_full = tmp.path().join("peer-full");
    let dir_sparse = tmp.path().join("peer-sparse");

    let (vault_full, _) =
        Vault::init(&dir_full, b"p2p-sparse-pw", Argon2Params::fast_for_tests()).unwrap();
    let vault_full = Arc::new(vault_full);
    let eng_seed =
        vault_sync::SyncEngine::from_config(Arc::clone(&vault_full), &seed_remote).unwrap();
    eng_seed.sync().await.unwrap();
    let (vault_sparse, _) = clone_from_remote(&dir_sparse, b"p2p-sparse-pw", &seed_remote)
        .await
        .unwrap();

    // Configure sparse peer as OnDemand so it only fetches metadata (skipping cold 256KiB chunks)
    vault_sync::save_sync_preferences(
        &vault_sparse,
        &vault_sync::SyncPreferences {
            mode: vault_sync::SyncMode::OnDemand,
            auto_sync_interval_secs: 0,
            local_cache_limit_mb: 0,
        },
    )
    .unwrap();

    // Import ~1.3 MiB on peer-full (> 5 chunks, exercising > CHUNK_STREAMS uni streams)
    let large_payload: Vec<u8> = (0..1_350_000u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7) & 0xff) as u8)
        .collect();
    let f_large = vault_full
        .import_reader(
            "/videos/multi_chunk.bin",
            "application/octet-stream",
            large_payload.as_slice(),
        )
        .unwrap();
    assert!(f_large.chunks.len() > 5);

    // Sparse peer connects: pulls metadata record, does NOT hydrate cold chunks
    let server_full = P2pServerHandle::start(Arc::clone(&vault_full), 0, false)
        .await
        .unwrap();
    let full_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_full.local_addr().port(),
    );
    let rep_sparse = sync_with_p2p_peer(Arc::clone(&vault_sparse), full_addr)
        .await
        .unwrap();
    assert_eq!(rep_sparse.downloaded_chunks, 0);
    assert_eq!(vault_sparse.list_files().unwrap().len(), 1);
    assert!(!vault_sparse.is_file_hydrated(f_large.uuid()).unwrap());
    server_full.stop();

    // Now switch second peer to Full mode and verify all >5 chunks transfer cleanly over parallel streams
    vault_sync::save_sync_preferences(
        &vault_sparse,
        &vault_sync::SyncPreferences {
            mode: vault_sync::SyncMode::Full,
            auto_sync_interval_secs: 0,
            local_cache_limit_mb: 0,
        },
    )
    .unwrap();
    let server_full2 = P2pServerHandle::start(Arc::clone(&vault_full), 0, false)
        .await
        .unwrap();
    let full_addr2 = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_full2.local_addr().port(),
    );
    let rep_full = sync_with_p2p_peer(Arc::clone(&vault_sparse), full_addr2)
        .await
        .unwrap();
    assert_eq!(rep_full.downloaded_chunks, f_large.chunks.len() as u64);
    assert!(vault_sparse.is_file_hydrated(f_large.uuid()).unwrap());

    let mut restored = Vec::new();
    vault_sparse
        .open_stream(f_large.uuid())
        .unwrap()
        .read_to_end(&mut restored)
        .unwrap();
    assert_eq!(restored, large_payload);
    assert!(vault_sparse.verify_all().unwrap().is_ok());
    server_full2.stop();
}

#[tokio::test]
async fn p2p_sync_still_pushes_to_cloud_and_protects_local_cache_from_eviction() {
    let tmp = tempdir().unwrap();
    let (vault_a, _) = Vault::init(
        tmp.path().join("a"),
        b"p2p-cloud-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let header_bytes = vault_a.header_bytes().unwrap();

    let vault_b = Arc::new(
        Vault::open_from_remote_header(tmp.path().join("b"), &header_bytes, b"p2p-cloud-pw")
            .unwrap(),
    );
    vault_sync::save_sync_preferences(
        &vault_b,
        &vault_sync::SyncPreferences {
            mode: vault_sync::SyncMode::OnDemand,
            auto_sync_interval_secs: 0,
            local_cache_limit_mb: 0,
        },
    )
    .unwrap();

    let f = vault_a
        .import_reader(
            "/keep_me.bin",
            "application/octet-stream",
            &b"only-copy-on-a"[..],
        )
        .unwrap();

    let srv = P2pServerHandle::start(Arc::clone(&vault_a), 0, false)
        .await
        .unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv.local_addr().port());
    sync_with_p2p_peer(Arc::clone(&vault_b), addr)
        .await
        .unwrap();
    srv.stop();

    // Eviction on A must NOT delete chunks because no cloud remote has confirmed them
    let evict = vault_sync::evict_synced_local_cache(&vault_a, 0).unwrap();
    assert_eq!(evict.evicted_chunks, 0);
    assert!(vault_a.is_file_hydrated(f.uuid()).unwrap());

    // Subsequent single-remote SyncEngine::from_config on A must still upload f to cloud!
    let cloud_cfg = vault_sync::RemoteConfig::Fs {
        root: tmp.path().join("cloud"),
    };
    let rep = vault_sync::SyncEngine::from_config(Arc::clone(&vault_a), &cloud_cfg)
        .unwrap()
        .sync()
        .await
        .unwrap();
    assert_eq!(rep.uploaded_chunks, 1);

    let (cloned, _) =
        vault_sync::clone_from_remote(tmp.path().join("c"), b"p2p-cloud-pw", &cloud_cfg)
            .await
            .unwrap();
    assert_eq!(
        &*cloned.read_file_bytes(f.uuid()).unwrap(),
        b"only-copy-on-a"
    );
}

#[tokio::test]
async fn quic_p2p_incremental_crdt_delta_and_mixed_size_pipelined_chunks() {
    let tmp = tempdir().unwrap();
    let seed_remote = RemoteConfig::Fs {
        root: tmp.path().join("seed-remote"),
    };
    let (vault_a, _) = Vault::init(
        tmp.path().join("peer-a"),
        b"p2p-inc-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    vault_sync::SyncEngine::from_config(Arc::clone(&vault_a), &seed_remote)
        .unwrap()
        .sync()
        .await
        .unwrap();
    let (vault_b, _) = clone_from_remote(tmp.path().join("peer-b"), b"p2p-inc-pw", &seed_remote)
        .await
        .unwrap();

    // Round 1: mixed 2.2 MiB multi-chunk binary + tiny note
    let big_payload: Vec<u8> = (0..2_300_000u32)
        .map(|i| (i.wrapping_mul(19).wrapping_add(5) & 0xff) as u8)
        .collect();
    let f_big = vault_a
        .import_reader(
            "/videos/big.bin",
            "application/octet-stream",
            big_payload.as_slice(),
        )
        .unwrap();
    let f_small = vault_a
        .import_reader("/notes/small.txt", "text/plain", &b"tiny-note"[..])
        .unwrap();

    let srv = P2pServerHandle::start(Arc::clone(&vault_a), 0, false)
        .await
        .unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv.local_addr().port());
    let rep1 = sync_with_p2p_peer(Arc::clone(&vault_b), addr)
        .await
        .unwrap();
    assert_eq!(
        rep1.downloaded_chunks,
        (f_big.chunks.len() + f_small.chunks.len()) as u64
    );

    // Round 2: no-op incremental VV/delta exchange
    let rep_noop = sync_with_p2p_peer(Arc::clone(&vault_b), addr)
        .await
        .unwrap();
    assert_eq!(rep_noop.uploaded_chunks, 0);
    assert_eq!(rep_noop.downloaded_chunks, 0);

    // Round 3: concurrent incremental edits on both peers after initial sync
    vault_a.add_tag(f_small.uuid(), "SyncedTag").unwrap();
    let f_from_a = vault_a
        .import_reader("/notes/delta_a.txt", "text/plain", &b"from-a-delta"[..])
        .unwrap();
    let f_from_b = vault_b
        .import_reader("/notes/delta_b.txt", "text/plain", &b"from-b-delta"[..])
        .unwrap();

    let rep3 = sync_with_p2p_peer(Arc::clone(&vault_b), addr)
        .await
        .unwrap();
    assert_eq!(rep3.uploaded_chunks, 1);
    assert_eq!(rep3.downloaded_chunks, 1);
    srv.stop();

    for v in [&vault_a, &vault_b] {
        assert_eq!(v.list_files().unwrap().len(), 4);
        assert!(v.verify_all().unwrap().is_ok());
        assert!(
            v.get_annotation(f_small.uuid())
                .unwrap()
                .tags
                .contains_key("syncedtag")
        );
    }
    assert_eq!(
        &*vault_b.read_file_bytes(f_from_a.uuid()).unwrap(),
        b"from-a-delta"
    );
    assert_eq!(
        &*vault_a.read_file_bytes(f_from_b.uuid()).unwrap(),
        b"from-b-delta"
    );
}
