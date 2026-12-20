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
