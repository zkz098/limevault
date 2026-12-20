//! Integration tests for 3-2-1 multi-remote sync, OAuth2 token auto-refresh, and transfer policy.

use std::sync::Arc;

use chrono::Utc;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vault_crypto::Argon2Params;
use vault_store::Vault;
use vault_sync::{
    OAuthProvider, OAuthTokenBundle, RemoteConfig, RemoteProfile, RemoteRole, SyncEngine,
    SyncError, SyncRuntimeEnv, TransferPolicy, clone_from_remote, ensure_fresh_profile_token,
    load_remote_profiles, save_transfer_policy, sync_all_remotes, upsert_remote_profile,
};

#[tokio::test]
async fn multi_remote_3_2_1_sync_mirrors_primary_and_peer_changes_without_ping_pong() {
    let tmp = tempdir().unwrap();
    let primary_dir = tmp.path().join("nas-primary");
    let backup_dir = tmp.path().join("offsite-backup");
    let dev_a_dir = tmp.path().join("dev-a");
    let dev_b_dir = tmp.path().join("dev-b");
    let dev_c_dir = tmp.path().join("dev-c");

    let (vault_a, _) = Vault::init(&dev_a_dir, b"pw321", Argon2Params::fast_for_tests()).unwrap();
    let vault_a = Arc::new(vault_a);
    vault_a
        .import_reader("/a.txt", "text/plain", &b"from-device-a"[..])
        .unwrap();

    let p_primary = RemoteProfile::new(
        "Home NAS",
        RemoteRole::Primary,
        RemoteConfig::Fs {
            root: primary_dir.clone(),
        },
    );
    let p_backup = RemoteProfile::new(
        "Offsite Backup",
        RemoteRole::Backup,
        RemoteConfig::Fs {
            root: backup_dir.clone(),
        },
    );
    upsert_remote_profile(&vault_a, p_primary).unwrap();
    upsert_remote_profile(&vault_a, p_backup).unwrap();

    // 1. Device A runs 3-2-1 sync -> both Primary and Backup receive a.txt
    let rep1 = sync_all_remotes(
        Arc::clone(&vault_a),
        SyncRuntimeEnv::default(),
        None,
        |_, _| {},
    )
    .await
    .unwrap();
    assert!(rep1.is_all_ok());
    assert_eq!(rep1.succeeded_count(), 2);
    assert_eq!(rep1.total_uploaded_chunks(), 2);

    // 2. Immediate second run must be a clean no-op (zero ping-pong)
    let rep2 = sync_all_remotes(
        Arc::clone(&vault_a),
        SyncRuntimeEnv::default(),
        None,
        |_, _| {},
    )
    .await
    .unwrap();
    assert!(rep2.is_all_ok());
    assert!(rep2.is_noop());

    // 3. Device B clones from Primary, adds b.txt, pushes to Primary
    let primary_cfg = RemoteConfig::Fs { root: primary_dir };
    let (vault_b, _) = clone_from_remote(&dev_b_dir, b"pw321", &primary_cfg)
        .await
        .unwrap();
    vault_b
        .import_reader("/b.txt", "text/plain", &b"from-device-b"[..])
        .unwrap();
    SyncEngine::from_config(Arc::clone(&vault_b), &primary_cfg)
        .unwrap()
        .sync()
        .await
        .unwrap();

    // 4. Device A runs 3-2-1 sync -> pulls b.txt from Primary and mirrors it to Backup!
    let rep3 = sync_all_remotes(
        Arc::clone(&vault_a),
        SyncRuntimeEnv::default(),
        None,
        |_, _| {},
    )
    .await
    .unwrap();
    assert!(rep3.is_all_ok());
    assert_eq!(vault_a.list_files().unwrap().len(), 2);

    // 5. Device C recovers solely from Backup -> must contain BOTH a.txt and b.txt!
    let backup_cfg = RemoteConfig::Fs { root: backup_dir };
    let (vault_c, _) = clone_from_remote(&dev_c_dir, b"pw321", &backup_cfg)
        .await
        .unwrap();
    assert_eq!(vault_c.list_files().unwrap().len(), 2);
    assert!(vault_c.verify_all().unwrap().is_ok());
}

#[tokio::test]
async fn auto_refreshes_expiring_oauth_token_and_persists_to_vault() {
    let tmp = tempdir().unwrap();
    let (vault, _) =
        Vault::init(tmp.path().join("v"), b"pw", Argon2Params::fast_for_tests()).unwrap();
    let vault = Arc::new(vault);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"access_token":"fresh_tok_999","expires_in":3600}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let bundle = OAuthTokenBundle {
        provider: OAuthProvider::Dropbox,
        client_id: "cid".into(),
        client_secret: None,
        access_token: "stale_tok".into(),
        refresh_token: Some("rt_valid".into()),
        expires_at_unix: Some(Utc::now().timestamp() - 60),
        token_endpoint_override: Some(format!("http://127.0.0.1:{port}/token")),
    };
    let mut profile = RemoteProfile::new(
        "Dropbox Cloud",
        RemoteRole::Primary,
        RemoteConfig::Dropbox {
            access_token: "stale_tok".into(),
            root: "/vault".into(),
        },
    )
    .with_oauth(bundle);
    upsert_remote_profile(&vault, profile.clone()).unwrap();

    let refreshed = ensure_fresh_profile_token(&vault, &mut profile)
        .await
        .unwrap();
    assert!(refreshed);
    assert_eq!(
        profile.oauth.as_ref().unwrap().access_token,
        "fresh_tok_999"
    );
    let reloaded = load_remote_profiles(&vault).unwrap();
    assert_eq!(
        reloaded[0].oauth.as_ref().unwrap().access_token,
        "fresh_tok_999"
    );
}

#[tokio::test]
async fn sync_all_defers_when_transfer_policy_blocks_metered_network() {
    let tmp = tempdir().unwrap();
    let (vault, _) =
        Vault::init(tmp.path().join("v"), b"pw", Argon2Params::fast_for_tests()).unwrap();
    let vault = Arc::new(vault);
    save_transfer_policy(
        &vault,
        &TransferPolicy {
            wifi_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    upsert_remote_profile(
        &vault,
        RemoteProfile::new(
            "NAS",
            RemoteRole::Primary,
            RemoteConfig::Fs {
                root: tmp.path().join("nas"),
            },
        ),
    )
    .unwrap();

    let err = sync_all_remotes(
        Arc::clone(&vault),
        SyncRuntimeEnv {
            on_metered_network: true,
            is_charging: true,
        },
        None,
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SyncError::PolicyDeferred(_)));
}

#[tokio::test]
async fn secrets_and_mfa_entries_converge_across_devices_via_crdt() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let (v1, _) =
        Vault::init(tmp.path().join("v1"), b"pw", Argon2Params::fast_for_tests()).unwrap();
    let v1 = Arc::new(v1);

    let mut login = vault_store::SecretEntry::new_login("GitHub", "alice", "S3cur3!Pass");
    login.totp =
        Some(vault_crypto::OtpConfig::new_totp("JBSWY3DPEHPK3PXP", "GitHub", "alice").unwrap());
    v1.upsert_secret(login).unwrap();

    let cfg = RemoteConfig::Fs {
        root: remote_dir.clone(),
    };
    let eng1 = SyncEngine::new(Arc::clone(&v1), cfg.build_operator().unwrap());
    eng1.sync().await.unwrap();

    let (v2, _) = clone_from_remote(tmp.path().join("v2"), b"pw", &cfg)
        .await
        .unwrap();
    let synced = v2.list_secrets(false).unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].title, "GitHub");
    assert_eq!(synced[0].password, "S3cur3!Pass");
    assert!(synced[0].totp.is_some());
}
