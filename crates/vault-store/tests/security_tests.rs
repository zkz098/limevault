use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_store::{AuditEvent, BruteForcePolicy, Fido2Driver, MockFido2Driver, StoreError, Vault};

#[test]
fn audit_log_bruteforce_lockout_and_fido2_driver_work_end_to_end() {
    let dir = tempdir().unwrap();
    let (vault, _) =
        Vault::init(dir.path(), b"right-pass", Argon2Params::fast_for_tests()).unwrap();

    let policy = BruteForcePolicy {
        enabled: true,
        max_attempts: 2,
        base_backoff_secs: 30,
        max_backoff_secs: 120,
    };
    vault.set_brute_force_policy(policy).unwrap();
    assert_eq!(vault.brute_force_policy().unwrap(), policy);

    let driver = MockFido2Driver::new([0x55u8; 32]);
    let devices = driver.list_devices().unwrap();
    assert_eq!(devices.len(), 1);
    let slot_id = vault
        .enroll_fido2_with_driver(&driver, &devices[0].path, "YubiKey Mock", None)
        .unwrap();
    assert_eq!(Vault::peek_fido2_slots(dir.path()).unwrap().len(), 1);
    drop(vault);

    assert!(Vault::open_with_password(dir.path(), b"wrong-1").is_err());
    let s1 = Vault::peek_lockout_status(dir.path());
    assert_eq!(s1.failed_attempts, 1);
    assert_eq!(s1.locked_remaining_secs, 0);

    assert!(Vault::open_with_password(dir.path(), b"wrong-2").is_err());
    let s2 = Vault::peek_lockout_status(dir.path());
    assert_eq!(s2.failed_attempts, 2);
    assert!(s2.locked_remaining_secs > 0);

    assert!(matches!(
        Vault::open_with_password(dir.path(), b"right-pass"),
        Err(StoreError::LockedOut { .. })
    ));

    // Recovery key clears lockout and records failed-attempt warning in audit log
    let dir2 = tempdir().unwrap();
    let (v2, rk2) = Vault::init(dir2.path(), b"pw2", Argon2Params::fast_for_tests()).unwrap();
    v2.set_brute_force_policy(policy).unwrap();
    drop(v2);
    assert!(Vault::open_with_password(dir2.path(), b"bad1").is_err());
    assert!(Vault::open_with_password(dir2.path(), b"bad2").is_err());
    assert!(matches!(
        Vault::open_with_password(dir2.path(), b"pw2"),
        Err(StoreError::LockedOut { .. })
    ));
    let recovered = Vault::open_with_recovery_key(dir2.path(), &rk2).unwrap();
    let logs = recovered.list_audit_logs(10).unwrap();
    assert!(logs.iter().any(|e| e.event == AuditEvent::UnlockFailed));
    assert!(logs.iter().any(|e| e.event == AuditEvent::UnlockedRecovery));
    assert_eq!(Vault::peek_lockout_status(dir2.path()).failed_attempts, 0);

    // FIDO2 unlock on a fresh vault
    let dir3 = tempdir().unwrap();
    let (v3, _) = Vault::init(dir3.path(), b"pw3", Argon2Params::fast_for_tests()).unwrap();
    let s3 = v3
        .enroll_fido2_with_driver(&driver, &devices[0].path, "Test Key", None)
        .unwrap();
    drop(v3);

    let unlocked =
        Vault::open_with_fido2_driver(dir3.path(), &driver, &devices[0].path, None).unwrap();
    let logs = unlocked.list_audit_logs(10).unwrap();
    assert!(
        logs.iter()
            .any(|e| e.event == AuditEvent::UnlockedHardwareKey)
    );
    assert!(unlocked.remove_extra_slot(&s3).unwrap());
    assert!(unlocked.clear_audit_logs().unwrap() >= 2);
    let after_clear = unlocked.list_audit_logs(10).unwrap();
    assert_eq!(after_clear.len(), 1);
    assert_eq!(after_clear[0].event, AuditEvent::AuditCleared);
    let _ = slot_id;
}

#[test]
fn duress_cannot_reauth_real_header_or_leak_cas_or_disable_bruteforce() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"real-pw", Argon2Params::fast_for_tests()).unwrap();
    vault
        .import_reader(
            "/secret.bin",
            "application/octet-stream",
            &b"hidden-real-payload"[..],
        )
        .unwrap();
    vault
        .set_duress_password(b"real-pw", b"decoy-pw", Argon2Params::fast_for_tests())
        .unwrap();

    // Duress password must NOT authorize real password/recovery rotation
    assert!(
        vault
            .change_password_verified(b"decoy-pw", b"pwned", Argon2Params::fast_for_tests())
            .is_err()
    );
    assert!(vault.rotate_recovery_key_verified(b"decoy-pw").is_err());
    drop(vault);

    // Decoy session must NOT leak real CAS chunks or mutate brute-force policy
    let decoy = Vault::open_with_password(dir.path(), b"decoy-pw").unwrap();
    assert!(decoy.is_decoy());
    let stats = decoy.analyze_storage().unwrap();
    assert_eq!(stats.local_cas_chunks, 0);
    assert_eq!(stats.local_cas_bytes, 0);
    assert!(
        decoy
            .set_brute_force_policy(BruteForcePolicy {
                enabled: false,
                ..BruteForcePolicy::default()
            })
            .is_err()
    );
    drop(decoy);

    // Corrupting .lockout.state must fail closed (trigger lockout)
    std::fs::write(dir.path().join(".lockout.state"), b"corrupt-state").unwrap();
    assert!(matches!(
        Vault::open_with_password(dir.path(), b"real-pw"),
        Err(StoreError::LockedOut { .. })
    ));
}
