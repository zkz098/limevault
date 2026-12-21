use std::fs;
use std::process::Command;

use tempfile::tempdir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_limevault-cli")
}

#[test]
fn cli_end_to_end_init_import_export_verify_audit_bruteforce_and_p2p_args() {
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("cli-vault");
    let src_file = tmp.path().join("sample.txt");
    let out_file = tmp.path().join("exported.txt");
    fs::write(&src_file, b"hello vault cli integration").unwrap();

    // 1. init --fast-kdf
    let init = Command::new(cli_bin())
        .args([
            "init",
            vault_dir.to_str().unwrap(),
            "--password",
            "cli-pass",
            "--fast-kdf",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // 2. import
    let import = Command::new(cli_bin())
        .args([
            "import",
            vault_dir.to_str().unwrap(),
            src_file.to_str().unwrap(),
            "--virtual-path",
            "/docs/sample.txt",
            "--password",
            "cli-pass",
        ])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "import stderr: {}",
        String::from_utf8_lossy(&import.stderr)
    );

    // 3. ls and capture UUID
    let ls = Command::new(cli_bin())
        .args(["ls", vault_dir.to_str().unwrap(), "--password", "cli-pass"])
        .output()
        .unwrap();
    assert!(ls.status.success());
    let ls_out = String::from_utf8_lossy(&ls.stdout);
    assert!(ls_out.contains("/docs/sample.txt"), "ls output: {ls_out}");
    let uuid_str = ls_out
        .split_whitespace()
        .find(|tok| uuid::Uuid::parse_str(tok).is_ok())
        .expect("UUID in ls output");

    // 4. export + verify
    let export = Command::new(cli_bin())
        .args([
            "export",
            vault_dir.to_str().unwrap(),
            uuid_str,
            out_file.to_str().unwrap(),
            "--password",
            "cli-pass",
        ])
        .output()
        .unwrap();
    assert!(export.status.success());
    assert_eq!(fs::read(&out_file).unwrap(), b"hello vault cli integration");

    let verify = Command::new(cli_bin())
        .args([
            "verify",
            vault_dir.to_str().unwrap(),
            "--password",
            "cli-pass",
        ])
        .output()
        .unwrap();
    assert!(verify.status.success());

    // 5. audit list & bruteforce status
    let audit = Command::new(cli_bin())
        .args([
            "audit",
            "list",
            vault_dir.to_str().unwrap(),
            "--password",
            "cli-pass",
        ])
        .output()
        .unwrap();
    assert!(audit.status.success());

    let bf = Command::new(cli_bin())
        .args(["bruteforce", "status", vault_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(bf.status.success());

    // 6. p2p discover (short timeout on loopback/LAN, must exit cleanly)
    let p2p_disc = Command::new(cli_bin())
        .args([
            "p2p",
            "discover",
            vault_dir.to_str().unwrap(),
            "--timeout-secs",
            "1",
            "--password",
            "cli-pass",
        ])
        .output()
        .unwrap();
    assert!(
        p2p_disc.status.success(),
        "p2p discover stderr: {}",
        String::from_utf8_lossy(&p2p_disc.stderr)
    );

    // 7. Error exit codes on wrong password & incomplete extended cloud args
    let bad_pw = Command::new(cli_bin())
        .args(["ls", vault_dir.to_str().unwrap(), "--password", "wrong-pw"])
        .output()
        .unwrap();
    assert!(!bad_pw.status.success());

    let bad_cloud = Command::new(cli_bin())
        .args([
            "sync",
            vault_dir.to_str().unwrap(),
            "--password",
            "cli-pass",
            "--remote-kind",
            "b2",
            "--cloud-bucket",
            "my-bucket",
        ])
        .output()
        .unwrap();
    assert!(!bad_cloud.status.success());

    let missing_id = uuid::Uuid::nil().to_string();
    for sub in [
        vec![
            "delete",
            vault_dir.to_str().unwrap(),
            &missing_id,
            "--password",
            "cli-pass",
        ],
        vec![
            "trash",
            "put",
            vault_dir.to_str().unwrap(),
            &missing_id,
            "--password",
            "cli-pass",
        ],
        vec![
            "rename",
            vault_dir.to_str().unwrap(),
            &missing_id,
            "new.txt",
            "--password",
            "cli-pass",
        ],
    ] {
        let out = Command::new(cli_bin()).args(&sub).output().unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for missing target in {sub:?}"
        );
    }
}
