#![no_main]

use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;
use vault_crypto::MetaLogKey;
use vault_store::{FileAnnotation, FileRecord};
use vault_sync::crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt};
use vault_sync::crypto_log::{decrypt_log_blob, encrypt_log_blob};

#[derive(Debug, Arbitrary)]
enum FuzzCrdtOp {
    UpsertFile { idx: u8, ver: u8 },
    DeleteFile { idx: u8 },
    SetFavorite { idx: u8, fav: bool },
    SetNote { idx: u8, note: String },
    TrashFile { idx: u8, ts: i64 },
    RestoreFile { idx: u8 },
}

#[derive(Debug, Arbitrary)]
enum CrdtFuzzInput {
    Raw(Vec<u8>),
    Structured {
        dev_a: [u8; 16],
        dev_b: [u8; 16],
        ops_a: Vec<FuzzCrdtOp>,
        ops_b: Vec<FuzzCrdtOp>,
        corrupt_delta: Option<(u16, u8)>,
    },
}

fn file_id_for(idx: u8) -> Uuid {
    let slot = idx & 0x03;
    Uuid::from_bytes([0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, slot])
}

fn make_file(id: Uuid, ver: u8) -> FileRecord {
    FileRecord {
        file_id: *id.as_bytes(),
        name: format!("file_v{ver}.bin"),
        virtual_path: format!("/file_v{ver}.bin"),
        mime_type: "application/octet-stream".into(),
        plain_size: u64::from(ver),
        plain_blake3: [ver; 32],
        chunk_size: 256 * 1024,
        dek: [ver; 32],
        nonce_prefix: [ver; 16],
        chunks: vec![[ver; 32]],
        created_at_unix: 1_700_000_000 + i64::from(ver),
        captured_at_unix: None,
        media: None,
    }
}

fn apply_ops(ops: &[FuzzCrdtOp]) -> LocalVaultState {
    let mut files = BTreeMap::<Uuid, FileRecord>::new();
    let mut annotations = BTreeMap::<Uuid, FileAnnotation>::new();
    let mut trashed = BTreeMap::<Uuid, i64>::new();

    for op in ops.iter().take(16) {
        match op {
            FuzzCrdtOp::UpsertFile { idx, ver } => {
                let id = file_id_for(*idx);
                files.insert(id, make_file(id, *ver));
            }
            FuzzCrdtOp::DeleteFile { idx } => {
                let id = file_id_for(*idx);
                files.remove(&id);
                annotations.remove(&id);
                trashed.remove(&id);
            }
            FuzzCrdtOp::SetFavorite { idx, fav } => {
                let id = file_id_for(*idx);
                if files.contains_key(&id) {
                    annotations.entry(id).or_default().favorite = *fav;
                }
            }
            FuzzCrdtOp::SetNote { idx, note } => {
                let id = file_id_for(*idx);
                if files.contains_key(&id) {
                    annotations.entry(id).or_default().note = note.chars().take(64).collect();
                }
            }
            FuzzCrdtOp::TrashFile { idx, ts } => {
                let id = file_id_for(*idx);
                if files.contains_key(&id) {
                    trashed.insert(id, *ts);
                }
            }
            FuzzCrdtOp::RestoreFile { idx } => {
                trashed.remove(&file_id_for(*idx));
            }
        }
    }

    LocalVaultState {
        files: files.into_values().collect(),
        albums: Vec::new(),
        album_members: Vec::new(),
        annotations,
        trashed,
        secrets: Vec::new(),
    }
}

fn states_match(a: &ConvergedVaultState, b: &ConvergedVaultState) -> bool {
    a.files.len() == b.files.len()
        && a.files.iter().all(|(k, v)| b.files.get(k) == Some(v))
        && a.annotations == b.annotations
        && a.trashed == b.trashed
}

fuzz_target!(|input: CrdtFuzzInput| {
    let key = MetaLogKey::from_bytes([0x42; 32]);
    let vault_id = [0x11; 16];

    match input {
        CrdtFuzzInput::Raw(data) => {
            let device_id = [0x22; 16];
            let _ = decrypt_log_blob(&key, &vault_id, &device_id, 1, &data);
            if let Ok(crdt) = VaultCrdt::open(&device_id, Some(&data)) {
                let _ = crdt.extract_state();
                let _ = crdt.export_snapshot();
            }
            if let Ok(crdt) = VaultCrdt::open(&device_id, None)
                && crdt.import_delta_checked(&data).is_ok()
            {
                let _ = crdt.extract_state();
            }
        }
        CrdtFuzzInput::Structured {
            dev_a,
            mut dev_b,
            ops_a,
            ops_b,
            corrupt_delta,
        } => {
            if dev_a == dev_b {
                dev_b[0] ^= 0x01;
            }
            let Ok(crdt_a) = VaultCrdt::open(&dev_a, None) else {
                return;
            };
            let Ok(crdt_b) = VaultCrdt::open(&dev_b, None) else {
                return;
            };

            let st_a = apply_ops(&ops_a);
            let st_b = apply_ops(&ops_b);
            let Ok(da) = crdt_a.reconcile_local_and_export_delta(&st_a) else {
                return;
            };
            let Ok(db) = crdt_b.reconcile_local_and_export_delta(&st_b) else {
                return;
            };

            if let Some(raw_a) = da.as_deref()
                && let Ok(mut blob) = encrypt_log_blob(&key, &vault_id, &dev_a, 1, raw_a)
            {
                if let Some((pos, mask)) = corrupt_delta
                    && !blob.is_empty()
                {
                    let i = usize::from(pos) % blob.len();
                    blob[i] ^= mask.max(1);
                    let _ = decrypt_log_blob(&key, &vault_id, &dev_a, 1, &blob);
                } else {
                    let dec = decrypt_log_blob(&key, &vault_id, &dev_a, 1, &blob).unwrap();
                    let _ = crdt_b.import_delta_checked(&dec);
                }
            }
            if corrupt_delta.is_none() {
                if let Some(raw_b) = db.as_deref() {
                    let _ = crdt_a.import_delta_checked(raw_b);
                }
                if let (Ok(ca), Ok(cb)) = (crdt_a.extract_state(), crdt_b.extract_state()) {
                    assert!(states_match(&ca, &cb));
                }
                if let Ok(snap) = crdt_a.export_snapshot() {
                    let reopened = VaultCrdt::open(&dev_a, Some(&snap)).expect("snapshot roundtrip");
                    if let (Ok(c1), Ok(c2)) = (crdt_a.extract_state(), reopened.extract_state()) {
                        assert!(states_match(&c1, &c2));
                    }
                }
            }
        }
    }
});
