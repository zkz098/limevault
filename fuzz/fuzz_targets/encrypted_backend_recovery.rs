#![no_main]

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use redb::StorageBackend;
use vault_crypto::LocalDbKey;
use vault_store::EncryptedPageBackend;

#[derive(Debug, Arbitrary)]
enum BackendFuzzOp {
    SetLen(u16),
    Write { offset: u16, data: Vec<u8> },
    Read { offset: u16, len: u16 },
    Sync,
    AppendJunkTail(Vec<u8>),
    Reopen,
}

#[derive(Debug, Arbitrary)]
struct BackendFuzzInput {
    ops: Vec<BackendFuzzOp>,
}

fuzz_target!(|input: BackendFuzzInput| {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let db_path = dir.path().join("vault.db");
    let key = LocalDbKey::from_bytes([0x55; 32]);
    let Ok(mut backend) = EncryptedPageBackend::open_or_create(&db_path, key.clone()) else {
        return;
    };

    for op in input.ops.iter().take(16) {
        match op {
            BackendFuzzOp::SetLen(len) => {
                let capped = u64::from(*len).min(32 * 1024);
                let _ = backend.set_len(capped);
            }
            BackendFuzzOp::Write { offset, data } => {
                let capped_len = data.len().min(4096);
                let cur_len = backend.len().unwrap_or(0);
                if u64::from(*offset).saturating_add(capped_len as u64) <= cur_len {
                    let _ = backend.write(u64::from(*offset), &data[..capped_len]);
                }
            }
            BackendFuzzOp::Read { offset, len } => {
                let cur_len = backend.len().unwrap_or(0);
                let capped_len = usize::from(*len).min(4096);
                if u64::from(*offset).saturating_add(capped_len as u64) <= cur_len {
                    let mut buf = vec![0u8; capped_len];
                    let _ = backend.read(u64::from(*offset), &mut buf);
                }
            }
            BackendFuzzOp::Sync => {
                let _ = backend.sync_data();
            }
            BackendFuzzOp::AppendJunkTail(junk) => {
                let expected = backend.len().unwrap_or(0);
                drop(backend);
                if let Ok(mut f) = OpenOptions::new().write(true).open(&db_path) {
                    let _ = f.seek(SeekFrom::End(0));
                    let _ = f.write_all(&junk[..junk.len().min(256)]);
                }
                let Ok(reopened) = EncryptedPageBackend::open_or_create(&db_path, key.clone())
                else {
                    return;
                };
                assert_eq!(reopened.len().unwrap_or(0), expected);
                backend = reopened;
            }
            BackendFuzzOp::Reopen => {
                let expected = backend.len().unwrap_or(0);
                drop(backend);
                let Ok(reopened) = EncryptedPageBackend::open_or_create(&db_path, key.clone())
                else {
                    return;
                };
                assert_eq!(reopened.len().unwrap_or(0), expected);
                backend = reopened;
            }
        }
    }
});
