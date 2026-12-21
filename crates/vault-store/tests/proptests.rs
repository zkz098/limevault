use std::fs;

use proptest::prelude::*;
use redb::StorageBackend;
use tempfile::tempdir;
use vault_crypto::LocalDbKey;
use vault_store::{EncryptedPageBackend, normalize_tag};

#[derive(Debug, Clone)]
enum BackendOp {
    Write { offset: u64, data: Vec<u8> },
    Read { offset: u64, len: usize },
    SetLen(u64),
    Reopen,
}

fn backend_op_strategy() -> impl Strategy<Value = BackendOp> {
    // Bias offsets & lengths around 4096-byte page boundaries
    let offset_strat = prop_oneof![
        0u64..=16_384,
        prop_oneof![
            Just(0u64),
            Just(4095),
            Just(4096),
            Just(4097),
            Just(8191),
            Just(8192),
            Just(8193),
        ],
    ];
    let len_strat = prop_oneof![
        0usize..=6000,
        prop_oneof![Just(0usize), Just(1), Just(4095), Just(4096), Just(4097)],
    ];

    prop_oneof![
        4 => (offset_strat.clone(), prop::collection::vec(any::<u8>(), 0..5000))
            .prop_map(|(offset, data)| BackendOp::Write { offset, data }),
        4 => (offset_strat.clone(), len_strat)
            .prop_map(|(offset, len)| BackendOp::Read { offset, len }),
        2 => offset_strat.prop_map(BackendOp::SetLen),
        1 => Just(BackendOp::Reopen),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn encrypted_page_backend_matches_vec_model(
        key_bytes in any::<[u8; 32]>(),
        ops in prop::collection::vec(backend_op_strategy(), 1..40),
    ) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("prop.redb.enc");
        let key = LocalDbKey::from_bytes(key_bytes);

        let mut backend = EncryptedPageBackend::open_or_create(&path, key.clone()).unwrap();
        let mut model: Vec<u8> = Vec::new();

        for op in ops {
            match op {
                BackendOp::Write { offset, data } => {
                    backend.write(offset, &data).unwrap();
                    if !data.is_empty() {
                        let start = offset as usize;
                        let end = start + data.len();
                        if end > model.len() {
                            model.resize(end, 0);
                        }
                        model[start..end].copy_from_slice(&data);
                    }
                    prop_assert_eq!(backend.len().unwrap(), model.len() as u64);
                }
                BackendOp::Read { offset, len } => {
                    let mut buf = vec![0u8; len];
                    let res = backend.read(offset, &mut buf);
                    if len == 0 {
                        prop_assert!(res.is_ok());
                    } else {
                        let end = offset.saturating_add(len as u64);
                        if end > model.len() as u64 {
                            prop_assert!(res.is_err());
                        } else {
                            res.unwrap();
                            let start = offset as usize;
                            prop_assert_eq!(buf.as_slice(), &model[start..start + len]);
                        }
                    }
                }
                BackendOp::SetLen(new_len) => {
                    backend.set_len(new_len).unwrap();
                    model.resize(new_len as usize, 0);
                    prop_assert_eq!(backend.len().unwrap(), model.len() as u64);
                }
                BackendOp::Reopen => {
                    backend.sync_data().unwrap();
                    drop(backend);
                    backend = EncryptedPageBackend::open_or_create(&path, key.clone()).unwrap();
                    prop_assert_eq!(backend.len().unwrap(), model.len() as u64);
                    if !model.is_empty() {
                        let mut all = vec![0u8; model.len()];
                        backend.read(0, &mut all).unwrap();
                        prop_assert_eq!(all, model.clone());
                    }
                }
            }
        }
    }

    #[test]
    fn encrypted_page_backend_detects_single_bit_corruption(
        key_bytes in any::<[u8; 32]>(),
        payload in prop::collection::vec(any::<u8>(), 1..9000),
        corrupt_index in any::<usize>(),
        corrupt_bit in 0u8..8,
    ) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("corrupt.redb.enc");
        let key = LocalDbKey::from_bytes(key_bytes);

        {
            let backend = EncryptedPageBackend::open_or_create(&path, key.clone()).unwrap();
            backend.write(0, &payload).unwrap();
            backend.sync_data().unwrap();
        }

        let mut raw = fs::read(&path).unwrap();
        let header_size = vault_store::encrypted_backend::HEADER_SIZE as usize;
        let idx = corrupt_index % raw.len();
        raw[idx] ^= 1u8 << corrupt_bit;
        fs::write(&path, &raw).unwrap();

        let reopened = EncryptedPageBackend::open_or_create(&path, key);
        match reopened {
            Err(_) => {
                // Header MAC or physical length verification failed immediately
            }
            Ok(backend) => {
                let mut read_buf = vec![0u8; payload.len()];
                let read_res = backend.read(0, &mut read_buf);
                if idx >= header_size {
                    // Corruption landed inside a page slot: reading all pages must fail AEAD auth
                    prop_assert!(read_res.is_err());
                } else if read_res.is_ok() {
                    // Corruption landed in the inactive ping-pong header slot; active slot recovered intact
                    prop_assert_eq!(read_buf, payload);
                }
            }
        }
    }
}

proptest! {
    #[test]
    fn normalize_tag_invariants(raw in ".*") {
        match normalize_tag(&raw) {
            None => {
                prop_assert!(raw.trim().is_empty());
            }
            Some((norm, display)) => {
                prop_assert!(!norm.is_empty());
                prop_assert!(!display.is_empty());
                prop_assert_eq!(display.as_str(), display.trim());
                let lower = display.to_lowercase();
                prop_assert_eq!(norm.as_str(), lower.as_str());
                // Idempotent on normalized display output
                prop_assert_eq!(normalize_tag(&display), Some((norm, display)));
            }
        }
    }
}

proptest! {
    #[test]
    fn bruteforce_backoff_monotonic_capped_and_overflow_safe(
        enabled in any::<bool>(),
        max_attempts in any::<u32>(),
        base_backoff_secs in any::<u64>(),
        max_backoff_secs in any::<u64>(),
        a1 in 0u32..100,
        delta in 0u32..50,
    ) {
        use vault_store::bruteforce::{BruteForcePolicy, compute_backoff_secs};

        let policy = BruteForcePolicy {
            enabled,
            max_attempts,
            base_backoff_secs,
            max_backoff_secs,
        };
        let norm = policy.normalized();
        prop_assert!((2..=50).contains(&norm.max_attempts));
        prop_assert!((5..=3600).contains(&norm.base_backoff_secs));
        prop_assert!(norm.max_backoff_secs >= norm.base_backoff_secs);
        prop_assert!(norm.max_backoff_secs <= 86_400);

        let a2 = a1.saturating_add(delta);
        let b1 = compute_backoff_secs(policy, a1);
        let b2 = compute_backoff_secs(policy, a2);
        prop_assert!(b1 <= b2);
        prop_assert!(b2 <= norm.max_backoff_secs);
        if !enabled || a1 < norm.max_attempts {
            prop_assert_eq!(b1, 0);
        } else {
            prop_assert!(b1 >= norm.base_backoff_secs);
        }
    }

    #[test]
    fn perceptual_hash_metric_and_bytes_roundtrip(
        a_d in any::<u64>(),
        a_p in any::<u64>(),
        b_d in any::<u64>(),
        b_p in any::<u64>(),
        c_d in any::<u64>(),
        c_p in any::<u64>(),
    ) {
        use vault_store::PerceptualHash;

        let a = PerceptualHash { dhash: a_d, phash: a_p };
        let b = PerceptualHash { dhash: b_d, phash: b_p };
        let c = PerceptualHash { dhash: c_d, phash: c_p };

        prop_assert_eq!(PerceptualHash::from_bytes(&a.to_bytes()), a);
        prop_assert_eq!(a.dhash_distance(a), 0);
        prop_assert_eq!(a.phash_distance(a), 0);
        prop_assert_eq!(a.dhash_distance(b), b.dhash_distance(a));
        prop_assert_eq!(a.phash_distance(b), b.phash_distance(a));
        prop_assert!(a.dhash_distance(b) <= 64);
        prop_assert!(a.phash_distance(b) <= 64);
        prop_assert!(a.dhash_distance(c) <= a.dhash_distance(b) + b.dhash_distance(c));
        prop_assert!(a.phash_distance(c) <= a.phash_distance(b) + b.phash_distance(c));
    }
}
