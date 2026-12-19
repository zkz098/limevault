use std::io::{Cursor, Read, Seek, SeekFrom};

use proptest::prelude::*;
use vault_crypto::{
    Argon2Params, ChunkSource, CryptoError, EncryptedChunkStream, FileCryptoContext, FileDek,
    RecoveryKey, VaultHeader, decrypt_chunk, encrypt_chunk,
};

struct MemChunks(Vec<Vec<u8>>);

impl ChunkSource for MemChunks {
    fn read_ciphertext_chunk(&self, chunk_index: u64) -> Result<Vec<u8>, CryptoError> {
        self.0
            .get(chunk_index as usize)
            .cloned()
            .ok_or_else(|| CryptoError::ChunkSource {
                chunk_index,
                reason: "out of bounds".into(),
            })
    }
}

#[derive(Debug, Clone)]
enum StreamOp {
    SeekStart(u64),
    SeekCurrent(i64),
    SeekEnd(i64),
    Read(usize),
}

fn stream_op_strategy(max_pos: u64) -> impl Strategy<Value = StreamOp> {
    let bound = max_pos.saturating_add(64) as i64;
    prop_oneof![
        (0u64..=max_pos.saturating_add(64)).prop_map(StreamOp::SeekStart),
        (-bound..=bound).prop_map(StreamOp::SeekCurrent),
        (-bound..=bound).prop_map(StreamOp::SeekEnd),
        (0usize..=1024).prop_map(StreamOp::Read),
    ]
}

proptest! {
    #[test]
    fn recovery_key_display_roundtrips_with_case_and_separators(
        raw in any::<[u8; 32]>(),
        lowercase in any::<bool>(),
        insert_spaces in any::<bool>(),
    ) {
        let key = RecoveryKey::from_bytes(raw);
        let mut display = key.to_display_string();
        if lowercase {
            display = display.to_lowercase();
        }
        if insert_spaces {
            display = display.replace('-', " - 	");
        }
        let parsed = RecoveryKey::from_display_string(&display).expect("valid recovery string");
        prop_assert_eq!(parsed.as_bytes(), key.as_bytes());
    }

    #[test]
    fn recovery_key_arbitrary_input_never_panics(input in ".*") {
        let _ = RecoveryKey::from_display_string(&input);
    }

    #[test]
    fn header_from_bytes_arbitrary_input_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = VaultHeader::from_bytes(&bytes);
    }

    #[test]
    fn chunk_stream_matches_cursor_model(
        plain in prop::collection::vec(any::<u8>(), 0..6000),
        chunk_size in 1u32..=1500,
        cache_cap in 1usize..=6,
        vault_id in any::<[u8; 16]>(),
        file_id in any::<[u8; 16]>(),
        dek in any::<[u8; 32]>(),
        nonce_prefix in any::<[u8; 16]>(),
        ops in prop::collection::vec(stream_op_strategy(6000), 1..60),
    ) {
        let ctx = FileCryptoContext {
            vault_id,
            file_id,
            dek: FileDek::from_bytes(dek),
            nonce_prefix,
            chunk_size,
            plain_size: plain.len() as u64,
        };
        let chunk_count = ctx.chunk_count().unwrap();
        let mut cipher_chunks = Vec::with_capacity(chunk_count as usize);
        for (idx, slice) in plain.chunks(chunk_size as usize).enumerate() {
            let is_final = (idx as u64) + 1 == chunk_count;
            cipher_chunks.push(encrypt_chunk(&ctx, idx as u64, is_final, slice).unwrap());
        }

        let mut stream = EncryptedChunkStream::with_cache_capacity(
            ctx,
            MemChunks(cipher_chunks),
            cache_cap,
        )
        .unwrap();
        let mut model = Cursor::new(plain.as_slice());

        for op in ops {
            match op {
                StreamOp::SeekStart(pos) => {
                    let s = stream.seek(SeekFrom::Start(pos));
                    let m = model.seek(SeekFrom::Start(pos));
                    prop_assert_eq!(s.is_ok(), m.is_ok());
                    if let (Ok(sp), Ok(mp)) = (s, m) {
                        prop_assert_eq!(sp, mp);
                    }
                }
                StreamOp::SeekCurrent(delta) => {
                    let s = stream.seek(SeekFrom::Current(delta));
                    let m = model.seek(SeekFrom::Current(delta));
                    prop_assert_eq!(s.is_ok(), m.is_ok());
                    if let (Ok(sp), Ok(mp)) = (s, m) {
                        prop_assert_eq!(sp, mp);
                    }
                }
                StreamOp::SeekEnd(delta) => {
                    let s = stream.seek(SeekFrom::End(delta));
                    let m = model.seek(SeekFrom::End(delta));
                    prop_assert_eq!(s.is_ok(), m.is_ok());
                    if let (Ok(sp), Ok(mp)) = (s, m) {
                        prop_assert_eq!(sp, mp);
                    }
                }
                StreamOp::Read(len) => {
                    let pos_before = stream.position();
                    prop_assert_eq!(pos_before, model.position());

                    let mut got = vec![0u8; len];
                    let n = stream.read(&mut got).unwrap();

                    if len == 0 || pos_before >= plain.len() as u64 {
                        prop_assert_eq!(n, 0);
                    } else {
                        prop_assert!(n > 0);
                        prop_assert!(n <= len);
                    }

                    let mut expected = vec![0u8; n];
                    model.read_exact(&mut expected).unwrap();
                    prop_assert_eq!(&got[..n], &expected[..]);
                    prop_assert_eq!(stream.position(), model.position());
                }
            }
        }
    }

    #[test]
    fn chunk_aead_rejects_bitflips_and_aad_mutations(
        plain in prop::collection::vec(any::<u8>(), 0..1024),
        chunk_index in any::<u64>(),
        is_final in any::<bool>(),
        vault_id in any::<[u8; 16]>(),
        file_id in any::<[u8; 16]>(),
        dek in any::<[u8; 32]>(),
        nonce_prefix in any::<[u8; 16]>(),
        bit_pos in any::<usize>(),
    ) {
        let ctx = FileCryptoContext {
            vault_id,
            file_id,
            dek: FileDek::from_bytes(dek),
            nonce_prefix,
            chunk_size: 1024,
            plain_size: plain.len() as u64,
        };
        let ct = encrypt_chunk(&ctx, chunk_index, is_final, &plain).unwrap();
        let pt = decrypt_chunk(&ctx, chunk_index, is_final, &ct).unwrap();
        prop_assert_eq!(pt.as_slice(), plain.as_slice());

        // Single bit flip anywhere in ciphertext or tag must fail
        let byte_idx = bit_pos % ct.len();
        let bit_mask = 1u8 << ((bit_pos / ct.len()) % 8);
        let mut flipped = ct.clone();
        flipped[byte_idx] ^= bit_mask;
        prop_assert!(matches!(
            decrypt_chunk(&ctx, chunk_index, is_final, &flipped),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Flipping is_final flag must fail
        prop_assert!(matches!(
            decrypt_chunk(&ctx, chunk_index, !is_final, &ct),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Changing chunk_index must fail
        prop_assert!(matches!(
            decrypt_chunk(&ctx, chunk_index.wrapping_add(1), is_final, &ct),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Changing file_id must fail
        let mut other_ctx = ctx.clone();
        other_ctx.file_id[0] ^= 0x01;
        prop_assert!(matches!(
            decrypt_chunk(&other_ctx, chunk_index, is_final, &ct),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn header_roundtrip_and_unlock_with_fast_kdf(
        password in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let (header, keys, recovery) =
            VaultHeader::create(&password, Argon2Params::fast_for_tests()).unwrap();
        let raw = header.to_bytes().unwrap();
        let parsed = VaultHeader::from_bytes(&raw).unwrap();
        prop_assert_eq!(&header, &parsed);

        let unlocked = parsed.unlock_with_password(&password).unwrap();
        prop_assert_eq!(unlocked.vmk().as_bytes(), keys.vmk().as_bytes());
        let unlocked_rec = parsed.unlock_with_recovery_key(&recovery).unwrap();
        prop_assert_eq!(unlocked_rec.vmk().as_bytes(), keys.vmk().as_bytes());
    }

    #[test]
    fn shamir_split_combine_roundtrip_arbitrary_keys(
        secret in any::<[u8; 32]>(),
        threshold in 2u8..=5u8,
        extra in 0u8..=4u8,
    ) {
        let total = threshold + extra;
        let key = vault_crypto::RecoveryKey::from_bytes(secret);
        let shares = vault_crypto::split_recovery_key(&key, threshold, total).unwrap();
        prop_assert_eq!(shares.len(), total as usize);

        // Take the last `threshold` shares and roundtrip through display strings
        let subset: Vec<vault_crypto::RecoveryShare> = shares
            .iter()
            .rev()
            .take(threshold as usize)
            .map(|s| vault_crypto::RecoveryShare::from_display_string(&s.to_display_string()).unwrap())
            .collect();
        let recovered = vault_crypto::combine_recovery_shares(&subset).unwrap();
        prop_assert_eq!(recovered.as_bytes(), key.as_bytes());
    }
}
