//! Pure-Rust cryptographic core for LimeVault.
//!
//! Zero filesystem or network I/O: handles Argon2id key derivation, recovery-key wrapping,
//! domain-separated subkey derivation, and random-access chunked XChaCha20-Poly1305 AEAD.

pub mod chunk;
pub mod error;
pub mod header;
mod header_aead;
pub mod keys;
pub mod otp;
pub mod password_gen;
pub mod shamir;

pub use chunk::{
    AEAD_TAG_LEN, ChunkSource, DEFAULT_CHUNK_SIZE, DEFAULT_STREAM_CACHE_BYTES,
    DEFAULT_STREAM_CACHE_CHUNKS, EncryptedChunkStream, FileChunkCipher, FileCryptoContext,
    LARGE_CHUNK_SIZE, MAX_CHUNK_SIZE, MEDIUM_CHUNK_SIZE, cache_chunks_for_budget, decrypt_chunk,
    encrypt_chunk, select_chunk_size,
};
pub use error::CryptoError;
pub use header::{
    Argon2Params, ExtraKeySlot, ExtraSlotKind, HEADER_VERSION_V1, HEADER_VERSION_V2, KeySlot,
    VaultHeader, generate_keyfile_bytes,
};
pub use keys::{
    ChunkIdKey, FileDek, KeyEncryptionKey, LocalDbKey, MetaLogKey, PackIndexKey, RecoveryKey,
    VaultKeys, VaultMasterKey, fill_random_bytes, random_bytes_16, random_bytes_32,
    random_nonce_24,
};
pub use otp::{
    OtpAlgorithm, OtpConfig, OtpKind, TotpCode, build_otpauth_uri, generate_hotp, generate_totp_at,
    generate_totp_now, normalize_base32_secret, parse_otpauth_uri,
};
pub use password_gen::{
    PasswordGenOptions, PasswordStrength, estimate_password_strength, generate_passphrase,
    generate_password,
};
pub use shamir::{
    MAX_RECOVERY_SHARES, MIN_RECOVERY_THRESHOLD, RecoveryShare, combine_recovery_shares,
    split_recovery_key,
};

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, SeekFrom};

    use super::*;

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

    #[test]
    fn header_create_unlock_recovery_and_rewrap() {
        let (mut header, keys, recovery) =
            VaultHeader::create(b"correct-horse-battery", Argon2Params::fast_for_tests())
                .expect("create header");

        // Roundtrip serialization
        let raw = header.to_bytes().expect("serialize");
        let parsed = VaultHeader::from_bytes(&raw).expect("deserialize");
        assert_eq!(header, parsed);

        // Correct password unlocks identical VMK & subkeys
        let unlocked = parsed
            .unlock_with_password(b"correct-horse-battery")
            .expect("unlock password");
        assert_eq!(unlocked.vmk().as_bytes(), keys.vmk().as_bytes());
        assert_eq!(
            unlocked.local_db_key().as_bytes(),
            keys.local_db_key().as_bytes()
        );

        // Wrong password must fail
        assert!(matches!(
            parsed.unlock_with_password(b"wrong-password"),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Recovery key display/parse & unlock
        let display = recovery.to_display_string();
        let parsed_recovery =
            RecoveryKey::from_display_string(&display.to_lowercase()).expect("parse recovery");
        let unlocked_rec = parsed
            .unlock_with_recovery_key(&parsed_recovery)
            .expect("unlock recovery");
        assert_eq!(unlocked_rec.vmk().as_bytes(), keys.vmk().as_bytes());

        // Password change without re-encrypting vault data
        header
            .rewrap_password(
                keys.vmk(),
                b"new-strong-pass",
                Argon2Params::fast_for_tests(),
            )
            .expect("rewrap");
        assert!(
            header
                .unlock_with_password(b"correct-horse-battery")
                .is_err()
        );
        let unlocked_new = header
            .unlock_with_password(b"new-strong-pass")
            .expect("unlock new password");
        assert_eq!(unlocked_new.vmk().as_bytes(), keys.vmk().as_bytes());
        // Recovery key still works after password rotation
        assert!(header.unlock_with_recovery_key(&recovery).is_ok());
    }

    #[test]
    fn chunked_stream_random_seek_and_full_read() {
        let plain: Vec<u8> = (0..5000u32)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let chunk_size = 1024u32;
        let ctx = FileCryptoContext {
            vault_id: random_bytes_16(),
            file_id: random_bytes_16(),
            dek: FileDek::generate(),
            nonce_prefix: random_bytes_16(),
            chunk_size,
            plain_size: plain.len() as u64,
        };

        let chunk_count = ctx.chunk_count().unwrap();
        assert_eq!(chunk_count, 5);

        let mut cipher_chunks = Vec::new();
        for (idx, slice) in plain.chunks(chunk_size as usize).enumerate() {
            let is_final = (idx as u64) + 1 == chunk_count;
            cipher_chunks.push(encrypt_chunk(&ctx, idx as u64, is_final, slice).unwrap());
        }

        let mut stream =
            EncryptedChunkStream::with_cache_capacity(ctx, MemChunks(cipher_chunks), 2).unwrap();

        // Full sequential read
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        assert_eq!(out, plain);

        // Random seeks across chunk boundaries (forward, backward, from end)
        for &(offset, len) in &[
            (4900u64, 100usize),
            (1020, 16),
            (0, 50),
            (2048, 1500),
            (4999, 10),
        ] {
            stream.seek(SeekFrom::Start(offset)).unwrap();
            let mut buf = vec![0u8; len];
            let n = stream.read(&mut buf).unwrap();
            let expected_end = ((offset as usize) + n).min(plain.len());
            assert_eq!(&buf[..n], &plain[offset as usize..expected_end]);
        }

        // SeekFrom::End
        stream.seek(SeekFrom::End(-32)).unwrap();
        let mut tail = [0u8; 32];
        stream.read_exact(&mut tail).unwrap();
        assert_eq!(&tail[..], &plain[plain.len() - 32..]);

        // Negative seek fails
        assert!(stream.seek(SeekFrom::Start(0)).is_ok());
        assert!(stream.seek(SeekFrom::Current(-1)).is_err());
    }

    #[test]
    fn empty_file_stream_works() {
        let ctx = FileCryptoContext {
            vault_id: random_bytes_16(),
            file_id: random_bytes_16(),
            dek: FileDek::generate(),
            nonce_prefix: random_bytes_16(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            plain_size: 0,
        };
        let mut stream = EncryptedChunkStream::new(ctx, MemChunks(vec![])).unwrap();
        let mut buf = Vec::new();
        assert_eq!(stream.read_to_end(&mut buf).unwrap(), 0);
    }

    #[test]
    fn detects_tamper_reorder_truncation_and_cross_file_swap() {
        let ctx = FileCryptoContext {
            vault_id: random_bytes_16(),
            file_id: random_bytes_16(),
            dek: FileDek::generate(),
            nonce_prefix: random_bytes_16(),
            chunk_size: 64,
            plain_size: 128,
        };
        let c0 = encrypt_chunk(&ctx, 0, false, &[0xAA; 64]).unwrap();
        let c1 = encrypt_chunk(&ctx, 1, true, &[0xBB; 64]).unwrap();

        // 1. Single bit flip fails authentication
        let mut flipped = c0.clone();
        flipped[10] ^= 0x01;
        assert!(matches!(
            decrypt_chunk(&ctx, 0, false, &flipped),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 2. Reordering chunk 1 into position 0 fails
        assert!(matches!(
            decrypt_chunk(&ctx, 0, false, &c1),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 3. Truncation attack (treating non-final chunk 0 as final) fails
        assert!(matches!(
            decrypt_chunk(&ctx, 0, true, &c0),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 4. Cross-file swap (even if somehow same DEK & nonce_prefix, different file_id) fails
        let mut other_ctx = ctx.clone();
        other_ctx.file_id = random_bytes_16();
        assert!(matches!(
            decrypt_chunk(&other_ctx, 0, false, &c0),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn header_v1_backward_compat_and_upgrade_to_v2_with_keyfile_and_rotation() {
        let (mut v1, keys, old_recovery) =
            VaultHeader::create_v1(b"legacy-pass", Argon2Params::fast_for_tests()).unwrap();
        assert_eq!(v1.version, HEADER_VERSION_V1);

        let v1_bytes = v1.to_bytes().unwrap();
        assert_eq!(&v1_bytes[..6], b"LVLT\x00\x01");
        let parsed_v1 = VaultHeader::from_bytes(&v1_bytes).unwrap();
        assert_eq!(parsed_v1, v1);
        assert_eq!(
            parsed_v1
                .unlock_with_password(b"legacy-pass")
                .unwrap()
                .vmk()
                .as_bytes(),
            keys.vmk().as_bytes()
        );

        // Rotate recovery key on v1 header
        let new_recovery = v1.rotate_recovery_key(keys.vmk()).unwrap();
        assert!(v1.unlock_with_recovery_key(&old_recovery).is_err());
        assert_eq!(
            v1.unlock_with_recovery_key(&new_recovery)
                .unwrap()
                .vmk()
                .as_bytes(),
            keys.vmk().as_bytes()
        );

        // Adding a keyfile upgrades header seamlessly from v1 -> v2 without re-entering password
        let kf_bytes = generate_keyfile_bytes();
        let slot_id = v1
            .add_keyfile_slot(keys.vmk(), "USB Key", &kf_bytes)
            .unwrap();
        assert_eq!(v1.version, HEADER_VERSION_V2);
        assert!(v1.has_keyfile_slots());

        // Add an extra password slot too
        let pw_slot_id = v1
            .add_password_slot(
                keys.vmk(),
                "Backup PW",
                b"backup-pass-123",
                Argon2Params::fast_for_tests(),
            )
            .unwrap();

        let v2_bytes = v1.to_bytes().unwrap();
        assert_eq!(&v2_bytes[..6], b"LVLT\x00\x02");
        let mut parsed_v2 = VaultHeader::from_bytes(&v2_bytes).unwrap();
        assert_eq!(parsed_v2, v1);

        // Primary password, extra password, new recovery key, and keyfile all unlock identical VMK
        assert_eq!(
            parsed_v2
                .unlock_with_password(b"legacy-pass")
                .unwrap()
                .vmk()
                .as_bytes(),
            keys.vmk().as_bytes()
        );
        assert_eq!(
            parsed_v2
                .unlock_with_password(b"backup-pass-123")
                .unwrap()
                .vmk()
                .as_bytes(),
            keys.vmk().as_bytes()
        );
        assert_eq!(
            parsed_v2
                .unlock_with_keyfile_bytes(&kf_bytes)
                .unwrap()
                .vmk()
                .as_bytes(),
            keys.vmk().as_bytes()
        );
        assert!(
            parsed_v2
                .unlock_with_keyfile_bytes(b"wrong-keyfile")
                .is_err()
        );

        // Revoking keyfile & extra password slots works cleanly
        assert!(parsed_v2.remove_extra_slot(&slot_id));
        assert!(!parsed_v2.has_keyfile_slots());
        assert!(parsed_v2.unlock_with_keyfile_bytes(&kf_bytes).is_err());

        assert!(parsed_v2.remove_extra_slot(&pw_slot_id));
        assert!(parsed_v2.unlock_with_password(b"backup-pass-123").is_err());
        assert!(parsed_v2.unlock_with_password(b"legacy-pass").is_ok());
    }

    #[test]
    fn fido2_hmac_secret_slot_enroll_unlock_and_revoke() {
        let (mut header, keys, _) =
            VaultHeader::create(b"master-pw", Argon2Params::fast_for_tests()).unwrap();
        assert!(!header.has_fido2_slots());

        let cred_id = vec![0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02];
        let salt = random_bytes_32();
        let hmac_secret = random_bytes_32();

        let slot_id = header
            .add_fido2_slot(
                keys.vmk(),
                "YubiKey 5C",
                "limevault.local",
                cred_id.clone(),
                salt,
                &hmac_secret,
            )
            .unwrap();
        assert!(header.has_fido2_slots());

        let raw = header.to_bytes().unwrap();
        let mut parsed = VaultHeader::from_bytes(&raw).unwrap();
        assert!(parsed.has_fido2_slots());

        let unlocked = parsed
            .unlock_with_fido2_secret(&cred_id, &hmac_secret)
            .expect("unlock fido2");
        assert_eq!(unlocked.vmk().as_bytes(), keys.vmk().as_bytes());

        // Wrong secret or wrong credential_id must fail
        let wrong_secret = [0x11u8; 32];
        assert!(matches!(
            parsed.unlock_with_fido2_secret(&cred_id, &wrong_secret),
            Err(CryptoError::AuthenticationFailed)
        ));
        assert!(matches!(
            parsed.unlock_with_fido2_secret(b"other-cred", &hmac_secret),
            Err(CryptoError::AuthenticationFailed)
        ));

        assert!(parsed.remove_extra_slot(&slot_id));
        assert!(!parsed.has_fido2_slots());
        assert!(
            parsed
                .unlock_with_fido2_secret(&cred_id, &hmac_secret)
                .is_err()
        );
    }

    #[test]
    fn dynamic_chunk_size_selection_and_stream_cache_budget() {
        assert_eq!(
            select_chunk_size(None, "application/octet-stream"),
            DEFAULT_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(128 * 1024), "image/jpeg"),
            DEFAULT_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(600 * 1024), "image/jpeg"),
            MEDIUM_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(4 * 1024 * 1024), "image/jpeg"),
            LARGE_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(4 * 1024 * 1024), "video/mp4"),
            MEDIUM_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(4 * 1024 * 1024), "audio/flac"),
            MEDIUM_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(4 * 1024 * 1024), "application/pdf"),
            MEDIUM_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(32 * 1024 * 1024), "video/mp4"),
            LARGE_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(32 * 1024 * 1024), "application/octet-stream"),
            MAX_CHUNK_SIZE
        );
        assert_eq!(
            select_chunk_size(Some(256 * 1024 * 1024), "video/mp4"),
            MAX_CHUNK_SIZE
        );

        assert_eq!(
            cache_chunks_for_budget(DEFAULT_CHUNK_SIZE, DEFAULT_STREAM_CACHE_BYTES, 1, 4),
            4
        );
        assert_eq!(
            cache_chunks_for_budget(MEDIUM_CHUNK_SIZE, DEFAULT_STREAM_CACHE_BYTES, 1, 4),
            4
        );
        assert_eq!(
            cache_chunks_for_budget(LARGE_CHUNK_SIZE, DEFAULT_STREAM_CACHE_BYTES, 1, 4),
            2
        );
        assert_eq!(
            cache_chunks_for_budget(MAX_CHUNK_SIZE, DEFAULT_STREAM_CACHE_BYTES, 1, 4),
            1
        );

        for (cs, expected_cap) in [
            (DEFAULT_CHUNK_SIZE, 4),
            (MEDIUM_CHUNK_SIZE, 4),
            (LARGE_CHUNK_SIZE, 2),
            (MAX_CHUNK_SIZE, 1),
        ] {
            let ctx = FileCryptoContext {
                vault_id: random_bytes_16(),
                file_id: random_bytes_16(),
                dek: FileDek::generate(),
                nonce_prefix: random_bytes_16(),
                chunk_size: cs,
                plain_size: 0,
            };
            let stream = EncryptedChunkStream::new(ctx, MemChunks(vec![])).unwrap();
            assert_eq!(stream.cache_capacity(), expected_cap);
        }
    }

    #[test]
    fn header_rejects_unbounded_argon2_and_malformed_fido2() {
        let bad_high = Argon2Params {
            m_cost_kib: u32::MAX,
            t_cost: 3,
            p_cost: 4,
        };
        assert!(VaultHeader::create(b"pw", bad_high).is_err());

        let bad_low = Argon2Params {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(VaultHeader::create(b"pw", bad_low).is_err());

        let bad_t = Argon2Params {
            m_cost_kib: 4096,
            t_cost: 999,
            p_cost: 1,
        };
        assert!(VaultHeader::create(b"pw", bad_t).is_err());

        // Valid header tampered on wire with extreme Argon2 cost must fail from_bytes
        let (mut hdr, keys, _) =
            VaultHeader::create(b"pw", Argon2Params::fast_for_tests()).unwrap();
        hdr.argon2.m_cost_kib = 2 * 1024 * 1024;
        let bytes = hdr.to_bytes().unwrap();
        assert!(VaultHeader::from_bytes(&bytes).is_err());

        // Tampered extra password slot must also fail from_bytes
        let (mut hdr2, _, _) = VaultHeader::create(b"pw", Argon2Params::fast_for_tests()).unwrap();
        hdr2.add_password_slot(keys.vmk(), "extra", b"pw2", Argon2Params::fast_for_tests())
            .unwrap();
        if let ExtraSlotKind::Password { argon2, .. } = &mut hdr2.extra_slots[0].kind {
            argon2.t_cost = 999;
        }
        let bytes2 = hdr2.to_bytes().unwrap();
        assert!(VaultHeader::from_bytes(&bytes2).is_err());

        // Tampered FIDO2 rp_id with newline must be rejected on parse
        let (mut hdr3, _, _) = VaultHeader::create(b"pw", Argon2Params::fast_for_tests()).unwrap();
        hdr3.add_fido2_slot(
            keys.vmk(),
            "key",
            "limevault.local",
            vec![1, 2, 3],
            [7u8; 32],
            &[8u8; 32],
        )
        .unwrap();
        if let ExtraSlotKind::Fido2HmacSecret { rp_id, .. } = &mut hdr3.extra_slots[0].kind {
            *rp_id = "limevault.local\ninjected".into();
        }
        let bytes3 = hdr3.to_bytes().unwrap();
        assert!(VaultHeader::from_bytes(&bytes3).is_err());
    }

    #[test]
    fn pack_index_key_is_deterministic_and_domain_separated() {
        let vmk = VaultMasterKey::from_bytes([0x42; 32]);
        let keys1 = VaultKeys::derive_from_vmk(vmk.clone());
        let keys2 = VaultKeys::derive_from_vmk(vmk);
        assert_eq!(
            keys1.pack_index_key().as_bytes(),
            keys2.pack_index_key().as_bytes()
        );
        assert_ne!(
            keys1.pack_index_key().as_bytes(),
            keys1.local_db_key().as_bytes()
        );
        assert_ne!(
            keys1.pack_index_key().as_bytes(),
            keys1.chunk_id_key().as_bytes()
        );
        assert_ne!(
            keys1.pack_index_key().as_bytes(),
            keys1.meta_log_key().as_bytes()
        );
    }
}
