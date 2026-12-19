//! Pure-Rust cryptographic core for Private Vault.
//!
//! Zero filesystem or network I/O: handles Argon2id key derivation, recovery-key wrapping,
//! domain-separated subkey derivation, and random-access chunked XChaCha20-Poly1305 AEAD.

pub mod chunk;
pub mod error;
pub mod header;
pub mod keys;

pub use chunk::{
    AEAD_TAG_LEN, ChunkSource, DEFAULT_CHUNK_SIZE, DEFAULT_STREAM_CACHE_CHUNKS,
    EncryptedChunkStream, FileCryptoContext, decrypt_chunk, encrypt_chunk,
};
pub use error::CryptoError;
pub use header::{Argon2Params, KeySlot, VaultHeader};
pub use keys::{
    ChunkIdKey, FileDek, KeyEncryptionKey, LocalDbKey, MetaLogKey, RecoveryKey, VaultKeys,
    VaultMasterKey, random_bytes_16, random_bytes_32, random_nonce_24,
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
}
