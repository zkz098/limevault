//! Pure-Rust encrypted storage engine for Private Vault.
//!
//! Combines a page-level AEAD-encrypted `redb` database (`EncryptedPageBackend`)
//! with an immutable content-addressed encrypted chunk store (`ChunkStore`).

pub mod cas;
pub mod encrypted_backend;
pub mod error;
pub mod model;
pub mod organize;
pub mod sync_support;
pub mod tables;
pub mod util;
pub mod vault;
pub mod verify;

pub use cas::{CasFileChunkSource, ChunkStore, encode_hex};
pub use encrypted_backend::EncryptedPageBackend;
pub use error::StoreError;
pub use model::{
    AlbumRecord, DerivativeInput, EncryptedAssetRef, FileAnnotation, FileRecord, ImportOptions,
    MediaMeta, TagSummary, VaultStats, VerifyFailure, VerifyReport,
};
pub use organize::{BatchCommitEntry, normalize_tag};
pub use util::guess_mime;
pub use vault::Vault;

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};

    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    #[test]
    fn encrypted_redb_hides_metadata_and_detects_tampering() {
        let dir = tempdir().unwrap();
        let secret_filename = "ULTRA_SECRET_PASSPORT_2026_SCAN.jpg";

        {
            let (vault, _rec) =
                Vault::init(dir.path(), b"master-pass", Argon2Params::fast_for_tests()).unwrap();
            vault
                .import_reader(
                    format!("/private/{secret_filename}"),
                    "image/jpeg",
                    &b"fake jpeg payload bytes"[..],
                )
                .unwrap();
        }

        // 1. Verify secret filename NEVER appears in plaintext inside index.redb.enc
        let db_path = dir.path().join("index.redb.enc");
        let raw_db = fs::read(&db_path).unwrap();
        assert!(
            !raw_db
                .windows(secret_filename.len())
                .any(|w| w == secret_filename.as_bytes()),
            "plaintext metadata leaked into index.redb.enc!"
        );

        // 2. Flip a single bit inside an encrypted DB page and verify opening fails
        let mut tampered_db = raw_db.clone();
        let target_offset = encrypted_backend::HEADER_SIZE as usize + 128;
        assert!(tampered_db.len() > target_offset);
        tampered_db[target_offset] ^= 0x80;
        fs::write(&db_path, &tampered_db).unwrap();

        assert!(
            Vault::open_with_password(dir.path(), b"master-pass").is_err(),
            "tampered DB page must fail authentication"
        );

        // 3. Restore DB, flip a bit in DB header MAC, and verify opening fails
        let mut header_tampered = raw_db;
        header_tampered[50] ^= 0x01;
        fs::write(&db_path, &header_tampered).unwrap();
        assert!(
            Vault::open_with_password(dir.path(), b"master-pass").is_err(),
            "tampered DB header must fail authentication"
        );
    }

    #[test]
    fn vault_import_stream_seek_export_verify_and_delete() {
        let dir = tempdir().unwrap();
        let (vault, _rec) =
            Vault::init(dir.path(), b"pass123", Argon2Params::fast_for_tests()).unwrap();

        // Import an empty file and a multi-chunk (~700 KiB) binary file
        let empty_rec = vault
            .import_reader("/empty.bin", "application/octet-stream", &[][..])
            .unwrap();
        assert_eq!(empty_rec.plain_size, 0);
        assert!(empty_rec.chunks.is_empty());

        let big_payload: Vec<u8> = (0..(700 * 1024u32))
            .map(|i| (i.wrapping_mul(131).wrapping_add(7) & 0xff) as u8)
            .collect();
        let big_rec = vault
            .import_reader("/videos/clip.mp4", "video/mp4", big_payload.as_slice())
            .unwrap();
        assert_eq!(big_rec.plain_size, big_payload.len() as u64);
        assert_eq!(big_rec.chunks.len(), 3); // 256K + 256K + 188K

        // Random seek via memory-only EncryptedChunkStream
        let mut stream = vault.open_stream(big_rec.uuid()).unwrap();
        stream.seek(SeekFrom::Start(300_000)).unwrap();
        let mut slice = vec![0u8; 4096];
        stream.read_exact(&mut slice).unwrap();
        assert_eq!(&slice[..], &big_payload[300_000..304_096]);

        stream.seek(SeekFrom::End(-128)).unwrap();
        let mut tail = [0u8; 128];
        stream.read_exact(&mut tail).unwrap();
        assert_eq!(&tail[..], &big_payload[big_payload.len() - 128..]);

        // Export and compare byte-for-byte
        let export_path = dir.path().join("exported.mp4");
        let written = vault.export_file(big_rec.uuid(), &export_path).unwrap();
        assert_eq!(written, big_payload.len() as u64);
        assert_eq!(fs::read(&export_path).unwrap(), big_payload);

        // Full integrity verification passes
        let report = vault.verify_all().unwrap();
        assert!(report.is_ok(), "unexpected failures: {:?}", report.failures);
        assert_eq!(report.files_checked, 2);
        assert_eq!(report.chunks_checked, 3);

        // Delete big file and verify chunks are garbage-collected
        let chunk_ids = big_rec.chunks.clone();
        assert!(vault.delete_file(big_rec.uuid()).unwrap());
        let cas = ChunkStore::new(dir.path().join("chunks")).unwrap();
        for cid in &chunk_ids {
            assert!(!cas.has_chunk(cid), "orphan chunk was not deleted");
        }
        assert_eq!(vault.stats().unwrap().file_count, 1);
    }

    #[test]
    fn verify_detects_corrupted_chunk_on_disk() {
        let dir = tempdir().unwrap();
        let (vault, _) = Vault::init(dir.path(), b"pw", Argon2Params::fast_for_tests()).unwrap();
        let rec = vault
            .import_reader("/photo.jpg", "image/jpeg", &vec![0x42u8; 400_000][..])
            .unwrap();

        // Corrupt 1 byte of the second chunk directly on disk
        let cas = ChunkStore::new(dir.path().join("chunks")).unwrap();
        let chunk_path = cas.chunk_path(&rec.chunks[1]);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&chunk_path)
            .unwrap();
        f.seek(SeekFrom::Start(42)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xff;
        f.seek(SeekFrom::Start(42)).unwrap();
        f.write_all(&b).unwrap();

        let report = vault.verify_all().unwrap();
        assert!(!report.is_ok());
        assert_eq!(report.failures.len(), 1);
    }

    #[test]
    fn password_rotation_and_recovery_unlock_preserve_data() {
        let dir = tempdir().unwrap();
        let payload = b"important family memory";
        let (file_id, recovery) = {
            let (mut vault, recovery) =
                Vault::init(dir.path(), b"old-pass", Argon2Params::fast_for_tests()).unwrap();
            let rec = vault
                .import_reader("/note.txt", "text/plain", &payload[..])
                .unwrap();
            vault
                .change_password(b"new-pass", Argon2Params::fast_for_tests())
                .unwrap();
            (rec.uuid(), recovery)
        };

        // Old password fails
        assert!(Vault::open_with_password(dir.path(), b"old-pass").is_err());

        // New password works and decrypts existing file
        let vault_new = Vault::open_with_password(dir.path(), b"new-pass").unwrap();
        let mut out = Vec::new();
        vault_new
            .open_stream(file_id)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, payload);
        drop(vault_new);

        // Recovery key also works
        let vault_rec = Vault::open_with_recovery_key(dir.path(), &recovery).unwrap();
        assert_eq!(vault_rec.list_files().unwrap().len(), 1);

        // Direct VMK unlock (used by Windows Hello) succeeds with correct VMK and rejects wrong VMK
        assert_eq!(
            Vault::peek_vault_id(dir.path()).unwrap(),
            vault_rec.vault_id()
        );
        let vmk = vault_rec.keys().vmk().clone();
        drop(vault_rec);

        let vault_vmk = Vault::open_with_vmk(dir.path(), vmk).unwrap();
        assert_eq!(vault_vmk.list_files().unwrap().len(), 1);
        drop(vault_vmk);

        let wrong_vmk = vault_crypto::VaultMasterKey::generate();
        assert!(Vault::open_with_vmk(dir.path(), wrong_vmk).is_err());
    }

    #[test]
    fn media_derivatives_timeline_and_gc() {
        let dir = tempdir().unwrap();
        let (vault, _) = Vault::init(dir.path(), b"pw", Argon2Params::fast_for_tests()).unwrap();

        let thumb_bytes = b"synthetic-thumb-jpeg-bytes".to_vec();
        let preview_bytes = b"synthetic-preview-jpeg-bytes-longer".to_vec();

        let older = vault
            .import_reader_with_options(
                "/photos/older.jpg",
                "image/jpeg",
                &b"orig-older"[..],
                ImportOptions {
                    captured_at_unix: Some(1_700_000_000),
                    media_dimensions: Some((4000, 3000)),
                    duration_ms: None,
                    thumbhash: Some(vec![1, 2, 3, 4]),
                    thumbnail: Some(DerivativeInput {
                        mime_type: "image/jpeg".into(),
                        width: 320,
                        height: 240,
                        bytes: thumb_bytes.clone(),
                    }),
                    preview: Some(DerivativeInput {
                        mime_type: "image/jpeg".into(),
                        width: 1600,
                        height: 1200,
                        bytes: preview_bytes.clone(),
                    }),
                },
            )
            .unwrap();

        let newer = vault
            .import_reader_with_options(
                "/photos/newer.jpg",
                "image/jpeg",
                &b"orig-newer"[..],
                ImportOptions {
                    captured_at_unix: Some(1_750_000_000),
                    ..ImportOptions::default()
                },
            )
            .unwrap();

        // Timeline must be sorted descending by captured_at_unix
        let listed = vault.list_files().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].uuid(), newer.uuid());
        assert_eq!(listed[1].uuid(), older.uuid());

        // Read encrypted thumbnail & preview bytes from memory
        let media = older.media.as_ref().expect("media meta present");
        let dec_thumb = vault
            .read_asset_bytes(media.thumbnail.as_ref().unwrap())
            .unwrap();
        let dec_prev = vault
            .read_asset_bytes(media.preview.as_ref().unwrap())
            .unwrap();
        assert_eq!(&*dec_thumb, thumb_bytes.as_slice());
        assert_eq!(&*dec_prev, preview_bytes.as_slice());

        // verify_all checks original + thumbnail + preview chunks (1+1+1 + 1 = 4 chunks)
        let report = vault.verify_all().unwrap();
        assert!(report.is_ok(), "failures: {:?}", report.failures);
        assert_eq!(report.chunks_checked, 4);

        // Deleting `older` must GC its original, thumbnail, and preview chunks
        let older_chunks = older.all_chunk_ids();
        assert_eq!(older_chunks.len(), 3);
        assert!(vault.delete_file(older.uuid()).unwrap());
        let cas = ChunkStore::new(dir.path().join("chunks")).unwrap();
        for cid in &older_chunks {
            assert!(!cas.has_chunk(cid), "derivative or original chunk leaked");
        }
    }

    #[test]
    fn virtual_albums_favorites_tags_and_cascade_cleanup() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"org-pw", Argon2Params::fast_for_tests()).unwrap();

        let p1 = vault
            .import_reader("/trip/tokyo.jpg", "image/jpeg", &b"p1"[..])
            .unwrap();
        let p2 = vault
            .import_reader("/trip/kyoto.jpg", "image/jpeg", &b"p2"[..])
            .unwrap();

        let album = vault.create_album("Japan 2026", "Spring trip").unwrap();
        assert!(vault.add_file_to_album(album.uuid(), p1.uuid()).unwrap());
        assert!(vault.add_file_to_album(album.uuid(), p2.uuid()).unwrap());
        assert_eq!(vault.list_album_file_ids(album.uuid()).unwrap().len(), 2);

        vault.set_favorite(p1.uuid(), true).unwrap();
        vault.add_tag(p1.uuid(), "Travel").unwrap();
        vault.add_tag(p1.uuid(), "Night").unwrap();
        vault.add_tag(p2.uuid(), "travel").unwrap(); // normalized match

        assert_eq!(vault.list_favorite_ids().unwrap(), vec![p1.uuid()]);
        let both_tags = vault
            .list_file_ids_with_all_tags(&["Travel".into(), "Night".into()])
            .unwrap();
        assert_eq!(both_tags, vec![p1.uuid()]);
        let travel_files = vault
            .list_file_ids_with_all_tags(&["TRAVEL".into()])
            .unwrap();
        assert_eq!(travel_files.len(), 2);

        // Deleting an album must NOT delete the underlying files
        assert!(vault.delete_album(album.uuid()).unwrap());
        assert!(vault.get_file(p1.uuid()).unwrap().is_some());

        // Deleting p1 cascades cleanup of its favorites and tags
        assert!(vault.delete_file(p1.uuid()).unwrap());
        assert!(vault.list_favorite_ids().unwrap().is_empty());
        assert_eq!(
            vault
                .list_file_ids_with_all_tags(&["travel".into()])
                .unwrap(),
            vec![p2.uuid()]
        );
    }
}
