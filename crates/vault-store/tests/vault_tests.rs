use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_store::{
    ChunkStore, DerivativeInput, ImportOptions, StoreError, Vault, encrypted_backend, guess_mime,
};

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

    // 3. Restore DB, flip a bit in both dual-slot DB header MACs, and verify opening fails
    let mut header_tampered = raw_db;
    header_tampered[60] ^= 0x01;
    header_tampered[encrypted_backend::V2_SLOT_LEN + 60] ^= 0x01;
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
                ..ImportOptions::default()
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
    let (vault, _) = Vault::init(dir.path(), b"org-pw", Argon2Params::fast_for_tests()).unwrap();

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

#[test]
fn batch_organization_mutations_commit_atomically() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"batch-org", Argon2Params::fast_for_tests()).unwrap();

    let f1 = vault
        .import_reader("/a.jpg", "image/jpeg", &b"aaa"[..])
        .unwrap();
    let f2 = vault
        .import_reader("/b.jpg", "image/jpeg", &b"bbb"[..])
        .unwrap();
    let alb = vault.create_album("Batch", "").unwrap();
    let ids = [f1.uuid(), f2.uuid()];

    assert_eq!(vault.batch_set_favorite(&ids, true).unwrap(), 2);
    assert_eq!(vault.batch_set_favorite(&ids, true).unwrap(), 0);
    assert_eq!(vault.list_favorite_ids().unwrap().len(), 2);

    assert_eq!(vault.batch_add_tag(&ids, "Summer").unwrap(), 2);
    assert_eq!(vault.batch_add_tag(&ids, "Summer").unwrap(), 0);
    assert_eq!(
        vault
            .list_file_ids_with_all_tags(&["summer".into()])
            .unwrap()
            .len(),
        2
    );

    assert_eq!(vault.batch_add_files_to_album(alb.uuid(), &ids).unwrap(), 2);
    assert_eq!(vault.list_album_file_ids(alb.uuid()).unwrap().len(), 2);
    assert!(vault.remove_file_from_album(alb.uuid(), f1.uuid()).unwrap());
    assert_eq!(
        vault.list_album_file_ids(alb.uuid()).unwrap(),
        vec![f2.uuid()]
    );
    assert_eq!(vault.unique_chunk_count().unwrap(), 2);
}

#[test]
fn trash_restore_purge_rename_album_cover_and_keyfile_work_end_to_end() {
    let dir = tempdir().unwrap();
    let (vault, old_rec) =
        Vault::init(dir.path(), b"sec-pass", Argon2Params::fast_for_tests()).unwrap();

    let f1 = vault
        .import_reader("/photos/pic1.jpg", "image/jpeg", &b"img1"[..])
        .unwrap();
    let f2 = vault
        .import_reader("/photos/pic2.jpg", "image/jpeg", &b"img2"[..])
        .unwrap();
    let alb = vault.create_album("Trips", "Initial").unwrap();
    vault.add_file_to_album(alb.uuid(), f1.uuid()).unwrap();
    vault.add_tag(f1.uuid(), "Japan").unwrap();
    vault.set_favorite(f1.uuid(), true).unwrap();
    vault.set_note(f1.uuid(), "Kyoto sunset").unwrap();

    // Update album details & cover
    let updated_alb = vault
        .update_album(alb.uuid(), "Japan 2026", "Spring trip")
        .unwrap()
        .unwrap();
    assert_eq!(updated_alb.name, "Japan 2026");
    assert_eq!(updated_alb.description, "Spring trip");
    let covered_alb = vault
        .set_album_cover(alb.uuid(), Some(f1.uuid()))
        .unwrap()
        .unwrap();
    assert_eq!(covered_alb.cover_file_id, Some(f1.file_id));

    // Rename file
    let renamed = vault
        .rename_file(f1.uuid(), "kyoto_sunset.jpg")
        .unwrap()
        .unwrap();
    assert_eq!(renamed.name, "kyoto_sunset.jpg");
    assert_eq!(renamed.virtual_path, "/photos/kyoto_sunset.jpg");

    // Trash hides f1 from active library, favorites, tags, and album counts while preserving chunks
    assert!(vault.trash_file(f1.uuid()).unwrap());
    assert_eq!(vault.list_files().unwrap().len(), 1);
    assert_eq!(vault.list_all_files_including_trashed().unwrap().len(), 2);
    assert_eq!(vault.trashed_count().unwrap(), 1);
    assert!(vault.list_favorite_ids().unwrap().is_empty());
    assert!(vault.list_tags().unwrap().is_empty());
    assert_eq!(vault.list_albums().unwrap()[0].1, 0);
    assert!(vault.verify_all().unwrap().is_ok());

    // Restore brings everything back intact
    assert!(vault.restore_file(f1.uuid()).unwrap());
    assert_eq!(vault.list_files().unwrap().len(), 2);
    assert_eq!(vault.trashed_count().unwrap(), 0);
    assert_eq!(vault.list_favorite_ids().unwrap(), vec![f1.uuid()]);
    assert_eq!(vault.list_tags().unwrap().len(), 1);
    assert_eq!(vault.list_albums().unwrap()[0].1, 1);
    assert_eq!(
        vault.get_annotation(f1.uuid()).unwrap().note,
        "Kyoto sunset"
    );

    // Trash f2 and empty trash -> permanently removes f2 and GCs its chunks
    assert!(vault.trash_file(f2.uuid()).unwrap());
    assert_eq!(vault.empty_trash().unwrap(), 1);
    assert_eq!(vault.list_all_files_including_trashed().unwrap().len(), 1);
    assert_eq!(vault.unique_chunk_count().unwrap(), 1);

    // Rotate recovery key & enroll keyfile slot
    let new_rec = vault.rotate_recovery_key_verified(b"sec-pass").unwrap();
    let kf = vault_crypto::generate_keyfile_bytes();
    let slot_id = vault.add_keyfile_slot("Desktop USB", &kf).unwrap();
    assert_eq!(vault.header_version(), vault_crypto::HEADER_VERSION_V2);
    assert!(Vault::peek_has_keyfile_slots(dir.path()).unwrap());
    drop(vault);

    // Old recovery key fails, new recovery key & keyfile both succeed
    assert!(Vault::open_with_recovery_key(dir.path(), &old_rec).is_err());
    let v_rec = Vault::open_with_recovery_key(dir.path(), &new_rec).unwrap();
    drop(v_rec);

    let v_kf = Vault::open_with_keyfile_bytes(dir.path(), &kf).unwrap();
    assert!(v_kf.remove_extra_slot(&slot_id).unwrap());
    drop(v_kf);
    assert!(Vault::open_with_keyfile_bytes(dir.path(), &kf).is_err());
}

#[test]
fn update_file_content_reencrypts_and_gcs_old_chunks() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"edit-pass", Argon2Params::fast_for_tests()).unwrap();

    let rec = vault
        .import_reader("/notes/diary.md", "text/markdown", &b"initial draft"[..])
        .unwrap();
    assert!(rec.is_text());
    assert!(!rec.is_audio() && !rec.is_pdf());
    let old_chunk = rec.chunks[0];

    let updated = vault
        .update_file_content(rec.uuid(), b"# Updated encrypted note\nSecret body")
        .unwrap()
        .unwrap();
    assert_ne!(updated.dek, rec.dek);
    assert_ne!(updated.chunks, rec.chunks);
    assert_eq!(
        &*vault.read_file_bytes(rec.uuid()).unwrap(),
        b"# Updated encrypted note\nSecret body"
    );
    assert!(!vault.chunk_store().has_chunk(&old_chunk));
    assert!(vault.verify_all().unwrap().is_ok());

    assert_eq!(guess_mime(std::path::Path::new("a.heic")), "image/heic");
    assert_eq!(guess_mime(std::path::Path::new("a.avif")), "image/avif");
    assert_eq!(
        guess_mime(std::path::Path::new("a.dng")),
        "image/x-adobe-dng"
    );
    assert_eq!(guess_mime(std::path::Path::new("a.cr3")), "image/x-raw");
    assert_eq!(guess_mime(std::path::Path::new("a.flac")), "audio/flac");
    assert_eq!(guess_mime(std::path::Path::new("a.md")), "text/markdown");
}

#[test]
fn dual_slot_header_recovers_torn_slot_and_uncommitted_tail_pages() {
    let dir = tempdir().unwrap();
    {
        let (vault, _) =
            Vault::init(dir.path(), b"crash-pw", Argon2Params::fast_for_tests()).unwrap();
        vault
            .import_reader("/doc.txt", "text/plain", &b"hello crash safety"[..])
            .unwrap();
    }

    let db_path = dir.path().join("index.redb.enc");
    let original = fs::read(&db_path).unwrap();

    // 1. Simulate crash after writing uncommitted tail pages before header commit
    let mut with_tail = original.clone();
    with_tail.extend(std::iter::repeat_n(0xAAu8, encrypted_backend::SLOT_SIZE));
    fs::write(&db_path, &with_tail).unwrap();

    {
        let v = Vault::open_with_password(dir.path(), b"crash-pw").unwrap();
        assert_eq!(v.list_files().unwrap().len(), 1);
        assert!(v.verify_all().unwrap().is_ok());
    }
    assert_eq!(fs::read(&db_path).unwrap().len(), original.len());

    // 2. Simulate torn write to one ping-pong header slot; surviving valid slot recovers
    let mut torn = fs::read(&db_path).unwrap();
    torn[60] ^= 0x55;
    fs::write(&db_path, &torn).unwrap();

    let v = Vault::open_with_password(dir.path(), b"crash-pw").unwrap();
    assert_eq!(v.list_files().unwrap().len(), 1);
}

#[test]
fn os_file_lock_prevents_concurrent_multi_process_open() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"lock-pw", Argon2Params::fast_for_tests()).unwrap();

    let err = Vault::open_with_password(dir.path(), b"lock-pw").unwrap_err();
    assert!(
        matches!(err, StoreError::VaultLocked(_)),
        "expected VaultLocked, got {err:?}"
    );

    drop(vault);
    assert!(Vault::open_with_password(dir.path(), b"lock-pw").is_ok());
}

#[test]
fn concurrent_barrier_mutations_preserve_consistency() {
    use std::sync::{Arc, Barrier};

    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"race-pw", Argon2Params::fast_for_tests()).unwrap();
    let f0 = vault
        .import_reader("/f0.bin", "application/octet-stream", &b"zero"[..])
        .unwrap();
    let f1 = vault
        .import_reader("/f1.bin", "application/octet-stream", &b"one"[..])
        .unwrap();
    let vault = Arc::new(vault);
    let barrier = Arc::new(Barrier::new(6));

    let mut handles = Vec::new();
    for tid in 0..6 {
        let v = Arc::clone(&vault);
        let b = Arc::clone(&barrier);
        let f0_id = f0.uuid();
        let f1_id = f1.uuid();
        handles.push(std::thread::spawn(move || {
            b.wait();
            match tid {
                0 | 1 => {
                    let _ = v.delete_file(f0_id).unwrap();
                }
                2 => {
                    assert!(v.set_favorite(f1_id, true).unwrap());
                }
                3 => {
                    let _ = v.add_tag(f1_id, "race").unwrap();
                }
                4 | 5 => {
                    let _ = v.rotate_recovery_key().unwrap();
                }
                _ => unreachable!(),
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(vault.get_file(f0.uuid()).unwrap().is_none());
    let ann = vault.get_annotation(f1.uuid()).unwrap();
    assert!(ann.favorite);
    assert!(ann.tags.contains_key("race"));
    assert!(vault.verify_all().unwrap().is_ok());
}

#[test]
fn atomic_export_preserves_existing_destination_on_integrity_failure() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"exp-pw", Argon2Params::fast_for_tests()).unwrap();
    let rec = vault
        .import_reader(
            "/secret.bin",
            "application/octet-stream",
            &b"top-secret"[..],
        )
        .unwrap();

    // Corrupt chunk ciphertext on disk so export fails AEAD authentication
    let chunk_path = vault.chunk_store().chunk_path(&rec.chunks[0]);
    let mut bytes = fs::read(&chunk_path).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&chunk_path, &bytes).unwrap();

    let dest = dir.path().join("existing.bin");
    fs::write(&dest, b"existing-precious-file").unwrap();

    assert!(vault.export_file(rec.uuid(), &dest).is_err());
    assert_eq!(fs::read(&dest).unwrap(), b"existing-precious-file");
}

#[test]
fn chunk_store_sync_chunks_and_native_paths_work() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"cas-pw", Argon2Params::fast_for_tests()).unwrap();
    let store = vault.chunk_store();

    let id1 = [0xabu8; 32];
    let id2 = [0xcdu8; 32];
    let missing_id = [0xefu8; 32];
    assert!(
        store
            .put_chunk_with_sync(&id1, b"chunk-one", false)
            .unwrap()
    );
    assert!(
        store
            .put_chunk_with_sync(&id2, b"chunk-two", false)
            .unwrap()
    );

    store.sync_chunks(&[id1, id1, id2, missing_id]).unwrap();

    let p1 = store.chunk_path(&id1);
    let bucket = p1
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    let name = p1.file_name().and_then(|n| n.to_str());
    assert_eq!(bucket, Some("ab"));
    assert_eq!(name, Some(&"ab".repeat(32)[..]));
    assert_eq!(store.get_chunk(&id1).unwrap(), b"chunk-one");

    let rec = vault
        .import_reader(
            "/batch.bin",
            "application/octet-stream",
            &b"batch-payload"[..],
        )
        .unwrap();
    let entry = vault_store::BatchCommitEntry {
        record: &rec,
        album_id: None,
        tags: &[],
    };
    vault.commit_batch_entries(&[entry]).unwrap();
    assert!(vault.verify_all().unwrap().is_ok());
}

#[test]
fn dynamic_chunk_size_and_mixed_chunk_coexistence() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"dyn-pw", Argon2Params::fast_for_tests()).unwrap();

    // 1. Unknown-length stream stays at 256 KiB default
    let stream_payload = vec![0x11u8; 700 * 1024];
    let rec_stream = vault
        .import_reader(
            "/stream.bin",
            "application/octet-stream",
            stream_payload.as_slice(),
        )
        .unwrap();
    assert_eq!(rec_stream.chunk_size, vault_crypto::DEFAULT_CHUNK_SIZE);
    assert_eq!(rec_stream.chunks.len(), 3);

    // 2. 600 KiB image via import_file uses 1 MiB chunk -> single chunk!
    let img_600k_path = dir.path().join("photo_600k.jpg");
    let img_600k: Vec<u8> = (0..(600 * 1024u32)).map(|i| (i & 0xff) as u8).collect();
    fs::write(&img_600k_path, &img_600k).unwrap();
    let rec_img_1m = vault.import_file(&img_600k_path, None).unwrap();
    assert_eq!(rec_img_1m.chunk_size, vault_crypto::MEDIUM_CHUNK_SIZE);
    assert_eq!(rec_img_1m.chunks.len(), 1);

    // 3. 2.5 MiB image via import_file uses 2 MiB chunk -> 2 chunks
    let img_large_path = dir.path().join("photo_large.jpg");
    let img_large: Vec<u8> = (0..2_500_000u32)
        .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
        .collect();
    fs::write(&img_large_path, &img_large).unwrap();
    let rec_img_2m = vault.import_file(&img_large_path, None).unwrap();
    assert_eq!(rec_img_2m.chunk_size, vault_crypto::LARGE_CHUNK_SIZE);
    assert_eq!(rec_img_2m.chunks.len(), 2);

    // 4. 2.5 MiB seek-sensitive video via import_file uses 1 MiB chunk -> 3 chunks
    let vid_path = dir.path().join("clip_2_5m.mp4");
    let vid_bytes: Vec<u8> = (0..2_500_000u32)
        .map(|i| (i.wrapping_mul(53) & 0xff) as u8)
        .collect();
    fs::write(&vid_path, &vid_bytes).unwrap();
    let rec_vid = vault.import_file(&vid_path, None).unwrap();
    assert_eq!(rec_vid.chunk_size, vault_crypto::MEDIUM_CHUNK_SIZE);
    assert_eq!(rec_vid.chunks.len(), 3);

    // Mixed chunk sizes coexist seamlessly for random seek, export, and verify_all
    let mut stream = vault.open_stream(rec_img_2m.uuid()).unwrap();
    stream.seek(SeekFrom::Start(2_097_000)).unwrap();
    let mut cross = vec![0u8; 512];
    stream.read_exact(&mut cross).unwrap();
    assert_eq!(&cross[..], &img_large[2_097_000..2_097_512]);

    let exported = dir.path().join("exported_vid.mp4");
    vault.export_file(rec_vid.uuid(), &exported).unwrap();
    assert_eq!(fs::read(&exported).unwrap(), vid_bytes);

    let report = vault.verify_all().unwrap();
    assert!(report.is_ok(), "failures: {:?}", report.failures);
    assert_eq!(report.files_checked, 4);
    assert_eq!(report.chunks_checked, 3 + 1 + 2 + 3);
}

#[test]
fn encrypted_backend_concurrent_rw_and_partial_slot_crash_recovery() {
    use redb::StorageBackend;
    use std::sync::Arc;
    use std::thread;
    use vault_crypto::LocalDbKey;
    use vault_store::EncryptedPageBackend;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("concurrent.redb.enc");
    let key = LocalDbKey::from_bytes([0x33u8; 32]);

    {
        let backend =
            Arc::new(EncryptedPageBackend::open_or_create(&db_path, key.clone()).unwrap());
        backend.set_len(16 * 1024).unwrap();
        let mut handles = Vec::new();
        for tid in 0..4u8 {
            let b = Arc::clone(&backend);
            handles.push(thread::spawn(move || {
                for iter in 0..30u64 {
                    let off = (u64::from(tid) * 512) + (iter % 4) * 100;
                    let data = vec![tid.wrapping_add(1); 128];
                    b.write(off, &data).unwrap();
                    let mut buf = vec![0u8; 128];
                    b.read(0, &mut buf).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    // Simulate power loss mid-write_zero_pages leaving a non-slot-aligned trailing fragment
    let before_len = fs::metadata(&db_path).unwrap().len();
    {
        let mut f = OpenOptions::new().append(true).open(&db_path).unwrap();
        f.write_all(&[0xAA; 137]).unwrap();
    }
    let reopened = EncryptedPageBackend::open_or_create(&db_path, key).unwrap();
    let mut check = vec![0u8; 128];
    reopened.read(0, &mut check).unwrap();
    drop(reopened);
    assert_eq!(fs::metadata(&db_path).unwrap().len(), before_len);
}
