use std::collections::BTreeMap;

use proptest::prelude::*;
use uuid::Uuid;
use vault_crypto::MetaLogKey;
use vault_store::{AlbumRecord, FileAnnotation, FileRecord};
use vault_sync::crdt::{ConvergedVaultState, LocalVaultState, VaultCrdt};
use vault_sync::crypto_log::{decrypt_log_blob, encrypt_log_blob};

const FILE_POOL: usize = 4;
const ALBUM_POOL: usize = 3;
const TAG_POOL: [&str; 4] = ["travel", "family", "receipt", "work"];

fn pool_file_id(idx: usize) -> Uuid {
    Uuid::from_bytes([0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, idx as u8])
}

fn pool_album_id(idx: usize) -> Uuid {
    Uuid::from_bytes([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, idx as u8])
}

fn make_file_record(idx: usize, version: u8) -> FileRecord {
    let id = pool_file_id(idx);
    FileRecord {
        file_id: *id.as_bytes(),
        name: format!("file_{idx}_v{version}.jpg"),
        virtual_path: format!("/file_{idx}_v{version}.jpg"),
        mime_type: "image/jpeg".into(),
        plain_size: (version as u64) * 100 + idx as u64,
        plain_blake3: [version; 32],
        chunk_size: 256 * 1024,
        dek: [idx as u8; 32],
        nonce_prefix: [version; 16],
        chunks: vec![[version.wrapping_add(idx as u8); 32]],
        created_at_unix: 1_700_000_000 + version as i64,
        captured_at_unix: None,
        media: None,
    }
}

fn make_album_record(idx: usize, name_ver: u8, desc_ver: u8, cover: Option<usize>) -> AlbumRecord {
    let id = pool_album_id(idx);
    AlbumRecord {
        album_id: *id.as_bytes(),
        name: format!("Album_{idx}_{name_ver}"),
        description: format!("Desc_{desc_ver}"),
        cover_file_id: cover.map(|c| *pool_file_id(c).as_bytes()),
        created_at_unix: 1_700_000_000 + idx as i64,
        updated_at_unix: 1_700_000_100 + name_ver as i64 + desc_ver as i64,
    }
}

#[derive(Debug, Clone)]
enum DeviceEdit {
    UpsertFile {
        idx: usize,
        version: u8,
    },
    DeleteFile {
        idx: usize,
    },
    UpsertAlbum {
        idx: usize,
        name_ver: u8,
        desc_ver: u8,
        cover: Option<usize>,
    },
    DeleteAlbum {
        idx: usize,
    },
    AddMember {
        album_idx: usize,
        file_idx: usize,
    },
    RemoveMember {
        album_idx: usize,
        file_idx: usize,
    },
    SetFavorite {
        file_idx: usize,
        fav: bool,
    },
    SetNote {
        file_idx: usize,
        note: String,
    },
    AddTag {
        file_idx: usize,
        tag_idx: usize,
    },
    RemoveTag {
        file_idx: usize,
        tag_idx: usize,
    },
    TrashFile {
        file_idx: usize,
        ts: i64,
    },
    RestoreFile {
        file_idx: usize,
    },
}

fn device_edit_strategy() -> impl Strategy<Value = DeviceEdit> {
    prop_oneof![
        (0..FILE_POOL, 1u8..=4).prop_map(|(idx, version)| DeviceEdit::UpsertFile { idx, version }),
        (0..FILE_POOL).prop_map(|idx| DeviceEdit::DeleteFile { idx }),
        (
            0..ALBUM_POOL,
            1u8..=4,
            0u8..=3,
            prop::option::of(0..FILE_POOL)
        )
            .prop_map(|(idx, name_ver, desc_ver, cover)| DeviceEdit::UpsertAlbum {
                idx,
                name_ver,
                desc_ver,
                cover,
            }),
        (0..ALBUM_POOL).prop_map(|idx| DeviceEdit::DeleteAlbum { idx }),
        (0..ALBUM_POOL, 0..FILE_POOL).prop_map(|(album_idx, file_idx)| DeviceEdit::AddMember {
            album_idx,
            file_idx
        }),
        (0..ALBUM_POOL, 0..FILE_POOL).prop_map(|(album_idx, file_idx)| DeviceEdit::RemoveMember {
            album_idx,
            file_idx
        }),
        (0..FILE_POOL, any::<bool>())
            .prop_map(|(file_idx, fav)| DeviceEdit::SetFavorite { file_idx, fav }),
        (
            0..FILE_POOL,
            prop_oneof![
                Just(String::new()),
                Just("hello".into()),
                Just("note-2".into())
            ]
        )
            .prop_map(|(file_idx, note)| DeviceEdit::SetNote { file_idx, note }),
        (0..FILE_POOL, 0..TAG_POOL.len())
            .prop_map(|(file_idx, tag_idx)| DeviceEdit::AddTag { file_idx, tag_idx }),
        (0..FILE_POOL, 0..TAG_POOL.len())
            .prop_map(|(file_idx, tag_idx)| DeviceEdit::RemoveTag { file_idx, tag_idx }),
        (0..FILE_POOL, 1_700_000_000i64..1_700_010_000i64)
            .prop_map(|(file_idx, ts)| DeviceEdit::TrashFile { file_idx, ts }),
        (0..FILE_POOL).prop_map(|file_idx| DeviceEdit::RestoreFile { file_idx }),
    ]
}

#[derive(Default)]
struct SimulatedLocalDb {
    files: BTreeMap<Uuid, FileRecord>,
    albums: BTreeMap<Uuid, AlbumRecord>,
    members: std::collections::BTreeSet<(Uuid, Uuid)>,
    annotations: BTreeMap<Uuid, FileAnnotation>,
    trashed: BTreeMap<Uuid, i64>,
}

impl SimulatedLocalDb {
    fn apply(&mut self, edit: &DeviceEdit) {
        match edit {
            DeviceEdit::UpsertFile { idx, version } => {
                let rec = make_file_record(*idx, *version);
                self.files.insert(rec.uuid(), rec);
            }
            DeviceEdit::DeleteFile { idx } => {
                self.files.remove(&pool_file_id(*idx));
            }
            DeviceEdit::UpsertAlbum {
                idx,
                name_ver,
                desc_ver,
                cover,
            } => {
                let album = make_album_record(*idx, *name_ver, *desc_ver, *cover);
                self.albums.insert(album.uuid(), album);
            }
            DeviceEdit::DeleteAlbum { idx } => {
                self.albums.remove(&pool_album_id(*idx));
            }
            DeviceEdit::AddMember {
                album_idx,
                file_idx,
            } => {
                self.members
                    .insert((pool_album_id(*album_idx), pool_file_id(*file_idx)));
            }
            DeviceEdit::RemoveMember {
                album_idx,
                file_idx,
            } => {
                self.members
                    .remove(&(pool_album_id(*album_idx), pool_file_id(*file_idx)));
            }
            DeviceEdit::SetFavorite { file_idx, fav } => {
                let fid = pool_file_id(*file_idx);
                let ann = self.annotations.entry(fid).or_default();
                ann.favorite = *fav;
                if ann.is_empty() {
                    self.annotations.remove(&fid);
                }
            }
            DeviceEdit::SetNote { file_idx, note } => {
                let fid = pool_file_id(*file_idx);
                let ann = self.annotations.entry(fid).or_default();
                ann.note = note.clone();
                if ann.is_empty() {
                    self.annotations.remove(&fid);
                }
            }
            DeviceEdit::AddTag { file_idx, tag_idx } => {
                let fid = pool_file_id(*file_idx);
                let tag = TAG_POOL[*tag_idx];
                let ann = self.annotations.entry(fid).or_default();
                ann.tags.insert(tag.to_string(), tag.to_string());
            }
            DeviceEdit::RemoveTag { file_idx, tag_idx } => {
                let fid = pool_file_id(*file_idx);
                if let Some(ann) = self.annotations.get_mut(&fid) {
                    ann.tags.remove(TAG_POOL[*tag_idx]);
                    if ann.is_empty() {
                        self.annotations.remove(&fid);
                    }
                }
            }
            DeviceEdit::TrashFile { file_idx, ts } => {
                self.trashed.insert(pool_file_id(*file_idx), *ts);
            }
            DeviceEdit::RestoreFile { file_idx } => {
                self.trashed.remove(&pool_file_id(*file_idx));
            }
        }
    }

    fn as_local_state(&self) -> LocalVaultState {
        LocalVaultState {
            files: self.files.values().cloned().collect(),
            albums: self.albums.values().cloned().collect(),
            album_members: self.members.iter().copied().collect(),
            annotations: self.annotations.clone(),
            trashed: self.trashed.clone(),
        }
    }

    fn replace_from_converged(&mut self, converged: &ConvergedVaultState) {
        self.files = converged
            .files
            .iter()
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        self.albums = converged
            .albums
            .iter()
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        self.members = converged.album_members.iter().copied().collect();
        self.annotations = converged.annotations.clone();
        self.trashed = converged.trashed.clone();
    }
}

fn assert_states_equal(a: &ConvergedVaultState, b: &ConvergedVaultState) {
    assert_eq!(a.files, b.files, "files diverged");
    assert_eq!(a.albums, b.albums, "albums diverged");
    assert_eq!(a.album_members, b.album_members, "album_members diverged");
    assert_eq!(a.annotations, b.annotations, "annotations diverged");
    assert_eq!(a.trashed, b.trashed, "trashed diverged");
}

proptest! {
    #[test]
    fn crypto_log_roundtrips_and_rejects_tampering(
        key_bytes in any::<[u8; 32]>(),
        vault_id in any::<[u8; 16]>(),
        device_id in any::<[u8; 16]>(),
        seq in any::<u64>(),
        payload in prop::collection::vec(any::<u8>(), 0..2048),
        flip_pos in any::<usize>(),
    ) {
        let key = MetaLogKey::from_bytes(key_bytes);
        let blob = encrypt_log_blob(&key, &vault_id, &device_id, seq, &payload).unwrap();
        let plain = decrypt_log_blob(&key, &vault_id, &device_id, seq, &blob).unwrap();
        prop_assert_eq!(plain, payload);

        // Single bit flip anywhere must fail
        let idx = flip_pos % blob.len();
        let mask = 1u8 << ((flip_pos / blob.len()) % 8);
        let mut tampered = blob.clone();
        tampered[idx] ^= mask;
        prop_assert!(decrypt_log_blob(&key, &vault_id, &device_id, seq, &tampered).is_err());

        // Wrong seq / device_id / vault_id must fail AAD auth
        prop_assert!(decrypt_log_blob(&key, &vault_id, &device_id, seq.wrapping_add(1), &blob).is_err());
        let mut other_dev = device_id;
        other_dev[0] ^= 0x01;
        prop_assert!(decrypt_log_blob(&key, &vault_id, &other_dev, seq, &blob).is_err());
        let mut other_vault = vault_id;
        other_vault[0] ^= 0x01;
        prop_assert!(decrypt_log_blob(&key, &other_vault, &device_id, seq, &blob).is_err());
    }

    #[test]
    fn decrypt_log_blob_arbitrary_bytes_never_panics(
        key_bytes in any::<[u8; 32]>(),
        vault_id in any::<[u8; 16]>(),
        device_id in any::<[u8; 16]>(),
        seq in any::<u64>(),
        blob in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let key = MetaLogKey::from_bytes(key_bytes);
        let _ = decrypt_log_blob(&key, &vault_id, &device_id, seq, &blob);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    #[test]
    fn crdt_two_device_concurrent_edits_converge_and_are_idempotent(
        round1_a in prop::collection::vec(device_edit_strategy(), 1..15),
        round1_b in prop::collection::vec(device_edit_strategy(), 1..15),
        round2_a in prop::collection::vec(device_edit_strategy(), 0..10),
        round2_b in prop::collection::vec(device_edit_strategy(), 0..10),
    ) {
        let dev_a = [0xAA; 16];
        let dev_b = [0xBB; 16];

        let crdt_a = VaultCrdt::open(&dev_a, None).unwrap();
        let crdt_b = VaultCrdt::open(&dev_b, None).unwrap();
        let mut db_a = SimulatedLocalDb::default();
        let mut db_b = SimulatedLocalDb::default();

        // Round 1: independent offline edits on A and B
        for e in &round1_a {
            db_a.apply(e);
        }
        for e in &round1_b {
            db_b.apply(e);
        }

        let delta_a1 = crdt_a
            .reconcile_local_and_export_delta(&db_a.as_local_state())
            .unwrap();
        let delta_b1 = crdt_b
            .reconcile_local_and_export_delta(&db_b.as_local_state())
            .unwrap();

        if let Some(d) = &delta_b1 {
            crdt_a.import_delta(d).unwrap();
        }
        if let Some(d) = &delta_a1 {
            crdt_b.import_delta(d).unwrap();
        }

        let state_a1 = crdt_a.extract_state().unwrap();
        let state_b1 = crdt_b.extract_state().unwrap();
        assert_states_equal(&state_a1, &state_b1);

        // No empty annotations leaked
        for ann in state_a1.annotations.values() {
            prop_assert!(!ann.is_empty());
        }

        // Project converged state and verify reconcile is strictly idempotent
        db_a.replace_from_converged(&state_a1);
        db_b.replace_from_converged(&state_b1);
        prop_assert!(
            crdt_a
                .reconcile_local_and_export_delta(&db_a.as_local_state())
                .unwrap()
                .is_none()
        );
        prop_assert!(
            crdt_b
                .reconcile_local_and_export_delta(&db_b.as_local_state())
                .unwrap()
                .is_none()
        );

        // Round 2: snapshot reload + second wave of concurrent edits
        let snap_a = crdt_a.export_snapshot().unwrap();
        let snap_b = crdt_b.export_snapshot().unwrap();
        let crdt_a2 = VaultCrdt::open(&dev_a, Some(&snap_a)).unwrap();
        let crdt_b2 = VaultCrdt::open(&dev_b, Some(&snap_b)).unwrap();

        for e in &round2_a {
            db_a.apply(e);
        }
        for e in &round2_b {
            db_b.apply(e);
        }

        let delta_a2 = crdt_a2
            .reconcile_local_and_export_delta(&db_a.as_local_state())
            .unwrap();
        let delta_b2 = crdt_b2
            .reconcile_local_and_export_delta(&db_b.as_local_state())
            .unwrap();

        if let Some(d) = &delta_b2 {
            crdt_a2.import_delta(d).unwrap();
        }
        if let Some(d) = &delta_a2 {
            crdt_b2.import_delta(d).unwrap();
        }

        let state_a2 = crdt_a2.extract_state().unwrap();
        let state_b2 = crdt_b2.extract_state().unwrap();
        assert_states_equal(&state_a2, &state_b2);
    }
}
