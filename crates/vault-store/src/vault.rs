use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use uuid::Uuid;
use vault_crypto::{
    AEAD_TAG_LEN, Argon2Params, DEFAULT_CHUNK_SIZE, FileChunkCipher, FileCryptoContext, FileDek,
    RecoveryKey, VaultHeader, VaultKeys, VaultMasterKey, random_bytes_16,
};
use zeroize::Zeroizing;

use crate::{
    audit::{AuditEvent, record_audit_in_db},
    bruteforce::{check_lockout, clear_lockout_on_success, record_failed_attempt},
    cas::ChunkStore,
    encrypted_backend::EncryptedPageBackend,
    error::StoreError,
    model::{DerivativeInput, EncryptedAssetRef, FileRecord, ImportOptions, MediaMeta, VaultStats},
    tables::{
        CHUNK_REFCOUNT_TABLE, FILES_TABLE, TIMELINE_TABLE, TRASH_TABLE, cleanup_file_org_in_txn,
        init_all_tables,
    },
    util::{guess_mime, normalize_virtual_path, read_chunk_into, unix_now, write_atomic},
};

pub(crate) const HEADER_FILENAME: &str = "vault.header";
const INDEX_FILENAME: &str = "index.redb.enc";
const CHUNKS_DIRNAME: &str = "chunks";

pub(crate) struct EncryptedBlobMeta {
    pub(crate) dek: FileDek,
    pub(crate) nonce_prefix: [u8; 16],
    pub(crate) chunk_size: u32,
    pub(crate) plain_size: u64,
    pub(crate) plain_blake3: [u8; 32],
    pub(crate) chunks: Vec<[u8; 32]>,
}

/// Unlocked handle to a LimeVault directory.
pub struct Vault {
    pub(crate) root: PathBuf,
    pub(crate) vault_id: [u8; 16],
    pub(crate) header: RwLock<VaultHeader>,
    pub(crate) keys: VaultKeys,
    pub(crate) db: Database,
    pub(crate) chunks: ChunkStore,
    pub(crate) is_decoy: bool,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("root", &self.root)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl Vault {
    /// Initialize a new vault at `root`. Fails if `vault.header` already exists.
    pub fn init(
        root: impl AsRef<Path>,
        password: &[u8],
        argon2: Argon2Params,
    ) -> Result<(Self, RecoveryKey), StoreError> {
        let root = root.as_ref().to_path_buf();
        let header_path = root.join(HEADER_FILENAME);
        if header_path.exists() {
            return Err(StoreError::VaultAlreadyExists(root.display().to_string()));
        }

        fs::create_dir_all(&root)?;
        let (header, keys, recovery_key) = VaultHeader::create(password, argon2)?;
        write_atomic(&header_path, &header.to_bytes()?)?;

        let chunks = ChunkStore::new(root.join(CHUNKS_DIRNAME))?;
        let db = open_encrypted_db(root.join(INDEX_FILENAME), keys.local_db_key().clone())?;
        init_all_tables(&db)?;

        let vault_id = header.vault_id;
        let vault = Self {
            root,
            vault_id,
            header: RwLock::new(header),
            keys,
            db,
            chunks,
            is_decoy: false,
        };
        let _ = record_audit_in_db(
            &vault.db,
            AuditEvent::VaultCreated,
            "user",
            "Initialized new vault",
        );
        Ok((vault, recovery_key))
    }

    /// Open and unlock an existing vault using the master password.
    pub fn open_with_password(root: impl AsRef<Path>, password: &[u8]) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        check_lockout(&root)?;
        let header = load_header(&root)?;
        let keys = match header.unlock_with_password(password) {
            Ok(k) => k,
            Err(err) => {
                if matches!(err, vault_crypto::CryptoError::AuthenticationFailed) {
                    let _ = record_failed_attempt(&root);
                }
                return Err(err.into());
            }
        };
        Self::finish_open_with_audit(root, header, keys, AuditEvent::UnlockedPassword, "password")
    }

    /// Open and unlock an existing vault using the recovery key.
    pub fn open_with_recovery_key(
        root: impl AsRef<Path>,
        recovery_key: &RecoveryKey,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        let header = load_header(&root)?;
        let keys = header.unlock_with_recovery_key(recovery_key)?;
        Self::finish_open_with_audit(root, header, keys, AuditEvent::UnlockedRecovery, "recovery")
    }

    /// Open and unlock an existing vault directly using a `VaultMasterKey` retrieved
    /// from an OS biometric/credential vault (e.g. Windows Hello + Credential Manager).
    ///
    /// The encrypted `redb` header MAC immediately authenticates that `vmk` matches this vault.
    pub fn open_with_vmk(root: impl AsRef<Path>, vmk: VaultMasterKey) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        let header = load_header(&root)?;
        let keys = VaultKeys::derive_from_vmk(vmk);
        Self::finish_open_with_audit(
            root,
            header,
            keys,
            AuditEvent::UnlockedBiometric,
            "biometric",
        )
    }

    /// Read only the vault's public `vault_id` from `vault.header` without unlocking.
    pub fn peek_vault_id(root: impl AsRef<Path>) -> Result<[u8; 16], StoreError> {
        let header = load_header(root.as_ref())?;
        Ok(header.vault_id)
    }

    pub(crate) fn finish_open_with_audit(
        root: PathBuf,
        header: VaultHeader,
        keys: VaultKeys,
        unlock_event: AuditEvent,
        actor: &str,
    ) -> Result<Self, StoreError> {
        let vault = Self::finish_open(root, header, keys)?;
        let prior_fails = clear_lockout_on_success(&vault.root);
        if prior_fails > 0 {
            let _ = record_audit_in_db(
                &vault.db,
                AuditEvent::UnlockFailed,
                "auth",
                format!("{prior_fails} failed unlock attempt(s) before unlock"),
            );
        }
        let _ = record_audit_in_db(&vault.db, unlock_event, actor, "Vault session unlocked");
        Ok(vault)
    }

    pub(crate) fn finish_open(
        root: PathBuf,
        header: VaultHeader,
        keys: VaultKeys,
    ) -> Result<Self, StoreError> {
        let chunks = ChunkStore::new(root.join(CHUNKS_DIRNAME))?;
        let (db, is_decoy) =
            match open_encrypted_db(root.join(INDEX_FILENAME), keys.local_db_key().clone()) {
                Ok(db) => (db, false),
                Err(primary_err) => {
                    let decoy_path = root.join(derive_decoy_db_filename(keys.local_db_key()));
                    if decoy_path.exists() {
                        let decoy_db = open_encrypted_db(decoy_path, keys.local_db_key().clone())?;
                        (decoy_db, true)
                    } else {
                        return Err(primary_err);
                    }
                }
            };
        init_all_tables(&db)?;
        let vault_id = header.vault_id;
        Ok(Self {
            root,
            vault_id,
            header: RwLock::new(header),
            keys,
            db,
            chunks,
            is_decoy,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    /// Stream plaintext from `reader`, encrypt in fixed-size chunks, store into CAS,
    /// and record metadata inside the encrypted `redb` database.
    pub fn import_reader<R: Read>(
        &self,
        virtual_path: impl Into<String>,
        mime_type: impl Into<String>,
        reader: R,
    ) -> Result<FileRecord, StoreError> {
        self.import_reader_with_options(virtual_path, mime_type, reader, ImportOptions::default())
    }

    /// Stream plaintext from `reader` along with optional media metadata & encrypted
    /// derivative assets (thumbnail, preview, ThumbHash, EXIF capture timestamp).
    pub fn import_reader_with_options<R: Read>(
        &self,
        virtual_path: impl Into<String>,
        mime_type: impl Into<String>,
        reader: R,
        options: ImportOptions,
    ) -> Result<FileRecord, StoreError> {
        let record = self.prepare_reader_inner(virtual_path, mime_type, reader, options, false)?;
        self.commit_file_records(std::slice::from_ref(&record))?;
        Ok(record)
    }

    /// Encrypt plaintext and derivative assets directly to CAS without touching the index DB.
    /// Safe to invoke concurrently across worker threads; finalize with [`Self::commit_file_records`]
    /// or [`Self::commit_batch_entries`].
    pub fn prepare_reader_with_options<R: Read>(
        &self,
        virtual_path: impl Into<String>,
        mime_type: impl Into<String>,
        reader: R,
        options: ImportOptions,
    ) -> Result<FileRecord, StoreError> {
        self.prepare_reader_inner(virtual_path, mime_type, reader, options, false)
    }

    fn prepare_reader_inner<R: Read>(
        &self,
        virtual_path: impl Into<String>,
        mime_type: impl Into<String>,
        reader: R,
        options: ImportOptions,
        sync_chunks: bool,
    ) -> Result<FileRecord, StoreError> {
        let virtual_path = normalize_virtual_path(&virtual_path.into());
        let name = virtual_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("unnamed")
            .to_string();
        let mime_type = mime_type.into();

        let file_id = *Uuid::now_v7().as_bytes();
        let blob = self.encrypt_stream_to_cas(file_id, reader, sync_chunks)?;

        let thumbnail = match options.thumbnail {
            Some(deriv) => Some(self.encrypt_derivative_to_cas(deriv, sync_chunks)?),
            None => None,
        };
        let preview = match options.preview {
            Some(deriv) => Some(self.encrypt_derivative_to_cas(deriv, sync_chunks)?),
            None => None,
        };

        let media = if options.media_dimensions.is_some()
            || options.duration_ms.is_some()
            || options.thumbhash.is_some()
            || thumbnail.is_some()
            || preview.is_some()
        {
            let (width, height) = options.media_dimensions.unwrap_or((0, 0));
            Some(MediaMeta {
                width,
                height,
                duration_ms: options.duration_ms,
                thumbhash: options.thumbhash,
                thumbnail,
                preview,
            })
        } else {
            None
        };

        Ok(FileRecord {
            file_id,
            name,
            virtual_path,
            mime_type,
            plain_size: blob.plain_size,
            plain_blake3: blob.plain_blake3,
            chunk_size: blob.chunk_size,
            dek: *blob.dek.as_bytes(),
            nonce_prefix: blob.nonce_prefix,
            chunks: blob.chunks,
            created_at_unix: unix_now(),
            captured_at_unix: options.captured_at_unix,
            media,
        })
    }

    /// Commit one or more CAS-prepared [`FileRecord`]s into the encrypted `redb` index
    /// inside a single atomic write transaction.
    pub fn commit_file_records(&self, records: &[FileRecord]) -> Result<(), StoreError> {
        let entries: Vec<crate::BatchCommitEntry<'_>> = records
            .iter()
            .map(|record| crate::BatchCommitEntry {
                record,
                album_id: None,
                tags: &[],
            })
            .collect();
        self.commit_batch_entries(&entries)
    }

    pub(crate) fn encrypt_stream_to_cas<R: Read>(
        &self,
        object_id: [u8; 16],
        mut reader: R,
        sync_chunks: bool,
    ) -> Result<EncryptedBlobMeta, StoreError> {
        let dek = FileDek::generate();
        let nonce_prefix = random_bytes_16();
        let chunk_size = DEFAULT_CHUNK_SIZE;
        let max_chunk = chunk_size as usize;

        let cipher = FileChunkCipher::new(FileCryptoContext {
            vault_id: self.vault_id,
            file_id: object_id,
            dek: dek.clone(),
            nonce_prefix,
            chunk_size,
            plain_size: 0,
        });

        let mut plain_hasher = blake3::Hasher::new();
        let mut chunk_ids: Vec<[u8; 32]> = Vec::new();
        let mut total_plain = 0u64;

        let mut current = Zeroizing::new(Vec::with_capacity(max_chunk));
        let mut next = Zeroizing::new(Vec::with_capacity(max_chunk));
        let mut ciphertext = Vec::with_capacity(max_chunk + AEAD_TAG_LEN);

        read_chunk_into(&mut reader, &mut current, max_chunk)?;
        let mut chunk_index = 0u64;

        while !current.is_empty() {
            read_chunk_into(&mut reader, &mut next, max_chunk)?;
            let is_final = next.is_empty();

            plain_hasher.update(&current);
            total_plain += current.len() as u64;

            cipher.encrypt_into(chunk_index, is_final, &current, &mut ciphertext)?;
            let chunk_id = self.keys.compute_chunk_id(&ciphertext);
            self.chunks
                .put_chunk_with_sync(&chunk_id, &ciphertext, sync_chunks)?;
            chunk_ids.push(chunk_id);

            std::mem::swap(&mut current, &mut next);
            chunk_index += 1;
        }

        let plain_blake3 = *plain_hasher.finalize().as_bytes();
        Ok(EncryptedBlobMeta {
            dek,
            nonce_prefix,
            chunk_size,
            plain_size: total_plain,
            plain_blake3,
            chunks: chunk_ids,
        })
    }

    fn encrypt_derivative_to_cas(
        &self,
        deriv: DerivativeInput,
        sync_chunks: bool,
    ) -> Result<EncryptedAssetRef, StoreError> {
        let asset_id = *Uuid::now_v7().as_bytes();
        let blob = self.encrypt_stream_to_cas(asset_id, deriv.bytes.as_slice(), sync_chunks)?;
        Ok(EncryptedAssetRef {
            asset_id,
            mime_type: deriv.mime_type,
            width: deriv.width,
            height: deriv.height,
            plain_size: blob.plain_size,
            plain_blake3: blob.plain_blake3,
            chunk_size: blob.chunk_size,
            dek: *blob.dek.as_bytes(),
            nonce_prefix: blob.nonce_prefix,
            chunks: blob.chunks,
        })
    }

    /// Convenience helper to import a file from disk into the vault.
    pub fn import_file(
        &self,
        source_path: impl AsRef<Path>,
        virtual_path: Option<&str>,
    ) -> Result<FileRecord, StoreError> {
        self.import_file_with_options(source_path, virtual_path, ImportOptions::default())
    }

    /// Import a file from disk along with precomputed media options.
    pub fn import_file_with_options(
        &self,
        source_path: impl AsRef<Path>,
        virtual_path: Option<&str>,
        options: ImportOptions,
    ) -> Result<FileRecord, StoreError> {
        let record = self.prepare_file_with_options(source_path, virtual_path, options)?;
        self.commit_file_records(std::slice::from_ref(&record))?;
        Ok(record)
    }

    /// Encrypt a file from disk into CAS without touching the index DB (parallel-safe).
    pub fn prepare_file_with_options(
        &self,
        source_path: impl AsRef<Path>,
        virtual_path: Option<&str>,
        options: ImportOptions,
    ) -> Result<FileRecord, StoreError> {
        let src = source_path.as_ref();
        let default_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed");
        let vpath = virtual_path
            .map(str::to_string)
            .unwrap_or_else(|| format!("/{default_name}"));
        let mime = guess_mime(src);
        let file = File::open(src)?;
        self.prepare_reader_with_options(vpath, mime, file, options)
    }

    /// Look up metadata for a single file.
    pub fn get_file(&self, file_id: Uuid) -> Result<Option<FileRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let files = read_txn.open_table(FILES_TABLE)?;
        let Some(val) = files.get(file_id.as_bytes())? else {
            return Ok(None);
        };
        let record: FileRecord = postcard::from_bytes(val.value())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(Some(record))
    }

    /// List all active (non-trashed) files ordered by descending capture/creation time.
    pub fn list_files(&self) -> Result<Vec<FileRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let timeline = read_txn.open_table(TIMELINE_TABLE)?;
        let files = read_txn.open_table(FILES_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let has_trash = trash.len()? > 0;

        let mut out = Vec::new();
        for entry in timeline.iter()? {
            let (key, _) = entry?;
            let (_, file_id) = key.value();
            if has_trash && trash.get(file_id)?.is_some() {
                continue;
            }
            if let Some(val) = files.get(file_id)? {
                let record: FileRecord = postcard::from_bytes(val.value())
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                out.push(record);
            }
        }
        Ok(out)
    }

    /// Delete a file record (plus its derivative thumbnails/previews) and garbage-collect
    /// any chunks whose refcount drops to 0 in a single atomic `redb` write transaction.
    pub fn delete_file(&self, file_id: Uuid) -> Result<bool, StoreError> {
        let mut chunks_to_delete = Vec::new();
        let write_txn = self.db.begin_write()?;
        let existed = {
            let fid = file_id.as_bytes();
            let existing = {
                let files = write_txn.open_table(FILES_TABLE)?;
                files
                    .get(fid)?
                    .map(|val| {
                        postcard::from_bytes::<FileRecord>(val.value())
                            .map_err(|e| StoreError::Serialization(e.to_string()))
                    })
                    .transpose()?
            };
            let Some(record) = existing else {
                return Ok(false);
            };
            let neg_ts = record.sort_timestamp().saturating_neg();
            let all_chunk_ids = record.all_chunk_ids();

            cleanup_file_org_in_txn(&write_txn, file_id, neg_ts)?;
            let mut files = write_txn.open_table(FILES_TABLE)?;
            files.remove(&record.file_id)?;

            let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
            timeline.remove((neg_ts, &record.file_id))?;

            let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
            for cid in &all_chunk_ids {
                let cur = refs.get(cid)?.map(|v| v.value()).unwrap_or(0);
                if cur <= 1 {
                    refs.remove(cid)?;
                    chunks_to_delete.push(*cid);
                } else {
                    refs.insert(cid, cur - 1)?;
                }
            }
            true
        };
        write_txn.commit()?;

        for cid in chunks_to_delete {
            let _ = self.chunks.delete_chunk(&cid);
        }
        Ok(existed)
    }

    /// Fast O(1) count of unique CAS chunks tracked in the encrypted index.
    pub fn unique_chunk_count(&self) -> Result<u64, StoreError> {
        let read_txn = self.db.begin_read()?;
        let refs = read_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
        Ok(refs.len()?)
    }

    /// Compute basic vault statistics across active (non-trashed) files.
    pub fn stats(&self) -> Result<VaultStats, StoreError> {
        let read_txn = self.db.begin_read()?;
        let files = read_txn.open_table(FILES_TABLE)?;
        let trash = read_txn.open_table(TRASH_TABLE)?;
        let refs = read_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
        let has_trash = trash.len()? > 0;

        let mut stats = VaultStats {
            unique_chunk_count: refs.len()?,
            ..VaultStats::default()
        };
        for entry in files.iter()? {
            let (fid, val) = entry?;
            if has_trash && trash.get(fid.value())?.is_some() {
                continue;
            }
            let record: FileRecord = postcard::from_bytes(val.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            stats.file_count += 1;
            stats.total_plain_bytes += record.plain_size;
        }
        Ok(stats)
    }
}

pub(crate) fn load_header(root: &Path) -> Result<VaultHeader, StoreError> {
    let header_path = root.join(HEADER_FILENAME);
    if !header_path.exists() {
        return Err(StoreError::VaultNotFound(root.display().to_string()));
    }
    let bytes = fs::read(header_path)?;
    Ok(VaultHeader::from_bytes(&bytes)?)
}

pub(crate) fn open_encrypted_db(
    path: PathBuf,
    key: vault_crypto::LocalDbKey,
) -> Result<Database, StoreError> {
    let backend = match EncryptedPageBackend::open_or_create(&path, key) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            return Err(StoreError::VaultLocked(path.display().to_string()));
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Database::builder().create_with_backend(backend)?)
}

/// Deterministically derive an innocuous encrypted DB filename for a decoy `LocalDbKey`.
pub(crate) fn derive_decoy_db_filename(local_db_key: &vault_crypto::LocalDbKey) -> String {
    const CTX_DECOY_DB_NAME: &str = "limevault.v1.decoy-db-name";
    let digest = blake3::derive_key(CTX_DECOY_DB_NAME, local_db_key.as_bytes());
    let hex = crate::cas::encode_hex(&digest[..6]);
    format!("cache_{hex}.redb.enc")
}
