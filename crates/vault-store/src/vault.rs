use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use redb::{Database, ReadableTable, ReadableTableMetadata};
use uuid::Uuid;
use vault_crypto::{
    Argon2Params, DEFAULT_CHUNK_SIZE, EncryptedChunkStream, FileCryptoContext, FileDek,
    RecoveryKey, VaultHeader, VaultKeys, VaultMasterKey, encrypt_chunk, random_bytes_16,
};
use zeroize::Zeroizing;

use crate::{
    cas::{CasFileChunkSource, ChunkStore},
    encrypted_backend::EncryptedPageBackend,
    error::StoreError,
    model::{DerivativeInput, EncryptedAssetRef, FileRecord, ImportOptions, MediaMeta, VaultStats},
    tables::{
        CHUNK_REFCOUNT_TABLE, FILES_TABLE, TIMELINE_TABLE, cleanup_file_org_tables, init_all_tables,
    },
    util::{guess_mime, normalize_virtual_path, read_chunk_exact, unix_now, write_atomic},
};

pub(crate) const HEADER_FILENAME: &str = "vault.header";
const INDEX_FILENAME: &str = "index.redb.enc";
const CHUNKS_DIRNAME: &str = "chunks";

struct EncryptedBlobMeta {
    dek: FileDek,
    nonce_prefix: [u8; 16],
    chunk_size: u32,
    plain_size: u64,
    plain_blake3: [u8; 32],
    chunks: Vec<[u8; 32]>,
}

/// Unlocked handle to a Private Vault directory.
pub struct Vault {
    pub(crate) root: PathBuf,
    pub(crate) header: VaultHeader,
    pub(crate) keys: VaultKeys,
    pub(crate) db: Database,
    pub(crate) chunks: ChunkStore,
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

        Ok((
            Self {
                root,
                header,
                keys,
                db,
                chunks,
            },
            recovery_key,
        ))
    }

    /// Open and unlock an existing vault using the master password.
    pub fn open_with_password(root: impl AsRef<Path>, password: &[u8]) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        let header = load_header(&root)?;
        let keys = header.unlock_with_password(password)?;
        Self::finish_open(root, header, keys)
    }

    /// Open and unlock an existing vault using the recovery key.
    pub fn open_with_recovery_key(
        root: impl AsRef<Path>,
        recovery_key: &RecoveryKey,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        let header = load_header(&root)?;
        let keys = header.unlock_with_recovery_key(recovery_key)?;
        Self::finish_open(root, header, keys)
    }

    /// Open and unlock an existing vault directly using a `VaultMasterKey` retrieved
    /// from an OS biometric/credential vault (e.g. Windows Hello + Credential Manager).
    ///
    /// The encrypted `redb` header MAC immediately authenticates that `vmk` matches this vault.
    pub fn open_with_vmk(root: impl AsRef<Path>, vmk: VaultMasterKey) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        let header = load_header(&root)?;
        let keys = VaultKeys::derive_from_vmk(vmk);
        Self::finish_open(root, header, keys)
    }

    /// Read only the vault's public `vault_id` from `vault.header` without unlocking.
    pub fn peek_vault_id(root: impl AsRef<Path>) -> Result<[u8; 16], StoreError> {
        let header = load_header(root.as_ref())?;
        Ok(header.vault_id)
    }

    pub(crate) fn finish_open(
        root: PathBuf,
        header: VaultHeader,
        keys: VaultKeys,
    ) -> Result<Self, StoreError> {
        let chunks = ChunkStore::new(root.join(CHUNKS_DIRNAME))?;
        let db = open_encrypted_db(root.join(INDEX_FILENAME), keys.local_db_key().clone())?;
        init_all_tables(&db)?;
        Ok(Self {
            root,
            header,
            keys,
            db,
            chunks,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.header.vault_id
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
        let record = self.prepare_reader_with_options(virtual_path, mime_type, reader, options)?;
        self.commit_file_records(std::slice::from_ref(&record))?;
        Ok(record)
    }

    /// Encrypt plaintext and derivative assets directly to CAS without touching the index DB.
    /// Safe to invoke concurrently across worker threads; finalize with [`Self::commit_file_records`].
    pub fn prepare_reader_with_options<R: Read>(
        &self,
        virtual_path: impl Into<String>,
        mime_type: impl Into<String>,
        reader: R,
        options: ImportOptions,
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
        let blob = self.encrypt_stream_to_cas(file_id, reader)?;

        let thumbnail = match options.thumbnail {
            Some(deriv) => Some(self.encrypt_derivative_to_cas(deriv)?),
            None => None,
        };
        let preview = match options.preview {
            Some(deriv) => Some(self.encrypt_derivative_to_cas(deriv)?),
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
        if records.is_empty() {
            return Ok(());
        }
        let encoded: Vec<Vec<u8>> = records
            .iter()
            .map(|r| postcard::to_allocvec(r).map_err(|e| StoreError::Serialization(e.to_string())))
            .collect::<Result<_, _>>()?;

        let write_txn = self.db.begin_write()?;
        {
            let mut files = write_txn.open_table(FILES_TABLE)?;
            let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
            let mut refs = write_txn.open_table(CHUNK_REFCOUNT_TABLE)?;
            for (record, bytes) in records.iter().zip(encoded.iter()) {
                files.insert(&record.file_id, bytes.as_slice())?;
                timeline.insert((-record.sort_timestamp(), &record.file_id), ())?;
                for cid in record.all_chunk_ids() {
                    let prev = refs.get(&cid)?.map(|v| v.value()).unwrap_or(0);
                    refs.insert(&cid, prev + 1)?;
                }
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    fn encrypt_stream_to_cas<R: Read>(
        &self,
        object_id: [u8; 16],
        mut reader: R,
    ) -> Result<EncryptedBlobMeta, StoreError> {
        let dek = FileDek::generate();
        let nonce_prefix = random_bytes_16();
        let chunk_size = DEFAULT_CHUNK_SIZE;

        let ctx = FileCryptoContext {
            vault_id: self.header.vault_id,
            file_id: object_id,
            dek: dek.clone(),
            nonce_prefix,
            chunk_size,
            plain_size: 0,
        };

        let mut plain_hasher = blake3::Hasher::new();
        let mut chunk_ids: Vec<[u8; 32]> = Vec::new();
        let mut total_plain = 0u64;

        let mut current = Zeroizing::new(read_chunk_exact(&mut reader, chunk_size as usize)?);
        let mut chunk_index = 0u64;

        while !current.is_empty() {
            let next = Zeroizing::new(read_chunk_exact(&mut reader, chunk_size as usize)?);
            let is_final = next.is_empty();

            plain_hasher.update(&current);
            total_plain += current.len() as u64;

            let ciphertext = encrypt_chunk(&ctx, chunk_index, is_final, &current)?;
            let chunk_id = self.keys.compute_chunk_id(&ciphertext);
            self.chunks.put_chunk(&chunk_id, &ciphertext)?;
            chunk_ids.push(chunk_id);

            current = next;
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
    ) -> Result<EncryptedAssetRef, StoreError> {
        let asset_id = *Uuid::now_v7().as_bytes();
        let blob = self.encrypt_stream_to_cas(asset_id, deriv.bytes.as_slice())?;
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

    /// Open a memory-only, seekable decrypting stream (`Read + Seek`) for a stored file.
    /// Zero plaintext is written to disk.
    pub fn open_stream(
        &self,
        file_id: Uuid,
    ) -> Result<EncryptedChunkStream<CasFileChunkSource>, StoreError> {
        let record = self
            .get_file(file_id)?
            .ok_or_else(|| StoreError::FileNotFound(file_id.to_string()))?;
        let ctx = record.crypto_context(self.header.vault_id);
        let source = CasFileChunkSource::new(self.chunks.clone(), self.keys.clone(), record.chunks);
        Ok(EncryptedChunkStream::new(ctx, source)?)
    }

    /// Decrypt an entire stored file into a zeroizing memory buffer (for viewing original images).
    pub fn read_file_bytes(&self, file_id: Uuid) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let mut stream = self.open_stream(file_id)?;
        let cap = usize::try_from(stream.plain_size()).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        stream.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Decrypt an encrypted derivative asset (thumbnail or preview) directly into memory.
    pub fn read_asset_bytes(
        &self,
        asset: &EncryptedAssetRef,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let ctx = asset.crypto_context(self.header.vault_id);
        let source =
            CasFileChunkSource::new(self.chunks.clone(), self.keys.clone(), asset.chunks.clone());
        let mut stream = EncryptedChunkStream::new(ctx, source)?;
        let cap = usize::try_from(asset.plain_size).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        stream.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Decrypt and export a file to `dest_path`, verifying end-to-end plaintext BLAKE3 hash.
    pub fn export_file(
        &self,
        file_id: Uuid,
        dest_path: impl AsRef<Path>,
    ) -> Result<u64, StoreError> {
        let record = self
            .get_file(file_id)?
            .ok_or_else(|| StoreError::FileNotFound(file_id.to_string()))?;
        let mut stream = self.open_stream(file_id)?;

        let dest = dest_path.as_ref();
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut out = File::create(dest)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        let mut total = 0u64;

        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            total += n as u64;
        }
        out.sync_all()?;

        if total != record.plain_size || hasher.finalize().as_bytes() != &record.plain_blake3 {
            let _ = fs::remove_file(dest);
            return Err(StoreError::Integrity(format!(
                "exported file {} failed plaintext BLAKE3 verification",
                record.uuid()
            )));
        }
        Ok(total)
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

    /// List all files ordered by descending capture/creation time.
    pub fn list_files(&self) -> Result<Vec<FileRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let timeline = read_txn.open_table(TIMELINE_TABLE)?;
        let files = read_txn.open_table(FILES_TABLE)?;

        let mut out = Vec::new();
        for entry in timeline.iter()? {
            let (key, _) = entry?;
            let (_, file_id) = key.value();
            if let Some(val) = files.get(file_id)? {
                let record: FileRecord = postcard::from_bytes(val.value())
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                out.push(record);
            }
        }
        Ok(out)
    }

    /// Delete a file record (plus its derivative thumbnails/previews) and garbage-collect
    /// any chunks whose refcount drops to 0.
    pub fn delete_file(&self, file_id: Uuid) -> Result<bool, StoreError> {
        let Some(record) = self.get_file(file_id)? else {
            return Ok(false);
        };
        cleanup_file_org_tables(&self.db, file_id, -record.sort_timestamp())?;

        let all_chunk_ids = record.all_chunk_ids();
        let mut chunks_to_delete = Vec::new();
        let write_txn = self.db.begin_write()?;
        {
            let mut files = write_txn.open_table(FILES_TABLE)?;
            files.remove(&record.file_id)?;

            let mut timeline = write_txn.open_table(TIMELINE_TABLE)?;
            timeline.remove((-record.sort_timestamp(), &record.file_id))?;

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
        }
        write_txn.commit()?;

        for cid in chunks_to_delete {
            self.chunks.delete_chunk(&cid)?;
        }
        Ok(true)
    }

    /// Compute basic vault statistics.
    pub fn stats(&self) -> Result<VaultStats, StoreError> {
        let read_txn = self.db.begin_read()?;
        let files = read_txn.open_table(FILES_TABLE)?;
        let refs = read_txn.open_table(CHUNK_REFCOUNT_TABLE)?;

        let mut stats = VaultStats {
            unique_chunk_count: refs.len()?,
            ..VaultStats::default()
        };
        for entry in files.iter()? {
            let (_, val) = entry?;
            let record: FileRecord = postcard::from_bytes(val.value())
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            stats.file_count += 1;
            stats.total_plain_bytes += record.plain_size;
        }
        Ok(stats)
    }

    /// Change the vault master password without re-encrypting stored files or the database.
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        new_argon2: Argon2Params,
    ) -> Result<(), StoreError> {
        let mut updated = self.header.clone();
        updated.rewrap_password(self.keys.vmk(), new_password, new_argon2)?;
        write_atomic(&self.root.join(HEADER_FILENAME), &updated.to_bytes()?)?;
        self.header = updated;
        Ok(())
    }

    /// Verify `current_password` against the on-disk `vault.header`, then atomically
    /// re-wrap the Vault Master Key with `new_password` (safe on `&self` / `Arc<Vault>`).
    pub fn change_password_verified(
        &self,
        current_password: &[u8],
        new_password: &[u8],
        new_argon2: Argon2Params,
    ) -> Result<(), StoreError> {
        let mut header = load_header(&self.root)?;
        let _ = header.unlock_with_password(current_password)?;
        header.rewrap_password(self.keys.vmk(), new_password, new_argon2)?;
        write_atomic(&self.root.join(HEADER_FILENAME), &header.to_bytes()?)?;
        Ok(())
    }
}

fn load_header(root: &Path) -> Result<VaultHeader, StoreError> {
    let header_path = root.join(HEADER_FILENAME);
    if !header_path.exists() {
        return Err(StoreError::VaultNotFound(root.display().to_string()));
    }
    let bytes = fs::read(header_path)?;
    Ok(VaultHeader::from_bytes(&bytes)?)
}

fn open_encrypted_db(path: PathBuf, key: vault_crypto::LocalDbKey) -> Result<Database, StoreError> {
    let backend = EncryptedPageBackend::open_or_create(path, key)?;
    Ok(Database::builder().create_with_backend(backend)?)
}
