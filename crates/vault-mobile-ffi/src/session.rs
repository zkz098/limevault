use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use uuid::Uuid;
use vault_media::EncryptedRangeServer;
use vault_store::{FileAnnotation, FileRecord, Vault};
use zeroize::Zeroizing;

use crate::error::MobileError;
use crate::import::{ImportStreamWriter, import_bytes_into_vault};
use crate::stream_io::FileStreamReader;
use crate::sync_ops::{
    discover_lan_p2p, get_saved_remote, hydrate_file_from_remote, load_sync_prefs,
    push_file_to_lan_drop, run_sync, save_remote, save_sync_prefs, shared_runtime, sync_p2p,
};
use crate::types::{
    AlbumItem, FileItem, GalleryFilter, MediaImportMeta, P2pPeerInfo, RemoteSyncConfig,
    SyncPrefsDto, SyncProgressListener, SyncResult, TagSummaryItem, VaultSummary,
};

/// Active loopback Range HTTP stream handle for zero-disk-plaintext video/audio playback.
///
/// Dropping this handle on the Kotlin side immediately shuts down the loopback listener.
#[derive(uniffi::Object)]
pub struct RangeStreamHandle {
    server: EncryptedRangeServer,
}

#[uniffi::export]
impl RangeStreamHandle {
    pub fn url(&self) -> String {
        self.server.url()
    }
}

/// Unlocked vault handle exposed to Android / Kotlin via UniFFI.
#[derive(uniffi::Object)]
pub struct VaultSession {
    pub(crate) vault: Arc<Vault>,
    pub(crate) sync_cancel: Arc<AtomicBool>,
    pub(crate) sync_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) closed: Arc<AtomicBool>,
}

impl VaultSession {
    pub(crate) fn new(vault: Arc<Vault>) -> Result<Self, MobileError> {
        let _ = shared_runtime()?;
        Ok(Self {
            vault,
            sync_cancel: Arc::new(AtomicBool::new(false)),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(crate) fn vault_ref(&self) -> &Vault {
        &self.vault
    }

    pub(crate) fn ensure_open(&self) -> Result<(), MobileError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(MobileError::InvalidArgument {
                reason: "vault session is locked".into(),
            });
        }
        Ok(())
    }
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.sync_cancel.store(true, Ordering::SeqCst);
    }
}

#[uniffi::export]
impl VaultSession {
    pub fn invalidate(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.sync_cancel.store(true, Ordering::SeqCst);
    }

    pub fn vault_id(&self) -> String {
        Uuid::from_bytes(self.vault.vault_id()).to_string()
    }

    /// Export raw 32-byte VMK so Android Keystore (BiometricPrompt) can seal it in hardware TEE.
    pub fn export_vmk_bytes(&self) -> Vec<u8> {
        if self.closed.load(Ordering::SeqCst) {
            return Vec::new();
        }
        self.vault.keys().vmk().as_bytes().to_vec()
    }

    pub fn summary(&self) -> Result<VaultSummary, MobileError> {
        self.ensure_open()?;
        let stats = self.vault.stats()?;
        let trashed_count = self.vault.trashed_count()?;
        Ok(VaultSummary {
            vault_id: self.vault_id(),
            file_count: stats.file_count,
            trashed_count,
            total_plain_bytes: stats.total_plain_bytes,
            unique_chunk_count: stats.unique_chunk_count,
        })
    }

    pub fn list_files(
        &self,
        filter: GalleryFilter,
        album_id: Option<String>,
        search_query: Option<String>,
    ) -> Result<Vec<FileItem>, MobileError> {
        self.ensure_open()?;
        let records = match filter {
            GalleryFilter::Trash => self
                .vault
                .list_trashed_files()?
                .into_iter()
                .map(|(rec, _)| rec)
                .collect(),
            _ => self.vault.list_files()?,
        };
        let annotations = self.vault.all_annotations()?;
        let album_members = match album_id {
            Some(ref id_str) if !id_str.trim().is_empty() => {
                let aid = parse_uuid(id_str)?;
                let ids: HashSet<Uuid> = self.vault.list_album_file_ids(aid)?.into_iter().collect();
                Some(ids)
            }
            _ => None,
        };
        let query = search_query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);

        let mut items: Vec<FileItem> = records
            .iter()
            .filter(|rec| matches_album(rec, &album_members))
            .filter_map(|rec| {
                let ann = annotations.get(&rec.uuid()).cloned().unwrap_or_default();
                if !matches_filter(rec, &ann, filter) {
                    return None;
                }
                if !matches_query(rec, &ann, query.as_deref()) {
                    return None;
                }
                Some(FileItem::from_record(rec, &ann))
            })
            .collect();
        items.sort_by_key(|item| std::cmp::Reverse(item.sort_timestamp));
        Ok(items)
    }

    pub fn get_file(&self, file_id: String) -> Result<FileItem, MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        let rec = self
            .vault
            .get_file(uuid)?
            .ok_or_else(|| MobileError::NotFound {
                reason: format!("file not found: {file_id}"),
            })?;
        let ann = self.vault.get_annotation(uuid)?;
        Ok(FileItem::from_record(&rec, &ann))
    }

    /// Read decrypted 320px thumbnail JPEG bytes (or fallback to small image original) in memory.
    pub fn read_thumbnail_bytes(&self, file_id: String) -> Result<Vec<u8>, MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        let rec = self
            .vault
            .get_file(uuid)?
            .ok_or_else(|| MobileError::NotFound {
                reason: format!("file not found: {file_id}"),
            })?;
        if let Some(thumb) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()) {
            let mut bytes = self.vault.read_asset_bytes(thumb)?;
            return Ok(std::mem::take(&mut *bytes));
        }
        if rec.is_image() && rec.plain_size <= 8 * 1024 * 1024 {
            let mut bytes = self.vault.read_file_bytes_for_record(&rec)?;
            return Ok(std::mem::take(&mut *bytes));
        }
        Err(MobileError::NotFound {
            reason: format!("no thumbnail available for {file_id}"),
        })
    }

    /// Read decrypted display bytes (1600px preview if available, otherwise bounded original) in memory.
    pub fn read_display_bytes(&self, file_id: String) -> Result<Vec<u8>, MobileError> {
        self.ensure_open()?;
        const MAX_DISPLAY_FALLBACK_BYTES: u64 = 32 * 1024 * 1024;
        let uuid = parse_uuid(&file_id)?;
        let rec = self
            .vault
            .get_file(uuid)?
            .ok_or_else(|| MobileError::NotFound {
                reason: format!("file not found: {file_id}"),
            })?;
        let is_animated_format = matches!(
            rec.mime_type.to_ascii_lowercase().as_str(),
            "image/gif" | "image/webp"
        );
        if !is_animated_format
            && let Some(prev) = rec.media.as_ref().and_then(|m| m.preview.as_ref())
        {
            let mut bytes = self.vault.read_asset_bytes(prev)?;
            return Ok(std::mem::take(&mut *bytes));
        }
        if rec.plain_size > MAX_DISPLAY_FALLBACK_BYTES {
            return Err(MobileError::InvalidArgument {
                reason: format!(
                    "file too large for full in-memory display ({} bytes); use stream reader",
                    rec.plain_size
                ),
            });
        }
        let mut bytes = self.vault.read_file_bytes_for_record(&rec)?;
        Ok(std::mem::take(&mut *bytes))
    }

    /// Read an arbitrary decrypted byte range in O(1) seek time without writing plaintext to disk.
    /// Ideal for custom Media3 `DataSource` and Android `PdfRenderer` proxy file descriptors.
    pub fn read_file_range(
        &self,
        file_id: String,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, MobileError> {
        self.ensure_open()?;
        const MAX_RANGE_READ_BYTES: usize = 8 * 1024 * 1024;
        let uuid = parse_uuid(&file_id)?;
        let mut stream = self.vault.open_stream(uuid)?;
        stream.seek(SeekFrom::Start(offset))?;
        let mut buf = Zeroizing::new(vec![0u8; (length as usize).min(MAX_RANGE_READ_BYTES)]);
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = stream.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(std::mem::take(&mut *buf))
    }

    /// Open a stateful, chunk-cached random-access decrypting reader for zero-port Media3 playback
    /// and `PdfRenderer` proxy file descriptors.
    pub fn open_file_reader(&self, file_id: String) -> Result<Arc<FileStreamReader>, MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        Ok(Arc::new(FileStreamReader::open(
            &self.vault,
            uuid,
            Arc::clone(&self.closed),
        )?))
    }

    /// Begin a streaming encrypted import for large files (videos, audio, PDFs) without OOM.
    pub fn begin_stream_import(
        &self,
        filename: String,
        mime_type: Option<String>,
        meta: Option<MediaImportMeta>,
    ) -> Result<Arc<ImportStreamWriter>, MobileError> {
        self.ensure_open()?;
        Ok(Arc::new(ImportStreamWriter::start(
            Arc::clone(&self.vault),
            filename,
            mime_type,
            meta,
        )?))
    }

    /// Start an ephemeral authenticated loopback HTTP Range server for video/audio playback.
    pub fn start_range_stream(
        &self,
        file_id: String,
    ) -> Result<Arc<RangeStreamHandle>, MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        let server = EncryptedRangeServer::start(Arc::clone(&self.vault), uuid)?;
        Ok(Arc::new(RangeStreamHandle { server }))
    }

    pub fn import_bytes(
        &self,
        filename: String,
        mime_type: Option<String>,
        bytes: Vec<u8>,
        meta: Option<MediaImportMeta>,
    ) -> Result<FileItem, MobileError> {
        self.ensure_open()?;
        let rec =
            import_bytes_into_vault(&self.vault, &filename, mime_type.as_deref(), &bytes, meta)?;
        let ann = self.vault.get_annotation(rec.uuid())?;
        Ok(FileItem::from_record(&rec, &ann))
    }

    pub fn set_favorite(&self, file_id: String, favorite: bool) -> Result<(), MobileError> {
        self.vault.set_favorite(parse_uuid(&file_id)?, favorite)?;
        Ok(())
    }

    pub fn set_note(&self, file_id: String, note: String) -> Result<(), MobileError> {
        self.vault.set_note(parse_uuid(&file_id)?, &note)?;
        Ok(())
    }

    pub fn rename_file(&self, file_id: String, new_name: String) -> Result<FileItem, MobileError> {
        let uuid = parse_uuid(&file_id)?;
        let rec =
            self.vault
                .rename_file(uuid, &new_name)?
                .ok_or_else(|| MobileError::NotFound {
                    reason: format!("file not found: {file_id}"),
                })?;
        let ann = self.vault.get_annotation(uuid)?;
        Ok(FileItem::from_record(&rec, &ann))
    }

    pub fn trash_file(&self, file_id: String) -> Result<bool, MobileError> {
        Ok(self.vault.trash_file(parse_uuid(&file_id)?)?)
    }

    pub fn restore_file(&self, file_id: String) -> Result<bool, MobileError> {
        Ok(self.vault.restore_file(parse_uuid(&file_id)?)?)
    }

    pub fn delete_file_permanently(&self, file_id: String) -> Result<bool, MobileError> {
        Ok(self.vault.delete_file(parse_uuid(&file_id)?)?)
    }

    pub fn empty_trash(&self) -> Result<u64, MobileError> {
        Ok(self.vault.empty_trash()? as u64)
    }

    pub fn list_albums(&self) -> Result<Vec<AlbumItem>, MobileError> {
        let albums = self.vault.list_albums()?;
        Ok(albums
            .iter()
            .map(|(album, count)| AlbumItem::from_record(album, *count))
            .collect())
    }

    pub fn create_album(
        &self,
        name: String,
        description: String,
    ) -> Result<AlbumItem, MobileError> {
        let rec = self.vault.create_album(&name, &description)?;
        Ok(AlbumItem::from_record(&rec, 0))
    }

    pub fn delete_album(&self, album_id: String) -> Result<bool, MobileError> {
        Ok(self.vault.delete_album(parse_uuid(&album_id)?)?)
    }

    pub fn add_file_to_album(&self, album_id: String, file_id: String) -> Result<(), MobileError> {
        self.vault
            .add_file_to_album(parse_uuid(&album_id)?, parse_uuid(&file_id)?)?;
        Ok(())
    }

    pub fn remove_file_from_album(
        &self,
        album_id: String,
        file_id: String,
    ) -> Result<(), MobileError> {
        self.vault
            .remove_file_from_album(parse_uuid(&album_id)?, parse_uuid(&file_id)?)?;
        Ok(())
    }

    pub fn list_tags(&self) -> Result<Vec<TagSummaryItem>, MobileError> {
        Ok(self
            .vault
            .list_tags()?
            .into_iter()
            .map(|t| TagSummaryItem {
                normalized: t.normalized,
                display_name: t.display_name,
                file_count: t.file_count,
            })
            .collect())
    }

    pub fn add_tag(&self, file_id: String, tag: String) -> Result<(), MobileError> {
        self.vault.add_tag(parse_uuid(&file_id)?, &tag)?;
        Ok(())
    }

    pub fn remove_tag(&self, file_id: String, tag: String) -> Result<(), MobileError> {
        self.vault.remove_tag(parse_uuid(&file_id)?, &tag)?;
        Ok(())
    }

    pub fn list_files_for_tag(&self, tag: String) -> Result<Vec<FileItem>, MobileError> {
        let ids: HashSet<Uuid> = self
            .vault
            .list_file_ids_with_all_tags(&[tag])?
            .into_iter()
            .collect();
        let anns = self.vault.all_annotations()?;
        let mut items: Vec<FileItem> = self
            .vault
            .list_files()?
            .into_iter()
            .filter(|rec| ids.contains(&rec.uuid()))
            .map(|rec| {
                let ann = anns.get(&rec.uuid()).cloned().unwrap_or_default();
                FileItem::from_record(&rec, &ann)
            })
            .collect();
        items.sort_by_key(|item| std::cmp::Reverse(item.sort_timestamp));
        Ok(items)
    }

    pub fn get_sync_preferences(&self) -> Result<SyncPrefsDto, MobileError> {
        load_sync_prefs(&self.vault)
    }

    pub fn set_sync_preferences(&self, prefs: SyncPrefsDto) -> Result<(), MobileError> {
        save_sync_prefs(&self.vault, prefs)
    }

    pub fn hydrate_file(&self, file_id: String) -> Result<u64, MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        let vault = Arc::clone(&self.vault);
        shared_runtime()?.block_on(hydrate_file_from_remote(vault, uuid))
    }

    pub fn send_to_lan_drop(&self, file_id: String, drop_url: String) -> Result<(), MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        push_file_to_lan_drop(&self.vault, uuid, &drop_url)
    }

    pub fn is_file_hydrated(&self, file_id: String) -> Result<bool, MobileError> {
        self.ensure_open()?;
        let uuid = parse_uuid(&file_id)?;
        let Some(rec) = self.vault.get_file(uuid)? else {
            return Ok(false);
        };
        Ok(self.vault.is_record_hydrated(&rec))
    }

    pub fn change_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), MobileError> {
        self.ensure_open()?;
        let cur = Zeroizing::new(current_password);
        let new = Zeroizing::new(new_password);
        self.vault.change_password_verified(
            cur.as_bytes(),
            new.as_bytes(),
            vault_crypto::Argon2Params::default(),
        )?;
        Ok(())
    }

    pub fn get_remote_config(&self) -> Result<Option<RemoteSyncConfig>, MobileError> {
        self.ensure_open()?;
        get_saved_remote(&self.vault)
    }

    pub fn save_remote_config(&self, config: RemoteSyncConfig) -> Result<(), MobileError> {
        self.ensure_open()?;
        save_remote(&self.vault, config)
    }

    pub fn sync_now(&self) -> Result<SyncResult, MobileError> {
        self.ensure_open()?;
        let vault = Arc::clone(&self.vault);
        let cancel = Arc::clone(&self.sync_cancel);
        let lock = Arc::clone(&self.sync_lock);
        shared_runtime()?.block_on(async {
            let _guard = lock.lock().await;
            run_sync(vault, Some(cancel), None).await
        })
    }

    pub fn sync_now_with_progress(
        &self,
        listener: Arc<dyn SyncProgressListener>,
    ) -> Result<SyncResult, MobileError> {
        self.ensure_open()?;
        let vault = Arc::clone(&self.vault);
        let cancel = Arc::clone(&self.sync_cancel);
        let lock = Arc::clone(&self.sync_lock);
        shared_runtime()?.block_on(async {
            let _guard = lock.lock().await;
            run_sync(vault, Some(cancel), Some(listener)).await
        })
    }

    pub fn cancel_sync(&self) {
        self.sync_cancel.store(true, Ordering::SeqCst);
    }

    pub fn discover_p2p_peers(&self, timeout_secs: u32) -> Result<Vec<P2pPeerInfo>, MobileError> {
        self.ensure_open()?;
        discover_lan_p2p(&self.vault, timeout_secs)
    }

    pub fn sync_with_p2p_peer(&self, peer_addr: String) -> Result<SyncResult, MobileError> {
        self.ensure_open()?;
        let vault = Arc::clone(&self.vault);
        let lock = Arc::clone(&self.sync_lock);
        shared_runtime()?.block_on(async {
            let _guard = lock.lock().await;
            sync_p2p(vault, peer_addr).await
        })
    }
}

fn parse_uuid(raw: &str) -> Result<Uuid, MobileError> {
    Uuid::parse_str(raw.trim()).map_err(|_| MobileError::InvalidArgument {
        reason: format!("invalid UUID: {raw}"),
    })
}

fn matches_album(rec: &FileRecord, members: &Option<HashSet<Uuid>>) -> bool {
    match members {
        Some(set) => set.contains(&rec.uuid()),
        None => true,
    }
}

fn matches_filter(rec: &FileRecord, ann: &FileAnnotation, filter: GalleryFilter) -> bool {
    match filter {
        GalleryFilter::All | GalleryFilter::Trash => true,
        GalleryFilter::Favorites => ann.favorite,
        GalleryFilter::Images => rec.is_image(),
        GalleryFilter::Videos => rec.is_video(),
        GalleryFilter::Audio => rec.is_audio(),
        GalleryFilter::Documents => rec.is_pdf() || rec.is_text(),
    }
}

fn matches_query(rec: &FileRecord, ann: &FileAnnotation, query: Option<&str>) -> bool {
    let Some(q) = query else { return true };
    rec.name.to_lowercase().contains(q)
        || ann.note.to_lowercase().contains(q)
        || ann.tags.values().any(|t| t.to_lowercase().contains(q))
}
