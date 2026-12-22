//! Storage analytics, local hydration inspection, and safe cold-chunk cache eviction.

use foldhash::{HashSet, HashSetExt};
use uuid::Uuid;

use crate::{error::StoreError, model::FileRecord, vault::Vault};

/// File count and logical plaintext bytes for a single storage category.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CategoryStorage {
    pub count: u64,
    pub plain_bytes: u64,
}

impl CategoryStorage {
    fn add(&mut self, bytes: u64) {
        self.count += 1;
        self.plain_bytes = self.plain_bytes.saturating_add(bytes);
    }
}

/// Complete storage breakdown across active media categories, derivatives, Trash, and local CAS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageBreakdown {
    pub photos: CategoryStorage,
    pub videos: CategoryStorage,
    pub audio: CategoryStorage,
    pub documents: CategoryStorage,
    pub other: CategoryStorage,
    pub trash: CategoryStorage,
    pub derivative_plain_bytes: u64,
    pub total_files: u64,
    pub hydrated_files: u64,
    pub cloud_only_files: u64,
    pub unique_chunk_count: u64,
    pub local_cas_chunks: u64,
    pub local_cas_bytes: u64,
}

impl StorageBreakdown {
    pub fn active_plain_bytes(&self) -> u64 {
        self.photos
            .plain_bytes
            .saturating_add(self.videos.plain_bytes)
            .saturating_add(self.audio.plain_bytes)
            .saturating_add(self.documents.plain_bytes)
            .saturating_add(self.other.plain_bytes)
    }

    pub fn active_file_count(&self) -> u64 {
        self.photos.count
            + self.videos.count
            + self.audio.count
            + self.documents.count
            + self.other.count
    }
}

/// Result of evicting cold local original chunks in On-Demand / Sparse mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvictReport {
    pub evicted_files: u64,
    pub evicted_chunks: u64,
    pub freed_bytes: u64,
}

impl Vault {
    /// Return `true` if all original payload chunks for `record` exist locally in `ChunkStore`.
    pub fn is_record_hydrated(&self, record: &FileRecord) -> bool {
        record.chunks.iter().all(|cid| self.chunks.has_chunk(cid))
    }

    /// Return `true` if `file_id` exists and all of its original chunks are locally cached.
    pub fn is_file_hydrated(&self, file_id: Uuid) -> Result<bool, StoreError> {
        let Some(rec) = self.get_file(file_id)? else {
            return Ok(false);
        };
        Ok(self.is_record_hydrated(&rec))
    }

    fn measure_local_cas_usage(
        &self,
        all_files: &[FileRecord],
    ) -> Result<(HashSet<[u8; 32]>, u64), StoreError> {
        if !self.is_decoy {
            return self.chunks.local_chunk_inventory();
        }
        let mut ids = HashSet::new();
        let mut bytes = 0u64;
        for cid in all_files.iter().flat_map(FileRecord::all_chunk_ids) {
            if self.chunks.has_chunk(&cid) && ids.insert(cid) {
                bytes = bytes.saturating_add(self.chunks.chunk_size_bytes(&cid));
            }
        }
        Ok((ids, bytes))
    }

    /// Compute a full storage breakdown across categories, Trash, derivatives, and local CAS disk usage.
    pub fn analyze_storage(&self) -> Result<StorageBreakdown, StoreError> {
        let all_files = self.list_all_files_including_trashed()?;
        let trashed = self.trashed_file_map()?;
        let unique_chunk_count = self.unique_chunk_count()?;
        let (local_chunks, local_cas_bytes) = self.measure_local_cas_usage(&all_files)?;
        let local_cas_chunks = local_chunks.len() as u64;

        let mut report = StorageBreakdown {
            total_files: all_files.len() as u64,
            unique_chunk_count,
            local_cas_chunks,
            local_cas_bytes,
            ..StorageBreakdown::default()
        };

        for rec in &all_files {
            if rec.chunks.iter().all(|cid| local_chunks.contains(cid)) {
                report.hydrated_files += 1;
            } else {
                report.cloud_only_files += 1;
            }
            if let Some(media) = &rec.media {
                if let Some(t) = &media.thumbnail {
                    report.derivative_plain_bytes =
                        report.derivative_plain_bytes.saturating_add(t.plain_size);
                }
                if let Some(p) = &media.preview {
                    report.derivative_plain_bytes =
                        report.derivative_plain_bytes.saturating_add(p.plain_size);
                }
            }

            if trashed.contains_key(&rec.uuid()) {
                report.trash.add(rec.plain_size);
                continue;
            }
            classify_active_record(rec, &mut report);
        }

        Ok(report)
    }

    /// Evict cold local original (and preview) chunks of oldest files first until local CAS
    /// disk usage is at or below `target_budget_bytes` (`0` = evict all eligible chunks).
    ///
    /// Thumbnail chunks and any chunk in `protected_chunks` (e.g. unsynced local files)
    /// are strictly preserved.
    pub fn evict_cold_chunks(
        &self,
        target_budget_bytes: u64,
        protected_chunks: &HashSet<[u8; 32]>,
    ) -> Result<EvictReport, StoreError> {
        let (_, mut current_bytes) = self.chunks.disk_usage()?;
        if target_budget_bytes > 0 && current_bytes <= target_budget_bytes {
            return Ok(EvictReport::default());
        }

        let mut all_files = self.list_all_files_including_trashed()?;
        // Never evict any chunk referenced as a thumbnail by any record
        let mut pinned: HashSet<[u8; 32]> = protected_chunks.clone();
        for rec in &all_files {
            if let Some(thumb) = rec.media.as_ref().and_then(|m| m.thumbnail.as_ref()) {
                pinned.extend(thumb.chunks.iter().copied());
            }
        }

        // Oldest files first (ascending sort_timestamp)
        all_files.sort_by_key(FileRecord::sort_timestamp);

        let mut report = EvictReport::default();
        for rec in &all_files {
            if target_budget_bytes > 0 && current_bytes <= target_budget_bytes {
                break;
            }
            let candidates = evictable_chunks_for_record(rec);
            if candidates.is_empty() {
                continue;
            }
            let mut file_evicted_any = false;
            for cid in candidates {
                if pinned.contains(&cid) || !self.chunks.has_chunk(&cid) {
                    continue;
                }
                let sz = self.chunks.chunk_size_bytes(&cid);
                self.chunks.delete_chunk(&cid)?;
                current_bytes = current_bytes.saturating_sub(sz);
                report.evicted_chunks += 1;
                report.freed_bytes = report.freed_bytes.saturating_add(sz);
                file_evicted_any = true;
            }
            if file_evicted_any {
                report.evicted_files += 1;
            }
        }

        Ok(report)
    }
}

fn classify_active_record(rec: &FileRecord, report: &mut StorageBreakdown) {
    if rec.is_image() {
        report.photos.add(rec.plain_size);
    } else if rec.is_video() {
        report.videos.add(rec.plain_size);
    } else if rec.is_audio() {
        report.audio.add(rec.plain_size);
    } else if rec.is_pdf() || rec.is_text() {
        report.documents.add(rec.plain_size);
    } else {
        report.other.add(rec.plain_size);
    }
}

fn evictable_chunks_for_record(rec: &FileRecord) -> Vec<[u8; 32]> {
    let mut out = rec.chunks.clone();
    if let Some(prev) = rec.media.as_ref().and_then(|m| m.preview.as_ref()) {
        out.extend_from_slice(&prev.chunks);
    }
    out
}

#[cfg(test)]
mod tests {
    use foldhash::{HashSet, HashSetExt};
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use crate::{DerivativeInput, ImportOptions, Vault};

    #[test]
    fn storage_analysis_and_cold_chunk_eviction_preserve_thumbnails_and_protected() {
        let dir = tempdir().unwrap();
        let (vault, _) = Vault::init(dir.path(), b"pw", Argon2Params::fast_for_tests()).unwrap();

        let img = vault
            .import_reader_with_options(
                "/a.jpg",
                "image/jpeg",
                &vec![0x11u8; 4096][..],
                ImportOptions {
                    captured_at_unix: Some(1_000),
                    thumbnail: Some(DerivativeInput {
                        mime_type: "image/jpeg".into(),
                        width: 100,
                        height: 100,
                        bytes: vec![0x22u8; 512],
                    }),
                    ..ImportOptions::default()
                },
            )
            .unwrap();
        let vid = vault
            .import_reader("/b.mp4", "video/mp4", &vec![0x33u8; 8192][..])
            .unwrap();
        let doc = vault
            .import_reader("/c.pdf", "application/pdf", &vec![0x44u8; 2048][..])
            .unwrap();
        vault.trash_file(doc.uuid()).unwrap();

        let stats = vault.analyze_storage().unwrap();
        assert_eq!(stats.photos.count, 1);
        assert_eq!(stats.photos.plain_bytes, 4096);
        assert_eq!(stats.videos.count, 1);
        assert_eq!(stats.videos.plain_bytes, 8192);
        assert_eq!(stats.trash.count, 1);
        assert_eq!(stats.trash.plain_bytes, 2048);
        assert_eq!(stats.derivative_plain_bytes, 512);
        assert_eq!(stats.hydrated_files, 3);
        assert_eq!(stats.cloud_only_files, 0);
        assert!(stats.local_cas_bytes > 0);

        // Protect vid's chunks, evict everything else with budget 0
        let mut protected = HashSet::new();
        protected.extend(vid.chunks.iter().copied());
        let evict = vault.evict_cold_chunks(0, &protected).unwrap();
        assert_eq!(evict.evicted_files, 2);
        assert!(evict.freed_bytes > 0);
        assert!(!vault.is_record_hydrated(&img));
        assert!(vault.is_record_hydrated(&vid));
        // Thumbnail of evicted image MUST still be locally readable
        let thumb = img.media.as_ref().unwrap().thumbnail.as_ref().unwrap();
        assert!(vault.read_asset_bytes(thumb).is_ok());

        let after = vault.analyze_storage().unwrap();
        assert_eq!(after.hydrated_files, 1);
        assert_eq!(after.cloud_only_files, 2);

        // Trash retention setting roundtrip
        assert_eq!(vault.trash_retention_days().unwrap(), 0);
        vault.set_trash_retention_days(30).unwrap();
        assert_eq!(vault.trash_retention_days().unwrap(), 30);

        let (inv, inv_bytes) = vault.chunk_store().local_chunk_inventory().unwrap();
        assert!(inv_bytes > 0);
        for cid in &vid.chunks {
            assert!(inv.contains(cid), "missing hydrated chunk in inventory");
        }
        for cid in &img.chunks {
            assert!(
                !inv.contains(cid),
                "evicted chunk unexpectedly in inventory"
            );
        }
        for cid in &thumb.chunks {
            assert!(
                inv.contains(cid),
                "missing preserved thumbnail chunk in inventory"
            );
        }
    }
}
