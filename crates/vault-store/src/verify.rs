use std::sync::{
    Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use vault_crypto::{FileChunkCipher, FileCryptoContext};

use crate::{
    cas::encode_hex,
    error::StoreError,
    model::{FileRecord, VerifyFailure, VerifyReport},
    vault::Vault,
};

impl Vault {
    /// Cryptographically verify every file (and derivative assets) in the vault in memory.
    ///
    /// Runs chunk reads, keyed BLAKE3 hashing, and XChaCha20-Poly1305 decryption in parallel
    /// across a bounded worker pool while preserving deterministic failure order.
    pub fn verify_all(&self) -> Result<VerifyReport, StoreError> {
        let records = self.list_all_files_including_trashed()?;
        let total = records.len();
        if total == 0 {
            return Ok(VerifyReport::default());
        }

        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(total);

        let next_idx = AtomicUsize::new(0);
        let chunks_checked = AtomicU64::new(0);
        let indexed_failures: Mutex<Vec<(usize, VerifyFailure)>> = Mutex::new(Vec::new());

        std::thread::scope(|scope| {
            for _ in 0..workers {
                let records_ref = &records;
                let next_ref = &next_idx;
                let chunks_ref = &chunks_checked;
                let failures_ref = &indexed_failures;
                scope.spawn(move || {
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= records_ref.len() {
                            break;
                        }
                        let mut local_chunks = 0u64;
                        if let Some(failure) =
                            self.verify_single_record(&records_ref[idx], &mut local_chunks)
                            && let Ok(mut guard) = failures_ref.lock()
                        {
                            guard.push((idx, failure));
                        }
                        chunks_ref.fetch_add(local_chunks, Ordering::Relaxed);
                    }
                });
            }
        });

        let mut failures = indexed_failures.into_inner().unwrap_or_default();
        failures.sort_by_key(|(idx, _)| *idx);

        Ok(VerifyReport {
            files_checked: total as u64,
            chunks_checked: chunks_checked.load(Ordering::Relaxed),
            failures: failures.into_iter().map(|(_, f)| f).collect(),
        })
    }

    pub(crate) fn verify_single_record(
        &self,
        record: &FileRecord,
        chunks_checked: &mut u64,
    ) -> Option<VerifyFailure> {
        let ctx = record.crypto_context(self.vault_id());
        if let Err(reason) = self.verify_object(
            &ctx,
            &record.chunks,
            &record.plain_blake3,
            "original",
            chunks_checked,
        ) {
            return Some(VerifyFailure {
                file_id: record.uuid(),
                virtual_path: record.virtual_path.clone(),
                reason,
            });
        }

        if let Some(media) = &record.media
            && let Some(reason) = self.verify_derivatives(media, chunks_checked)
        {
            return Some(VerifyFailure {
                file_id: record.uuid(),
                virtual_path: record.virtual_path.clone(),
                reason,
            });
        }
        None
    }

    fn verify_derivatives(
        &self,
        media: &crate::model::MediaMeta,
        chunks_checked: &mut u64,
    ) -> Option<String> {
        if let Some(thumb) = &media.thumbnail {
            let tctx = thumb.crypto_context(self.vault_id());
            if let Err(reason) = self.verify_object(
                &tctx,
                &thumb.chunks,
                &thumb.plain_blake3,
                "thumbnail",
                chunks_checked,
            ) {
                return Some(reason);
            }
        }
        if let Some(prev) = &media.preview {
            let pctx = prev.crypto_context(self.vault_id());
            if let Err(reason) = self.verify_object(
                &pctx,
                &prev.chunks,
                &prev.plain_blake3,
                "preview",
                chunks_checked,
            ) {
                return Some(reason);
            }
        }
        None
    }

    fn verify_object(
        &self,
        ctx: &FileCryptoContext,
        chunk_ids: &[[u8; 32]],
        expected_blake3: &[u8; 32],
        label: &str,
        chunks_checked: &mut u64,
    ) -> Result<(), String> {
        let expected_chunks = ctx.chunk_count().map_err(|e| format!("{label}: {e}"))?;
        if chunk_ids.len() as u64 != expected_chunks {
            return Err(format!(
                "{label}: chunk count mismatch (metadata has {}, expected {expected_chunks})",
                chunk_ids.len()
            ));
        }

        let cipher = FileChunkCipher::new(ctx.clone());
        let mut hasher = blake3::Hasher::new();
        for (idx, chunk_id) in chunk_ids.iter().enumerate() {
            *chunks_checked += 1;
            let ciphertext = self
                .chunks
                .get_chunk(chunk_id)
                .map_err(|e| format!("{label}: missing/unreadable chunk {idx}: {e}"))?;
            let actual_id = self.keys.compute_chunk_id(&ciphertext);
            if &actual_id != chunk_id {
                return Err(format!(
                    "{label}: chunk {idx} hash mismatch (expected {})",
                    encode_hex(chunk_id)
                ));
            }
            let is_final = (idx as u64) + 1 == expected_chunks;
            let plain = cipher
                .decrypt_in_place(idx as u64, is_final, ciphertext)
                .map_err(|e| format!("{label}: chunk {idx} AEAD failure: {e}"))?;
            hasher.update(&plain);
        }

        if hasher.finalize().as_bytes() != expected_blake3 {
            return Err(format!("{label}: plaintext BLAKE3 digest mismatch"));
        }
        Ok(())
    }
}
