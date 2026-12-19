use crate::{
    cas::encode_hex,
    error::StoreError,
    model::{VerifyFailure, VerifyReport},
    vault::Vault,
};
use vault_crypto::{FileCryptoContext, decrypt_chunk};

impl Vault {
    /// Cryptographically verify every file (and derivative assets) in the vault in memory.
    pub fn verify_all(&self) -> Result<VerifyReport, StoreError> {
        let records = self.list_files()?;
        let mut report = VerifyReport::default();

        for record in records {
            report.files_checked += 1;
            let ctx = record.crypto_context(self.header.vault_id);
            if let Err(reason) = self.verify_object(
                &ctx,
                &record.chunks,
                &record.plain_blake3,
                "original",
                &mut report.chunks_checked,
            ) {
                report.failures.push(VerifyFailure {
                    file_id: record.uuid(),
                    virtual_path: record.virtual_path,
                    reason,
                });
                continue;
            }

            if let Some(media) = &record.media {
                if let Some(reason) = self.verify_derivatives(media, &mut report.chunks_checked) {
                    report.failures.push(VerifyFailure {
                        file_id: record.uuid(),
                        virtual_path: record.virtual_path,
                        reason,
                    });
                }
            }
        }

        Ok(report)
    }

    fn verify_derivatives(
        &self,
        media: &crate::model::MediaMeta,
        chunks_checked: &mut u64,
    ) -> Option<String> {
        if let Some(thumb) = &media.thumbnail {
            let tctx = thumb.crypto_context(self.header.vault_id);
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
            let pctx = prev.crypto_context(self.header.vault_id);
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
            let plain = decrypt_chunk(ctx, idx as u64, is_final, &ciphertext)
                .map_err(|e| format!("{label}: chunk {idx} AEAD failure: {e}"))?;
            hasher.update(&plain);
        }

        if hasher.finalize().as_bytes() != expected_blake3 {
            return Err(format!("{label}: plaintext BLAKE3 digest mismatch"));
        }
        Ok(())
    }
}
