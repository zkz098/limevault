//! Encrypted perceptual hash storage (`dHash` + `pHash`) and similar-photo clustering.

use foldhash::{HashMap, HashMapExt};
use redb::ReadableTable;
use uuid::Uuid;

use crate::{error::StoreError, tables::PERCEPTUAL_HASH_TABLE, vault::Vault};

/// Default Hamming distance threshold for 64-bit dHash similarity (out of 64 bits).
pub const DEFAULT_MAX_DHASH_DISTANCE: u32 = 6;
/// Default Hamming distance threshold for 64-bit pHash similarity (out of 64 bits).
pub const DEFAULT_MAX_PHASH_DISTANCE: u32 = 8;

/// Dual 64-bit perceptual fingerprint (`dHash` + `pHash`) stored encrypted in `redb`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PerceptualHash {
    pub dhash: u64,
    pub phash: u64,
}

impl PerceptualHash {
    pub fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.dhash.to_be_bytes());
        out[8..].copy_from_slice(&self.phash.to_be_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        let mut d = [0u8; 8];
        let mut p = [0u8; 8];
        d.copy_from_slice(&bytes[..8]);
        p.copy_from_slice(&bytes[8..]);
        Self {
            dhash: u64::from_be_bytes(d),
            phash: u64::from_be_bytes(p),
        }
    }

    pub fn dhash_distance(self, other: Self) -> u32 {
        (self.dhash ^ other.dhash).count_ones()
    }

    pub fn phash_distance(self, other: Self) -> u32 {
        (self.phash ^ other.phash).count_ones()
    }

    pub fn is_similar_to(self, other: Self, max_dhash: u32, max_phash: u32) -> bool {
        self.dhash_distance(other) <= max_dhash || self.phash_distance(other) <= max_phash
    }
}

/// A cluster of visually similar photos, ordered from highest-quality keeper to duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimilarPhotoGroup {
    /// All member `file_id`s sorted descending by quality score (`file_ids[0] == best_file_id`).
    pub file_ids: Vec<Uuid>,
    /// Recommended highest-quality original to keep.
    pub best_file_id: Uuid,
    pub max_dhash_distance: u32,
    pub max_phash_distance: u32,
}

impl SimilarPhotoGroup {
    /// Return all duplicate file IDs excluding `best_file_id`.
    pub fn duplicate_ids(&self) -> &[Uuid] {
        if self.file_ids.len() > 1 {
            &self.file_ids[1..]
        } else {
            &[]
        }
    }
}

/// Cluster `(file_id, PerceptualHash, quality_score)` entries into visually similar groups
/// using Union-Find. Each returned group has at least 2 members sorted descending by quality.
pub fn cluster_similar_hashes(
    items: &[(Uuid, PerceptualHash, u64)],
    max_dhash: u32,
    max_phash: u32,
) -> Vec<SimilarPhotoGroup> {
    let n = items.len();
    if n < 2 {
        return Vec::new();
    }

    let mut parent: Vec<usize> = (0..n).collect();
    for i in 0..n {
        for j in (i + 1)..n {
            if items[i].1.is_similar_to(items[j].1, max_dhash, max_phash) {
                union(&mut parent, i, j);
            }
        }
    }

    let mut buckets: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let root = find(&mut parent, i);
        buckets.entry(root).or_default().push(i);
    }

    let mut groups: Vec<SimilarPhotoGroup> = buckets
        .into_values()
        .filter(|members| members.len() >= 2)
        .map(|mut members| {
            members.sort_by(|&a, &b| {
                items[b]
                    .2
                    .cmp(&items[a].2)
                    .then_with(|| items[a].0.cmp(&items[b].0))
            });
            let best_hash = items[members[0]].1;
            let mut max_d = 0u32;
            let mut max_p = 0u32;
            for &idx in &members[1..] {
                max_d = max_d.max(best_hash.dhash_distance(items[idx].1));
                max_p = max_p.max(best_hash.phash_distance(items[idx].1));
            }
            let file_ids: Vec<Uuid> = members.iter().map(|&idx| items[idx].0).collect();
            let best_file_id = file_ids[0];
            SimilarPhotoGroup {
                file_ids,
                best_file_id,
                max_dhash_distance: max_d,
                max_phash_distance: max_p,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        b.file_ids
            .len()
            .cmp(&a.file_ids.len())
            .then_with(|| a.best_file_id.cmp(&b.best_file_id))
    });
    groups
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

impl Vault {
    /// Persist a single file's perceptual hash in the page-encrypted `redb` index.
    pub fn set_perceptual_hash(
        &self,
        file_id: Uuid,
        hash: PerceptualHash,
    ) -> Result<(), StoreError> {
        self.batch_set_perceptual_hashes(&[(file_id, hash)])
    }

    /// Persist multiple perceptual hashes atomically in a single `redb` write transaction.
    pub fn batch_set_perceptual_hashes(
        &self,
        entries: &[(Uuid, PerceptualHash)],
    ) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(PERCEPTUAL_HASH_TABLE)?;
            for (fid, hash) in entries {
                let raw = hash.to_bytes();
                table.insert(fid.as_bytes(), &raw)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Look up a file's persisted perceptual hash, if computed.
    pub fn get_perceptual_hash(&self, file_id: Uuid) -> Result<Option<PerceptualHash>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let Ok(table) = read_txn.open_table(PERCEPTUAL_HASH_TABLE) else {
            return Ok(None);
        };
        Ok(table
            .get(file_id.as_bytes())?
            .map(|v| PerceptualHash::from_bytes(v.value())))
    }

    /// Load all persisted `(file_id, PerceptualHash)` entries.
    pub fn all_perceptual_hashes(&self) -> Result<HashMap<Uuid, PerceptualHash>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let Ok(table) = read_txn.open_table(PERCEPTUAL_HASH_TABLE) else {
            return Ok(HashMap::new());
        };
        let mut out = HashMap::new();
        for entry in table.iter()? {
            let (k, v) = entry?;
            out.insert(
                Uuid::from_bytes(*k.value()),
                PerceptualHash::from_bytes(v.value()),
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    #[test]
    fn perceptual_hash_roundtrip_and_clustering_rank_by_quality() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"phash-pw", Argon2Params::fast_for_tests()).unwrap();

        let f_hi = vault
            .import_reader("/orig.jpg", "image/jpeg", &b"high-res"[..])
            .unwrap();
        let f_lo = vault
            .import_reader("/copy.jpg", "image/jpeg", &b"low-res"[..])
            .unwrap();
        let f_other = vault
            .import_reader("/other.jpg", "image/jpeg", &b"different"[..])
            .unwrap();

        let h1 = PerceptualHash {
            dhash: 0x0123_4567_89ab_cdef,
            phash: 0xfedc_ba98_7654_3210,
        };
        let h2 = PerceptualHash {
            dhash: h1.dhash ^ 0b1011, // distance 3
            phash: h1.phash ^ 0b11,   // distance 2
        };
        let h3 = PerceptualHash {
            dhash: !h1.dhash,
            phash: !h1.phash,
        };

        vault
            .batch_set_perceptual_hashes(&[
                (f_hi.uuid(), h1),
                (f_lo.uuid(), h2),
                (f_other.uuid(), h3),
            ])
            .unwrap();
        assert_eq!(vault.get_perceptual_hash(f_hi.uuid()).unwrap(), Some(h1));
        assert_eq!(vault.all_perceptual_hashes().unwrap().len(), 3);

        let groups = cluster_similar_hashes(
            &[
                (f_lo.uuid(), h2, 500_000),
                (f_hi.uuid(), h1, 12_000_000),
                (f_other.uuid(), h3, 8_000_000),
            ],
            DEFAULT_MAX_DHASH_DISTANCE,
            DEFAULT_MAX_PHASH_DISTANCE,
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].best_file_id, f_hi.uuid());
        assert_eq!(groups[0].duplicate_ids(), &[f_lo.uuid()]);
        assert_eq!(groups[0].max_dhash_distance, 3);
        assert_eq!(groups[0].max_phash_distance, 2);

        // Deleting f_hi cascades cleanup of its perceptual hash entry
        assert!(vault.delete_file(f_hi.uuid()).unwrap());
        assert!(vault.get_perceptual_hash(f_hi.uuid()).unwrap().is_none());
    }
}
