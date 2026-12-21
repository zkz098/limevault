//! Encrypted perceptual hash storage (`dHash` + `pHash`) and similar-photo clustering.

use foldhash::{HashMap, HashMapExt};
use redb::{ReadableDatabase, ReadableTable};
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
    let mut rank: Vec<u8> = vec![0; n];
    if n <= 64 || max_dhash > 15 || max_phash > 15 {
        for i in 0..n {
            for j in (i + 1)..n {
                if items[i].1.is_similar_to(items[j].1, max_dhash, max_phash) {
                    union(&mut parent, &mut rank, i, j);
                }
            }
        }
    } else {
        cluster_via_mih(items, max_dhash, max_phash, &mut parent, &mut rank);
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

fn cluster_via_mih(
    items: &[(Uuid, PerceptualHash, u64)],
    max_dhash: u32,
    max_phash: u32,
    parent: &mut [usize],
    rank: &mut [u8],
) {
    let d_bands = band_specs_for_threshold(max_dhash);
    bucket_and_union(
        items,
        d_bands,
        |h| h.dhash,
        max_dhash,
        max_phash,
        parent,
        rank,
    );
    let p_bands = band_specs_for_threshold(max_phash);
    bucket_and_union(
        items,
        p_bands,
        |h| h.phash,
        max_dhash,
        max_phash,
        parent,
        rank,
    );
}

fn band_specs_for_threshold(threshold: u32) -> &'static [(u8, u8)] {
    const BANDS_4X16: [(u8, u8); 4] = [(0, 16), (16, 16), (32, 16), (48, 16)];
    const BANDS_8X8: [(u8, u8); 8] = [
        (0, 8),
        (8, 8),
        (16, 8),
        (24, 8),
        (32, 8),
        (40, 8),
        (48, 8),
        (56, 8),
    ];
    const BANDS_9: [(u8, u8); 9] = [
        (0, 7),
        (7, 7),
        (14, 7),
        (21, 7),
        (28, 7),
        (35, 7),
        (42, 7),
        (49, 7),
        (56, 8),
    ];
    const BANDS_16X4: [(u8, u8); 16] = [
        (0, 4),
        (4, 4),
        (8, 4),
        (12, 4),
        (16, 4),
        (20, 4),
        (24, 4),
        (28, 4),
        (32, 4),
        (36, 4),
        (40, 4),
        (44, 4),
        (48, 4),
        (52, 4),
        (56, 4),
        (60, 4),
    ];
    if threshold <= 3 {
        &BANDS_4X16
    } else if threshold <= 7 {
        &BANDS_8X8
    } else if threshold <= 8 {
        &BANDS_9
    } else {
        &BANDS_16X4
    }
}

fn bucket_and_union(
    items: &[(Uuid, PerceptualHash, u64)],
    bands: &[(u8, u8)],
    extract: impl Fn(PerceptualHash) -> u64,
    max_dhash: u32,
    max_phash: u32,
    parent: &mut [usize],
    rank: &mut [u8],
) {
    let mut table: HashMap<(u8, u16), Vec<usize>> = HashMap::with_capacity(items.len());
    for (band_idx, &(shift, width)) in bands.iter().enumerate() {
        table.clear();
        let mask = (1u64 << width) - 1;
        for (i, item) in items.iter().enumerate() {
            let val = ((extract(item.1) >> shift) & mask) as u16;
            table.entry((band_idx as u8, val)).or_default().push(i);
        }
        for bucket in table.values() {
            for a in 0..bucket.len() {
                let i = bucket[a];
                for &j in &bucket[(a + 1)..] {
                    if find(parent, i) != find(parent, j)
                        && items[i].1.is_similar_to(items[j].1, max_dhash, max_phash)
                    {
                        union(parent, rank, i, j);
                    }
                }
            }
        }
    }
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn union(parent: &mut [usize], rank: &mut [u8], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra == rb {
        return;
    }
    if rank[ra] < rank[rb] {
        parent[ra] = rb;
    } else if rank[ra] > rank[rb] {
        parent[rb] = ra;
    } else {
        parent[rb] = ra;
        rank[ra] = rank[ra].saturating_add(1);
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

    #[test]
    fn mih_clustering_matches_pair_connectivity_above_small_threshold() {
        let mut inputs = Vec::new();
        // Build 80 entries (> 64 threshold so cluster_via_mih executes):
        // 10 clusters of 4 near-identical pairs + 40 distinct outliers.
        for g in 0..10u64 {
            let base = PerceptualHash {
                dhash: 0x0101_0101_0101_0101u64.wrapping_mul(g + 1) ^ (g << 40),
                phash: 0x0202_0202_0202_0202u64.wrapping_mul(g + 1) ^ (g << 48),
            };
            for k in 0..4u64 {
                let mut h = base;
                if k > 0 {
                    h.dhash ^= 1u64 << (k * 3);
                    h.phash ^= 1u64 << (k * 5);
                }
                let id = Uuid::from_u128(u128::from(g * 10 + k + 1));
                inputs.push((id, h, 1000 - k * 100));
            }
        }
        for i in 0..40u64 {
            let h = PerceptualHash {
                dhash: 0xa5a5_0000_0000_0000u64 ^ i.wrapping_mul(0x9e37_79b9_7f4a_7c15),
                phash: 0x5a5a_0000_0000_0000u64 ^ i.wrapping_mul(0xbf58_476d_1ce4_e5b9),
            };
            let id = Uuid::from_u128(u128::from(10_000 + i));
            inputs.push((id, h, 500));
        }

        let groups = cluster_similar_hashes(&inputs, 4, 4);
        assert_eq!(groups.len(), 10);
        for g in &groups {
            assert_eq!(g.file_ids.len(), 4);
        }
    }
}
