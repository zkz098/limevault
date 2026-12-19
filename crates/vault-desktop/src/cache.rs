use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use lru::LruCache;
use uuid::Uuid;
use vault_media::RgbaImageBuf;

/// Distinguishes cached resolutions for the same encrypted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageTier {
    /// ~320px gallery thumbnail
    Thumbnail,
    /// ~1600px fast lightbox preview
    Preview,
    /// Full-resolution decrypted original
    Original,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub file_id: Uuid,
    pub tier: ImageTier,
}

struct CacheInner {
    lru: LruCache<CacheKey, Arc<RgbaImageBuf>>,
    current_bytes: usize,
    max_bytes: usize,
}

/// Thread-safe, byte-bounded LRU cache for decrypted RGBA pixel buffers.
///
/// Evicts least-recently-used buffers when `max_bytes` is exceeded, and supports
/// instant full purge when locking the vault.
pub struct RgbaCache {
    inner: Mutex<CacheInner>,
}

impl RgbaCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                lru: LruCache::new(NonZeroUsize::new(4096).expect("non-zero")),
                current_bytes: 0,
                max_bytes: max_bytes.max(1024 * 1024),
            }),
        }
    }

    pub fn get(&self, key: CacheKey) -> Option<Arc<RgbaImageBuf>> {
        let mut inner = self.inner.lock().ok()?;
        inner.lru.get(&key).cloned()
    }

    pub fn insert(&self, key: CacheKey, buf: Arc<RgbaImageBuf>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let entry_bytes = buf.pixels.len();

        if let Some(prev) = inner.lru.pop(&key) {
            inner.current_bytes = inner.current_bytes.saturating_sub(prev.pixels.len());
        }

        while inner.current_bytes + entry_bytes > inner.max_bytes {
            let Some((_, evicted)) = inner.lru.pop_lru() else {
                break;
            };
            inner.current_bytes = inner.current_bytes.saturating_sub(evicted.pixels.len());
        }

        inner.current_bytes += entry_bytes;
        inner.lru.put(key, buf);
    }

    pub fn set_max_bytes(&self, new_max_bytes: usize) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.max_bytes = new_max_bytes.max(1024 * 1024);
        while inner.current_bytes > inner.max_bytes {
            let Some((_, evicted)) = inner.lru.pop_lru() else {
                break;
            };
            inner.current_bytes = inner.current_bytes.saturating_sub(evicted.pixels.len());
        }
    }

    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.lru.clear();
            inner.current_bytes = 0;
        }
    }

    pub fn current_bytes(&self) -> usize {
        self.inner.lock().map(|i| i.current_bytes).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_buf(size: usize) -> Arc<RgbaImageBuf> {
        Arc::new(RgbaImageBuf {
            width: 1,
            height: (size / 4) as u32,
            pixels: vec![0u8; size],
        })
    }

    #[test]
    fn byte_bounded_lru_evicts_oldest_entries_and_clears() {
        let cache = RgbaCache::new(1024 * 1024); // 1 MiB budget
        let k1 = CacheKey {
            file_id: Uuid::now_v7(),
            tier: ImageTier::Thumbnail,
        };
        let k2 = CacheKey {
            file_id: Uuid::now_v7(),
            tier: ImageTier::Thumbnail,
        };
        let k3 = CacheKey {
            file_id: Uuid::now_v7(),
            tier: ImageTier::Thumbnail,
        };

        cache.insert(k1, fake_buf(600 * 1024));
        cache.insert(k2, fake_buf(300 * 1024));
        assert!(cache.get(k1).is_some()); // k1 becomes MRU

        // Inserting 400 KiB exceeds 1 MiB (900 + 400 > 1024) -> evicts k2 (LRU),
        // leaving k1 (600 KiB) + k3 (400 KiB) = 1000 KiB <= 1024 KiB.
        cache.insert(k3, fake_buf(400 * 1024));
        assert!(cache.get(k2).is_none());
        assert!(cache.get(k1).is_some());
        assert!(cache.get(k3).is_some());

        cache.clear();
        assert_eq!(cache.current_bytes(), 0);
        assert!(cache.get(k1).is_none());
    }
}
