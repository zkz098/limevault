use std::sync::Mutex;

use lru::LruCache;
use slint::{Rgba8Pixel, SharedPixelBuffer};
use uuid::Uuid;
use vault_media::RgbaImageBuf;

/// Distinguishes cached resolutions for the same encrypted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageTier {
    /// Decoded ~32x32 ThumbHash placeholder
    ThumbHash,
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

/// Convert an `RgbaImageBuf` into a ref-counted, zero-copy-cloneable `SharedPixelBuffer`.
pub fn rgba_buf_to_pixel_buffer(buf: &RgbaImageBuf) -> SharedPixelBuffer<Rgba8Pixel> {
    SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&buf.pixels, buf.width, buf.height)
}

struct CacheInner {
    lru: LruCache<CacheKey, SharedPixelBuffer<Rgba8Pixel>>,
    current_bytes: usize,
    max_bytes: usize,
    generation: u64,
}

/// Thread-safe, byte-bounded LRU cache for decrypted RGBA pixel buffers.
///
/// Stores `slint::SharedPixelBuffer<Rgba8Pixel>` directly so UI hits perform an O(1)
/// reference-counted clone with zero pixel copies, and supports instant full purge on lock.
pub struct RgbaCache {
    inner: Mutex<CacheInner>,
}

impl RgbaCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                lru: LruCache::unbounded(),
                current_bytes: 0,
                max_bytes: max_bytes.max(1024 * 1024),
                generation: 0,
            }),
        }
    }

    pub fn generation(&self) -> u64 {
        self.inner.lock().map(|i| i.generation).unwrap_or(0)
    }

    pub fn get(&self, key: CacheKey) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
        let mut inner = self.inner.lock().ok()?;
        inner.lru.get(&key).cloned()
    }

    pub fn insert(&self, key: CacheKey, buf: SharedPixelBuffer<Rgba8Pixel>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        Self::insert_locked(&mut inner, key, buf);
    }

    pub fn insert_if_gen(
        &self,
        expected_gen: u64,
        key: CacheKey,
        buf: SharedPixelBuffer<Rgba8Pixel>,
    ) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if inner.generation != expected_gen {
            return false;
        }
        Self::insert_locked(&mut inner, key, buf);
        true
    }

    fn insert_locked(inner: &mut CacheInner, key: CacheKey, buf: SharedPixelBuffer<Rgba8Pixel>) {
        let entry_bytes = buf.as_bytes().len();

        if let Some(prev) = inner.lru.pop(&key) {
            inner.current_bytes = inner.current_bytes.saturating_sub(prev.as_bytes().len());
        }

        while inner.current_bytes + entry_bytes > inner.max_bytes {
            let Some((_, evicted)) = inner.lru.pop_lru() else {
                break;
            };
            inner.current_bytes = inner.current_bytes.saturating_sub(evicted.as_bytes().len());
        }

        inner.current_bytes += entry_bytes;
        inner.lru.put(key, buf);
    }

    pub fn insert_rgba_buf_if_gen(
        &self,
        expected_gen: u64,
        key: CacheKey,
        buf: &RgbaImageBuf,
    ) -> bool {
        let pixel_buf = rgba_buf_to_pixel_buffer(buf);
        self.insert_if_gen(expected_gen, key, pixel_buf)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_rgba_buf(
        &self,
        key: CacheKey,
        buf: &RgbaImageBuf,
    ) -> SharedPixelBuffer<Rgba8Pixel> {
        let pixel_buf = rgba_buf_to_pixel_buffer(buf);
        self.insert(key, pixel_buf.clone());
        pixel_buf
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
            inner.current_bytes = inner.current_bytes.saturating_sub(evicted.as_bytes().len());
        }
    }

    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.generation = inner.generation.saturating_add(1);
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

    fn fake_buf(size: usize) -> SharedPixelBuffer<Rgba8Pixel> {
        SharedPixelBuffer::<Rgba8Pixel>::new(1, (size / 4) as u32)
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
