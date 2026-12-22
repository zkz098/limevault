use core::fmt;
use std::cell::RefCell;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::sync::RwLock;

use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::AeadInOut};
use redb::{BackendError, StorageBackend};
use vault_crypto::{LocalDbKey, random_bytes_32, random_nonce_24};
use zeroize::{Zeroize, Zeroizing};

pub use crate::encrypted_backend_io::{HEADER_SIZE, V1_HEADER_SIZE, V2_SLOT_LEN};
use crate::encrypted_backend_io::{
    read_and_verify_header, read_exact_at, write_all_at, write_v1_header, write_v2_slot,
};
use crate::util::sync_dir;

pub const PAGE_SIZE: usize = 4096;
const NONCE_SIZE: usize = 24;
const TAG_SIZE: usize = 16;
pub const SLOT_SIZE: usize = NONCE_SIZE + PAGE_SIZE + TAG_SIZE; // 4136 bytes
const IO_BATCH_PAGES: usize = 64;

#[derive(Debug, Clone, Copy)]
struct BackendLenState {
    logical_len: u64,
    generation: u64,
    size_dirty: bool,
}

/// Pure-Rust page-level AEAD-encrypted `redb::StorageBackend`.
///
/// Every logical 4 KiB page is stored on disk as an independent 4136-byte slot:
/// `random_nonce(24B) || XChaCha20-Poly1305(page_plain, AAD = "LVDB1" || db_salt || page_index)`.
///
/// Uses a dual-slot ping-pong header (`LVDB\x02`), exclusive OS file locking, `sync_all`
/// size-change barriers, cached cipher with in-place AEAD, positional `pread`/`pwrite` I/O,
/// batched multi-page transfers, and `RwLock` for concurrent readers.
pub struct EncryptedPageBackend {
    key: LocalDbKey,
    cipher: XChaCha20Poly1305,
    db_salt: [u8; 32],
    header_size: u64,
    is_v2: bool,
    file: File,
    state: RwLock<BackendLenState>,
}

impl fmt::Debug for EncryptedPageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedPageBackend")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl EncryptedPageBackend {
    /// Open an existing encrypted database file or initialize a new one if empty/missing.
    pub fn open_or_create(path: impl AsRef<Path>, key: LocalDbKey) -> io::Result<Self> {
        let path_ref = path.as_ref();
        let file = {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(path_ref)?
        };

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "vault database is locked by another process",
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }

        let phys_len = file.metadata()?.len();
        let (db_salt, logical_len, generation, header_size, is_v2) = if phys_len == 0 {
            let db_salt = random_bytes_32();
            write_v2_slot(&file, &key, &db_salt, 0, 0)?;
            write_v2_slot(&file, &key, &db_salt, 0, 1)?;
            file.sync_all()?;
            if let Some(parent) = path_ref.parent() {
                sync_dir(parent)?;
            }
            (db_salt, 0u64, 1u64, HEADER_SIZE, true)
        } else {
            let (db_salt, logical_len, generation, header_size, is_v2) =
                read_and_verify_header(&file, &key, phys_len)?;
            let expected_pages = logical_len.div_ceil(PAGE_SIZE as u64);
            let expected_phys = header_size + expected_pages * (SLOT_SIZE as u64);
            if phys_len > expected_phys {
                file.set_len(expected_phys)?;
                file.sync_all()?;
            } else if phys_len < expected_phys {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "encrypted DB physical length mismatch: got {phys_len}, expected {expected_phys}"
                    ),
                ));
            }
            (db_salt, logical_len, generation, header_size, is_v2)
        };

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        Ok(Self {
            key,
            cipher,
            db_salt,
            header_size,
            is_v2,
            file,
            state: RwLock::new(BackendLenState {
                logical_len,
                generation,
                size_dirty: false,
            }),
        })
    }

    fn page_aad(&self, page_index: u64) -> [u8; 45] {
        let mut aad = [0u8; 45];
        aad[0..5].copy_from_slice(b"LVDB1");
        aad[5..37].copy_from_slice(&self.db_salt);
        aad[37..45].copy_from_slice(&page_index.to_be_bytes());
        aad
    }

    fn decrypt_slot_in_place(&self, page_index: u64, slot: &mut [u8]) -> io::Result<()> {
        debug_assert_eq!(slot.len(), SLOT_SIZE);
        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(&slot[..NONCE_SIZE]);
        let mut tag = [0u8; TAG_SIZE];
        tag.copy_from_slice(&slot[NONCE_SIZE + PAGE_SIZE..SLOT_SIZE]);

        let aad = self.page_aad(page_index);
        let body = &mut slot[NONCE_SIZE..NONCE_SIZE + PAGE_SIZE];
        self.cipher
            .decrypt_inout_detached((&nonce).into(), &aad, body.into(), (&tag).into())
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("encrypted DB page {page_index} failed AEAD authentication"),
                )
            })
    }

    fn encrypt_into_slot(
        &self,
        page_index: u64,
        plain: &[u8; PAGE_SIZE],
        slot: &mut [u8],
    ) -> io::Result<()> {
        debug_assert_eq!(slot.len(), SLOT_SIZE);
        let nonce = random_nonce_24();
        slot[..NONCE_SIZE].copy_from_slice(&nonce);
        slot[NONCE_SIZE..NONCE_SIZE + PAGE_SIZE].copy_from_slice(plain);

        let aad = self.page_aad(page_index);
        let tag = self
            .cipher
            .encrypt_inout_detached(
                (&nonce).into(),
                &aad,
                (&mut slot[NONCE_SIZE..NONCE_SIZE + PAGE_SIZE]).into(),
            )
            .map_err(|_| io::Error::other("AEAD encryption failed"))?;
        slot[NONCE_SIZE + PAGE_SIZE..SLOT_SIZE].copy_from_slice(&tag);
        Ok(())
    }

    fn read_single_page(&self, page_index: u64) -> io::Result<Zeroizing<[u8; PAGE_SIZE]>> {
        let phys_offset = self.header_size + page_index * (SLOT_SIZE as u64);
        let mut slot = Zeroizing::new([0u8; SLOT_SIZE]);
        read_exact_at(&self.file, &mut *slot, phys_offset)?;
        self.decrypt_slot_in_place(page_index, &mut *slot)?;

        let mut page = Zeroizing::new([0u8; PAGE_SIZE]);
        page.copy_from_slice(&slot[NONCE_SIZE..NONCE_SIZE + PAGE_SIZE]);
        Ok(page)
    }

    fn write_single_page(&self, page_index: u64, plain: &[u8; PAGE_SIZE]) -> io::Result<()> {
        let mut slot = [0u8; SLOT_SIZE];
        self.encrypt_into_slot(page_index, plain, &mut slot)?;
        let phys_offset = self.header_size + page_index * (SLOT_SIZE as u64);
        write_all_at(&self.file, &slot, phys_offset)
    }

    fn write_zero_pages(&self, start_page: u64, end_page: u64) -> io::Result<()> {
        let zeros = [0u8; PAGE_SIZE];
        let total = (end_page - start_page) as usize;
        let batch_pages = total.min(IO_BATCH_PAGES);
        with_slot_scratch(batch_pages * SLOT_SIZE, |batch_buf| {
            let mut cur = start_page;
            while cur < end_page {
                let count = ((end_page - cur) as usize).min(batch_pages);
                let slice = &mut batch_buf[..count * SLOT_SIZE];
                for i in 0..count {
                    let slot = &mut slice[i * SLOT_SIZE..(i + 1) * SLOT_SIZE];
                    self.encrypt_into_slot(cur + i as u64, &zeros, slot)?;
                }
                let phys_offset = self.header_size + cur * (SLOT_SIZE as u64);
                write_all_at(&self.file, slice, phys_offset)?;
                cur += count as u64;
            }
            Ok(())
        })
    }

    fn write_header_values(&self, logical_len: u64, generation: u64) -> io::Result<()> {
        if self.is_v2 {
            write_v2_slot(
                &self.file,
                &self.key,
                &self.db_salt,
                logical_len,
                generation,
            )
        } else {
            write_v1_header(&self.file, &self.key, &self.db_salt, logical_len)
        }
    }

    fn set_len_locked(&self, state: &mut BackendLenState, new_len: u64) -> io::Result<()> {
        let old_len = state.logical_len;
        if new_len == old_len {
            return Ok(());
        }

        let old_pages = old_len.div_ceil(PAGE_SIZE as u64);
        let new_pages = new_len.div_ceil(PAGE_SIZE as u64);
        let mut next_gen = state.generation;

        if new_len > old_len {
            if new_pages > old_pages {
                self.write_zero_pages(old_pages, new_pages)?;
                self.file.sync_all()?;
            }
            next_gen = next_gen.saturating_add(1);
            self.write_header_values(new_len, next_gen)?;
            self.file.sync_all()?;
            if self.is_v2 {
                next_gen = next_gen.saturating_add(1);
                self.write_header_values(new_len, next_gen)?;
                self.file.sync_all()?;
            }
        } else {
            let rem = (new_len % (PAGE_SIZE as u64)) as usize;
            if rem != 0 {
                let last_page_idx = new_pages - 1;
                let mut page = self.read_single_page(last_page_idx)?;
                page[rem..].fill(0);
                self.write_single_page(last_page_idx, &page)?;
                self.file.sync_all()?;
            }
            next_gen = next_gen.saturating_add(1);
            self.write_header_values(new_len, next_gen)?;
            self.file.sync_all()?;
            if self.is_v2 {
                next_gen = next_gen.saturating_add(1);
                self.write_header_values(new_len, next_gen)?;
                self.file.sync_all()?;
            }
            let new_phys_len = self.header_size + new_pages * (SLOT_SIZE as u64);
            self.file.set_len(new_phys_len)?;
            self.file.sync_all()?;
        }
        state.logical_len = new_len;
        state.generation = next_gen;
        state.size_dirty = false;
        Ok(())
    }

    fn read_page_range(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let len = out.len();
        let first_page = offset / (PAGE_SIZE as u64);
        let last_page = (offset + len as u64 - 1) / (PAGE_SIZE as u64);
        let total_pages = (last_page - first_page + 1) as usize;

        if total_pages == 1 {
            let page = self.read_single_page(first_page)?;
            let page_off = (offset % (PAGE_SIZE as u64)) as usize;
            out.copy_from_slice(&page[page_off..page_off + len]);
            return Ok(());
        }

        let batch_cap = total_pages.min(IO_BATCH_PAGES);
        with_slot_scratch(batch_cap * SLOT_SIZE, |raw| {
            let mut cursor = 0usize;
            let mut cur_offset = offset;

            while cursor < len {
                let start_page = cur_offset / (PAGE_SIZE as u64);
                let remaining_pages = (last_page - start_page + 1) as usize;
                let count = remaining_pages.min(batch_cap);
                let buf = &mut raw[..count * SLOT_SIZE];

                let phys_offset = self.header_size + start_page * (SLOT_SIZE as u64);
                read_exact_at(&self.file, buf, phys_offset)?;

                for i in 0..count {
                    let page_idx = start_page + i as u64;
                    let slot = &mut buf[i * SLOT_SIZE..(i + 1) * SLOT_SIZE];
                    self.decrypt_slot_in_place(page_idx, slot)?;

                    let page_off = (cur_offset % (PAGE_SIZE as u64)) as usize;
                    let chunk_len = (PAGE_SIZE - page_off).min(len - cursor);
                    let plain = &slot[NONCE_SIZE..NONCE_SIZE + PAGE_SIZE];
                    out[cursor..cursor + chunk_len]
                        .copy_from_slice(&plain[page_off..page_off + chunk_len]);
                    cursor += chunk_len;
                    cur_offset += chunk_len as u64;
                }
            }
            Ok(())
        })
    }

    fn write_aligned_full_pages(&self, start_page: u64, data: &[u8]) -> io::Result<()> {
        let total_pages = data.len() / PAGE_SIZE;
        let batch_cap = total_pages.min(IO_BATCH_PAGES);
        with_slot_scratch(batch_cap * SLOT_SIZE, |raw| {
            let mut written_pages = 0usize;
            while written_pages < total_pages {
                let count = (total_pages - written_pages).min(batch_cap);
                let slice = &mut raw[..count * SLOT_SIZE];
                for i in 0..count {
                    let p_off = (written_pages + i) * PAGE_SIZE;
                    let plain: &[u8; PAGE_SIZE] = data[p_off..p_off + PAGE_SIZE]
                        .try_into()
                        .expect("exact page slice");
                    let slot = &mut slice[i * SLOT_SIZE..(i + 1) * SLOT_SIZE];
                    self.encrypt_into_slot(start_page + (written_pages + i) as u64, plain, slot)?;
                }
                let phys_offset =
                    self.header_size + (start_page + written_pages as u64) * (SLOT_SIZE as u64);
                write_all_at(&self.file, slice, phys_offset)?;
                written_pages += count;
            }
            Ok(())
        })
    }
}

fn with_slot_scratch<R>(
    needed: usize,
    f: impl FnOnce(&mut [u8]) -> io::Result<R>,
) -> io::Result<R> {
    struct ZeroizeSlice<'a>(&'a mut [u8]);
    impl Drop for ZeroizeSlice<'_> {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }
    thread_local! {
        static SCRATCH: RefCell<Zeroizing<Vec<u8>>> = RefCell::new(Zeroizing::new(Vec::new()));
    }
    SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < needed {
            // Replace rather than Vec::resize so the old allocation is explicitly zeroized before free.
            *buf = Zeroizing::new(vec![0u8; needed]);
        }
        let guard = ZeroizeSlice(&mut buf[..needed]);
        f(guard.0)
    })
}

impl StorageBackend for EncryptedPageBackend {
    fn len(&self) -> Result<u64, BackendError> {
        let state = self
            .state
            .read()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        Ok(state.logical_len)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        if out.is_empty() {
            return Ok(());
        }
        let state = self
            .state
            .read()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        if end > state.logical_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read [{offset}..{end}) exceeds logical length {}",
                    state.logical_len
                ),
            )
            .into());
        }

        self.read_page_range(offset, out)?;
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let mut state = self
            .state
            .write()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        Ok(self.set_len_locked(&mut state, len)?)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        let size_dirty = self
            .state
            .read()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?
            .size_dirty;
        if size_dirty {
            let mut state = self
                .state
                .write()
                .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
            self.file.sync_all()?;
            state.size_dirty = false;
            return Ok(());
        }
        Ok(self.file.sync_data()?)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow"))?;

        let mut write_guard = self
            .state
            .write()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        if end > write_guard.logical_len {
            self.set_len_locked(&mut write_guard, end)?;
        }
        Ok(self.write_in_bounds(offset, data)?)
    }
}

impl EncryptedPageBackend {
    fn write_in_bounds(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut cursor = 0usize;
        let mut cur_offset = offset;

        // Leading unaligned partial page
        let head_off = (cur_offset % (PAGE_SIZE as u64)) as usize;
        if head_off != 0 {
            let page_idx = cur_offset / (PAGE_SIZE as u64);
            let chunk_len = (PAGE_SIZE - head_off).min(data.len());
            let mut page = self.read_single_page(page_idx)?;
            page[head_off..head_off + chunk_len].copy_from_slice(&data[..chunk_len]);
            self.write_single_page(page_idx, &page)?;
            cursor += chunk_len;
            cur_offset += chunk_len as u64;
        }

        // Middle aligned full pages (batched write)
        let full_pages = (data.len() - cursor) / PAGE_SIZE;
        if full_pages > 0 {
            let start_page = cur_offset / (PAGE_SIZE as u64);
            let full_bytes = full_pages * PAGE_SIZE;
            self.write_aligned_full_pages(start_page, &data[cursor..cursor + full_bytes])?;
            cursor += full_bytes;
            cur_offset += full_bytes as u64;
        }

        // Trailing partial page
        if cursor < data.len() {
            let page_idx = cur_offset / (PAGE_SIZE as u64);
            let tail_len = data.len() - cursor;
            let mut page = self.read_single_page(page_idx)?;
            page[..tail_len].copy_from_slice(&data[cursor..]);
            self.write_single_page(page_idx, &page)?;
        }
        Ok(())
    }
}
