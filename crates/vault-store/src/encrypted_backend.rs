use core::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::RwLock;

use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use redb::StorageBackend;
use vault_crypto::{LocalDbKey, random_bytes_32, random_nonce_24};
use zeroize::Zeroizing;

const DB_MAGIC: &[u8; 8] = b"PVDB\x01\x00\x00\x00";
const HEADER_BODY_LEN: usize = 8 + 32 + 8; // magic(8) + db_salt(32) + logical_len(8)
const HEADER_MAC_LEN: usize = 32;
pub const HEADER_SIZE: u64 = (HEADER_BODY_LEN + HEADER_MAC_LEN) as u64; // 80 bytes

pub const PAGE_SIZE: usize = 4096;
const NONCE_SIZE: usize = 24;
const TAG_SIZE: usize = 16;
pub const SLOT_SIZE: usize = NONCE_SIZE + PAGE_SIZE + TAG_SIZE; // 4136 bytes
const IO_BATCH_PAGES: usize = 64;

/// Pure-Rust page-level AEAD-encrypted `redb::StorageBackend`.
///
/// Every logical 4 KiB page is stored on disk as an independent 4136-byte slot:
/// `random_nonce(24B) || XChaCha20-Poly1305(page_plain, AAD = "PVDB1" || db_salt || page_index)`.
///
/// Uses a cached cipher with in-place AEAD (zero heap allocation per page), positional
/// `pread`/`pwrite` I/O, batched multi-page transfers, and `RwLock` for concurrent readers.
pub struct EncryptedPageBackend {
    key: LocalDbKey,
    cipher: XChaCha20Poly1305,
    db_salt: [u8; 32],
    file: File,
    logical_len: RwLock<u64>,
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
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        let phys_len = file.metadata()?.len();
        let (db_salt, logical_len) = if phys_len == 0 {
            let db_salt = random_bytes_32();
            write_header(&file, &key, &db_salt, 0)?;
            file.sync_all()?;
            (db_salt, 0u64)
        } else {
            let (db_salt, logical_len) = read_and_verify_header(&file, &key)?;
            let expected_pages = logical_len.div_ceil(PAGE_SIZE as u64);
            let expected_phys = HEADER_SIZE + expected_pages * (SLOT_SIZE as u64);
            if phys_len != expected_phys {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "encrypted DB physical length mismatch: got {phys_len}, expected {expected_phys}"
                    ),
                ));
            }
            (db_salt, logical_len)
        };

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        Ok(Self {
            key,
            cipher,
            db_salt,
            file,
            logical_len: RwLock::new(logical_len),
        })
    }

    fn page_aad(&self, page_index: u64) -> [u8; 45] {
        let mut aad = [0u8; 45];
        aad[0..5].copy_from_slice(b"PVDB1");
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
            .decrypt_in_place_detached(
                XNonce::from_slice(&nonce),
                &aad,
                body,
                Tag::from_slice(&tag),
            )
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
            .encrypt_in_place_detached(
                XNonce::from_slice(&nonce),
                &aad,
                &mut slot[NONCE_SIZE..NONCE_SIZE + PAGE_SIZE],
            )
            .map_err(|_| io::Error::other("AEAD encryption failed"))?;
        slot[NONCE_SIZE + PAGE_SIZE..SLOT_SIZE].copy_from_slice(&tag);
        Ok(())
    }

    fn read_single_page(&self, page_index: u64) -> io::Result<Zeroizing<[u8; PAGE_SIZE]>> {
        let phys_offset = HEADER_SIZE + page_index * (SLOT_SIZE as u64);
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
        let phys_offset = HEADER_SIZE + page_index * (SLOT_SIZE as u64);
        write_all_at(&self.file, &slot, phys_offset)
    }

    fn write_zero_pages(&self, start_page: u64, end_page: u64) -> io::Result<()> {
        let zeros = [0u8; PAGE_SIZE];
        let total = (end_page - start_page) as usize;
        let batch_pages = total.min(IO_BATCH_PAGES);
        let mut batch_buf = vec![0u8; batch_pages * SLOT_SIZE];

        let mut cur = start_page;
        while cur < end_page {
            let count = ((end_page - cur) as usize).min(batch_pages);
            let slice = &mut batch_buf[..count * SLOT_SIZE];
            for i in 0..count {
                let slot = &mut slice[i * SLOT_SIZE..(i + 1) * SLOT_SIZE];
                self.encrypt_into_slot(cur + i as u64, &zeros, slot)?;
            }
            let phys_offset = HEADER_SIZE + cur * (SLOT_SIZE as u64);
            write_all_at(&self.file, slice, phys_offset)?;
            cur += count as u64;
        }
        Ok(())
    }

    fn set_len_locked(&self, logical_len: &mut u64, new_len: u64) -> io::Result<()> {
        let old_len = *logical_len;
        if new_len == old_len {
            return Ok(());
        }

        let old_pages = old_len.div_ceil(PAGE_SIZE as u64);
        let new_pages = new_len.div_ceil(PAGE_SIZE as u64);

        if new_len > old_len {
            if new_pages > old_pages {
                self.write_zero_pages(old_pages, new_pages)?;
            }
        } else {
            let rem = (new_len % (PAGE_SIZE as u64)) as usize;
            if rem != 0 {
                let last_page_idx = new_pages - 1;
                let mut page = self.read_single_page(last_page_idx)?;
                page[rem..].fill(0);
                self.write_single_page(last_page_idx, &page)?;
            }
            let new_phys_len = HEADER_SIZE + new_pages * (SLOT_SIZE as u64);
            self.file.set_len(new_phys_len)?;
        }

        *logical_len = new_len;
        write_header(&self.file, &self.key, &self.db_salt, new_len)?;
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
        let mut raw = Zeroizing::new(vec![0u8; batch_cap * SLOT_SIZE]);
        let mut cursor = 0usize;
        let mut cur_offset = offset;

        while cursor < len {
            let start_page = cur_offset / (PAGE_SIZE as u64);
            let remaining_pages = (last_page - start_page + 1) as usize;
            let count = remaining_pages.min(batch_cap);
            let buf = &mut raw[..count * SLOT_SIZE];

            let phys_offset = HEADER_SIZE + start_page * (SLOT_SIZE as u64);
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
    }

    fn write_aligned_full_pages(&self, start_page: u64, data: &[u8]) -> io::Result<()> {
        let total_pages = data.len() / PAGE_SIZE;
        let batch_cap = total_pages.min(IO_BATCH_PAGES);
        let mut raw = vec![0u8; batch_cap * SLOT_SIZE];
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
                HEADER_SIZE + (start_page + written_pages as u64) * (SLOT_SIZE as u64);
            write_all_at(&self.file, slice, phys_offset)?;
            written_pages += count;
        }
        Ok(())
    }
}

impl StorageBackend for EncryptedPageBackend {
    fn len(&self) -> Result<u64, io::Error> {
        let len = self
            .logical_len
            .read()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        Ok(*len)
    }

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, io::Error> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let logical_len = self
            .logical_len
            .read()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        if end > *logical_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read [{offset}..{end}) exceeds logical length {}",
                    *logical_len
                ),
            ));
        }

        let mut out = vec![0u8; len];
        self.read_page_range(offset, &mut out)?;
        Ok(out)
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        let mut logical_len = self
            .logical_len
            .write()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        self.set_len_locked(&mut logical_len, len)
    }

    fn sync_data(&self, _eventual: bool) -> Result<(), io::Error> {
        let _guard = self
            .logical_len
            .read()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;
        self.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        if data.is_empty() {
            return Ok(());
        }
        let mut logical_len = self
            .logical_len
            .write()
            .map_err(|_| io::Error::other("encrypted backend rwlock poisoned"))?;

        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow"))?;
        if end > *logical_len {
            self.set_len_locked(&mut logical_len, end)?;
        }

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

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(unix)]
fn write_all_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_write(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn header_mac(key: &LocalDbKey, body: &[u8; HEADER_BODY_LEN]) -> blake3::Hash {
    blake3::keyed_hash(key.as_bytes(), body)
}

fn write_header(
    file: &File,
    key: &LocalDbKey,
    db_salt: &[u8; 32],
    logical_len: u64,
) -> io::Result<()> {
    let mut body = [0u8; HEADER_BODY_LEN];
    body[0..8].copy_from_slice(DB_MAGIC);
    body[8..40].copy_from_slice(db_salt);
    body[40..48].copy_from_slice(&logical_len.to_le_bytes());

    let mac = header_mac(key, &body);
    let mut buf = [0u8; HEADER_BODY_LEN + HEADER_MAC_LEN];
    buf[..HEADER_BODY_LEN].copy_from_slice(&body);
    buf[HEADER_BODY_LEN..].copy_from_slice(mac.as_bytes());

    write_all_at(file, &buf, 0)
}

fn read_and_verify_header(file: &File, key: &LocalDbKey) -> io::Result<([u8; 32], u64)> {
    let mut buf = [0u8; HEADER_BODY_LEN + HEADER_MAC_LEN];
    read_exact_at(file, &mut buf, 0)?;

    let body: &[u8; HEADER_BODY_LEN] = buf[..HEADER_BODY_LEN]
        .try_into()
        .expect("fixed slice length");
    let stored_mac_bytes: [u8; 32] = buf[HEADER_BODY_LEN..]
        .try_into()
        .expect("fixed slice length");

    let expected_mac = header_mac(key, body);
    // `blake3::Hash::eq` performs constant-time comparison.
    if expected_mac != blake3::Hash::from(stored_mac_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted DB header MAC verification failed (wrong key or tampered file)",
        ));
    }

    if &body[0..8] != DB_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid encrypted DB magic",
        ));
    }

    let mut db_salt = [0u8; 32];
    db_salt.copy_from_slice(&body[8..40]);
    let logical_len = u64::from_le_bytes(body[40..48].try_into().expect("8 bytes"));
    Ok((db_salt, logical_len))
}
