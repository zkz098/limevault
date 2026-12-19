use core::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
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

struct Inner {
    file: File,
    db_salt: [u8; 32],
    logical_len: u64,
}

/// Pure-Rust page-level AEAD-encrypted `redb::StorageBackend`.
///
/// Every logical 4 KiB page is stored on disk as an independent 4136-byte slot:
/// `random_nonce(24B) || XChaCha20-Poly1305(page_plain, AAD = "PVDB1" || db_salt || page_index)`.
///
/// The 80-byte file header is authenticated with keyed BLAKE3 so tampering with either
/// the header (`db_salt`, `logical_len`) or any page fails authentication immediately.
pub struct EncryptedPageBackend {
    key: LocalDbKey,
    inner: Mutex<Inner>,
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
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        let phys_len = file.metadata()?.len();
        let inner = if phys_len == 0 {
            let db_salt = random_bytes_32();
            let logical_len = 0u64;
            write_header(&mut file, &key, &db_salt, logical_len)?;
            file.sync_all()?;
            Inner {
                file,
                db_salt,
                logical_len,
            }
        } else {
            let (db_salt, logical_len) = read_and_verify_header(&mut file, &key)?;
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
            Inner {
                file,
                db_salt,
                logical_len,
            }
        };

        Ok(Self {
            key,
            inner: Mutex::new(inner),
        })
    }

    fn page_aad(db_salt: &[u8; 32], page_index: u64) -> [u8; 45] {
        let mut aad = [0u8; 45];
        aad[0..5].copy_from_slice(b"PVDB1");
        aad[5..37].copy_from_slice(db_salt);
        aad[37..45].copy_from_slice(&page_index.to_be_bytes());
        aad
    }

    fn read_page_locked(
        &self,
        inner: &mut Inner,
        page_index: u64,
    ) -> io::Result<Zeroizing<[u8; PAGE_SIZE]>> {
        let phys_offset = HEADER_SIZE + page_index * (SLOT_SIZE as u64);
        inner.file.seek(SeekFrom::Start(phys_offset))?;
        let mut slot = [0u8; SLOT_SIZE];
        inner.file.read_exact(&mut slot)?;

        let nonce = &slot[..NONCE_SIZE];
        let ciphertext = &slot[NONCE_SIZE..];
        let aad = Self::page_aad(&inner.db_salt, page_index);
        let cipher = XChaCha20Poly1305::new(self.key.as_bytes().into());
        let decrypted = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("encrypted DB page {page_index} failed AEAD authentication"),
                    )
                })?,
        );

        let mut page = Zeroizing::new([0u8; PAGE_SIZE]);
        if decrypted.len() != PAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted DB page had unexpected length",
            ));
        }
        page.copy_from_slice(&decrypted);
        Ok(page)
    }

    fn write_page_locked(
        &self,
        inner: &mut Inner,
        page_index: u64,
        plain: &[u8; PAGE_SIZE],
    ) -> io::Result<()> {
        let nonce = random_nonce_24();
        let aad = Self::page_aad(&inner.db_salt, page_index);
        let cipher = XChaCha20Poly1305::new(self.key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("AEAD encryption failed"))?;

        debug_assert_eq!(ciphertext.len(), PAGE_SIZE + TAG_SIZE);

        let mut slot = [0u8; SLOT_SIZE];
        slot[..NONCE_SIZE].copy_from_slice(&nonce);
        slot[NONCE_SIZE..].copy_from_slice(&ciphertext);

        let phys_offset = HEADER_SIZE + page_index * (SLOT_SIZE as u64);
        inner.file.seek(SeekFrom::Start(phys_offset))?;
        inner.file.write_all(&slot)?;
        Ok(())
    }

    fn set_len_locked(&self, inner: &mut Inner, new_len: u64) -> io::Result<()> {
        let old_len = inner.logical_len;
        if new_len == old_len {
            return Ok(());
        }

        let old_pages = old_len.div_ceil(PAGE_SIZE as u64);
        let new_pages = new_len.div_ceil(PAGE_SIZE as u64);

        if new_len > old_len {
            // Initialize every newly added logical page with authenticated ciphertext of zeros.
            let zeros = [0u8; PAGE_SIZE];
            for page_idx in old_pages..new_pages {
                self.write_page_locked(inner, page_idx, &zeros)?;
            }
        } else {
            // If shrinking into the middle of a page, zero out the tail bytes so they
            // are guaranteed zero if the file later grows again.
            let rem = (new_len % (PAGE_SIZE as u64)) as usize;
            if rem != 0 {
                let last_page_idx = new_pages - 1;
                let mut page = self.read_page_locked(inner, last_page_idx)?;
                page[rem..].fill(0);
                self.write_page_locked(inner, last_page_idx, &page)?;
            }
            let new_phys_len = HEADER_SIZE + new_pages * (SLOT_SIZE as u64);
            inner.file.set_len(new_phys_len)?;
        }

        inner.logical_len = new_len;
        write_header(&mut inner.file, &self.key, &inner.db_salt, new_len)?;
        Ok(())
    }
}

impl StorageBackend for EncryptedPageBackend {
    fn len(&self) -> Result<u64, io::Error> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("encrypted backend mutex poisoned"))?;
        Ok(inner.logical_len)
    }

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, io::Error> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("encrypted backend mutex poisoned"))?;
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        if end > inner.logical_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read [{offset}..{end}) exceeds logical length {}",
                    inner.logical_len
                ),
            ));
        }

        let mut out = vec![0u8; len];
        let mut cursor = 0usize;
        let mut cur_offset = offset;

        while cursor < len {
            let page_idx = cur_offset / (PAGE_SIZE as u64);
            let page_off = (cur_offset % (PAGE_SIZE as u64)) as usize;
            let chunk_len = (PAGE_SIZE - page_off).min(len - cursor);

            let page = self.read_page_locked(&mut inner, page_idx)?;
            out[cursor..cursor + chunk_len].copy_from_slice(&page[page_off..page_off + chunk_len]);

            cursor += chunk_len;
            cur_offset += chunk_len as u64;
        }
        Ok(out)
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("encrypted backend mutex poisoned"))?;
        self.set_len_locked(&mut inner, len)
    }

    fn sync_data(&self, _eventual: bool) -> Result<(), io::Error> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("encrypted backend mutex poisoned"))?;
        inner.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        if data.is_empty() {
            return Ok(());
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("encrypted backend mutex poisoned"))?;

        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow"))?;
        if end > inner.logical_len {
            self.set_len_locked(&mut inner, end)?;
        }

        let mut cursor = 0usize;
        let mut cur_offset = offset;

        while cursor < data.len() {
            let page_idx = cur_offset / (PAGE_SIZE as u64);
            let page_off = (cur_offset % (PAGE_SIZE as u64)) as usize;
            let chunk_len = (PAGE_SIZE - page_off).min(data.len() - cursor);

            if page_off == 0 && chunk_len == PAGE_SIZE {
                // Full aligned page write: no need to decrypt previous content.
                let mut page = Zeroizing::new([0u8; PAGE_SIZE]);
                page.copy_from_slice(&data[cursor..cursor + PAGE_SIZE]);
                self.write_page_locked(&mut inner, page_idx, &page)?;
            } else {
                // Partial page write: authenticated Read-Modify-Write.
                let mut page = self.read_page_locked(&mut inner, page_idx)?;
                page[page_off..page_off + chunk_len]
                    .copy_from_slice(&data[cursor..cursor + chunk_len]);
                self.write_page_locked(&mut inner, page_idx, &page)?;
            }

            cursor += chunk_len;
            cur_offset += chunk_len as u64;
        }
        Ok(())
    }
}

fn header_mac(key: &LocalDbKey, body: &[u8; HEADER_BODY_LEN]) -> blake3::Hash {
    blake3::keyed_hash(key.as_bytes(), body)
}

fn write_header(
    file: &mut File,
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

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&buf)?;
    Ok(())
}

fn read_and_verify_header(file: &mut File, key: &LocalDbKey) -> io::Result<([u8; 32], u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut buf = [0u8; HEADER_BODY_LEN + HEADER_MAC_LEN];
    file.read_exact(&mut buf)?;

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
