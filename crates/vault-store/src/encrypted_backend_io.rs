use std::fs::File;
use std::io;

use vault_crypto::LocalDbKey;

const DB_MAGIC_V1: &[u8; 8] = b"LVDB\x01\x00\x00\x00";
const V1_HEADER_BODY_LEN: usize = 8 + 32 + 8; // magic(8) + db_salt(32) + logical_len(8)
const HEADER_MAC_LEN: usize = 32;
pub const V1_HEADER_SIZE: u64 = (V1_HEADER_BODY_LEN + HEADER_MAC_LEN) as u64; // 80 bytes

const DB_MAGIC_V2: &[u8; 8] = b"LVDB\x02\x00\x00\x00";
const V2_SLOT_BODY_LEN: usize = 8 + 32 + 8 + 8; // magic(8) + db_salt(32) + logical_len(8) + generation(8)
pub const V2_SLOT_LEN: usize = V2_SLOT_BODY_LEN + HEADER_MAC_LEN; // 88 bytes
pub const HEADER_SIZE: u64 = (V2_SLOT_LEN * 2) as u64; // 176 bytes (dual ping-pong header)

#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(unix)]
pub(crate) fn write_all_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(windows)]
pub(crate) fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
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
pub(crate) fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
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

fn header_mac(key: &LocalDbKey, body: &[u8]) -> blake3::Hash {
    blake3::keyed_hash(key.as_bytes(), body)
}

pub(crate) fn write_v2_slot(
    file: &File,
    key: &LocalDbKey,
    db_salt: &[u8; 32],
    logical_len: u64,
    generation: u64,
) -> io::Result<()> {
    let mut body = [0u8; V2_SLOT_BODY_LEN];
    body[0..8].copy_from_slice(DB_MAGIC_V2);
    body[8..40].copy_from_slice(db_salt);
    body[40..48].copy_from_slice(&logical_len.to_le_bytes());
    body[48..56].copy_from_slice(&generation.to_le_bytes());

    let mac = header_mac(key, &body);
    let mut buf = [0u8; V2_SLOT_LEN];
    buf[..V2_SLOT_BODY_LEN].copy_from_slice(&body);
    buf[V2_SLOT_BODY_LEN..].copy_from_slice(mac.as_bytes());

    let slot_offset = ((generation as usize) % 2) * V2_SLOT_LEN;
    write_all_at(file, &buf, slot_offset as u64)
}

pub(crate) fn write_v1_header(
    file: &File,
    key: &LocalDbKey,
    db_salt: &[u8; 32],
    logical_len: u64,
) -> io::Result<()> {
    let mut body = [0u8; V1_HEADER_BODY_LEN];
    body[0..8].copy_from_slice(DB_MAGIC_V1);
    body[8..40].copy_from_slice(db_salt);
    body[40..48].copy_from_slice(&logical_len.to_le_bytes());

    let mac = header_mac(key, &body);
    let mut buf = [0u8; V1_HEADER_BODY_LEN + HEADER_MAC_LEN];
    buf[..V1_HEADER_BODY_LEN].copy_from_slice(&body);
    buf[V1_HEADER_BODY_LEN..].copy_from_slice(mac.as_bytes());

    write_all_at(file, &buf, 0)
}

fn verify_v2_slot(buf: &[u8], key: &LocalDbKey) -> io::Result<([u8; 32], u64, u64)> {
    if buf.len() != V2_SLOT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid v2 header slot length",
        ));
    }
    let body = &buf[..V2_SLOT_BODY_LEN];
    let stored_mac_bytes: [u8; 32] = buf[V2_SLOT_BODY_LEN..]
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
    if &body[0..8] != DB_MAGIC_V2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid encrypted DB v2 magic",
        ));
    }

    let mut db_salt = [0u8; 32];
    db_salt.copy_from_slice(&body[8..40]);
    let logical_len = u64::from_le_bytes(body[40..48].try_into().expect("8 bytes"));
    let generation = u64::from_le_bytes(body[48..56].try_into().expect("8 bytes"));
    Ok((db_salt, logical_len, generation))
}

fn verify_v1_header(buf: &[u8], key: &LocalDbKey) -> io::Result<([u8; 32], u64)> {
    if buf.len() < V1_HEADER_BODY_LEN + HEADER_MAC_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted DB v1 header truncated",
        ));
    }
    let body = &buf[..V1_HEADER_BODY_LEN];
    let stored_mac_bytes: [u8; 32] = buf[V1_HEADER_BODY_LEN..V1_HEADER_BODY_LEN + HEADER_MAC_LEN]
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

    if &body[0..8] != DB_MAGIC_V1 {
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

pub(crate) fn read_and_verify_header(
    file: &File,
    key: &LocalDbKey,
    phys_len: u64,
) -> io::Result<([u8; 32], u64, u64, u64, bool)> {
    if phys_len >= HEADER_SIZE {
        let mut buf = [0u8; HEADER_SIZE as usize];
        read_exact_at(file, &mut buf, 0)?;

        let slot0 = verify_v2_slot(&buf[..V2_SLOT_LEN], key);
        let slot1 = verify_v2_slot(&buf[V2_SLOT_LEN..], key);
        match (slot0, slot1) {
            (Ok((s0, l0, g0)), Ok((s1, l1, g1))) => {
                if g1 >= g0 {
                    return Ok((s1, l1, g1, HEADER_SIZE, true));
                }
                return Ok((s0, l0, g0, HEADER_SIZE, true));
            }
            (Ok((s0, l0, g0)), Err(_)) => return Ok((s0, l0, g0, HEADER_SIZE, true)),
            (Err(_), Ok((s1, l1, g1))) => return Ok((s1, l1, g1, HEADER_SIZE, true)),
            (Err(v2_err), Err(_)) => {
                if let Ok((salt, len)) = verify_v1_header(&buf[..V1_HEADER_SIZE as usize], key) {
                    return Ok((salt, len, 0, V1_HEADER_SIZE, false));
                }
                return Err(v2_err);
            }
        }
    }

    if phys_len >= V1_HEADER_SIZE {
        let mut buf = [0u8; V1_HEADER_SIZE as usize];
        read_exact_at(file, &mut buf, 0)?;
        let (salt, len) = verify_v1_header(&buf, key)?;
        return Ok((salt, len, 0, V1_HEADER_SIZE, false));
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "encrypted DB file is shorter than header",
    ))
}
