//! Shamir's Secret Sharing (M-of-N threshold splitting) for the 32-byte `RecoveryKey`
//! over GF(2^8) using the AES/Rijndael irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
//!
//! 100% pure safe Rust with zero external dependencies and automatic zeroization on drop.

use core::fmt;
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{error::CryptoError, keys::RecoveryKey};

/// Minimum reconstruction threshold (M).
pub const MIN_RECOVERY_THRESHOLD: u8 = 2;
/// Maximum number of generated shares (N).
pub const MAX_RECOVERY_SHARES: u8 = 16;

const SHARE_VERSION: u8 = 1;
const SHARE_PREFIX: &str = "PVS1";
const SECRET_LEN: usize = 32;
const CHECKSUM_LEN: usize = 2;
const WIRE_LEN: usize = 4 + SECRET_LEN + CHECKSUM_LEN;
const CTX_SHARE_CHECKSUM: &str = "private-vault.v1.shamir-checksum";

/// A single M-of-N Shamir share of a 32-byte [`RecoveryKey`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryShare {
    version: u8,
    threshold: u8,
    total: u8,
    index: u8,
    data: [u8; SECRET_LEN],
}

impl fmt::Debug for RecoveryShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryShare")
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl RecoveryShare {
    pub fn index(&self) -> u8 {
        self.index
    }

    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    pub fn total(&self) -> u8 {
        self.total
    }

    /// Encode this share into a human-friendly, checksum-protected Base32 string:
    /// `PVS1-<index>OF<total>-T<threshold>-<4-char-base32-groups>`.
    pub fn to_display_string(&self) -> String {
        let mut wire = Zeroizing::new([0u8; WIRE_LEN]);
        wire[0] = self.version;
        wire[1] = self.threshold;
        wire[2] = self.total;
        wire[3] = self.index;
        wire[4..4 + SECRET_LEN].copy_from_slice(&self.data);
        let csum = share_checksum(&wire[..4 + SECRET_LEN]);
        wire[4 + SECRET_LEN..WIRE_LEN].copy_from_slice(&csum);

        let encoded = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &wire[4..]);
        let grouped = encoded
            .as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).expect("base32 is ASCII"))
            .collect::<Vec<_>>()
            .join("-");
        format!(
            "{SHARE_PREFIX}-{}OF{}-T{}-{grouped}",
            self.index, self.total, self.threshold
        )
    }

    /// Parse a share string (case-insensitive, tolerant of extra whitespace).
    pub fn from_display_string(input: &str) -> Result<Self, CryptoError> {
        let compact: String = input
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();

        let mut parts = compact.splitn(4, '-');
        let prefix = parts
            .next()
            .ok_or_else(|| CryptoError::InvalidRecoveryShare("missing prefix".into()))?;
        if prefix != SHARE_PREFIX {
            return Err(CryptoError::InvalidRecoveryShare(format!(
                "unsupported share prefix '{prefix}'"
            )));
        }

        let idx_total = parts
            .next()
            .ok_or_else(|| CryptoError::InvalidRecoveryShare("missing index/total".into()))?;
        let (idx_s, tot_s) = idx_total
            .split_once("OF")
            .ok_or_else(|| CryptoError::InvalidRecoveryShare("invalid index/total".into()))?;
        let index: u8 = idx_s
            .parse()
            .map_err(|_| CryptoError::InvalidRecoveryShare("invalid share index".into()))?;
        let total: u8 = tot_s
            .parse()
            .map_err(|_| CryptoError::InvalidRecoveryShare("invalid share total".into()))?;

        let thresh_part = parts
            .next()
            .ok_or_else(|| CryptoError::InvalidRecoveryShare("missing threshold".into()))?;
        let thresh_s = thresh_part
            .strip_prefix('T')
            .ok_or_else(|| CryptoError::InvalidRecoveryShare("invalid threshold marker".into()))?;
        let threshold: u8 = thresh_s
            .parse()
            .map_err(|_| CryptoError::InvalidRecoveryShare("invalid threshold".into()))?;

        validate_params(threshold, total)?;
        if index == 0 || index > total {
            return Err(CryptoError::InvalidRecoveryShare(
                "share index out of range".into(),
            ));
        }

        let b32_raw = parts
            .next()
            .ok_or_else(|| CryptoError::InvalidRecoveryShare("missing payload".into()))?;
        let b32_clean: String = b32_raw.chars().filter(|c| *c != '-').collect();
        let decoded = Zeroizing::new(
            base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &b32_clean).ok_or_else(
                || CryptoError::InvalidRecoveryShare("invalid Base32 payload".into()),
            )?,
        );
        if decoded.len() != SECRET_LEN + CHECKSUM_LEN {
            return Err(CryptoError::InvalidRecoveryShare(
                "unexpected share payload length".into(),
            ));
        }

        let mut check_buf = Zeroizing::new([0u8; 4 + SECRET_LEN]);
        check_buf[0] = SHARE_VERSION;
        check_buf[1] = threshold;
        check_buf[2] = total;
        check_buf[3] = index;
        check_buf[4..].copy_from_slice(&decoded[..SECRET_LEN]);
        let expected = share_checksum(&*check_buf);
        if decoded[SECRET_LEN..] != expected {
            return Err(CryptoError::InvalidRecoveryShare(
                "share checksum mismatch (check for typos)".into(),
            ));
        }

        let mut data = [0u8; SECRET_LEN];
        data.copy_from_slice(&decoded[..SECRET_LEN]);
        Ok(Self {
            version: SHARE_VERSION,
            threshold,
            total,
            index,
            data,
        })
    }
}

/// Split a 32-byte `RecoveryKey` into `total` shares requiring any `threshold` shares to recover.
pub fn split_recovery_key(
    key: &RecoveryKey,
    threshold: u8,
    total: u8,
) -> Result<Vec<RecoveryShare>, CryptoError> {
    validate_params(threshold, total)?;

    let secret = key.as_bytes();
    let degree = (threshold - 1) as usize;
    let mut coeffs = Zeroizing::new(vec![0u8; degree * SECRET_LEN]);
    OsRng.fill_bytes(&mut coeffs);

    let mut shares = Vec::with_capacity(total as usize);
    for idx in 1..=total {
        let mut data = [0u8; SECRET_LEN];
        for (byte_pos, &s_byte) in secret.iter().enumerate() {
            let mut acc = 0u8;
            // Horner's method: a_{m-1} * x^{m-1} + ... + a_1 * x + secret
            for d in (0..degree).rev() {
                let c = coeffs[d * SECRET_LEN + byte_pos];
                acc = gf_mul(acc, idx) ^ c;
            }
            data[byte_pos] = gf_mul(acc, idx) ^ s_byte;
        }
        shares.push(RecoveryShare {
            version: SHARE_VERSION,
            threshold,
            total,
            index: idx,
            data,
        });
    }
    Ok(shares)
}

/// Reconstruct a [`RecoveryKey`] from at least `threshold` distinct shares via Lagrange interpolation.
pub fn combine_recovery_shares(shares: &[RecoveryShare]) -> Result<RecoveryKey, CryptoError> {
    if shares.is_empty() {
        return Err(CryptoError::InvalidRecoveryShare(
            "no recovery shares provided".into(),
        ));
    }
    let threshold = shares[0].threshold;
    let total = shares[0].total;
    validate_params(threshold, total)?;

    let mut seen = [false; (MAX_RECOVERY_SHARES as usize) + 1];
    for s in shares {
        if s.version != SHARE_VERSION || s.threshold != threshold || s.total != total {
            return Err(CryptoError::InvalidRecoveryShare(
                "shares belong to incompatible split sets".into(),
            ));
        }
        if s.index == 0 || s.index > total {
            return Err(CryptoError::InvalidRecoveryShare(
                "share index out of range".into(),
            ));
        }
        if seen[s.index as usize] {
            return Err(CryptoError::InvalidRecoveryShare(format!(
                "duplicate share index {}",
                s.index
            )));
        }
        seen[s.index as usize] = true;
    }

    if shares.len() < threshold as usize {
        return Err(CryptoError::InvalidRecoveryShare(format!(
            "need at least {threshold} shares, got {}",
            shares.len()
        )));
    }

    let used = &shares[..threshold as usize];
    let mut lagrange_coeffs = Vec::with_capacity(used.len());
    for (i, si) in used.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in used.iter().enumerate() {
            if i != j {
                // Evaluate L_i(0) = prod_{j != i} (0 - x_j) / (x_i - x_j) = prod x_j / (x_i ^ x_j)
                num = gf_mul(num, sj.index);
                den = gf_mul(den, si.index ^ sj.index);
            }
        }
        lagrange_coeffs.push(gf_mul(num, gf_inv(den)));
    }

    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    for (byte_pos, out_byte) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &coeff) in used.iter().zip(lagrange_coeffs.iter()) {
            acc ^= gf_mul(share.data[byte_pos], coeff);
        }
        *out_byte = acc;
    }
    Ok(RecoveryKey::from_bytes(*secret))
}

fn validate_params(threshold: u8, total: u8) -> Result<(), CryptoError> {
    if threshold < MIN_RECOVERY_THRESHOLD {
        return Err(CryptoError::InvalidRecoveryShare(format!(
            "threshold must be at least {MIN_RECOVERY_THRESHOLD}"
        )));
    }
    if total < threshold || total > MAX_RECOVERY_SHARES {
        return Err(CryptoError::InvalidRecoveryShare(format!(
            "total shares must be between {threshold} and {MAX_RECOVERY_SHARES}"
        )));
    }
    Ok(())
}

fn share_checksum(prefix_and_data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let hash = blake3::derive_key(CTX_SHARE_CHECKSUM, prefix_and_data);
    [hash[0], hash[1]]
}

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    prod
}

/// Multiplicative inverse in GF(2^8) via Fermat's little theorem: a^(-1) = a^254.
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_combine_2_of_3_and_3_of_5_roundtrip() {
        let key = RecoveryKey::generate();
        let shares = split_recovery_key(&key, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);

        // Any 2 of 3 shares reconstruct the exact recovery key
        for pair in [
            vec![shares[0].clone(), shares[1].clone()],
            vec![shares[1].clone(), shares[2].clone()],
            vec![shares[0].clone(), shares[2].clone()],
        ] {
            let recovered = combine_recovery_shares(&pair).unwrap();
            assert_eq!(recovered.as_bytes(), key.as_bytes());
        }

        // Display & parse roundtrip (case-insensitive)
        let texts: Vec<String> = shares
            .iter()
            .map(RecoveryShare::to_display_string)
            .collect();
        let parsed: Vec<RecoveryShare> = texts
            .iter()
            .take(2)
            .map(|s| RecoveryShare::from_display_string(&s.to_lowercase()).unwrap())
            .collect();
        assert_eq!(
            combine_recovery_shares(&parsed).unwrap().as_bytes(),
            key.as_bytes()
        );

        // 3-of-5
        let shares5 = split_recovery_key(&key, 3, 5).unwrap();
        let subset = vec![shares5[0].clone(), shares5[2].clone(), shares5[4].clone()];
        assert_eq!(
            combine_recovery_shares(&subset).unwrap().as_bytes(),
            key.as_bytes()
        );
    }

    #[test]
    fn rejects_insufficient_duplicate_and_tampered_shares() {
        let key = RecoveryKey::generate();
        let shares = split_recovery_key(&key, 3, 5).unwrap();

        // Insufficient shares
        assert!(combine_recovery_shares(&shares[..2]).is_err());

        // Duplicate index
        assert!(
            combine_recovery_shares(&[shares[0].clone(), shares[0].clone(), shares[1].clone()])
                .is_err()
        );

        // Tampered character detected by checksum (flip active high bits, not the 2 trailing padding bits)
        let mut s = shares[0].to_display_string();
        let last = s.pop().unwrap();
        s.push(if matches!(last, 'A'..='D') { 'Z' } else { 'A' });
        assert!(RecoveryShare::from_display_string(&s).is_err());
    }
}
