//! Pure-Rust RFC 4226 (HOTP) / RFC 6238 (TOTP) authenticator, `otpauth://` URI codec,
//! cryptographically secure password/passphrase generator, and password strength estimator.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// HMAC hash algorithm used by HOTP/TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            other => Err(CryptoError::InvalidOtp(format!(
                "unsupported algorithm: {other}"
            ))),
        }
    }
}

/// OTP generation mode (time-based or counter-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OtpKind {
    #[default]
    Totp,
    Hotp,
}

/// Persisted configuration for a single MFA authenticator entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpConfig {
    pub kind: OtpKind,
    pub algorithm: OtpAlgorithm,
    /// Number of decimal digits (6..=8, default 6).
    pub digits: u8,
    /// Step period in seconds for TOTP (default 30).
    pub period: u64,
    /// Moving counter for HOTP.
    pub counter: u64,
    pub issuer: String,
    pub account_name: String,
    /// Base32-encoded shared secret (normalized uppercase, no spaces/padding).
    pub secret_base32: String,
}

impl OtpConfig {
    /// Construct a standard 6-digit, 30s, SHA-1 TOTP configuration from a Base32 secret.
    pub fn new_totp(
        secret_base32: impl Into<String>,
        issuer: impl Into<String>,
        account_name: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let normalized = normalize_base32_secret(&secret_base32.into())?;
        Ok(Self {
            kind: OtpKind::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            issuer: issuer.into(),
            account_name: account_name.into(),
            secret_base32: normalized,
        })
    }

    /// Parse either an `otpauth://...` URI or a raw Base32 secret string.
    pub fn from_uri_or_secret(
        input: &str,
        fallback_issuer: &str,
        fallback_account: &str,
    ) -> Result<Self, CryptoError> {
        let trimmed = input.trim();
        if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
            parse_otpauth_uri(trimmed)
        } else {
            Self::new_totp(trimmed, fallback_issuer, fallback_account)
        }
    }

    /// Decode raw secret bytes into a zeroizing buffer.
    pub fn decode_secret(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        decode_base32_secret(&self.secret_base32)
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(6..=8).contains(&self.digits) {
            return Err(CryptoError::InvalidOtp(format!(
                "digits must be 6..=8, got {}",
                self.digits
            )));
        }
        if self.kind == OtpKind::Totp && self.period == 0 {
            return Err(CryptoError::InvalidOtp("TOTP period must be > 0".into()));
        }
        let _ = self.decode_secret()?;
        Ok(())
    }
}

/// Generated OTP code along with TOTP countdown metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
}

/// Normalize and validate a Base32 secret string (strips spaces/hyphens/padding, uppercases).
pub fn normalize_base32_secret(raw: &str) -> Result<String, CryptoError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CryptoError::InvalidOtp("OTP secret cannot be empty".into()));
    }
    let _ = decode_base32_secret(&cleaned)?;
    Ok(cleaned)
}

fn decode_base32_secret(secret_b32: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cleaned: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let decoded = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &cleaned)
        .ok_or_else(|| CryptoError::InvalidOtp("invalid Base32 OTP secret".into()))?;
    if decoded.is_empty() {
        return Err(CryptoError::InvalidOtp(
            "decoded OTP secret is empty".into(),
        ));
    }
    Ok(Zeroizing::new(decoded))
}

fn compute_hmac(
    secret: &[u8],
    counter_be: &[u8; 8],
    alg: OtpAlgorithm,
) -> Result<Vec<u8>, CryptoError> {
    match alg {
        OtpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret)
                .map_err(|e| CryptoError::InvalidOtp(e.to_string()))?;
            mac.update(counter_be);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|e| CryptoError::InvalidOtp(e.to_string()))?;
            mac.update(counter_be);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|e| CryptoError::InvalidOtp(e.to_string()))?;
            mac.update(counter_be);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

/// Compute an RFC 4226 HOTP decimal code for `counter`.
pub fn generate_hotp(
    secret: &[u8],
    counter: u64,
    digits: u8,
    alg: OtpAlgorithm,
) -> Result<String, CryptoError> {
    if !(6..=8).contains(&digits) {
        return Err(CryptoError::InvalidOtp(format!(
            "digits must be 6..=8, got {digits}"
        )));
    }
    let digest = compute_hmac(secret, &counter.to_be_bytes(), alg)?;
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin_code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10u32.pow(u32::from(digits));
    Ok(format!(
        "{:0width$}",
        bin_code % modulo,
        width = digits as usize
    ))
}

/// Compute an RFC 6238 TOTP (or current HOTP) code at `unix_secs`.
pub fn generate_totp_at(cfg: &OtpConfig, unix_secs: u64) -> Result<TotpCode, CryptoError> {
    cfg.validate()?;
    let secret = cfg.decode_secret()?;
    match cfg.kind {
        OtpKind::Totp => {
            let period = cfg.period.max(1);
            let step = unix_secs / period;
            let remaining = period - (unix_secs % period);
            let code = generate_hotp(&secret, step, cfg.digits, cfg.algorithm)?;
            Ok(TotpCode {
                code,
                remaining_secs: remaining,
                period,
            })
        }
        OtpKind::Hotp => {
            let code = generate_hotp(&secret, cfg.counter, cfg.digits, cfg.algorithm)?;
            Ok(TotpCode {
                code,
                remaining_secs: 0,
                period: 0,
            })
        }
    }
}

/// Compute the live TOTP/HOTP code using the current wall-clock time.
pub fn generate_totp_now(cfg: &OtpConfig) -> Result<TotpCode, CryptoError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    generate_totp_at(cfg, now)
}

/// Parse a standard `otpauth://totp/...` or `otpauth://hotp/...` URI.
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpConfig, CryptoError> {
    let parsed = Url::parse(uri.trim())
        .map_err(|e| CryptoError::InvalidOtp(format!("invalid otpauth URI: {e}")))?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(CryptoError::InvalidOtp("URI scheme must be otpauth".into()));
    }
    let kind = match parsed
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "totp" => OtpKind::Totp,
        "hotp" => OtpKind::Hotp,
        other => {
            return Err(CryptoError::InvalidOtp(format!(
                "unsupported otpauth type: {other}"
            )));
        }
    };

    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = percent_decode(raw_label);
    let (label_issuer, account_name) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), decoded_label.trim().to_string()),
    };

    let mut secret = String::new();
    let mut issuer = label_issuer;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits = 6u8;
    let mut period = 30u64;
    let mut counter = 0u64;

    for (k, v) in parsed.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = normalize_base32_secret(&v)?,
            "issuer" if !v.trim().is_empty() => issuer = v.trim().to_string(),
            "algorithm" => algorithm = OtpAlgorithm::parse(&v)?,
            "digits" => {
                digits = v
                    .parse::<u8>()
                    .map_err(|_| CryptoError::InvalidOtp(format!("invalid digits: {v}")))?;
            }
            "period" => {
                period = v
                    .parse::<u64>()
                    .map_err(|_| CryptoError::InvalidOtp(format!("invalid period: {v}")))?;
            }
            "counter" => {
                counter = v
                    .parse::<u64>()
                    .map_err(|_| CryptoError::InvalidOtp(format!("invalid counter: {v}")))?;
            }
            _ => {}
        }
    }

    if secret.is_empty() {
        return Err(CryptoError::InvalidOtp("missing secret parameter".into()));
    }
    let cfg = OtpConfig {
        kind,
        algorithm,
        digits,
        period,
        counter,
        issuer,
        account_name,
        secret_base32: secret,
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Format an [`OtpConfig`] into a standard `otpauth://` URI suitable for QR code export.
pub fn build_otpauth_uri(cfg: &OtpConfig) -> String {
    let kind = match cfg.kind {
        OtpKind::Totp => "totp",
        OtpKind::Hotp => "hotp",
    };
    let label = if cfg.issuer.is_empty() {
        cfg.account_name.clone()
    } else if cfg.account_name.is_empty() {
        cfg.issuer.clone()
    } else {
        format!("{}:{}", cfg.issuer, cfg.account_name)
    };
    let mut url = Url::parse(&format!(
        "otpauth://{kind}/{}",
        percent_encode_label(&label)
    ))
    .unwrap_or_else(|_| Url::parse(&format!("otpauth://{kind}/account")).expect("valid url"));
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("secret", &cfg.secret_base32);
        if !cfg.issuer.is_empty() {
            qp.append_pair("issuer", &cfg.issuer);
        }
        if cfg.algorithm != OtpAlgorithm::Sha1 {
            qp.append_pair("algorithm", cfg.algorithm.as_str());
        }
        if cfg.digits != 6 {
            qp.append_pair("digits", &cfg.digits.to_string());
        }
        match cfg.kind {
            OtpKind::Totp if cfg.period != 30 => {
                qp.append_pair("period", &cfg.period.to_string());
            }
            OtpKind::Hotp => {
                qp.append_pair("counter", &cfg.counter.to_string());
            }
            _ => {}
        }
    }
    url.to_string()
}

fn percent_encode_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password_gen::{
        PasswordGenOptions, PasswordStrength, estimate_password_strength, generate_passphrase,
        generate_password,
    };

    #[test]
    fn rfc4226_hotp_test_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, exp) in expected.iter().enumerate() {
            let code = generate_hotp(secret, counter as u64, 6, OtpAlgorithm::Sha1).expect("hotp");
            assert_eq!(&code, exp, "counter={counter}");
        }
    }

    #[test]
    fn rfc6238_totp_test_vectors() {
        let secret_sha1 = base32::encode(
            base32::Alphabet::Rfc4648 { padding: false },
            b"12345678901234567890",
        );
        let cfg = OtpConfig {
            kind: OtpKind::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 8,
            period: 30,
            counter: 0,
            issuer: "RFC".into(),
            account_name: "test".into(),
            secret_base32: secret_sha1,
        };
        assert_eq!(generate_totp_at(&cfg, 59).unwrap().code, "94287082");
        assert_eq!(generate_totp_at(&cfg, 1111111109).unwrap().code, "07081804");
        assert_eq!(generate_totp_at(&cfg, 1234567890).unwrap().code, "89005924");
    }

    #[test]
    fn otpauth_uri_roundtrip_and_password_tools() {
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let parsed = parse_otpauth_uri(uri).expect("parse");
        assert_eq!(parsed.issuer, "GitHub");
        assert_eq!(parsed.account_name, "alice@example.com");
        assert_eq!(parsed.algorithm, OtpAlgorithm::Sha256);
        let rebuilt = build_otpauth_uri(&parsed);
        let reparsed = parse_otpauth_uri(&rebuilt).expect("reparse");
        assert_eq!(parsed, reparsed);

        let pw = generate_password(&PasswordGenOptions::default());
        assert_eq!(pw.len(), 20);
        let (score, tier) = estimate_password_strength(&pw);
        assert!(score >= 80 && tier == PasswordStrength::Strong);

        let weak = estimate_password_strength("123456");
        assert_eq!(weak.1, PasswordStrength::Weak);

        let phrase = generate_passphrase(5, "-");
        assert_eq!(phrase.split('-').count(), 5);
    }
}
