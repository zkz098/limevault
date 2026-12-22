//! Hardware security key (FIDO2 / YubiKey `hmac-secret`) integration.
//!
//! Uses a trait-based driver (`Fido2Driver`) with:
//! - `Libfido2CliDriver`: zero-`unsafe` process wrapper around `fido2-token`, `fido2-cred`, and
//!   `fido2-assert` (from `libfido2-utils` / `libfido2`).
//! - `MockFido2Driver`: deterministic software simulator for automated integration tests.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use vault_crypto::{ExtraSlotKind, random_bytes_32};
use zeroize::Zeroizing;

use crate::{
    audit::AuditEvent,
    bruteforce::{check_lockout, record_failed_attempt},
    error::StoreError,
    util::resolve_trusted_executable,
    vault::{Vault, load_header},
};

pub const DEFAULT_FIDO2_RP_ID: &str = "limevault.local";

/// Public summary of an enrolled FIDO2 hardware key slot in `vault.header`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fido2SlotInfo {
    pub slot_id: [u8; 16],
    pub label: String,
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub salt: [u8; 32],
}

/// Connected FIDO2 authenticator device reported by the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fido2DeviceInfo {
    pub path: String,
    pub description: String,
}

/// Abstraction over FIDO2 `hmac-secret` enrollment and assertion operations.
pub trait Fido2Driver: Send + Sync {
    fn list_devices(&self) -> Result<Vec<Fido2DeviceInfo>, StoreError>;

    fn enroll_hmac_secret(
        &self,
        device: &str,
        rp_id: &str,
        user_name: &str,
        salt: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<(Vec<u8>, [u8; 32]), StoreError>;

    fn assert_hmac_secret(
        &self,
        device: &str,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<[u8; 32], StoreError>;
}

/// Zero-`unsafe` FIDO2 driver powered by `libfido2` CLI tools (`fido2-token`, `fido2-cred`, `fido2-assert`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Libfido2CliDriver;

impl Fido2Driver for Libfido2CliDriver {
    fn list_devices(&self) -> Result<Vec<Fido2DeviceInfo>, StoreError> {
        let out = run_fido2_cmd("fido2-token", &["-L"], None)?;
        let mut devices = Vec::new();
        for line in out.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (path, desc) = match trimmed.split_once(':') {
                Some((p, d)) => (p.trim().to_string(), d.trim().to_string()),
                None => (trimmed.to_string(), "FIDO2 Authenticator".to_string()),
            };
            devices.push(Fido2DeviceInfo {
                path,
                description: desc,
            });
        }
        Ok(devices)
    }

    fn enroll_hmac_secret(
        &self,
        device: &str,
        rp_id: &str,
        user_name: &str,
        salt: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<(Vec<u8>, [u8; 32]), StoreError> {
        validate_fido2_arg(device, true)?;
        validate_fido2_arg(rp_id, false)?;
        validate_fido2_arg(user_name, false)?;
        if let Some(p) = pin {
            validate_fido2_arg(p, false)?;
        }
        let client_data_hash = b64_encode(blake3::hash(b"limevault-fido2-enroll").as_bytes());
        let user_id = b64_encode(&random_bytes_32()[..16]);
        let input = Zeroizing::new(format!(
            "{client_data_hash}\n{rp_id}\n{user_name}\n{user_id}\n"
        ));
        let cred_out =
            run_fido2_with_optional_pin("fido2-cred", &["-M", "-h", "--", device], &input, pin)?;
        let cred_id_b64 = extract_credential_id_b64(&cred_out)?;
        let cred_id = b64_decode(cred_id_b64.trim())?;
        let secret = self.assert_hmac_secret(device, rp_id, &cred_id, salt, pin)?;
        Ok((cred_id, secret))
    }

    fn assert_hmac_secret(
        &self,
        device: &str,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<[u8; 32], StoreError> {
        validate_fido2_arg(device, true)?;
        validate_fido2_arg(rp_id, false)?;
        if let Some(p) = pin {
            validate_fido2_arg(p, false)?;
        }
        let client_data_hash = b64_encode(blake3::hash(b"limevault-fido2-assert").as_bytes());
        let cred_b64 = b64_encode(credential_id);
        let salt_b64 = b64_encode(salt);
        let input = Zeroizing::new(format!(
            "{client_data_hash}\n{rp_id}\n{cred_b64}\n{salt_b64}\n"
        ));
        let out = run_fido2_with_optional_pin(
            "fido2-assert",
            &["-G", "-h", "-t", "up=true", "--", device],
            &input,
            pin,
        )?;
        let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() < 5 {
            return Err(StoreError::HardwareKey(
                "fido2-assert output missing expected hmac-secret line".into(),
            ));
        }
        let secret_b64 = lines[lines.len() - 1];
        let bytes = Zeroizing::new(b64_decode(secret_b64.trim())?);
        bytes.as_slice().try_into().map_err(|_| {
            StoreError::HardwareKey("fido2-assert returned hmac-secret with invalid length".into())
        })
    }
}

/// Deterministic software FIDO2 simulator for unit and integration testing.
#[derive(Debug, Clone)]
pub struct MockFido2Driver {
    pub device_path: String,
    pub master_secret: [u8; 32],
}

impl MockFido2Driver {
    pub fn new(master_secret: [u8; 32]) -> Self {
        Self {
            device_path: "mock://fido2/0".into(),
            master_secret,
        }
    }
}

impl Fido2Driver for MockFido2Driver {
    fn list_devices(&self) -> Result<Vec<Fido2DeviceInfo>, StoreError> {
        Ok(vec![Fido2DeviceInfo {
            path: self.device_path.clone(),
            description: "Mock FIDO2 HMAC-Secret Key".into(),
        }])
    }

    fn enroll_hmac_secret(
        &self,
        _device: &str,
        rp_id: &str,
        user_name: &str,
        salt: &[u8; 32],
        _pin: Option<&str>,
    ) -> Result<(Vec<u8>, [u8; 32]), StoreError> {
        let mut cred_input = Vec::new();
        cred_input.extend_from_slice(&self.master_secret);
        cred_input.extend_from_slice(rp_id.as_bytes());
        cred_input.extend_from_slice(user_name.as_bytes());
        let cred_id = blake3::hash(&cred_input).as_bytes()[..16].to_vec();
        let secret = self.assert_hmac_secret("", rp_id, &cred_id, salt, None)?;
        Ok((cred_id, secret))
    }

    fn assert_hmac_secret(
        &self,
        _device: &str,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
        _pin: Option<&str>,
    ) -> Result<[u8; 32], StoreError> {
        let mut buf = Vec::with_capacity(64 + rp_id.len() + credential_id.len());
        buf.extend_from_slice(&self.master_secret);
        buf.extend_from_slice(rp_id.as_bytes());
        buf.extend_from_slice(credential_id);
        buf.extend_from_slice(salt);
        Ok(*blake3::hash(&buf).as_bytes())
    }
}

impl Vault {
    /// Inspect `vault.header` without unlocking and list all enrolled FIDO2 key slots.
    pub fn peek_fido2_slots(root: impl AsRef<Path>) -> Result<Vec<Fido2SlotInfo>, StoreError> {
        let header = load_header(root.as_ref())?;
        Ok(header
            .extra_slots
            .iter()
            .filter_map(|slot| match &slot.kind {
                ExtraSlotKind::Fido2HmacSecret {
                    rp_id,
                    credential_id,
                    salt,
                } => Some(Fido2SlotInfo {
                    slot_id: slot.slot_id,
                    label: slot.label.clone(),
                    rp_id: rp_id.clone(),
                    credential_id: credential_id.clone(),
                    salt: *salt,
                }),
                _ => None,
            })
            .collect())
    }

    /// Enroll a raw FIDO2 `hmac-secret` slot into `vault.header`.
    pub fn add_fido2_slot(
        &self,
        label: impl Into<String>,
        rp_id: impl Into<String>,
        credential_id: Vec<u8>,
        salt: [u8; 32],
        hmac_secret: &[u8; 32],
    ) -> Result<[u8; 16], StoreError> {
        if self.is_decoy {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::AuthenticationFailed,
            ));
        }
        let label = label.into();
        let slot_id = self.update_header(|header| {
            Ok(header.add_fido2_slot(
                self.keys.vmk(),
                &label,
                rp_id,
                credential_id,
                salt,
                hmac_secret,
            )?)
        })?;
        let _ = self.record_audit(
            AuditEvent::KeySlotAdded,
            "user",
            format!("Enrolled hardware key slot: {label}"),
        );
        Ok(slot_id)
    }

    /// Enroll an attached FIDO2 hardware key using `driver`.
    pub fn enroll_fido2_with_driver(
        &self,
        driver: &dyn Fido2Driver,
        device: &str,
        label: &str,
        pin: Option<&str>,
    ) -> Result<[u8; 16], StoreError> {
        let salt = random_bytes_32();
        let user_name = format!("vault-{}", crate::cas::encode_hex(&self.vault_id[..4]));
        let (credential_id, hmac_secret) =
            driver.enroll_hmac_secret(device, DEFAULT_FIDO2_RP_ID, &user_name, &salt, pin)?;
        self.add_fido2_slot(
            label,
            DEFAULT_FIDO2_RP_ID,
            credential_id,
            salt,
            &hmac_secret,
        )
    }

    /// Open and unlock a vault using a FIDO2 `credential_id` and asserted 32-byte `hmac-secret`.
    pub fn open_with_fido2_secret(
        root: impl AsRef<Path>,
        credential_id: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        check_lockout(&root)?;
        let header = load_header(&root)?;
        let keys = match header.unlock_with_fido2_secret(credential_id, hmac_secret) {
            Ok(keys) => keys,
            Err(err) => {
                if matches!(err, vault_crypto::CryptoError::AuthenticationFailed) {
                    let _ = record_failed_attempt(&root);
                }
                return Err(err.into());
            }
        };
        Self::finish_open_with_audit(root, header, keys, AuditEvent::UnlockedHardwareKey, "fido2")
    }

    /// Open and unlock a vault by asserting any enrolled FIDO2 slot via `driver`.
    pub fn open_with_fido2_driver(
        root: impl AsRef<Path>,
        driver: &dyn Fido2Driver,
        device: &str,
        pin: Option<&str>,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref();
        check_lockout(root)?;
        let slots = Self::peek_fido2_slots(root)?;
        if slots.is_empty() {
            return Err(StoreError::HardwareKey(
                "no FIDO2 hardware key slots enrolled in this vault".into(),
            ));
        }
        let mut last_err = None;
        for slot in slots {
            match driver.assert_hmac_secret(
                device,
                &slot.rp_id,
                &slot.credential_id,
                &slot.salt,
                pin,
            ) {
                Ok(secret) => {
                    let secret = Zeroizing::new(secret);
                    match Self::open_with_fido2_secret(root, &slot.credential_id, &secret) {
                        Ok(vault) => return Ok(vault),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(e) => {
                    let _ = record_failed_attempt(root);
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            StoreError::HardwareKey("hardware key assertion failed for all enrolled slots".into())
        }))
    }
}

fn extract_credential_id_b64(cred_out: &str) -> Result<String, StoreError> {
    let lines: Vec<&str> = cred_out.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 4 {
        return Err(StoreError::HardwareKey(
            "unexpected output from fido2-cred".into(),
        ));
    }
    Ok(lines[3].to_string())
}

fn validate_fido2_arg(val: &str, reject_leading_dash: bool) -> Result<(), StoreError> {
    if val.is_empty() || val.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return Err(StoreError::HardwareKey(
            "FIDO2 parameter contains invalid control characters".into(),
        ));
    }
    if reject_leading_dash && val.starts_with('-') {
        return Err(StoreError::HardwareKey(
            "FIDO2 device path cannot start with '-'".into(),
        ));
    }
    Ok(())
}

fn run_fido2_with_optional_pin(
    bin: &str,
    args: &[&str],
    stdin_data: &str,
    pin: Option<&str>,
) -> Result<String, StoreError> {
    let full = Zeroizing::new(match pin.filter(|p| !p.is_empty()) {
        Some(p) => format!("{stdin_data}{p}\n"),
        None => stdin_data.to_string(),
    });
    run_fido2_cmd(bin, args, Some(&full))
}

fn run_fido2_cmd(bin: &str, args: &[&str], stdin_data: Option<&str>) -> Result<String, StoreError> {
    let exe = resolve_trusted_executable(bin).map_err(|e| {
        StoreError::HardwareKey(format!(
            "failed to locate '{bin}' in trusted paths (install libfido2 tools): {e}"
        ))
    })?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env_remove("VAULT_PASSWORD")
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| {
        StoreError::HardwareKey(format!(
            "failed to invoke '{bin}' (install libfido2 tools): {e}"
        ))
    })?;
    if let Some(data) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(data.as_bytes())
            .map_err(|e| StoreError::HardwareKey(e.to_string()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| StoreError::HardwareKey(e.to_string()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(StoreError::HardwareKey(if stderr.is_empty() {
            format!("{bin} exited with {}", out.status)
        } else {
            stderr
        }));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[(triple >> 18) & 0x3f] as char);
        out.push(B64_ALPHA[(triple >> 12) & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHA[(triple >> 6) & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHA[triple & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(input: &str) -> Result<Vec<u8>, StoreError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(StoreError::HardwareKey("invalid base64 length".into()));
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for quad in clean.as_chunks::<4>().0 {
        let v0 = b64_val(quad[0])?;
        let v1 = b64_val(quad[1])?;
        let v2 = if quad[2] == b'=' {
            0
        } else {
            b64_val(quad[2])?
        };
        let v3 = if quad[3] == b'=' {
            0
        } else {
            b64_val(quad[3])?
        };
        let triple = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if quad[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if quad[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, StoreError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(StoreError::HardwareKey("invalid base64 character".into())),
    }
}
