//! Cross-platform desktop biometric & OS-credential quick unlock:
//! - Windows: `UserConsentVerifier` (Windows Hello PIN / Fingerprint / Face) + Credential Manager
//! - macOS: `LocalAuthentication` (`LAContext` Touch ID / Apple Watch / Password) + Keychain
//! - Linux: `fprintd-verify` / Polkit (`pkexec`) + Secret Service (`GNOME Keyring` / `KWallet`)
//!
//! 100% safe Rust (zero `unsafe`). Credentials are bound strictly to the local OS user account
//! and are never synchronized to cloud remotes.

use std::path::Path;

use vault_crypto::VaultMasterKey;
use vault_store::Vault;
use zeroize::Zeroizing;

const HELLO_SERVICE: &str = "LimeVault.QuickUnlock";
const HELLO_META_SERVICE: &str = "LimeVault.QuickUnlock.Meta";

/// Human-readable name of the active platform's biometric / OS unlock provider.
pub fn provider_name() -> &'static str {
    if cfg!(windows) {
        "Windows Hello"
    } else if cfg!(target_os = "macos") {
        "Touch ID"
    } else if cfg!(target_os = "linux") {
        "System Biometrics / Keyring"
    } else {
        "Biometric Quick Unlock"
    }
}

/// Returns `true` when the current OS supports biometric/OS-verified credential unlock.
pub fn is_available() -> bool {
    #[cfg(windows)]
    {
        use windows::Security::Credentials::UI::{
            UserConsentVerifier, UserConsentVerifierAvailability,
        };
        UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.join())
            .is_ok_and(|avail| avail == UserConsentVerifierAvailability::Available)
    }
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/swift").is_file()
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            return false;
        }
        let Ok(entry) = keyring::Entry::new(HELLO_META_SERVICE, "__pv_probe__") else {
            return false;
        };
        matches!(entry.get_secret(), Ok(_) | Err(keyring::Error::NoEntry))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Returns `true` if a quick-unlock credential exists in the OS keyring for `vault_id`.
pub fn has_enrolled_credential(vault_id: &[u8; 16]) -> bool {
    if !cfg!(any(windows, target_os = "macos", target_os = "linux")) {
        return false;
    }
    let Ok(meta) = meta_entry(vault_id) else {
        return false;
    };
    meta.get_secret().is_ok()
}

/// Check if the vault directory at `path` has quick unlock enrolled.
pub fn is_ready_for_vault_path(path: &Path) -> bool {
    let Ok(vault_id) = Vault::peek_vault_id(path) else {
        return false;
    };
    has_enrolled_credential(&vault_id)
}

/// Prompt OS biometric / user consent verification and store `vmk` in the OS keyring.
pub fn enroll(vault_id: &[u8; 16], vmk: &VaultMasterKey, prompt: &str) -> Result<(), String> {
    verify_user_consent(prompt)?;
    let entry = credential_entry(vault_id)?;
    let vmk_bytes = Zeroizing::new(*vmk.as_bytes());
    entry
        .set_secret(&*vmk_bytes)
        .map_err(|e| format!("OS keyring write failed: {e}"))?;
    let meta = meta_entry(vault_id)?;
    meta.set_secret(b"1")
        .map_err(|e| format!("OS keyring meta write failed: {e}"))?;
    Ok(())
}

/// Remove any stored quick-unlock credential for `vault_id`.
pub fn revoke(vault_id: &[u8; 16]) -> Result<(), String> {
    let entry = credential_entry(vault_id)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {}
        Err(e) => return Err(format!("OS keyring delete failed: {e}")),
    }
    let meta = meta_entry(vault_id)?;
    match meta.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(format!("OS keyring meta delete failed: {e}")),
    }
}

/// Prompt OS biometric / user consent verification and retrieve the vault's `VMK`.
pub fn unlock_vmk(vault_id: &[u8; 16], prompt: &str) -> Result<VaultMasterKey, String> {
    let meta = meta_entry(vault_id)?;
    if meta.get_secret().is_err() {
        return Err("Quick unlock is not enabled for this vault".into());
    }
    verify_user_consent(prompt)?;
    let entry = credential_entry(vault_id)?;
    let secret = Zeroizing::new(
        entry
            .get_secret()
            .map_err(|e| format!("OS keyring read failed: {e}"))?,
    );
    let mut bytes = Zeroizing::new([0u8; 32]);
    let slice: &[u8; 32] = secret
        .as_slice()
        .try_into()
        .map_err(|_| "Stored quick-unlock credential has invalid length".to_string())?;
    bytes.copy_from_slice(slice);
    Ok(VaultMasterKey::from_bytes(*bytes))
}

fn credential_entry(vault_id: &[u8; 16]) -> Result<keyring::Entry, String> {
    let account = vault_store::encode_hex(vault_id);
    keyring::Entry::new(HELLO_SERVICE, &account).map_err(|e| e.to_string())
}

fn meta_entry(vault_id: &[u8; 16]) -> Result<keyring::Entry, String> {
    let account = vault_store::encode_hex(vault_id);
    keyring::Entry::new(HELLO_META_SERVICE, &account).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn verify_user_consent(prompt: &str) -> Result<(), String> {
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
    use windows::core::HSTRING;

    let msg = HSTRING::from(prompt);
    let result = UserConsentVerifier::RequestVerificationAsync(&msg)
        .and_then(|op| op.join())
        .map_err(|e| format!("Windows Hello error: {e}"))?;

    match result {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => Err("canceled".into()),
        UserConsentVerificationResult::DeviceNotPresent => Err("device_not_present".into()),
        UserConsentVerificationResult::NotConfiguredForUser => Err("not_configured".into()),
        _ => Err("verification_failed".into()),
    }
}

#[cfg(target_os = "macos")]
fn verify_user_consent(prompt: &str) -> Result<(), String> {
    use std::process::Command;

    const SWIFT_SCRIPT: &str = r#"
import Foundation
import LocalAuthentication
import Security
let ctx = LAContext()
let reason = ProcessInfo.processInfo.environment["LV_AUTH_PROMPT"] ?? "Unlock LimeVault"
var err: NSError?
guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
    fputs(err?.localizedDescription ?? "unavailable", stderr)
    exit(2)
}
var acErr: Unmanaged<CFError>?
guard let _ = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &acErr) else {
    fputs("access_control_failed", stderr)
    exit(2)
}
let sema = DispatchSemaphore(value: 0)
var ok = false
var authErr: Error?
ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, e in
    ok = success
    authErr = e
    sema.signal()
}
sema.wait()
if ok { exit(0) }
if let laErr = authErr as? LAError, laErr.code == .userCancel || laErr.code == .appCancel {
    fputs("canceled", stderr)
    exit(3)
}
fputs(authErr?.localizedDescription ?? "verification_failed", stderr)
exit(1)
"#;

    let out = Command::new("/usr/bin/swift")
        .arg("-e")
        .arg(SWIFT_SCRIPT)
        .env_remove("VAULT_PASSWORD")
        .env("LV_AUTH_PROMPT", prompt)
        .output()
        .map_err(|e| format!("Touch ID / LocalAuthentication launch failed: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.code() == Some(3) || stderr == "canceled" {
        return Err("canceled".into());
    }
    Err(if stderr.is_empty() {
        "Touch ID verification failed".into()
    } else {
        stderr
    })
}

#[cfg(target_os = "linux")]
fn verify_user_consent(_prompt: &str) -> Result<(), String> {
    use std::process::Command;

    if Path::new("/usr/bin/fprintd-verify").is_file()
        && let Ok(out) = Command::new("/usr/bin/fprintd-verify")
            .env_remove("VAULT_PASSWORD")
            .output()
    {
        if out.status.success() {
            return Ok(());
        }
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !combined.to_ascii_lowercase().contains("no devices")
            && !combined.to_ascii_lowercase().contains("not enrolled")
        {
            return Err("Fingerprint verification failed".into());
        }
    }

    if !Path::new("/usr/bin/pkexec").is_file() {
        return Err("OS authentication unavailable (install fprintd or pkexec)".into());
    }
    let pk = Command::new("/usr/bin/pkexec")
        .env_remove("VAULT_PASSWORD")
        .arg("/usr/bin/true")
        .output()
        .map_err(|e| format!("OS authentication unavailable (install fprintd or pkexec): {e}"))?;
    if pk.status.success() {
        return Ok(());
    }
    if pk.status.code() == Some(126) || pk.status.code() == Some(127) {
        return Err("canceled".into());
    }
    Err("OS authentication failed".into())
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn verify_user_consent(_prompt: &str) -> Result<(), String> {
    Err("Biometric quick unlock is not supported on this OS".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_name_and_probes_are_safe() {
        assert!(!provider_name().is_empty());
        let _ = is_available();
        assert!(!has_enrolled_credential(&[0u8; 16]));
    }
}
