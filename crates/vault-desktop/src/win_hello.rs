//! Windows Hello (PIN / Fingerprint / Face) biometric unlock backed by Windows
//! `UserConsentVerifier` (WinRT) and Windows Credential Manager (`keyring`).
//!
//! 100% safe Rust (zero `unsafe`). Credentials are bound strictly to the local Windows
//! user account and are never synchronized to cloud remotes.

use std::path::Path;

use vault_crypto::VaultMasterKey;
use vault_store::Vault;

#[cfg(windows)]
const HELLO_SERVICE: &str = "PrivateVault.WindowsHello";

/// Returns `true` when running on Windows and Windows Hello is configured on this PC.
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
    #[cfg(not(windows))]
    {
        false
    }
}

/// Returns `true` if a Windows Hello quick-unlock credential exists for `vault_id`.
pub fn has_enrolled_credential(vault_id: &[u8; 16]) -> bool {
    #[cfg(windows)]
    {
        let Ok(entry) = credential_entry(vault_id) else {
            return false;
        };
        entry.get_secret().is_ok()
    }
    #[cfg(not(windows))]
    {
        let _ = vault_id;
        false
    }
}

/// Check if the vault directory at `path` has Windows Hello quick unlock enrolled.
pub fn is_ready_for_vault_path(path: &Path) -> bool {
    let Ok(vault_id) = Vault::peek_vault_id(path) else {
        return false;
    };
    has_enrolled_credential(&vault_id)
}

/// Prompt Windows Hello verification and store `vmk` in Windows Credential Manager.
pub fn enroll(vault_id: &[u8; 16], vmk: &VaultMasterKey, prompt: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        verify_user_consent(prompt)?;
        let entry = credential_entry(vault_id)?;
        entry
            .set_secret(vmk.as_bytes())
            .map_err(|e| format!("Credential Manager write failed: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (vault_id, vmk, prompt);
        Err("Windows Hello is only available on Windows".into())
    }
}

/// Remove any stored Windows Hello credential for `vault_id`.
pub fn revoke(vault_id: &[u8; 16]) -> Result<(), String> {
    #[cfg(windows)]
    {
        let entry = credential_entry(vault_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("Credential Manager delete failed: {e}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = vault_id;
        Ok(())
    }
}

/// Prompt Windows Hello (PIN / Fingerprint / Face) and retrieve the vault's `VMK`.
pub fn unlock_vmk(vault_id: &[u8; 16], prompt: &str) -> Result<VaultMasterKey, String> {
    #[cfg(windows)]
    {
        use zeroize::Zeroizing;

        let entry = credential_entry(vault_id)?;
        if entry.get_secret().is_err() {
            return Err("Windows Hello is not enabled for this vault".into());
        }
        verify_user_consent(prompt)?;
        let secret = Zeroizing::new(
            entry
                .get_secret()
                .map_err(|e| format!("Credential Manager read failed: {e}"))?,
        );
        let bytes: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| "Stored Windows Hello credential has invalid length".to_string())?;
        Ok(VaultMasterKey::from_bytes(bytes))
    }
    #[cfg(not(windows))]
    {
        let _ = (vault_id, prompt);
        Err("Windows Hello is only available on Windows".into())
    }
}

#[cfg(windows)]
fn credential_entry(vault_id: &[u8; 16]) -> Result<keyring::Entry, String> {
    let account = vault_store::encode_hex(vault_id);
    keyring::Entry::new(HELLO_SERVICE, &account).map_err(|e| e.to_string())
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
