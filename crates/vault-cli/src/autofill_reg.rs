//! Native Messaging Host manifest registration for Chrome, Chromium, Edge, and Firefox.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

pub const NATIVE_HOST_NAME: &str = "com.limevault.autofill";
pub const DEFAULT_CHROME_EXTENSION_ID: &str = "limevaultautofillextensionid0000";
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "autofill@limevault.local";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget {
    Chrome,
    Chromium,
    Edge,
    Firefox,
    All,
}

impl BrowserTarget {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chrome" => Ok(Self::Chrome),
            "chromium" | "brave" => Ok(Self::Chromium),
            "edge" => Ok(Self::Edge),
            "firefox" => Ok(Self::Firefox),
            "all" => Ok(Self::All),
            other => Err(format!(
                "unsupported browser '{other}' (use chrome, chromium, edge, firefox, or all)"
            )),
        }
    }

    pub fn expand(self) -> Vec<BrowserTarget> {
        match self {
            Self::All => vec![Self::Chrome, Self::Chromium, Self::Edge, Self::Firefox],
            single => vec![single],
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Chromium => "Chromium",
            Self::Edge => "Microsoft Edge",
            Self::Firefox => "Mozilla Firefox",
            Self::All => "All Browsers",
        }
    }
}

/// Build the standard Native Messaging Host JSON manifest for Chromium-based or Firefox browsers.
pub fn build_manifest_json(
    browser: BrowserTarget,
    host_binary: &Path,
    extension_id: Option<&str>,
) -> serde_json::Value {
    let bin = host_binary.to_string_lossy().to_string();
    if browser == BrowserTarget::Firefox {
        let ext = extension_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_FIREFOX_EXTENSION_ID);
        json!({
            "name": NATIVE_HOST_NAME,
            "description": "LimeVault Password & MFA Autofill Native Messaging Host",
            "path": bin,
            "type": "stdio",
            "allowed_extensions": [ext]
        })
    } else {
        let ext = extension_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_CHROME_EXTENSION_ID);
        let origin = if ext.starts_with("chrome-extension://") {
            ext.to_string()
        } else {
            format!("chrome-extension://{ext}/")
        };
        json!({
            "name": NATIVE_HOST_NAME,
            "description": "LimeVault Password & MFA Autofill Native Messaging Host",
            "path": bin,
            "type": "stdio",
            "allowed_origins": [origin]
        })
    }
}

/// Resolve the OS-standard Native Messaging Host manifest directory for `browser`.
pub fn manifest_path_for(browser: BrowserTarget) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| "cannot determine user home directory".to_string())?;

    let dir = if cfg!(target_os = "macos") {
        let app_sup = home.join("Library/Application Support");
        match browser {
            BrowserTarget::Chrome => app_sup.join("Google/Chrome/NativeMessagingHosts"),
            BrowserTarget::Chromium => app_sup.join("Chromium/NativeMessagingHosts"),
            BrowserTarget::Edge => app_sup.join("Microsoft Edge/NativeMessagingHosts"),
            BrowserTarget::Firefox => app_sup.join("Mozilla/NativeMessagingHosts"),
            BrowserTarget::All => unreachable!(),
        }
    } else if cfg!(windows) {
        let local_app = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Local"));
        local_app.join("LimeVault/NativeMessagingHosts")
    } else {
        let cfg_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        match browser {
            BrowserTarget::Chrome => cfg_home.join("google-chrome/NativeMessagingHosts"),
            BrowserTarget::Chromium => cfg_home.join("chromium/NativeMessagingHosts"),
            BrowserTarget::Edge => cfg_home.join("microsoft-edge/NativeMessagingHosts"),
            BrowserTarget::Firefox => home.join(".mozilla/native-messaging-hosts"),
            BrowserTarget::All => unreachable!(),
        }
    };

    let filename = if cfg!(windows) && browser == BrowserTarget::Firefox {
        format!("{NATIVE_HOST_NAME}.firefox.json")
    } else {
        format!("{NATIVE_HOST_NAME}.json")
    };
    Ok(dir.join(filename))
}

/// Validate extension identifier format (Chrome 32-char lowercase a-p or Firefox ID).
pub fn validate_extension_id(browser: BrowserTarget, ext: &str) -> Result<(), String> {
    let trimmed = ext.trim();
    if trimmed.is_empty() || trimmed.contains('*') || trimmed.chars().any(char::is_control) {
        return Err("invalid extension_id".into());
    }
    if browser == BrowserTarget::Firefox {
        if !(trimmed.contains('@') || (trimmed.starts_with('{') && trimmed.ends_with('}')))
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err("invalid Firefox extension_id format".into());
        }
        return Ok(());
    }
    let id = trimmed
        .strip_prefix("chrome-extension://")
        .map(|s| s.trim_end_matches('/'))
        .unwrap_or(trimmed);
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err("Chrome/Edge extension_id must be 32 lowercase characters [a-p]".into());
    }
    Ok(())
}

/// Register the Native Messaging Host manifest for the given browser target(s).
pub fn register_native_host(
    target: BrowserTarget,
    host_binary: &Path,
    extension_id: Option<&str>,
) -> Result<Vec<(BrowserTarget, PathBuf)>, String> {
    let mut written = Vec::new();
    for browser in target.expand() {
        if let Some(ext) = extension_id.filter(|s| !s.trim().is_empty()) {
            validate_extension_id(browser, ext)?;
        }
        let path = manifest_path_for(browser)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let manifest = build_manifest_json(browser, host_binary, extension_id);
        let body = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        fs::write(&path, body).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        register_windows_registry_key(browser, &path)?;
        written.push((browser, path));
    }
    Ok(written)
}

/// Unregister the Native Messaging Host manifest for the given browser target(s).
pub fn unregister_native_host(target: BrowserTarget) -> Result<Vec<(BrowserTarget, bool)>, String> {
    let mut removed = Vec::new();
    for browser in target.expand() {
        let path = manifest_path_for(browser)?;
        let existed = if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
            true
        } else {
            false
        };
        unregister_windows_registry_key(browser);
        removed.push((browser, existed));
    }
    Ok(removed)
}

/// Check registration status for all supported desktop browsers.
pub fn check_registration_status() -> Vec<(BrowserTarget, PathBuf, bool)> {
    BrowserTarget::All
        .expand()
        .into_iter()
        .filter_map(|b| {
            let p = manifest_path_for(b).ok()?;
            let exists = p.exists();
            Some((b, p, exists))
        })
        .collect()
}

#[cfg(windows)]
fn windows_registry_key(browser: BrowserTarget) -> &'static str {
    match browser {
        BrowserTarget::Chrome | BrowserTarget::Chromium => {
            r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.limevault.autofill"
        }
        BrowserTarget::Edge => {
            r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.limevault.autofill"
        }
        BrowserTarget::Firefox => {
            r"HKCU\Software\Mozilla\NativeMessagingHosts\com.limevault.autofill"
        }
        BrowserTarget::All => unreachable!(),
    }
}

#[cfg(windows)]
fn register_windows_registry_key(
    browser: BrowserTarget,
    manifest_path: &Path,
) -> Result<(), String> {
    let key = windows_registry_key(browser);
    let reg_exe = vault_store::resolve_trusted_executable("reg.exe")
        .map_err(|e| format!("failed to locate reg.exe: {e}"))?;
    let status = std::process::Command::new(reg_exe)
        .args([
            "add",
            key,
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            &manifest_path.to_string_lossy(),
            "/f",
        ])
        .status()
        .map_err(|e| format!("failed to run reg.exe: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("reg.exe failed for {key} with status {status}"))
    }
}

#[cfg(not(windows))]
fn register_windows_registry_key(
    _browser: BrowserTarget,
    _manifest_path: &Path,
) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn unregister_windows_registry_key(browser: BrowserTarget) {
    if let Ok(reg_exe) = vault_store::resolve_trusted_executable("reg.exe") {
        let _ = std::process::Command::new(reg_exe)
            .args(["delete", windows_registry_key(browser), "/f"])
            .status();
    }
}

#[cfg(not(windows))]
fn unregister_windows_registry_key(_browser: BrowserTarget) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_chrome_and_firefox_manifests() {
        let bin = PathBuf::from("/usr/local/bin/limevault-cli");
        let chrome = build_manifest_json(BrowserTarget::Chrome, &bin, Some("abcdef123456"));
        assert_eq!(chrome["name"], NATIVE_HOST_NAME);
        assert_eq!(
            chrome["allowed_origins"][0],
            "chrome-extension://abcdef123456/"
        );

        let ff = build_manifest_json(BrowserTarget::Firefox, &bin, None);
        assert_eq!(ff["allowed_extensions"][0], DEFAULT_FIREFOX_EXTENSION_ID);
    }
}
