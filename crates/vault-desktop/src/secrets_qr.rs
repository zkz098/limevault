//! Desktop TOTP QR scanning (file & clipboard), QR rendering, and browser autofill registration.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use slint::{ComponentHandle, Image, Rgba8Pixel, SharedPixelBuffer};
use vault_crypto::{OtpConfig, build_otpauth_uri};
use vault_media::{
    decode_otpauth_from_image_bytes, decode_otpauth_from_rgba, generate_mfa_backup_pdf,
    mfa_backup_items_from_secrets, render_qr_rgba,
};
use vault_store::Vault;

use crate::{
    MainWindow, SecretsState, clipboard,
    i18n::{tr, tr_fmt},
};

const NATIVE_HOST_NAME: &str = "com.limevault.autofill";
const DEFAULT_CHROME_EXT_ID: &str = "limevaultautofillextensionid0000";
const DEFAULT_FIREFOX_EXT_ID: &str = "autofill@limevault.local";

pub fn scan_qr_from_file_dialog(ui: &MainWindow) -> bool {
    let Some(path) = rfd::FileDialog::new()
        .add_filter("QR Image", &["png", "jpg", "jpeg", "webp", "bmp", "gif"])
        .pick_file()
    else {
        return false;
    };
    let s = ui.global::<SecretsState>();
    let res = fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|bytes| decode_otpauth_from_image_bytes(&bytes).map_err(|e| e.to_string()));
    match res {
        Ok((uri, otp)) => {
            apply_decoded_totp(ui, &uri, &otp);
            true
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
            false
        }
    }
}

pub fn scan_qr_from_clipboard(ui: &MainWindow) -> bool {
    let s = ui.global::<SecretsState>();
    match clipboard::read_clipboard_rgba_image() {
        Ok(Some(rgba)) => match decode_otpauth_from_rgba(&rgba) {
            Ok((uri, otp)) => {
                apply_decoded_totp(ui, &uri, &otp);
                true
            }
            Err(e) => {
                s.set_status_error(true);
                s.set_status_text(e.to_string().into());
                false
            }
        },
        Ok(None) => {
            s.set_status_error(true);
            s.set_status_text(tr("Clipboard does not contain an image.").into());
            false
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
            false
        }
    }
}

pub fn toggle_totp_qr_preview(ui: &MainWindow) {
    if !ui.get_is_unlocked() {
        return;
    }
    let s = ui.global::<SecretsState>();
    if s.get_show_totp_qr() {
        s.set_show_totp_qr(false);
        return;
    }
    let raw = s.get_edit_totp_input().to_string();
    let title = s.get_edit_title().to_string();
    let username = s.get_edit_username().to_string();
    let Ok(otp) = OtpConfig::from_uri_or_secret(&raw, &title, &username) else {
        s.set_status_error(true);
        s.set_status_text(tr("Invalid TOTP secret or URI.").into());
        return;
    };
    let uri = build_otpauth_uri(&otp);
    match render_qr_rgba(&uri, 5) {
        Ok(rgba) => {
            let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                &rgba.pixels,
                rgba.width,
                rgba.height,
            );
            s.set_edit_totp_qr_image(Image::from_rgba8(buf));
            s.set_show_totp_qr(true);
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.to_string().into());
        }
    }
}

pub fn export_mfa_backup_pdf_dialog(ui: &MainWindow, vault: &Vault) {
    let s = ui.global::<SecretsState>();
    let entries = match vault.list_secrets(false) {
        Ok(list) => list,
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.to_string().into());
            return;
        }
    };
    let items = mfa_backup_items_from_secrets(&entries);
    if items.is_empty() {
        s.set_status_error(true);
        s.set_status_text(tr("No MFA or recovery codes to export.").into());
        return;
    }
    let Some(dest) = rfd::FileDialog::new()
        .set_title(tr("Export MFA & Recovery Codes PDF"))
        .set_file_name("limevault-mfa-backup.pdf")
        .add_filter("PDF", &["pdf"])
        .save_file()
    else {
        return;
    };
    let label = vault
        .root()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("LimeVault");
    let date = chrono::Local::now().format("%Y-%m-%d").to_string();
    match generate_mfa_backup_pdf(label, &date, &items)
        .map_err(|e| e.to_string())
        .and_then(|bytes| vault_store::write_private_file(&dest, &bytes).map_err(|e| e.to_string()))
    {
        Ok(()) => {
            s.set_status_error(false);
            s.set_status_text(tr("Exported printable MFA backup PDF.").into());
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
        }
    }
}

pub fn register_desktop_browser_autofill(ui: &MainWindow) {
    let s = ui.global::<SecretsState>();
    match register_all_browser_manifests() {
        Ok(count) => {
            s.set_status_error(false);
            s.set_status_text(
                tr_fmt(
                    "Registered browser autofill host for {} browser(s).",
                    &[&count.to_string()],
                )
                .into(),
            );
        }
        Err(e) => {
            s.set_status_error(true);
            s.set_status_text(e.into());
        }
    }
}

fn apply_decoded_totp(ui: &MainWindow, uri: &str, otp: &OtpConfig) {
    let s = ui.global::<SecretsState>();
    s.set_edit_totp_input(uri.into());
    if s.get_edit_title().trim().is_empty() && !otp.issuer.is_empty() {
        s.set_edit_title(otp.issuer.clone().into());
    }
    if s.get_edit_username().trim().is_empty() && !otp.account_name.is_empty() {
        s.set_edit_username(otp.account_name.clone().into());
    }
    s.set_show_totp_qr(false);
    s.set_status_error(false);
    s.set_status_text(tr("QR code scanned and TOTP configured.").into());
}

fn resolve_cli_host_binary() -> Result<PathBuf, String> {
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let cli_name = if cfg!(windows) {
        "limevault-cli.exe"
    } else {
        "limevault-cli"
    };
    if let Some(dir) = current.parent() {
        let sibling = dir.join(cli_name);
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    Ok(current)
}

fn register_all_browser_manifests() -> Result<usize, String> {
    let host_bin = resolve_cli_host_binary()?;
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| "cannot locate user home directory".to_string())?;

    let targets = browser_manifest_targets(&home);
    let mut written = 0usize;
    for (is_firefox, path) in targets {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let manifest = if is_firefox {
            json!({
                "name": NATIVE_HOST_NAME,
                "description": "LimeVault Password & MFA Autofill Native Messaging Host",
                "path": host_bin.to_string_lossy(),
                "type": "stdio",
                "allowed_extensions": [DEFAULT_FIREFOX_EXT_ID]
            })
        } else {
            json!({
                "name": NATIVE_HOST_NAME,
                "description": "LimeVault Password & MFA Autofill Native Messaging Host",
                "path": host_bin.to_string_lossy(),
                "type": "stdio",
                "allowed_origins": [format!("chrome-extension://{DEFAULT_CHROME_EXT_ID}/")]
            })
        };
        let body = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        fs::write(&path, body).map_err(|e| e.to_string())?;
        written += 1;
    }
    Ok(written)
}

fn browser_manifest_targets(home: &Path) -> Vec<(bool, PathBuf)> {
    let file = format!("{NATIVE_HOST_NAME}.json");
    if cfg!(target_os = "macos") {
        let base = home.join("Library/Application Support");
        vec![
            (
                false,
                base.join("Google/Chrome/NativeMessagingHosts").join(&file),
            ),
            (
                false,
                base.join("Chromium/NativeMessagingHosts").join(&file),
            ),
            (
                false,
                base.join("Microsoft Edge/NativeMessagingHosts").join(&file),
            ),
            (true, base.join("Mozilla/NativeMessagingHosts").join(&file)),
        ]
    } else if cfg!(windows) {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Local"));
        let dir = local.join("LimeVault/NativeMessagingHosts");
        vec![
            (false, dir.join(&file)),
            (true, dir.join(format!("{NATIVE_HOST_NAME}.firefox.json"))),
        ]
    } else {
        let cfg_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        vec![
            (
                false,
                cfg_home
                    .join("google-chrome/NativeMessagingHosts")
                    .join(&file),
            ),
            (
                false,
                cfg_home.join("chromium/NativeMessagingHosts").join(&file),
            ),
            (
                false,
                cfg_home
                    .join("microsoft-edge/NativeMessagingHosts")
                    .join(&file),
            ),
            (
                true,
                home.join(".mozilla/native-messaging-hosts").join(&file),
            ),
        ]
    }
}
