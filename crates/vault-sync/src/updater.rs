//! Post-quantum hybrid (`Ed25519 + ML-DSA-65`) self-update engine powered by `sigilup`.
//!
//! Provides 1-RTT signed manifest verification, monotonic `security_epoch` anti-rollback,
//! URL allowlisting, streaming BLAKE3 + SHA-512 artifact download verification, and
//! platform-appropriate installation (portable atomic `self-replace`, Windows MSI `msiexec`
//! handoff, or verified APK staging for Android).

use std::path::{Path, PathBuf};
use std::time::Duration;

use sigilup::manifest::{FileEpochStore, semver};
#[cfg(feature = "self-replace")]
use sigilup::replace::install_portable_update;
use sigilup::transport::ReqwestUpdater;
use sigilup::{
    AvailableUpdate, KeyPinFile, UpdateDecision, UpdateEvaluator, UrlPolicy, VerifyContext,
};
use thiserror::Error;

/// Default signed release manifest URL published on GitHub Releases.
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/zkz098/limevault/releases/latest/download/latest.hsig.json";

/// Default HTTPS download prefix allowlist enforced by [`UrlPolicy`].
pub const DEFAULT_ALLOWED_URL_PREFIXES: &[&str] =
    &["https://github.com/zkz098/limevault/releases/"];

/// Public-key pin file embedded at compile time (never contains private keys).
pub const EMBEDDED_PINS_JSON: &str = include_str!("../sigilup-pins.json");

/// Upper bound on an extracted executable binary (256 MiB).
pub const MAX_UPDATE_EXE_BYTES: u64 = 256 * 1024 * 1024;

/// Errors returned by `sigilup` self-update operations.
#[derive(Debug, Error)]
pub enum UpdateError {
    /// Invalid configuration or version string.
    #[error("update configuration error: {0}")]
    Config(String),
    /// Cryptographic trust store or verification failure.
    #[error("sigilup core error: {0}")]
    Core(#[from] sigilup::core::Error),
    /// Manifest policy, anti-rollback, or URL allowlist failure.
    #[error("sigilup manifest error: {0}")]
    Manifest(#[from] sigilup::manifest::Error),
    /// Network or streaming download/digest failure.
    #[error("sigilup transport error: {0}")]
    Transport(#[from] sigilup::transport::TransportError),
    /// Portable archive extraction or atomic executable replacement failure.
    #[cfg(feature = "self-replace")]
    #[error("sigilup replace error: {0}")]
    Replace(#[from] sigilup::replace::ReplaceError),
    /// Filesystem or installer launch I/O failure.
    #[error("update i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Target release channel in `latest.hsig.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateChannel {
    /// Windows x64 per-machine MSI installer (`windows-x86_64-msi`, `kind: "installer"`).
    WindowsX64Msi,
    /// Windows x64 portable zip archive (`windows-x86_64`, `kind: "portable"`).
    WindowsX64Portable,
    /// Linux x86_64 portable archive (`linux-x86_64`, `kind: "portable"`).
    LinuxX64Portable,
    /// macOS Apple Silicon portable archive (`darwin-aarch64`, `kind: "portable"`).
    MacosArm64Portable,
    /// macOS Intel portable archive (`darwin-x86_64`, `kind: "portable"`).
    MacosX64Portable,
    /// Android arm64-v8a APK package (`android-aarch64`, `kind: "apk"`).
    AndroidArm64Apk,
}

impl UpdateChannel {
    /// Base `<os>-<arch>` platform key used by `sigilup`.
    #[must_use]
    pub const fn platform_base(self) -> &'static str {
        match self {
            Self::WindowsX64Msi | Self::WindowsX64Portable => "windows-x86_64",
            Self::LinuxX64Portable => "linux-x86_64",
            Self::MacosArm64Portable => "darwin-aarch64",
            Self::MacosX64Portable => "darwin-x86_64",
            Self::AndroidArm64Apk => "android-aarch64",
        }
    }

    /// Optional channel suffix appended to [`Self::platform_base`].
    #[must_use]
    pub const fn channel_suffix(self) -> Option<&'static str> {
        match self {
            Self::WindowsX64Msi => Some("msi"),
            _ => None,
        }
    }

    /// Full asset key in `latest.hsig.json` (`<platform_base>` or `<platform_base>-<suffix>`).
    #[must_use]
    pub const fn channel_id(self) -> &'static str {
        match self {
            Self::WindowsX64Msi => "windows-x86_64-msi",
            Self::WindowsX64Portable => "windows-x86_64",
            Self::LinuxX64Portable => "linux-x86_64",
            Self::MacosArm64Portable => "darwin-aarch64",
            Self::MacosX64Portable => "darwin-x86_64",
            Self::AndroidArm64Apk => "android-aarch64",
        }
    }

    /// Expected `kind` field in the signed manifest for this channel.
    #[must_use]
    pub const fn expected_kind(self) -> &'static str {
        match self {
            Self::WindowsX64Msi => "installer",
            Self::WindowsX64Portable
            | Self::LinuxX64Portable
            | Self::MacosArm64Portable
            | Self::MacosX64Portable => "portable",
            Self::AndroidArm64Apk => "apk",
        }
    }

    /// Parse a channel identifier from CLI or config text.
    pub fn parse_str(raw: &str) -> Result<Self, UpdateError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "windows-x86_64-msi" | "windows-msi" | "msi" => Ok(Self::WindowsX64Msi),
            "windows-x86_64" | "windows-portable" => Ok(Self::WindowsX64Portable),
            "linux-x86_64" | "linux" => Ok(Self::LinuxX64Portable),
            "darwin-aarch64" | "macos-aarch64" | "macos-arm64" => Ok(Self::MacosArm64Portable),
            "darwin-x86_64" | "macos-x86_64" => Ok(Self::MacosX64Portable),
            "android-aarch64" | "android-arm64-v8a" | "android" | "apk" => {
                Ok(Self::AndroidArm64Apk)
            }
            other => Err(UpdateError::Config(format!(
                "unsupported update channel '{other}'"
            ))),
        }
    }

    /// Auto-detect the update channel for the currently running binary.
    ///
    /// On Windows, installations living under `Program Files` default to
    /// [`Self::WindowsX64Msi`] so upgrades run through `msiexec` + UAC instead of
    /// failing `self-replace` with permission denied.
    #[must_use]
    pub fn detect_current() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::AndroidArm64Apk
        }
        #[cfg(target_os = "windows")]
        {
            if is_windows_program_files_install() {
                Self::WindowsX64Msi
            } else {
                Self::WindowsX64Portable
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Self::MacosArm64Portable
        }
        #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
        {
            Self::MacosX64Portable
        }
        #[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
        {
            Self::LinuxX64Portable
        }
    }
}

#[cfg(target_os = "windows")]
fn is_windows_program_files_install() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let lower = exe.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\program files\\") || lower.contains("\\program files (x86)\\")
}

/// Configuration for checking, verifying, and applying a `sigilup` release update.
#[derive(Debug, Clone)]
pub struct UpdateConfig {
    /// HTTPS URL pointing to `latest.hsig.json`.
    pub manifest_url: String,
    /// JSON content of `sigilup-pins.json`.
    pub pins_json: String,
    /// HTTPS download URL prefix allowlist.
    pub allowed_url_prefixes: Vec<String>,
    /// Local path persisting the highest observed `security_epoch` for anti-rollback.
    pub epoch_file: PathBuf,
    /// Current running SemVer string (e.g. `env!("CARGO_PKG_VERSION")`).
    pub current_version: String,
    /// Target platform channel.
    pub channel: UpdateChannel,
    /// Target executable filename inside portable archives (e.g. `"limevault"` or `"limevault-cli"`).
    pub exe_name: String,
}

impl UpdateConfig {
    /// Build a standard LimeVault update configuration using embedded public-key pins.
    #[must_use]
    pub fn for_limevault(current_version: impl Into<String>, exe_name: impl Into<String>) -> Self {
        Self {
            manifest_url: DEFAULT_MANIFEST_URL.to_string(),
            pins_json: EMBEDDED_PINS_JSON.to_string(),
            allowed_url_prefixes: DEFAULT_ALLOWED_URL_PREFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            epoch_file: default_epoch_store_path(),
            current_version: current_version.into(),
            channel: UpdateChannel::detect_current(),
            exe_name: exe_name.into(),
        }
    }
}

/// Verified metadata for an available release update.
#[derive(Debug, Clone)]
pub struct UpdateInfo {
    /// New SemVer version string.
    pub version: String,
    /// Monotonic security epoch from the signed manifest.
    pub security_epoch: u64,
    /// Asset key matched in the manifest.
    pub channel: String,
    /// Asset kind (`"portable"`, `"installer"`, `"apk"`).
    pub kind: String,
    /// Verified HTTPS download URL.
    pub url: String,
    /// Expected artifact byte size from the signed manifest.
    pub size: u64,
    /// Optional release notes string from the signed manifest.
    pub notes: Option<String>,
    /// Underlying `sigilup` verified update descriptor for download & digest checks.
    pub inner: AvailableUpdate<serde_json::Value>,
}

/// Result of a `sigilup` update check.
#[derive(Debug, Clone)]
pub enum UpdateCheckResult {
    /// Already running the latest (or newer) signed release, or no asset for this channel.
    UpToDate {
        /// Current running version.
        current_version: String,
    },
    /// A newer cryptographically verified release is available.
    Available(Box<UpdateInfo>),
}

/// Outcome of applying a verified update artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyUpdateOutcome {
    /// Portable executable was atomically replaced in place; restart required.
    PortableReplaced {
        /// Installed version string.
        version: String,
    },
    /// Platform installer (e.g. Windows MSI) was launched via OS handoff.
    InstallerLaunched {
        /// Target version string.
        version: String,
        /// Path to the verified installer file.
        installer_path: PathBuf,
    },
    /// Verified artifact was downloaded for caller-managed installation (e.g. Android APK).
    DownloadedArtifact {
        /// Target version string.
        version: String,
        /// Path to the verified artifact file.
        path: PathBuf,
    },
}

/// Default OS-appropriate path for persisting `sigilup`'s monotonic anti-rollback epoch.
#[must_use]
pub fn default_epoch_store_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local)
            .join("LimeVault")
            .join("sigilup-epoch.json");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join("Library/Application Support/LimeVault/sigilup-epoch.json");
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("limevault/sigilup-epoch.json");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config/limevault/sigilup-epoch.json");
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".limevault-sigilup-epoch.json")
}

fn build_http_client() -> Result<reqwest::Client, UpdateError> {
    crate::http_client::build_http_client_builder()
        .map_err(UpdateError::Config)?
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .user_agent(concat!("LimeVault/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| UpdateError::Config(format!("failed to build update HTTP client: {e}")))
}

fn build_evaluator(cfg: &UpdateConfig) -> Result<(UpdateEvaluator, u64), UpdateError> {
    let pins = KeyPinFile::from_json_str(&cfg.pins_json)?;
    let trust_store = pins.to_trust_store();
    let current = semver::Version::parse(cfg.current_version.trim())
        .map_err(|e| UpdateError::Config(format!("invalid current version: {e}")))?;
    let prefixes: Vec<&str> = cfg
        .allowed_url_prefixes
        .iter()
        .map(String::as_str)
        .collect();
    let mut eval = UpdateEvaluator::new(trust_store, current)
        .with_url_policy(UrlPolicy::with_prefixes(prefixes))
        .with_expected_kind(cfg.channel.expected_kind());
    eval.platform_base = cfg.channel.platform_base().to_string();
    eval.channel = cfg.channel.channel_suffix().map(ToOwned::to_owned);
    Ok((eval, pins.min_security_epoch))
}

/// Fetch and cryptographically verify `latest.hsig.json` against pinned Ed25519 + ML-DSA-65 keys.
pub async fn check_for_update(cfg: &UpdateConfig) -> Result<UpdateCheckResult, UpdateError> {
    if !cfg.manifest_url.trim().starts_with("https://") {
        return Err(UpdateError::Config(
            "update manifest_url must use https://".into(),
        ));
    }
    if let Some(parent) = cfg.epoch_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let (mut evaluator, min_epoch) = build_evaluator(cfg)?;
    let mut epoch_store = FileEpochStore::new(&cfg.epoch_file);
    let updater = ReqwestUpdater::new(build_http_client()?);
    let mut ctx = VerifyContext::now();
    ctx.min_security_epoch = min_epoch;

    match updater
        .check_for_update::<serde_json::Value, _>(
            &cfg.manifest_url,
            &mut evaluator,
            &mut epoch_store,
            ctx,
        )
        .await?
    {
        UpdateDecision::UpToDate => Ok(UpdateCheckResult::UpToDate {
            current_version: cfg.current_version.clone(),
        }),
        UpdateDecision::UpdateAvailable(update) => {
            let notes = (!update.notes.trim().is_empty()).then(|| update.notes.clone());
            Ok(UpdateCheckResult::Available(Box::new(UpdateInfo {
                version: update.version.to_string(),
                security_epoch: update.security_epoch,
                channel: update.asset_key.clone(),
                kind: update.asset.kind.clone(),
                url: update.asset.url.clone(),
                size: update.asset.digest.size,
                notes,
                inner: *update,
            })))
        }
    }
}

/// Download an available update into `dest_dir` while verifying size, BLAKE3, and SHA-512 in-flight.
pub async fn download_and_verify_update<F>(
    update: &UpdateInfo,
    dest_dir: &Path,
    on_progress: F,
) -> Result<PathBuf, UpdateError>
where
    F: FnMut(u64, Option<u64>),
{
    std::fs::create_dir_all(dest_dir)?;
    let updater = ReqwestUpdater::new(build_http_client()?);
    let verified_path = updater
        .download_and_verify(&update.inner, dest_dir, on_progress)
        .await?;
    Ok(verified_path)
}

/// Apply an already-downloaded and cryptographically verified update artifact.
pub fn apply_verified_update(
    cfg: &UpdateConfig,
    update: &UpdateInfo,
    verified_artifact: &Path,
    staging_dir: &Path,
) -> Result<ApplyUpdateOutcome, UpdateError> {
    let file = std::fs::File::open(verified_artifact)?;
    let actual_digest = sigilup::stream::hash_reader(file)?;
    update.inner.asset.digest.verify_matches(&actual_digest)?;

    match update.kind.as_str() {
        "portable" => {
            #[cfg(feature = "self-replace")]
            {
                install_portable_update(
                    verified_artifact,
                    staging_dir,
                    &cfg.exe_name,
                    MAX_UPDATE_EXE_BYTES,
                )?;
                Ok(ApplyUpdateOutcome::PortableReplaced {
                    version: update.version.clone(),
                })
            }
            #[cfg(not(feature = "self-replace"))]
            {
                let _ = (cfg, staging_dir);
                Err(UpdateError::Config(
                    "portable self-replace is not enabled on this target".into(),
                ))
            }
        }
        "installer" => {
            #[cfg(target_os = "windows")]
            {
                let msiexec = vault_store::resolve_trusted_executable("msiexec.exe")?;
                std::process::Command::new(msiexec)
                    .arg("/i")
                    .arg(verified_artifact)
                    .spawn()?;
                Ok(ApplyUpdateOutcome::InstallerLaunched {
                    version: update.version.clone(),
                    installer_path: verified_artifact.to_path_buf(),
                })
            }
            #[cfg(not(target_os = "windows"))]
            {
                Ok(ApplyUpdateOutcome::DownloadedArtifact {
                    version: update.version.clone(),
                    path: verified_artifact.to_path_buf(),
                })
            }
        }
        _ => Ok(ApplyUpdateOutcome::DownloadedArtifact {
            version: update.version.clone(),
            path: verified_artifact.to_path_buf(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_pins_parse_into_trust_store() {
        let pins = KeyPinFile::from_json_str(EMBEDDED_PINS_JSON).expect("valid embedded pins");
        assert!(!pins.trusted_keys.is_empty());
        let _store = pins.to_trust_store();
    }

    #[test]
    fn channel_parsing_and_expected_kind_work() {
        assert_eq!(
            UpdateChannel::parse_str("windows-x86_64-msi").unwrap(),
            UpdateChannel::WindowsX64Msi
        );
        assert_eq!(UpdateChannel::WindowsX64Msi.expected_kind(), "installer");
        assert_eq!(
            UpdateChannel::parse_str("linux-x86_64").unwrap(),
            UpdateChannel::LinuxX64Portable
        );
        assert_eq!(UpdateChannel::LinuxX64Portable.expected_kind(), "portable");
        assert_eq!(
            UpdateChannel::parse_str("android-aarch64").unwrap(),
            UpdateChannel::AndroidArm64Apk
        );
        assert_eq!(UpdateChannel::AndroidArm64Apk.expected_kind(), "apk");
        assert!(UpdateChannel::parse_str("unknown-os").is_err());
    }

    #[test]
    fn config_builds_valid_evaluator() {
        let cfg = UpdateConfig::for_limevault("0.1.0", "limevault");
        let (eval, _min_epoch) =
            build_evaluator(&cfg).expect("evaluator should initialize cleanly");
        assert_eq!(eval.platform_base, cfg.channel.platform_base());
        assert_eq!(cfg.manifest_url, DEFAULT_MANIFEST_URL);
    }
}
