//! `limevault-cli update` subcommands powered by `sigilup`.

use std::path::PathBuf;

use clap::Subcommand;
use vault_sync::{
    ApplyUpdateOutcome, DEFAULT_MANIFEST_URL, UpdateChannel, UpdateCheckResult, UpdateConfig,
    apply_verified_update, check_for_update, download_and_verify_update,
};

#[derive(Debug, Subcommand)]
pub enum UpdateAction {
    /// Check GitHub Releases for a signed `sigilup` update
    Check {
        /// Override target channel (auto-detected by default)
        #[arg(long)]
        channel: Option<String>,
        /// Override signed manifest URL
        #[arg(long, default_value = DEFAULT_MANIFEST_URL)]
        manifest_url: String,
    },
    /// Download, verify (Ed25519 + ML-DSA-65 + BLAKE3/SHA-512), and apply an update
    Apply {
        /// Override target channel (auto-detected by default)
        #[arg(long)]
        channel: Option<String>,
        /// Override signed manifest URL
        #[arg(long, default_value = DEFAULT_MANIFEST_URL)]
        manifest_url: String,
        /// Target executable filename inside portable archives
        #[arg(long, default_value = "limevault-cli")]
        exe_name: String,
        /// Optional directory to keep downloaded installer/APK artifacts
        #[arg(long)]
        dest_dir: Option<PathBuf>,
    },
}

fn build_config(
    channel: Option<&str>,
    manifest_url: String,
    exe_name: &str,
) -> Result<UpdateConfig, Box<dyn std::error::Error>> {
    let mut cfg = UpdateConfig::for_limevault(env!("CARGO_PKG_VERSION"), exe_name);
    cfg.manifest_url = manifest_url;
    if let Some(ch) = channel {
        cfg.channel = UpdateChannel::parse_str(ch)?;
    }
    Ok(cfg)
}

pub fn run_update(action: UpdateAction) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match action {
        UpdateAction::Check {
            channel,
            manifest_url,
        } => {
            let cfg = build_config(channel.as_deref(), manifest_url, "limevault-cli")?;
            match rt.block_on(check_for_update(&cfg))? {
                UpdateCheckResult::UpToDate { current_version } => {
                    println!(
                        "LimeVault CLI v{current_version} is up to date (channel: {}).",
                        cfg.channel.channel_id()
                    );
                }
                UpdateCheckResult::Available(info) => {
                    println!(
                        "Update available: v{} (epoch {}, channel {}, kind {}, {} bytes)",
                        info.version, info.security_epoch, info.channel, info.kind, info.size
                    );
                    println!("  URL: {}", info.url);
                    if let Some(notes) = &info.notes {
                        println!("  Notes: {notes}");
                    }
                }
            }
            Ok(())
        }
        UpdateAction::Apply {
            channel,
            manifest_url,
            exe_name,
            dest_dir,
        } => {
            let cfg = build_config(channel.as_deref(), manifest_url, &exe_name)?;
            match rt.block_on(check_for_update(&cfg))? {
                UpdateCheckResult::UpToDate { current_version } => {
                    println!("LimeVault v{current_version} is already up to date.");
                    Ok(())
                }
                UpdateCheckResult::Available(info) => {
                    let staging_tmp = tempfile::tempdir()?;
                    let download_dir = dest_dir
                        .as_deref()
                        .unwrap_or_else(|| staging_tmp.path())
                        .to_path_buf();
                    println!(
                        "Downloading & verifying v{} ({} bytes)...",
                        info.version, info.size
                    );
                    let verified = rt.block_on(download_and_verify_update(
                        &info,
                        &download_dir,
                        |_done, _total| {},
                    ))?;
                    match apply_verified_update(&cfg, &info, &verified, staging_tmp.path())? {
                        ApplyUpdateOutcome::PortableReplaced { version } => {
                            println!("Updated to v{version}. Please restart LimeVault.");
                        }
                        ApplyUpdateOutcome::InstallerLaunched {
                            version,
                            installer_path,
                        } => {
                            println!(
                                "Verified v{version} installer launched: {}",
                                installer_path.display()
                            );
                        }
                        ApplyUpdateOutcome::DownloadedArtifact { version, path } => {
                            println!("Verified v{version} artifact saved to: {}", path.display());
                        }
                    }
                    Ok(())
                }
            }
        }
    }
}
