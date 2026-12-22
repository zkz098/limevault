//! Desktop `sigilup` self-update UI callbacks (Settings -> About).

use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_sync::{
    ApplyUpdateOutcome, UpdateCheckResult, UpdateConfig, UpdateInfo, apply_verified_update,
    check_for_update, download_and_verify_update,
};

use crate::{
    MainWindow, UpdateState,
    i18n::{tr, tr_fmt},
    workers,
};

fn desktop_update_config() -> UpdateConfig {
    UpdateConfig::for_limevault(env!("CARGO_PKG_VERSION"), "limevault")
}

pub fn wire_update_callbacks(ui: &MainWindow) {
    let pending: Arc<Mutex<Option<UpdateInfo>>> = Arc::new(Mutex::new(None));
    wire_check_updates_callback(ui, Arc::clone(&pending));
    wire_apply_update_callback(ui, pending);
}

fn wire_check_updates_callback(ui: &MainWindow, pending: Arc<Mutex<Option<UpdateInfo>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<UpdateState>().on_check_updates(move || {
        let Some(ui) = ui_weak.upgrade() else {
            return;
        };
        let st = ui.global::<UpdateState>();
        if st.get_busy() {
            return;
        }
        st.set_busy(true);
        st.set_status_error(false);
        st.set_status_text(tr("Checking for signed updates...").into());

        let ui_inner = ui.as_weak();
        let pending_inner = Arc::clone(&pending);
        workers::spawn_async(async move {
            let cfg = desktop_update_config();
            let res = check_for_update(&cfg).await;
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_inner.upgrade() else {
                    return;
                };
                apply_check_result(&ui, &pending_inner, res);
            });
        });
    });
}

fn apply_check_result(
    ui: &MainWindow,
    pending: &Arc<Mutex<Option<UpdateInfo>>>,
    res: Result<UpdateCheckResult, vault_sync::UpdateError>,
) {
    let st = ui.global::<UpdateState>();
    st.set_busy(false);
    match res {
        Ok(UpdateCheckResult::UpToDate { current_version }) => {
            if let Ok(mut guard) = pending.lock() {
                *guard = None;
            }
            st.set_update_available(false);
            st.set_available_version("".into());
            st.set_status_error(false);
            st.set_status_text(tr_fmt("You are up to date (v{}).", &[&current_version]).into());
        }
        Ok(UpdateCheckResult::Available(info)) => {
            let ver = info.version.clone();
            if let Ok(mut guard) = pending.lock() {
                *guard = Some(*info);
            }
            st.set_update_available(true);
            st.set_available_version(ver.clone().into());
            st.set_status_error(false);
            st.set_status_text(tr_fmt("Verified update available: v{}", &[&ver]).into());
        }
        Err(e) => {
            st.set_status_error(true);
            st.set_status_text(tr_fmt("Update check failed: {}", &[&e.to_string()]).into());
        }
    }
}

fn wire_apply_update_callback(ui: &MainWindow, pending: Arc<Mutex<Option<UpdateInfo>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<UpdateState>().on_apply_update(move || {
        let Some(ui) = ui_weak.upgrade() else {
            return;
        };
        let st = ui.global::<UpdateState>();
        if st.get_busy() {
            return;
        }
        let Some(info) = pending.lock().ok().and_then(|guard| guard.clone()) else {
            return;
        };

        st.set_busy(true);
        st.set_status_error(false);
        st.set_status_text(tr("Downloading and verifying update...").into());

        let ui_inner = ui.as_weak();
        workers::spawn_async(async move {
            let cfg = desktop_update_config();
            let outcome = run_download_and_apply(&cfg, &info).await;
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_inner.upgrade() else {
                    return;
                };
                apply_install_outcome(&ui, outcome);
            });
        });
    });
}

fn private_update_download_dir() -> Result<std::path::PathBuf, vault_sync::UpdateError> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .or_else(|| std::env::var_os("LOCALAPPDATA"))
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|h| std::path::PathBuf::from(h).join(".cache"))
        });
    let dir = match base {
        Some(b) => b.join("limevault").join("updates"),
        None => std::env::temp_dir().join(format!("limevault-updates-{}", std::process::id())),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let meta = std::fs::symlink_metadata(&dir)?;
        if meta.file_type().is_symlink() {
            return Err(vault_sync::UpdateError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "update staging directory must not be a symlink",
            )));
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn run_download_and_apply(
    cfg: &UpdateConfig,
    info: &UpdateInfo,
) -> Result<ApplyUpdateOutcome, vault_sync::UpdateError> {
    let staging = tempfile::tempdir()?;
    let download_dir = if info.kind == "installer" {
        private_update_download_dir()?
    } else {
        staging.path().to_path_buf()
    };
    let verified = download_and_verify_update(info, &download_dir, |_done, _total| {}).await?;
    apply_verified_update(cfg, info, &verified, staging.path())
}

fn apply_install_outcome(
    ui: &MainWindow,
    outcome: Result<ApplyUpdateOutcome, vault_sync::UpdateError>,
) {
    let st = ui.global::<UpdateState>();
    st.set_busy(false);
    match outcome {
        Ok(ApplyUpdateOutcome::PortableReplaced { version }) => {
            st.set_update_available(false);
            st.set_status_error(false);
            st.set_status_text(
                tr_fmt("Updated to v{}. Restart LimeVault to finish.", &[&version]).into(),
            );
        }
        Ok(ApplyUpdateOutcome::InstallerLaunched { version, .. }) => {
            st.set_update_available(false);
            st.set_status_error(false);
            st.set_status_text(tr_fmt("Verified v{} installer launched.", &[&version]).into());
        }
        Ok(ApplyUpdateOutcome::DownloadedArtifact { version, path }) => {
            st.set_update_available(false);
            st.set_status_error(false);
            let path_str = path.display().to_string();
            st.set_status_text(tr_fmt("Verified v{} saved to {}", &[&version, &path_str]).into());
        }
        Err(e) => {
            st.set_status_error(true);
            st.set_status_text(tr_fmt("Update failed: {}", &[&e.to_string()]).into());
        }
    }
}
