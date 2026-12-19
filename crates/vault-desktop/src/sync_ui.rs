use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_store::Vault;
use vault_sync::{RemoteConfig, SyncEngine, load_remote_config, save_remote_config};

use crate::{
    MainWindow,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
};

pub fn wire_sync_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    wire_open_sync_modal(ui, Arc::clone(&vault_slot));
    wire_browse_fs_root(ui);
    wire_submit_sync(ui, vault_slot);
}

fn wire_open_sync_modal(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_open_sync_modal(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone())
            && let Ok(Some(cfg)) = load_remote_config(&vault)
        {
            populate_ui_from_config(&ui, &cfg);
        }
        ui.set_sync_error("".into());
        ui.set_sync_modal_open(true);
    });
}

fn wire_browse_fs_root(ui: &MainWindow) {
    let ui_weak = ui.as_weak();
    ui.on_browse_sync_fs_root(move || {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title(tr("Select Remote Encrypted Sync Folder"))
            .pick_folder()
            && let Some(ui) = ui_weak.upgrade()
        {
            ui.set_sync_fs_root(folder.display().to_string().into());
        }
    });
}

fn wire_submit_sync(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.on_submit_sync(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        let cfg = match build_config_from_ui(&ui) {
            Ok(c) => c,
            Err(msg) => {
                ui.set_sync_error(msg.into());
                return;
            }
        };

        let summary_name = cfg.display_summary();
        ui.set_sync_error("".into());
        ui.set_busy(true);
        ui.set_status_text(tr_fmt("Syncing with {}...", &[&summary_name]).into());
        let ui_weak_inner = ui.as_weak();

        rayon::spawn(move || {
            let result = run_sync_blocking(vault, cfg);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak_inner.upgrade() else {
                    return;
                };
                ui.set_busy(false);
                match result {
                    Ok(summary) => {
                        ui.set_sync_modal_open(false);
                        ui.set_status_text(summary.into());
                        trigger_refresh_on_ui(&ui);
                    }
                    Err(err) => {
                        ui.set_sync_error(err.clone().into());
                        ui.set_status_text(tr_fmt("Sync failed: {}", &[&err]).into());
                    }
                }
            });
        });
    });
}

fn run_sync_blocking(vault: Arc<Vault>, cfg: RemoteConfig) -> Result<String, String> {
    save_remote_config(&vault, &cfg).map_err(|e| e.to_string())?;
    let engine = SyncEngine::from_config(vault, &cfg).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let report = rt.block_on(engine.sync()).map_err(|e| e.to_string())?;

    if report.is_noop() {
        let s = cfg.display_summary();
        Ok(tr_fmt("Already up to date ({})", &[&s]))
    } else {
        Ok(tr_fmt(
            "Synced: +{}↑ / +{}↓ chunks, {} updated, {} removed",
            &[
                &report.uploaded_chunks,
                &report.downloaded_chunks,
                &report.upserted_files,
                &report.deleted_files,
            ],
        ))
    }
}

fn populate_ui_from_config(ui: &MainWindow, cfg: &RemoteConfig) {
    match cfg {
        RemoteConfig::Fs { root } => {
            ui.set_sync_backend_mode(0);
            ui.set_sync_fs_root(root.display().to_string().into());
        }
        RemoteConfig::WebDav {
            endpoint,
            username,
            password,
            root,
        } => {
            ui.set_sync_backend_mode(1);
            ui.set_sync_webdav_endpoint(endpoint.clone().into());
            ui.set_sync_webdav_user(username.clone().into());
            ui.set_sync_webdav_password(password.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
        RemoteConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            root,
        } => {
            ui.set_sync_backend_mode(2);
            ui.set_sync_s3_endpoint(endpoint.clone().into());
            ui.set_sync_s3_region(region.clone().into());
            ui.set_sync_s3_bucket(bucket.clone().into());
            ui.set_sync_s3_access_key(access_key_id.clone().into());
            ui.set_sync_s3_secret_key(secret_access_key.clone().into());
            ui.set_sync_remote_root(root.clone().into());
        }
    }
}

fn build_config_from_ui(ui: &MainWindow) -> Result<RemoteConfig, String> {
    match ui.get_sync_backend_mode() {
        0 => {
            let root = ui.get_sync_fs_root().to_string();
            if root.trim().is_empty() {
                return Err(tr("Please select a remote sync folder.").into());
            }
            Ok(RemoteConfig::Fs {
                root: PathBuf::from(root.trim()),
            })
        }
        1 => {
            let endpoint = ui.get_sync_webdav_endpoint().to_string();
            if endpoint.trim().is_empty() {
                return Err(tr("WebDAV endpoint URL is required.").into());
            }
            Ok(RemoteConfig::WebDav {
                endpoint: endpoint.trim().to_string(),
                username: ui.get_sync_webdav_user().to_string(),
                password: ui.get_sync_webdav_password().to_string(),
                root: ui.get_sync_remote_root().to_string(),
            })
        }
        2 => {
            let bucket = ui.get_sync_s3_bucket().to_string();
            if bucket.trim().is_empty() {
                return Err(tr("S3 bucket name is required.").into());
            }
            Ok(RemoteConfig::S3 {
                endpoint: ui.get_sync_s3_endpoint().to_string().trim().to_string(),
                region: ui.get_sync_s3_region().to_string(),
                bucket: bucket.trim().to_string(),
                access_key_id: ui.get_sync_s3_access_key().to_string(),
                secret_access_key: ui.get_sync_s3_secret_key().to_string(),
                root: ui.get_sync_remote_root().to_string(),
            })
        }
        _ => Err(tr("Unsupported sync backend mode.").into()),
    }
}
