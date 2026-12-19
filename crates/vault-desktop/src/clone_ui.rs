//! LockScreen "Clone from Remote" wizard callbacks using `vault_sync::clone_from_remote`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use vault_store::Vault;
use vault_sync::{RemoteConfig, clone_from_remote};

use crate::{
    MainWindow, VaultExtras,
    auth_ui::finish_unlock_from_external,
    i18n::{tr, tr_fmt},
    workers,
};

pub fn wire_clone_remote_callbacks(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let extras = ui.global::<VaultExtras>();

    {
        let ui_weak = ui.as_weak();
        extras.on_browse_clone_dest(move || {
            if let Some(folder) = rfd::FileDialog::new()
                .set_title(tr("Select Empty Local Vault Destination"))
                .pick_folder()
                && let Some(ui) = ui_weak.upgrade()
            {
                ui.global::<VaultExtras>()
                    .set_clone_dest_dir(folder.display().to_string().into());
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        extras.on_browse_clone_fs_root(move || {
            if let Some(folder) = rfd::FileDialog::new()
                .set_title(tr("Select Remote Encrypted Sync Folder"))
                .pick_folder()
                && let Some(ui) = ui_weak.upgrade()
            {
                ui.global::<VaultExtras>()
                    .set_clone_fs_root(folder.display().to_string().into());
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        extras.on_submit_clone_remote(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let ex = ui.global::<VaultExtras>();
            let dest_str = ex.get_clone_dest_dir().to_string();
            let password = ex.get_clone_password().to_string();

            if dest_str.trim().is_empty() {
                ex.set_clone_error(tr("Please select a local destination directory.").into());
                return;
            }
            if password.is_empty() {
                ex.set_clone_error(tr("Please enter the vault master password.").into());
                return;
            }
            let cfg = match build_clone_remote_config(&ex) {
                Ok(c) => c,
                Err(msg) => {
                    ex.set_clone_error(msg.into());
                    return;
                }
            };

            ex.set_clone_busy(true);
            ex.set_clone_error("".into());
            let dest_path = PathBuf::from(dest_str.trim());
            let slot = Arc::clone(&vault_slot);
            let ui_inner = ui.as_weak();

            workers::spawn_async(async move {
                let res = clone_from_remote(&dest_path, password.as_bytes(), &cfg)
                    .await
                    .map_err(|e| e.to_string());
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_inner.upgrade() else { return };
                    let ex = ui.global::<VaultExtras>();
                    ex.set_clone_busy(false);
                    match res {
                        Ok((vault_arc, report)) => {
                            ex.set_clone_password("".into());
                            ex.set_clone_modal_open(false);
                            ui.set_vault_path(dest_path.display().to_string().into());
                            let msg = tr_fmt(
                                "Cloned remote vault ({} files, {} chunks)",
                                &[&report.upserted_files, &report.downloaded_chunks],
                            );
                            finish_unlock_from_external(&ui, &slot, vault_arc, &dest_path, &msg);
                        }
                        Err(err) => {
                            ex.set_clone_error(tr_fmt("Clone failed: {}", &[&err]).into());
                        }
                    }
                });
            });
        });
    }
}

fn build_clone_remote_config(ex: &VaultExtras<'_>) -> Result<RemoteConfig, String> {
    let root = ex.get_clone_remote_root().to_string();
    let root = if root.trim().is_empty() {
        "/".to_string()
    } else {
        root.trim().to_string()
    };

    match ex.get_clone_backend_mode() {
        0 => {
            let fs_root = ex.get_clone_fs_root().to_string();
            if fs_root.trim().is_empty() {
                return Err(tr("Please select a remote folder / NAS directory.").into());
            }
            Ok(RemoteConfig::Fs {
                root: PathBuf::from(fs_root.trim()),
            })
        }
        1 => {
            let endpoint = ex.get_clone_webdav_endpoint().to_string();
            if endpoint.trim().is_empty() {
                return Err(tr("Please enter a WebDAV endpoint URL.").into());
            }
            Ok(RemoteConfig::WebDav {
                endpoint: endpoint.trim().to_string(),
                username: ex.get_clone_webdav_user().to_string(),
                password: ex.get_clone_webdav_password().to_string(),
                root,
            })
        }
        2 => {
            let bucket = ex.get_clone_s3_bucket().to_string();
            if bucket.trim().is_empty() {
                return Err(tr("Please enter an S3 bucket name.").into());
            }
            let region = ex.get_clone_s3_region().to_string();
            Ok(RemoteConfig::S3 {
                endpoint: ex.get_clone_s3_endpoint().trim().to_string(),
                region: if region.trim().is_empty() {
                    "auto".into()
                } else {
                    region.trim().to_string()
                },
                bucket: bucket.trim().to_string(),
                access_key_id: ex.get_clone_s3_access_key().to_string(),
                secret_access_key: ex.get_clone_s3_secret_key().to_string(),
                root,
            })
        }
        _ => Err(tr("Unsupported remote backend mode.").into()),
    }
}
