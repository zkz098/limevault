//! Standalone on-demand chunk hydration helper (acyclic leaf module for `state`, `main`, and `sync_ui`).

use std::sync::Arc;

use slint::ComponentHandle;
use uuid::Uuid;
use vault_store::Vault;
use vault_sync::{SyncEngine, load_remote_config};

use crate::{
    MainWindow,
    i18n::{tr, tr_fmt},
    workers,
};

/// Hydrate a cloud-only file from the saved remote config if any chunks are missing locally.
pub async fn hydrate_file_async(vault: Arc<Vault>, file_id: Uuid) -> Result<u64, String> {
    if vault.is_decoy() {
        return Err(tr("Sync is disabled in decoy sessions.").into());
    }
    let cfg = load_remote_config(&vault)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| tr("No remote sync backend configured.").to_string())?;
    let engine = SyncEngine::from_config(vault, &cfg).map_err(|e| e.to_string())?;
    engine
        .hydrate_file(file_id)
        .await
        .map_err(|e| e.to_string())
}

/// Download missing chunks for a cloud-only file on demand, then invoke `on_ready` on the UI thread.
pub fn spawn_hydrate_for_ui<F>(ui: &MainWindow, vault: Arc<Vault>, file_id: Uuid, on_ready: F)
where
    F: FnOnce(&MainWindow) + Send + 'static,
{
    let ui_weak = ui.as_weak();
    ui.set_lightbox_loading(true);
    ui.set_status_text(tr("Downloading encrypted file on demand...").into());

    workers::spawn_async(async move {
        let res = hydrate_file_async(vault, file_id).await;
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            match res {
                Ok(chunks) => {
                    crate::gallery_model::mark_active_gallery_hydrated(file_id);
                    ui.set_status_text(
                        tr_fmt("Downloaded {} encrypted chunk(s) on demand", &[&chunks]).into(),
                    );
                    on_ready(&ui);
                }
                Err(err) => {
                    ui.set_lightbox_loading(false);
                    ui.set_status_text(tr_fmt("On-demand download failed: {}", &[&err]).into());
                }
            }
        });
    });
}
