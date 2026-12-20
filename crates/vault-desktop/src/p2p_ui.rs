use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, VecModel};
use vault_store::Vault;
use vault_sync::{DiscoveredPeer, P2pServerHandle, discover_lan_peers, sync_with_p2p_peer};

use crate::{
    MainWindow, P2pPeerEntry, SyncState,
    i18n::{tr, tr_fmt},
    state::trigger_refresh_on_ui,
    workers,
};

/// Holds the active LAN QUIC P2P server handle so locking the vault tears it down cleanly.
pub struct P2pRuntime {
    server: Mutex<Option<P2pServerHandle>>,
}

pub fn wire_p2p_callbacks(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
) -> Arc<P2pRuntime> {
    let runtime = Arc::new(P2pRuntime {
        server: Mutex::new(None),
    });
    wire_toggle_server(ui, Arc::clone(&vault_slot), Arc::clone(&runtime));
    wire_discover_peers(ui, Arc::clone(&vault_slot));
    wire_sync_peer(ui, vault_slot);
    runtime
}

/// Immediately shut down the LAN P2P listener and clear discovery state when locking.
pub fn stop_p2p_on_lock(runtime: &P2pRuntime, ui: &MainWindow) {
    if let Some(handle) = runtime.server.lock().ok().and_then(|mut g| g.take()) {
        handle.stop();
    }
    let ss = ui.global::<SyncState>();
    ss.set_p2p_running(false);
    ss.set_p2p_addr("".into());
    ss.set_p2p_discovering(false);
    ss.set_p2p_syncing(false);
    ss.set_p2p_peers(ModelRc::new(VecModel::default()));
    ss.set_p2p_status("".into());
    ss.set_p2p_error(false);
}

fn wire_toggle_server(
    ui: &MainWindow,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    runtime: Arc<P2pRuntime>,
) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_toggle_p2p_server(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if let Some(handle) = runtime.server.lock().ok().and_then(|mut g| g.take()) {
            handle.stop();
            let ss = ui.global::<SyncState>();
            ss.set_p2p_running(false);
            ss.set_p2p_addr("".into());
            set_p2p_feedback(&ui, tr("LAN P2P listener stopped."), false);
            return;
        }
        let Some(vault) = active_real_vault(&ui, &vault_slot) else {
            return;
        };
        let expected_vault_id = vault.vault_id();
        let vs_check = Arc::clone(&vault_slot);
        let rt = Arc::clone(&runtime);
        let ui_cb = ui.as_weak();
        workers::spawn_async(async move {
            let res = P2pServerHandle::start(vault, 0, true).await;
            let _ = slint::invoke_from_event_loop(move || {
                let same_vault_unlocked = vs_check.lock().ok().is_some_and(|g| {
                    g.as_ref()
                        .is_some_and(|v| v.vault_id() == expected_vault_id)
                });
                if !same_vault_unlocked {
                    if let Ok(handle) = res {
                        handle.stop();
                    }
                    return;
                }
                let Some(ui) = ui_cb.upgrade() else {
                    if let Ok(handle) = res {
                        handle.stop();
                    }
                    return;
                };
                match res {
                    Ok(handle) => {
                        let addr = handle.local_addr().to_string();
                        if let Ok(mut slot) = rt.server.lock() {
                            *slot = Some(handle);
                        }
                        let ss = ui.global::<SyncState>();
                        ss.set_p2p_running(true);
                        ss.set_p2p_addr(addr.clone().into());
                        set_p2p_feedback(
                            &ui,
                            &tr_fmt("QUIC listener active on {}", &[&addr]),
                            false,
                        );
                    }
                    Err(e) => set_p2p_feedback(
                        &ui,
                        &tr_fmt("Failed to start P2P listener: {}", &[&e.to_string()]),
                        true,
                    ),
                }
            });
        });
    });
}

fn wire_discover_peers(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_discover_p2p_peers(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = active_real_vault(&ui, &vault_slot) else {
            return;
        };
        let ss = ui.global::<SyncState>();
        ss.set_p2p_discovering(true);
        set_p2p_feedback(&ui, tr("Scanning LAN via mDNS..."), false);

        let ui_cb = ui.as_weak();
        workers::spawn_io(move || {
            let res = (|| -> Result<Vec<DiscoveredPeer>, String> {
                let vid = vault.vault_id();
                let did = vault.device_id().map_err(|e| e.to_string())?;
                discover_lan_peers(&vid, &did, Duration::from_secs(3)).map_err(|e| e.to_string())
            })();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_cb.upgrade() else { return };
                let ss = ui.global::<SyncState>();
                ss.set_p2p_discovering(false);
                match res {
                    Ok(peers) => apply_discovered_peers(&ui, &peers),
                    Err(e) => {
                        set_p2p_feedback(&ui, &tr_fmt("mDNS discovery failed: {}", &[&e]), true)
                    }
                }
            });
        });
    });
}

fn wire_sync_peer(ui: &MainWindow, vault_slot: Arc<Mutex<Option<Arc<Vault>>>>) {
    let ui_weak = ui.as_weak();
    ui.global::<SyncState>().on_sync_p2p_peer(move |addr_str| {
        let Some(ui) = ui_weak.upgrade() else { return };
        let Some(vault) = active_real_vault(&ui, &vault_slot) else {
            return;
        };
        let Ok(addr) = addr_str.as_str().parse::<SocketAddr>() else {
            set_p2p_feedback(&ui, tr("Invalid peer address."), true);
            return;
        };
        let ss = ui.global::<SyncState>();
        ss.set_p2p_syncing(true);
        set_p2p_feedback(&ui, tr("Syncing via QUIC P2P..."), false);

        let ui_cb = ui.as_weak();
        workers::spawn_async(async move {
            let res = sync_with_p2p_peer(vault, addr).await;
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_cb.upgrade() else { return };
                ui.global::<SyncState>().set_p2p_syncing(false);
                match res {
                    Ok(rep) => {
                        let msg = tr_fmt(
                            "P2P sync done: ↑{} chunks, ↓{} chunks, {} updated",
                            &[
                                &rep.uploaded_chunks,
                                &rep.downloaded_chunks,
                                &rep.upserted_files,
                            ],
                        );
                        set_p2p_feedback(&ui, &msg, false);
                        trigger_refresh_on_ui(&ui);
                    }
                    Err(e) => set_p2p_feedback(
                        &ui,
                        &tr_fmt("P2P sync failed: {}", &[&e.to_string()]),
                        true,
                    ),
                }
            });
        });
    });
}

fn active_real_vault(
    ui: &MainWindow,
    vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>,
) -> Option<Arc<Vault>> {
    let Some(vault) = vault_slot.lock().ok().and_then(|g| g.clone()) else {
        set_p2p_feedback(ui, tr("Vault is locked."), true);
        return None;
    };
    if vault.is_decoy() {
        set_p2p_feedback(ui, tr("LAN P2P sync is disabled in decoy sessions."), true);
        return None;
    }
    Some(vault)
}

fn apply_discovered_peers(ui: &MainWindow, peers: &[DiscoveredPeer]) {
    let entries: Vec<P2pPeerEntry> = peers
        .iter()
        .map(|p| P2pPeerEntry {
            device_id_hex: p.device_id_hex.clone().into(),
            addr: p.addr.to_string().into(),
            instance_name: p.instance_name.clone().into(),
        })
        .collect();
    let count = entries.len();
    ui.global::<SyncState>()
        .set_p2p_peers(ModelRc::from(Rc::new(VecModel::from(entries))));
    let msg = if count == 0 {
        tr("No same-vault peers found on LAN.").to_string()
    } else {
        tr_fmt("Found {} same-vault LAN peer(s).", &[&count])
    };
    set_p2p_feedback(ui, &msg, false);
}

fn set_p2p_feedback(ui: &MainWindow, msg: &str, is_err: bool) {
    let ss = ui.global::<SyncState>();
    ss.set_p2p_status(msg.into());
    ss.set_p2p_error(is_err);
}
