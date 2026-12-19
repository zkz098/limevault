use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const MAX_RECENT_VAULTS: usize = 8;

/// Metadata for a recently opened vault path (never stores passwords or file data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentVault {
    pub path: String,
    pub name: String,
    pub last_opened_unix: i64,
}

pub fn load_recent_vaults() -> Vec<RecentVault> {
    let Some(cfg_path) = recent_file_path() else {
        return Vec::new();
    };
    load_recent_from(&cfg_path)
}

pub fn record_recent_vault(vault_path: &Path) -> Vec<RecentVault> {
    let Some(cfg_path) = recent_file_path() else {
        return Vec::new();
    };
    record_recent_in(&cfg_path, vault_path)
}

pub fn remove_recent_vault(path_to_remove: &str) -> Vec<RecentVault> {
    let Some(cfg_path) = recent_file_path() else {
        return Vec::new();
    };
    remove_recent_in(&cfg_path, path_to_remove)
}

fn load_recent_from(cfg_path: &Path) -> Vec<RecentVault> {
    let Ok(raw) = fs::read_to_string(cfg_path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<RecentVault>>(&raw).unwrap_or_default()
}

fn save_recent_to(cfg_path: &Path, items: &[RecentVault]) {
    if let Some(parent) = cfg_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let _ = fs::write(cfg_path, json);
    }
}

fn record_recent_in(cfg_path: &Path, vault_path: &Path) -> Vec<RecentVault> {
    let normalized = normalize_path_str(vault_path);
    if normalized.is_empty() {
        return load_recent_from(cfg_path);
    }
    let name = vault_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&normalized)
        .to_string();

    let mut items = load_recent_from(cfg_path);
    items.retain(|e| !paths_equal(&e.path, &normalized));
    items.insert(
        0,
        RecentVault {
            path: normalized,
            name,
            last_opened_unix: unix_now(),
        },
    );
    items.truncate(MAX_RECENT_VAULTS);
    save_recent_to(cfg_path, &items);
    items
}

fn remove_recent_in(cfg_path: &Path, path_to_remove: &str) -> Vec<RecentVault> {
    let mut items = load_recent_from(cfg_path);
    items.retain(|e| !paths_equal(&e.path, path_to_remove));
    save_recent_to(cfg_path, &items);
    items
}

fn recent_file_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|dir| {
            PathBuf::from(dir)
                .join("PrivateVault")
                .join("recent_vaults.json")
        })
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("PrivateVault")
                .join("recent_vaults.json")
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return Some(
                PathBuf::from(xdg)
                    .join("private-vault")
                    .join("recent_vaults.json"),
            );
        }
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("private-vault")
                .join("recent_vaults.json")
        })
    }
}

fn normalize_path_str(path: &Path) -> String {
    let s = path.to_string_lossy().trim().to_string();
    s.trim_end_matches(['/', '\\']).to_string()
}

fn paths_equal(a: &str, b: &str) -> bool {
    let a = a.trim().trim_end_matches(['/', '\\']);
    let b = b.trim().trim_end_matches(['/', '\\']);
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn recent_vaults_dedup_order_limit_and_remove() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("recent.json");

        for i in 0..10 {
            let p = PathBuf::from(format!("/vaults/v{i}"));
            record_recent_in(&cfg, &p);
        }
        let items = load_recent_from(&cfg);
        assert_eq!(items.len(), MAX_RECENT_VAULTS);
        assert_eq!(items[0].name, "v9");

        // Re-opening v5 promotes it to the top without duplicating
        let promoted = record_recent_in(&cfg, Path::new("/vaults/v5"));
        assert_eq!(promoted.len(), MAX_RECENT_VAULTS);
        assert_eq!(promoted[0].name, "v5");

        // Removing v5 leaves remaining items intact
        let after_rm = remove_recent_in(&cfg, "/vaults/v5");
        assert_eq!(after_rm.len(), MAX_RECENT_VAULTS - 1);
        assert!(after_rm.iter().all(|e| e.name != "v5"));
    }
}
