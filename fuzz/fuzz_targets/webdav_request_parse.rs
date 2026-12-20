#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_mount::vfs::{VfsNode, normalize_dav_path};
use vault_mount::webdav_xml::{build_lock_response, build_multistatus};

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    if let Ok(norm) = normalize_dav_path(&raw) {
        assert!(norm.starts_with('/'));
        assert!(!norm.split('/').any(|seg| seg == ".."));
        let nodes = vec![VfsNode::Directory {
            href_path: norm,
            display_name: raw.to_string(),
            modified_unix: 0,
        }];
        let _ = build_multistatus(&nodes);
    }
    let _ = build_lock_response(&raw, 60);
});
