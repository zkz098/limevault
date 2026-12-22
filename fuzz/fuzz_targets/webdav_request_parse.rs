#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_mount::vfs::{normalize_dav_path, VfsNode};
use vault_mount::webdav_xml::{build_lock_response, build_multistatus, percent_encode_path};

#[derive(Debug, Arbitrary)]
enum WebDavFuzzInput {
    Raw(Vec<u8>),
    Structured {
        segments: Vec<String>,
        query: Option<String>,
        display_name: String,
        lock_token: String,
        timeout_secs: u64,
    },
}

fuzz_target!(|input: WebDavFuzzInput| match input {
    WebDavFuzzInput::Raw(data) => {
        let raw = String::from_utf8_lossy(&data);
        if let Ok(norm) = normalize_dav_path(&raw) {
            assert!(norm.starts_with('/'));
            assert!(!norm.contains('\\'));
            assert!(!norm.chars().any(char::is_control));
            assert!(!norm.split('/').any(|seg| seg == ".."));
            assert_eq!(
                normalize_dav_path(&percent_encode_path(&norm)).unwrap(),
                norm
            );
            let nodes = vec![VfsNode::Directory {
                href_path: norm,
                display_name: raw.to_string(),
                modified_unix: 0,
            }];
            let _ = build_multistatus(&nodes);
        }
        let _ = build_lock_response(&raw, 60);
    }
    WebDavFuzzInput::Structured {
        segments,
        query,
        display_name,
        lock_token,
        timeout_secs,
    } => {
        let joined = segments.into_iter().take(12).collect::<Vec<_>>().join("/");
        let target = match query {
            Some(q) => format!("/{joined}?{q}"),
            None => format!("/{joined}"),
        };
        if let Ok(norm) = normalize_dav_path(&target) {
            assert!(norm.starts_with('/'));
            assert!(!norm.contains('\0'));
            assert!(!norm.contains('\\'));
            assert!(!norm.chars().any(char::is_control));
            assert!(!norm.split('/').any(|seg| seg == ".."));
            assert_eq!(
                normalize_dav_path(&percent_encode_path(&norm)).unwrap(),
                norm
            );
            let nodes = vec![VfsNode::Directory {
                href_path: norm,
                display_name,
                modified_unix: 1_700_000_000,
            }];
            let xml = build_multistatus(&nodes);
            assert!(xml.contains("</D:multistatus>"));
        }
        let lock_xml = build_lock_response(&lock_token, timeout_secs);
        assert!(lock_xml.contains("<D:lockdiscovery>"));
    }
});
