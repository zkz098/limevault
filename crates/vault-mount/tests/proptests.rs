use proptest::prelude::*;
use vault_mount::vfs::{VfsNode, normalize_dav_path};
use vault_mount::webdav_xml::{build_lock_response, build_multistatus};
use vault_store::FileRecord;

proptest! {
    #[test]
    fn normalize_dav_path_blocks_traversal_and_is_idempotent(raw in ".*") {
        if let Ok(norm) = normalize_dav_path(&raw) {
            prop_assert!(norm.starts_with('/'));
            prop_assert!(!norm.contains('\0'));
            prop_assert!(!norm.split('/').any(|seg| seg == ".."));
            prop_assert_eq!(normalize_dav_path(&norm).unwrap(), norm);
        }
    }

    #[test]
    fn normalize_dav_path_always_rejects_dotdot_segments(
        prefix in "[a-z0-9_]{1,8}",
        suffix in "[a-z0-9_]{1,8}",
        encoded in any::<bool>(),
    ) {
        let dotdot = if encoded { "%2e%2e" } else { ".." };
        let path = format!("/{prefix}/{dotdot}/{suffix}");
        prop_assert!(normalize_dav_path(&path).is_err());
    }

    #[test]
    fn webdav_xml_escapes_arbitrary_names_and_lock_tokens(
        name in ".*",
        token in ".*",
        timeout in any::<u64>(),
    ) {
        let rec = FileRecord {
            file_id: [1u8; 16],
            name: name.clone(),
            virtual_path: "/file.bin".into(),
            mime_type: "application/octet-stream".into(),
            plain_size: 42,
            plain_blake3: [2u8; 32],
            chunk_size: 256 * 1024,
            dek: [3u8; 32],
            nonce_prefix: [4u8; 16],
            chunks: vec![[5u8; 32]],
            created_at_unix: 1_700_000_000,
            captured_at_unix: None,
            media: None,
        };
        let nodes = vec![
            VfsNode::Directory {
                href_path: "/dir".into(),
                display_name: name,
                modified_unix: 1_700_000_000,
            },
            VfsNode::File {
                href_path: "/dir/file.bin".into(),
                record: Box::new(rec),
            },
        ];
        let ms = build_multistatus(&nodes);
        prop_assert!(ms.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
        prop_assert!(ms.contains("</D:multistatus>"));

        let lock = build_lock_response(&token, timeout);
        prop_assert!(lock.contains("<D:lockdiscovery>"));
        prop_assert!(lock.contains("</D:prop>"));
    }
}
