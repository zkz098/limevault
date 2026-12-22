//! RFC 4918 WebDAV XML response builders (`PROPFIND` multistatus and `LOCK` tokens).

use chrono::{DateTime, Utc};
use vault_store::encode_hex;

use crate::vfs::VfsNode;

/// Build an RFC 4918 `207 Multi-Status` XML body for `PROPFIND`.
pub fn build_multistatus(nodes: &[VfsNode]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for node in nodes {
        append_response(&mut out, node);
    }
    out.push_str("</D:multistatus>\n");
    out
}

fn append_response(out: &mut String, node: &VfsNode) {
    let href = percent_encode_path(node.href_path());
    out.push_str("  <D:response>\n");
    out.push_str(&format!("    <D:href>{href}</D:href>\n"));
    out.push_str("    <D:propstat>\n      <D:prop>\n");
    match node {
        VfsNode::Directory {
            display_name,
            modified_unix,
            ..
        } => {
            out.push_str(&format!(
                "        <D:displayname>{}</D:displayname>\n",
                xml_escape(display_name)
            ));
            out.push_str("        <D:resourcetype><D:collection/></D:resourcetype>\n");
            out.push_str(&format!(
                "        <D:getlastmodified>{}</D:getlastmodified>\n",
                format_http_date(*modified_unix)
            ));
        }
        VfsNode::File { record, .. } => {
            out.push_str(&format!(
                "        <D:displayname>{}</D:displayname>\n",
                xml_escape(&record.name)
            ));
            out.push_str("        <D:resourcetype/>\n");
            out.push_str(&format!(
                "        <D:getcontentlength>{}</D:getcontentlength>\n",
                record.plain_size
            ));
            out.push_str(&format!(
                "        <D:getcontenttype>{}</D:getcontenttype>\n",
                xml_escape(&record.mime_type)
            ));
            out.push_str(&format!(
                "        <D:getetag>\"{}\"</D:getetag>\n",
                encode_hex(&record.plain_blake3[..8])
            ));
            out.push_str(&format!(
                "        <D:getlastmodified>{}</D:getlastmodified>\n",
                format_http_date(record.sort_timestamp())
            ));
        }
    }
    out.push_str(
        "      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n",
    );
    out.push_str("  </D:response>\n");
}

/// Build a valid RFC 4918 opaque lock token response for Windows/macOS WebDAV clients.
pub fn build_lock_response(token: &str, timeout_secs: u64) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\">\n\
           <D:lockdiscovery>\n\
             <D:activelock>\n\
               <D:locktype><D:write/></D:locktype>\n\
               <D:lockscope><D:exclusive/></D:lockscope>\n\
               <D:depth>infinity</D:depth>\n\
               <D:timeout>Second-{timeout_secs}</D:timeout>\n\
               <D:locktoken><D:href>{}</D:href></D:locktoken>\n\
             </D:activelock>\n\
           </D:lockdiscovery>\n\
         </D:prop>\n",
        xml_escape(token)
    )
}

pub fn format_http_date(unix_secs: i64) -> String {
    let dt = DateTime::<Utc>::from_timestamp(unix_secs.max(0), 0).unwrap_or(DateTime::UNIX_EPOCH);
    dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
