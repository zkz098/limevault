use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use tempfile::tempdir;
use vault_crypto::Argon2Params;
use vault_mount::{MountConfig, VaultMountServer};
use vault_store::{AuditEvent, Vault};

fn b64(s: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in s.as_bytes().chunks(3) {
        let b0 = c[0] as usize;
        let b1 = c.get(1).copied().unwrap_or(0) as usize;
        let b2 = c.get(2).copied().unwrap_or(0) as usize;
        let t = (b0 << 16) | (b1 << 8) | b2;
        out.push(A[(t >> 18) & 0x3f] as char);
        out.push(A[(t >> 12) & 0x3f] as char);
        out.push(if c.len() > 1 {
            A[(t >> 6) & 0x3f] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            A[t & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn send_http(addr: SocketAddr, req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(req).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body = raw[pos + 4..].to_vec();
    (status, head, body)
}

#[test]
fn webdav_mount_auth_propfind_range_put_move_delete_and_readonly() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"mount-pw", Argon2Params::fast_for_tests()).unwrap();
    let payload: Vec<u8> = (0..1024u32).map(|i| (i & 0xff) as u8).collect();
    vault
        .import_reader(
            "/photos/hello.bin",
            "application/octet-stream",
            payload.as_slice(),
        )
        .unwrap();
    let vault = Arc::new(vault);

    // 1. Read-only mount
    let ro_cfg = MountConfig::random_ephemeral(true);
    let ro = VaultMountServer::start(Arc::clone(&vault), ro_cfg).unwrap();
    let auth = b64(&format!("{}:{}", ro.username(), ro.password()));

    let (status, _, _) = send_http(
        ro.addr(),
        b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);

    let (status, head, _) = send_http(
        ro.addr(),
        format!("OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(head.contains("DAV: 1, 2"));

    let (status, _, body) = send_http(
        ro.addr(),
        format!("PROPFIND /photos HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nDepth: 1\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 207);
    let xml = String::from_utf8(body).unwrap();
    assert!(xml.contains("hello.bin"));

    let (status, _, body) = send_http(
        ro.addr(),
        format!("GET /photos/hello.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nRange: bytes=100-199\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 206);
    assert_eq!(body, payload[100..200]);

    // PUT rejected on read-only
    let (status, _, _) = send_http(
        ro.addr(),
        format!("PUT /photos/new.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").as_bytes(),
    );
    assert_eq!(status, 403);
    ro.unmount();

    // 2. Read-write mount supports PUT, MOVE, DELETE
    let rw_cfg = MountConfig::random_ephemeral(false);
    let rw = VaultMountServer::start(Arc::clone(&vault), rw_cfg).unwrap();
    let rw_auth = b64(&format!("{}:{}", rw.username(), rw.password()));

    let (status, _, _) = send_http(
        rw.addr(),
        format!("PUT /docs/note.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {rw_auth}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").as_bytes(),
    );
    assert_eq!(status, 201);

    let (status, _, body) = send_http(
        rw.addr(),
        format!("GET /docs/note.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {rw_auth}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 200);
    assert_eq!(body, b"hello");

    let (status, _, _) = send_http(
        rw.addr(),
        format!("MOVE /docs/note.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {rw_auth}\r\nDestination: /docs/renamed.txt\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 201);

    let (status, _, _) = send_http(
        rw.addr(),
        format!("DELETE /docs/renamed.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {rw_auth}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 204);
    assert_eq!(vault.trashed_count().unwrap(), 1);
    rw.unmount();

    let logs = vault.list_audit_logs(20).unwrap();
    assert!(logs.iter().any(|e| e.event == AuditEvent::MountStarted));
    assert!(logs.iter().any(|e| e.event == AuditEvent::MountStopped));
}

#[test]
fn webdav_mount_rejects_traversal_escapes_xml_and_handles_head_lock() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"sec-mount", Argon2Params::fast_for_tests()).unwrap();
    vault
        .import_reader("/docs/a & b <1>.txt", "text/plain", &b"xml-safe-body"[..])
        .unwrap();
    let vault = Arc::new(vault);

    let srv = VaultMountServer::start(vault, MountConfig::random_ephemeral(true)).unwrap();
    let auth = b64(&format!("{}:{}", srv.username(), srv.password()));

    // Traversal attempts must fail with 400
    for target in ["/../secret.txt", "/docs/%2e%2e/secret.txt"] {
        let (status, _, _) = send_http(
            srv.addr(),
            format!(
                "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(status, 400, "target {target} was not rejected");
    }

    // PROPFIND must XML-escape &, <, > in filenames
    let (status, _, body) = send_http(
        srv.addr(),
        format!(
            "PROPFIND /docs HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 207);
    let xml = String::from_utf8(body).unwrap();
    assert!(xml.contains("a &amp; b &lt;1&gt;.txt"), "xml={xml}");

    // HEAD returns headers without body
    let (status, head, body) = send_http(
        srv.addr(),
        format!(
            "HEAD /docs/a%20%26%20b%20%3C1%3E.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(head.contains("Content-Length: 13"));
    assert!(body.is_empty());

    // LOCK & UNLOCK succeed, unknown method returns 405
    let (status, _, lock_xml) = send_http(
        srv.addr(),
        format!(
            "LOCK /docs/a.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&lock_xml).contains("urn:uuid:"));

    let (status, _, _) = send_http(
        srv.addr(),
        format!(
            "UNLOCK /docs/a.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 204);

    let (status, _, _) = send_http(
        srv.addr(),
        format!(
            "TRACE / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 405);

    srv.unmount();
}

#[test]
fn webdav_chunked_put_100_continue_and_oversized_or_unauth_put_guards() {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::init(dir.path(), b"dav-chunk", Argon2Params::fast_for_tests()).unwrap();
    let vault = Arc::new(vault);
    let srv =
        VaultMountServer::start(Arc::clone(&vault), MountConfig::random_ephemeral(false)).unwrap();
    let auth = b64(&format!("{}:{}", srv.username(), srv.password()));

    // 1. Pre-auth rejection on PUT without sending body
    let (status, _, _) = send_http(
        srv.addr(),
        b"PUT /docs/unauth.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);

    // 2. Oversized Content-Length rejected with 413 without reading body
    let (status, _, _) = send_http(
        srv.addr(),
        format!(
            "PUT /docs/huge.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nContent-Length: 999999999999\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 413);

    // 3. Chunked PUT with Expect: 100-continue succeeds and stores exact decoded payload
    let raw_req = format!(
        "PUT /docs/chunked.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n chunk\r\n0\r\n\r\n"
    );
    let mut stream = std::net::TcpStream::connect(srv.addr()).unwrap();
    std::io::Write::write_all(&mut stream, raw_req.as_bytes()).unwrap();
    let mut resp = String::new();
    std::io::Read::read_to_string(&mut stream, &mut resp).unwrap();
    assert!(resp.contains("100 Continue"), "resp={resp}");
    assert!(resp.contains("201 Created"), "resp={resp}");

    let (status, _, body) = send_http(
        srv.addr(),
        format!(
            "GET /docs/chunked.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
    assert_eq!(body, b"hello chunk");

    srv.unmount();
}
