use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;
use vault_crypto::Argon2Params;
use vault_store::Vault;
use vault_sync::{RemoteConfig, SyncEngine, clone_from_remote};

#[derive(Default)]
struct MockS3Store {
    objects: BTreeMap<String, Vec<u8>>,
}

async fn read_http_request(
    socket: &mut TcpStream,
) -> Option<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        let _ = socket.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Some((method, target, headers, body))
}

async fn write_http_response(
    socket: &mut TcpStream,
    status: &str,
    content_type: &str,
    content_length: usize,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
    );
    let _ = socket.write_all(head.as_bytes()).await;
    if !body.is_empty() {
        let _ = socket.write_all(body).await;
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn spawn_mock_s3_server(bucket: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store = Arc::new(Mutex::new(MockS3Store::default()));

    tokio::spawn(async move {
        let bucket_prefix = format!("/{bucket}/");
        let bucket_root = format!("/{bucket}");
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let store = Arc::clone(&store);
            let bucket_prefix = bucket_prefix.clone();
            let bucket_root = bucket_root.clone();
            tokio::spawn(async move {
                let Some((method, target, _headers, body)) = read_http_request(&mut socket).await
                else {
                    return;
                };
                let parsed = Url::parse(&format!("http://localhost{target}")).unwrap();
                let path = parsed.path();
                let query: BTreeMap<String, String> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();

                // ListObjectsV2: GET /<bucket>?list-type=2&prefix=...
                if method == "GET"
                    && (path == bucket_root || path == bucket_prefix)
                    && query.get("list-type").is_some_and(|v| v == "2")
                {
                    let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
                    let delimiter = query.get("delimiter").map(String::as_str).unwrap_or("");
                    let max_keys = query
                        .get("max-keys")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(1000);

                    let keys_and_sizes: Vec<(String, usize)> = {
                        let guard = store.lock().unwrap();
                        guard
                            .objects
                            .iter()
                            .filter(|(k, _)| k.starts_with(prefix))
                            .map(|(k, v)| (k.clone(), v.len()))
                            .collect()
                    };

                    let mut xml = String::from(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
                    );
                    xml.push_str(&format!("<Name>{bucket}</Name>"));
                    xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(prefix)));
                    xml.push_str("<IsTruncated>false</IsTruncated>");

                    let mut seen_prefixes = std::collections::BTreeSet::new();
                    let mut count = 0usize;
                    for (key, size) in keys_and_sizes {
                        if count >= max_keys {
                            break;
                        }
                        if !delimiter.is_empty()
                            && let Some(rest) = key.strip_prefix(prefix)
                            && let Some(idx) = rest.find(delimiter)
                        {
                            let cp = format!("{prefix}{}", &rest[..idx + delimiter.len()]);
                            if seen_prefixes.insert(cp.clone()) {
                                xml.push_str(&format!(
                                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                                    xml_escape(&cp)
                                ));
                                count += 1;
                            }
                            continue;
                        }
                        xml.push_str(&format!(
                            "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>\"0000\"</ETag><Size>{size}</Size></Contents>",
                            xml_escape(&key)
                        ));
                        count += 1;
                    }
                    xml.push_str("</ListBucketResult>");
                    let bytes = xml.into_bytes();
                    write_http_response(
                        &mut socket,
                        "200 OK",
                        "application/xml",
                        bytes.len(),
                        &bytes,
                    )
                    .await;
                    return;
                }

                let Some(key) = path.strip_prefix(&bucket_prefix) else {
                    write_http_response(&mut socket, "404 Not Found", "text/plain", 0, &[]).await;
                    return;
                };
                let key = key.to_string();

                match method.as_str() {
                    "PUT" => {
                        store.lock().unwrap().objects.insert(key, body);
                        write_http_response(&mut socket, "200 OK", "text/plain", 0, &[]).await;
                    }
                    "HEAD" => {
                        // Exact object lookup only: directory prefixes like `meta/logs/` do NOT
                        // exist as 0-byte objects in R2/S3, so HEAD must return 404 Not Found.
                        let len = store.lock().unwrap().objects.get(&key).map(Vec::len);
                        match len {
                            Some(n) => {
                                write_http_response(
                                    &mut socket,
                                    "200 OK",
                                    "application/octet-stream",
                                    n,
                                    &[],
                                )
                                .await;
                            }
                            None => {
                                write_http_response(
                                    &mut socket,
                                    "404 Not Found",
                                    "text/plain",
                                    0,
                                    &[],
                                )
                                .await;
                            }
                        }
                    }
                    "GET" => {
                        let data = store.lock().unwrap().objects.get(&key).cloned();
                        match data {
                            Some(bytes) => {
                                write_http_response(
                                    &mut socket,
                                    "200 OK",
                                    "application/octet-stream",
                                    bytes.len(),
                                    &bytes,
                                )
                                .await;
                            }
                            None => {
                                write_http_response(
                                    &mut socket,
                                    "404 Not Found",
                                    "text/plain",
                                    0,
                                    &[],
                                )
                                .await;
                            }
                        }
                    }
                    "DELETE" => {
                        store.lock().unwrap().objects.remove(&key);
                        write_http_response(&mut socket, "204 No Content", "text/plain", 0, &[])
                            .await;
                    }
                    _ => {
                        write_http_response(
                            &mut socket,
                            "405 Method Not Allowed",
                            "text/plain",
                            0,
                            &[],
                        )
                        .await;
                    }
                }
            });
        }
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn s3_r2_sync_pulls_remote_files_without_directory_markers() {
    let endpoint = spawn_mock_s3_server("r2-bucket").await;
    let remote_cfg = RemoteConfig::S3 {
        endpoint,
        region: "auto".into(),
        bucket: "r2-bucket".into(),
        access_key_id: "r2-ak".into(),
        secret_access_key: "r2-sk".into(),
        root: "/vault".into(),
    };

    let tmp = tempdir().unwrap();
    let (vault_a, _) = Vault::init(
        tmp.path().join("dev-a"),
        b"r2-sync-pw",
        Argon2Params::fast_for_tests(),
    )
    .unwrap();
    let vault_a = Arc::new(vault_a);
    let payload = b"hello-from-cloudflare-r2-device-a";
    vault_a
        .import_reader("/photo.jpg", "image/jpeg", &payload[..])
        .unwrap();

    let eng_a = SyncEngine::from_config(Arc::clone(&vault_a), &remote_cfg).unwrap();
    let push_report = eng_a.sync().await.unwrap();
    assert_eq!(push_report.pushed_logs, 1);
    assert!(push_report.uploaded_chunks >= 1);

    // Even though HEAD /r2-bucket/vault/meta/logs/ returns 404 (no directory marker object),
    // SimulateLayer (`auto-simulate` in OpenDAL default-features) must report `true`.
    let op = remote_cfg.build_operator().unwrap();
    assert!(
        op.exists("meta/logs/").await.unwrap(),
        "virtual directory prefix on S3/R2 must be detected via SimulateLayer"
    );

    // Device B clones / syncs from the same R2 remote and must pull the file and its chunks.
    let (vault_b, pull_report) =
        clone_from_remote(tmp.path().join("dev-b"), b"r2-sync-pw", &remote_cfg)
            .await
            .unwrap();
    assert!(
        pull_report.downloaded_chunks >= 1,
        "expected downloaded chunks > 0, got {}",
        pull_report.downloaded_chunks
    );
    assert_eq!(pull_report.upserted_files, 1);

    let files_b = vault_b.list_files().unwrap();
    assert_eq!(files_b.len(), 1);
    assert_eq!(files_b[0].virtual_path, "/photo.jpg");
    assert_eq!(
        vault_b
            .read_file_bytes_for_record(&files_b[0])
            .unwrap()
            .as_slice(),
        payload
    );

    // Maintenance compaction + GC must also find logs and chunks without directory markers.
    let compact = eng_a.compact_remote_logs().await.unwrap();
    assert_eq!(compact.compacted_logs_removed, 1);
    let gc_dry = eng_a
        .gc_remote_orphan_chunks_with_min_age(true, std::time::Duration::ZERO)
        .await
        .unwrap();
    assert!(gc_dry.scanned_chunks >= 1);
}
