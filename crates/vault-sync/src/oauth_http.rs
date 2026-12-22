//! Hardened loopback HTTP callback receiver and HTML formatting helpers for OAuth2 PKCE.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::error::SyncError;

const MAX_CALLBACK_HTTP_BYTES: usize = 16 * 1024;
const CALLBACK_IO_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn format_callback_html(message: &str) -> String {
    let safe_msg = html_escape(message);
    format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;padding:24px\"><h3>LimeVault OAuth2</h3><p>{safe_msg}</p></body></html>"
    )
}

pub(crate) fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = blake3::hash(a.as_bytes());
    let db = blake3::hash(b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for (x, y) in da.as_bytes().iter().zip(db.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn parse_callback_query(
    target: &str,
    expected_state: &str,
) -> Result<String, SyncError> {
    let url = Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|e| SyncError::OAuth(format!("malformed callback URL: {e}")))?;
    if url.path() != "/callback" {
        return Err(SyncError::OAuth("unexpected callback path".into()));
    }
    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut oauth_err: Option<String> = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => oauth_err = Some(v.into_owned()),
            _ => {}
        }
    }
    // Validate CSRF state BEFORE inspecting error/code so unsolicited callbacks cannot
    // forge errors or abort an active login flow.
    let provided_state = state.as_deref().unwrap_or("");
    if !constant_time_str_eq(provided_state, expected_state) {
        return Err(SyncError::OAuth(
            "OAuth2 callback state mismatch (possible CSRF)".into(),
        ));
    }
    if let Some(err) = oauth_err {
        return Err(SyncError::OAuth(format!(
            "provider denied authorization: {err}"
        )));
    }
    code.filter(|c| !c.trim().is_empty())
        .ok_or_else(|| SyncError::OAuth("OAuth2 callback missing authorization code".into()))
}

pub(crate) fn truncate_error(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() <= 240 {
        trimmed.to_string()
    } else {
        let cut = trimmed.floor_char_boundary(240);
        format!("{}...", &trimmed[..cut])
    }
}

fn is_valid_loopback_host(host_hdr: &str, expected_port: u16) -> bool {
    let lower = host_hdr.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{expected_port}")
        || lower == format!("localhost:{expected_port}")
        || lower == "127.0.0.1"
        || lower == "localhost"
}

async fn read_callback_request(
    stream: &mut TcpStream,
) -> Result<(String, String, Option<String>), SyncError> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(CALLBACK_IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| SyncError::OAuth("callback read timed out".into()))?
            .map_err(|e| SyncError::OAuth(format!("callback read failed: {e}")))?;
        if n == 0 {
            return Err(SyncError::OAuth("incomplete callback request".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > MAX_CALLBACK_HTTP_BYTES {
            return Err(SyncError::OAuth("callback HTTP header too large".into()));
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let host = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string());
    Ok((method, target, host))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    message: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Bad Request",
    };
    let html = format_callback_html(message);
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = tokio::time::timeout(CALLBACK_IO_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await;
    Ok(())
}

pub(crate) async fn accept_callback_code(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<String, SyncError> {
    let local_port = listener
        .local_addr()
        .map_err(|e| SyncError::OAuth(format!("callback listener addr failed: {e}")))?
        .port();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(SyncError::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SyncError::OAuth(
                "timed out waiting for OAuth2 browser callback".into(),
            ));
        }
        let step = remaining.min(Duration::from_millis(250));
        let Ok(accepted) = tokio::time::timeout(step, listener.accept()).await else {
            continue;
        };
        let (mut stream, _) =
            accepted.map_err(|e| SyncError::OAuth(format!("callback accept failed: {e}")))?;
        let Ok((method, target, host)) = read_callback_request(&mut stream).await else {
            let _ = write_http_response(&mut stream, 400, "Invalid OAuth2 callback request.").await;
            continue;
        };
        if method != "GET"
            || host
                .as_deref()
                .is_some_and(|h| !is_valid_loopback_host(h, local_port))
        {
            let _ = write_http_response(&mut stream, 400, "Invalid OAuth2 callback request.").await;
            continue;
        }
        if !target.starts_with("/callback?") && target != "/callback" {
            let _ = write_http_response(&mut stream, 404, "Not found.").await;
            continue;
        }
        match parse_callback_query(&target, expected_state) {
            Ok(code) => {
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "Authorization complete! You may close this tab and return to LimeVault.",
                )
                .await;
                return Ok(code);
            }
            Err(err) => {
                let _ = write_http_response(&mut stream, 400, &err.to_string()).await;
                // Only abort the flow if state was valid and the provider explicitly denied access.
                if err.to_string().contains("provider denied authorization") {
                    return Err(err);
                }
            }
        }
    }
}
