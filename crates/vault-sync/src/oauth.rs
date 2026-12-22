//! OAuth2 PKCE interactive loopback authorization & automatic token refresh
//! for Google Drive, OneDrive, and Dropbox cloud sync backends.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use vault_crypto::{random_bytes_16, random_bytes_32};

use crate::error::SyncError;

/// Default leeway (in seconds) before `expires_at_unix` when an access token is proactively refreshed.
pub const DEFAULT_REFRESH_LEEWAY_SECS: i64 = 120;

/// Supported OAuth2 cloud storage providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OAuthProvider {
    GDrive,
    OneDrive,
    Dropbox,
}

impl OAuthProvider {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::GDrive => "Google Drive",
            Self::OneDrive => "OneDrive",
            Self::Dropbox => "Dropbox",
        }
    }

    pub fn auth_endpoint(self) -> &'static str {
        match self {
            Self::GDrive => "https://accounts.google.com/o/oauth2/v2/auth",
            Self::OneDrive => "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            Self::Dropbox => "https://www.dropbox.com/oauth2/authorize",
        }
    }

    pub fn token_endpoint(self) -> &'static str {
        match self {
            Self::GDrive => "https://oauth2.googleapis.com/token",
            Self::OneDrive => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            Self::Dropbox => "https://api.dropboxapi.com/oauth2/token",
        }
    }

    pub fn default_scope(self) -> &'static str {
        match self {
            Self::GDrive => "https://www.googleapis.com/auth/drive.file",
            Self::OneDrive => "Files.ReadWrite.All offline_access",
            Self::Dropbox => "",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, SyncError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gdrive" | "google" | "google-drive" | "googledrive" => Ok(Self::GDrive),
            "onedrive" | "one-drive" | "ms" | "microsoft" => Ok(Self::OneDrive),
            "dropbox" => Ok(Self::Dropbox),
            other => Err(SyncError::OAuth(format!(
                "unsupported OAuth2 provider '{other}' (use gdrive, onedrive, or dropbox)"
            ))),
        }
    }
}

/// Encrypted-at-rest OAuth2 token bundle persisted inside `redb` alongside a cloud `RemoteProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenBundle {
    pub provider: OAuthProvider,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// UTC Unix timestamp when `access_token` expires (if reported by the provider).
    pub expires_at_unix: Option<i64>,
    /// Optional token endpoint override (primarily for custom OAuth proxies or local tests).
    pub token_endpoint_override: Option<String>,
}

impl OAuthTokenBundle {
    /// Returns `true` if `access_token` is empty or expires within `leeway_secs` of now.
    pub fn is_expiring(&self, leeway_secs: i64) -> bool {
        if self.access_token.trim().is_empty() {
            return true;
        }
        let Some(exp) = self.expires_at_unix else {
            return false;
        };
        Utc::now().timestamp() + leeway_secs >= exp
    }

    /// Returns `true` if this bundle has the credentials required to auto-refresh.
    pub fn can_refresh(&self) -> bool {
        self.refresh_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
            && !self.client_id.trim().is_empty()
    }

    pub fn effective_token_endpoint(&self) -> &str {
        self.token_endpoint_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.provider.token_endpoint())
    }
}

/// PKCE challenge/verifier material and CSRF state for an OAuth2 authorization attempt.
#[derive(Debug, Clone)]
pub struct PkceChallenge {
    pub code_verifier: String,
    pub code_challenge: String,
    pub state: String,
}

impl PkceChallenge {
    pub fn generate() -> Self {
        let verifier_raw = random_bytes_32();
        let code_verifier = URL_SAFE_NO_PAD.encode(verifier_raw);
        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(digest);

        let state_raw = random_bytes_16();
        let state = URL_SAFE_NO_PAD.encode(state_raw);

        Self {
            code_verifier,
            code_challenge,
            state,
        }
    }
}

/// Active loopback OAuth2 PKCE session waiting for the browser redirect callback.
pub struct OAuthPkcePending {
    pub provider: OAuthProvider,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub authorize_url: String,
    pub pkce: PkceChallenge,
    pub token_endpoint_override: Option<String>,
    listener: TcpListener,
}

/// Build an OAuth2 PKCE authorization URL for the given provider, client ID, and redirect URI.
pub fn build_authorize_url(
    provider: OAuthProvider,
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkceChallenge,
) -> Result<String, SyncError> {
    if client_id.trim().is_empty() {
        return Err(SyncError::OAuth("OAuth2 client_id cannot be empty".into()));
    }
    let mut url = Url::parse(provider.auth_endpoint())
        .map_err(|e| SyncError::OAuth(format!("invalid auth endpoint: {e}")))?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", client_id.trim());
        q.append_pair("redirect_uri", redirect_uri);
        q.append_pair("state", &pkce.state);
        q.append_pair("code_challenge", &pkce.code_challenge);
        q.append_pair("code_challenge_method", "S256");
        let scope = provider.default_scope();
        if !scope.is_empty() {
            q.append_pair("scope", scope);
        }
        match provider {
            OAuthProvider::GDrive => {
                q.append_pair("access_type", "offline");
                q.append_pair("prompt", "consent");
            }
            OAuthProvider::Dropbox => {
                q.append_pair("token_access_type", "offline");
            }
            OAuthProvider::OneDrive => {}
        }
    }
    Ok(url.into())
}

/// Bind a loopback callback listener on `127.0.0.1:<port>` (pass `0` for an ephemeral port)
/// and construct the PKCE authorization URL.
pub async fn start_pkce_loopback_flow(
    provider: OAuthProvider,
    client_id: String,
    client_secret: Option<String>,
    port: u16,
    token_endpoint_override: Option<String>,
) -> Result<OAuthPkcePending, SyncError> {
    if client_id.trim().is_empty() {
        return Err(SyncError::OAuth("OAuth2 client_id cannot be empty".into()));
    }
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| SyncError::OAuth(format!("failed to bind loopback callback port: {e}")))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| SyncError::OAuth(format!("failed to inspect loopback addr: {e}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{local_port}/callback");
    let pkce = PkceChallenge::generate();
    let authorize_url = build_authorize_url(provider, &client_id, &redirect_uri, &pkce)?;
    Ok(OAuthPkcePending {
        provider,
        client_id: client_id.trim().to_string(),
        client_secret: client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        redirect_uri,
        authorize_url,
        pkce,
        token_endpoint_override,
        listener,
    })
}

/// Wait for the browser redirect on the loopback listener, validate CSRF `state`,
/// and exchange the authorization code for an [`OAuthTokenBundle`].
pub async fn complete_pkce_loopback_flow(
    pending: OAuthPkcePending,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<OAuthTokenBundle, SyncError> {
    let code =
        accept_callback_code(&pending.listener, &pending.pkce.state, timeout, cancel).await?;
    exchange_authorization_code(
        pending.provider,
        &pending.client_id,
        pending.client_secret.as_deref(),
        &pending.redirect_uri,
        &code,
        &pending.pkce.code_verifier,
        pending.token_endpoint_override.as_deref(),
    )
    .await
}

/// Exchange an OAuth2 authorization code + PKCE `code_verifier` for access & refresh tokens.
pub async fn exchange_authorization_code(
    provider: OAuthProvider,
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
    token_endpoint_override: Option<&str>,
) -> Result<OAuthTokenBundle, SyncError> {
    let endpoint = token_endpoint_override
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| provider.token_endpoint());
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code.trim()),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id.trim()),
        ("code_verifier", code_verifier),
    ];
    if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
        form.push(("client_secret", secret.trim()));
    }

    let token_resp = post_token_request(endpoint, &form).await?;
    let expires_at_unix = token_resp
        .expires_in
        .map(|secs| Utc::now().timestamp() + secs as i64);

    Ok(OAuthTokenBundle {
        provider,
        client_id: client_id.trim().to_string(),
        client_secret: client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        access_token: token_resp.access_token,
        refresh_token: token_resp.refresh_token.filter(|s| !s.trim().is_empty()),
        expires_at_unix,
        token_endpoint_override: token_endpoint_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    })
}

/// Refresh an expired or expiring [`OAuthTokenBundle`] using its stored `refresh_token`.
pub async fn refresh_access_token(
    bundle: &OAuthTokenBundle,
) -> Result<OAuthTokenBundle, SyncError> {
    let refresh_token = bundle
        .refresh_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            SyncError::OAuth(format!(
                "{} has no refresh_token; please re-authorize",
                bundle.provider.display_name()
            ))
        })?;
    if bundle.client_id.trim().is_empty() {
        return Err(SyncError::OAuth(
            "cannot refresh OAuth2 token without client_id".into(),
        ));
    }

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.trim()),
        ("client_id", bundle.client_id.trim()),
    ];
    if let Some(secret) = bundle.client_secret.as_deref().filter(|s| !s.is_empty()) {
        form.push(("client_secret", secret));
    }

    let token_resp = post_token_request(bundle.effective_token_endpoint(), &form).await?;
    let expires_at_unix = token_resp
        .expires_in
        .map(|secs| Utc::now().timestamp() + secs as i64);

    let mut updated = bundle.clone();
    updated.access_token = token_resp.access_token;
    if let Some(new_rt) = token_resp.refresh_token.filter(|s| !s.trim().is_empty()) {
        updated.refresh_token = Some(new_rt);
    }
    updated.expires_at_unix = expires_at_unix;
    Ok(updated)
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

async fn post_token_request(
    endpoint: &str,
    form: &[(&str, &str)],
) -> Result<TokenEndpointResponse, SyncError> {
    let client = crate::http_client::build_http_client_builder()
        .map_err(SyncError::OAuth)?
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| SyncError::OAuth(format!("failed to build HTTP client: {e}")))?;

    let resp = client
        .post(endpoint)
        .header("Accept", "application/json")
        .form(form)
        .send()
        .await
        .map_err(|e| {
            SyncError::OAuth(format!(
                "token request failed: {}",
                crate::error::format_error_chain(&e)
            ))
        })?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| SyncError::OAuth(format!("failed to read token response: {e}")))?;
    if !status.is_success() {
        return Err(SyncError::OAuth(format!(
            "token endpoint returned HTTP {}: {}",
            status.as_u16(),
            truncate_error(&body)
        )));
    }
    let parsed: TokenEndpointResponse = serde_json::from_str(&body)
        .map_err(|e| SyncError::OAuth(format!("invalid token JSON response: {e}")))?;
    if parsed.access_token.trim().is_empty() {
        return Err(SyncError::OAuth(
            "token endpoint returned empty access_token".into(),
        ));
    }
    Ok(parsed)
}

async fn accept_callback_code(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<String, SyncError> {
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
        let mut buf = [0u8; 8192];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| SyncError::OAuth(format!("callback read failed: {e}")))?;
        let req_line = String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let Some(target) = req_line.split_whitespace().nth(1) else {
            let _ = write_http_response(&mut stream, 400, "Invalid OAuth2 callback request.").await;
            continue;
        };
        if !target.starts_with("/callback") {
            let _ = write_http_response(&mut stream, 404, "Not found.").await;
            continue;
        }
        match parse_callback_query(target, expected_state) {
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
                return Err(err);
            }
        }
    }
}

fn parse_callback_query(target: &str, expected_state: &str) -> Result<String, SyncError> {
    let url = Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|e| SyncError::OAuth(format!("malformed callback URL: {e}")))?;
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
    if let Some(err) = oauth_err {
        return Err(SyncError::OAuth(format!(
            "provider denied authorization: {err}"
        )));
    }
    if state.as_deref() != Some(expected_state) {
        return Err(SyncError::OAuth(
            "OAuth2 callback state mismatch (possible CSRF)".into(),
        ));
    }
    code.filter(|c| !c.trim().is_empty())
        .ok_or_else(|| SyncError::OAuth("OAuth2 callback missing authorization code".into()))
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    message: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Bad Request",
    };
    let html = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;padding:24px\"><h3>LimeVault OAuth2</h3><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn truncate_error(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() <= 240 {
        trimmed.to_string()
    } else {
        format!("{}...", &trimmed[..240])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_mock_token_server(response_json: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_json}",
                    response_json.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://127.0.0.1:{port}/token")
    }

    #[tokio::test]
    async fn pkce_loopback_flow_and_refresh_work_end_to_end() {
        let token_url = spawn_mock_token_server(
            r#"{"access_token":"tok_initial","refresh_token":"rt_secret","expires_in":3600}"#,
        )
        .await;

        let pending = start_pkce_loopback_flow(
            OAuthProvider::GDrive,
            "client-123".into(),
            None,
            0,
            Some(token_url),
        )
        .await
        .unwrap();

        assert!(pending.authorize_url.contains("code_challenge_method=S256"));
        assert!(pending.authorize_url.contains("access_type=offline"));

        let cb_url = format!(
            "{}?code=auth_code_xyz&state={}",
            pending.redirect_uri, pending.pkce.state
        );
        let client_task = tokio::spawn(async move {
            let resp = reqwest::get(&cb_url).await.unwrap();
            assert_eq!(resp.status(), 200);
        });

        let bundle = complete_pkce_loopback_flow(pending, Duration::from_secs(5), None)
            .await
            .unwrap();
        client_task.await.unwrap();

        assert_eq!(bundle.access_token, "tok_initial");
        assert_eq!(bundle.refresh_token.as_deref(), Some("rt_secret"));
        assert!(!bundle.is_expiring(DEFAULT_REFRESH_LEEWAY_SECS));

        // Force expiry and test automatic token refresh
        let refresh_url =
            spawn_mock_token_server(r#"{"access_token":"tok_refreshed","expires_in":7200}"#).await;
        let mut expiring = bundle;
        expiring.expires_at_unix = Some(Utc::now().timestamp() - 10);
        expiring.token_endpoint_override = Some(refresh_url);
        assert!(expiring.is_expiring(DEFAULT_REFRESH_LEEWAY_SECS));

        let refreshed = refresh_access_token(&expiring).await.unwrap();
        assert_eq!(refreshed.access_token, "tok_refreshed");
        // Original refresh_token must be preserved when provider does not rotate it
        assert_eq!(refreshed.refresh_token.as_deref(), Some("rt_secret"));
        assert!(!refreshed.is_expiring(DEFAULT_REFRESH_LEEWAY_SECS));
    }

    #[test]
    fn callback_rejects_mismatched_state() {
        let err = parse_callback_query("/callback?code=abc&state=wrong", "expected").unwrap_err();
        assert!(matches!(err, SyncError::OAuth(_)));
    }
}
