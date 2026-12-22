#[cfg(any(target_os = "android", test))]
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use opendal::HttpTransporter;
use opendal_http_transport_reqwest::ReqwestTransport;

use crate::error::SyncError;

/// Build a `rustls::ClientConfig` backed by bundled Mozilla roots (`webpki-roots`)
/// to avoid Android `rustls-platform-verifier` / `PKIXRevocationChecker` cleartext CRL failures.
#[cfg(any(target_os = "android", test))]
pub(crate) fn build_webpki_tls_config() -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // `reqwest::ClientBuilder::tls_backend_preconfigured` leaves `alpn_protocols` empty,
    // so advertise both HTTP/2 and HTTP/1.1 via ALPN for TLS endpoints.
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tls)
}

/// Build a `reqwest::ClientBuilder` preconfigured with `webpki-roots` TLS verification.
#[cfg(any(target_os = "android", test))]
pub(crate) fn build_webpki_client_builder() -> Result<reqwest::ClientBuilder, String> {
    let tls = build_webpki_tls_config()
        .map_err(|e| format!("failed to build webpki rustls config: {e}"))?;
    Ok(configure_http_pool_and_h2(
        reqwest::Client::builder().tls_backend_preconfigured(tls),
    ))
}

fn configure_http_pool_and_h2(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(90))
        .http2_adaptive_window(true)
        .tcp_nodelay(true)
}

/// Build a `reqwest::ClientBuilder` appropriate for the target platform.
///
/// On Android, uses `webpki-roots` instead of `rustls-platform-verifier` because
/// Android's `PKIXRevocationChecker` attempts cleartext HTTP CRL/OCSP fetches that
/// fail under strict HTTPS-only `network_security_config` or restricted networks.
pub(crate) fn build_http_client_builder() -> Result<reqwest::ClientBuilder, String> {
    #[cfg(target_os = "android")]
    {
        build_webpki_client_builder()
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(configure_http_pool_and_h2(reqwest::Client::builder()))
    }
}

fn shared_http_transporter() -> Result<HttpTransporter, SyncError> {
    static TRANSPORTER: OnceLock<Result<HttpTransporter, String>> = OnceLock::new();
    let res = TRANSPORTER.get_or_init(|| {
        let client = build_http_client_builder()?
            .build()
            .map_err(|e| format!("failed to build OpenDAL reqwest client: {e}"))?;
        Ok(HttpTransporter::new(ReqwestTransport::new(client)))
    });
    res.clone().map_err(SyncError::Config)
}

/// Attach the shared HTTP transporter (pooled HTTP/2 + keep-alive, and `webpki-roots` TLS on
/// Android) directly to an `Operator`.
///
/// With OpenDAL's `auto-register-services` enabled, a `#[ctor::ctor]` hook runs
/// `opendal::install_default()` before Rust callers run, so per-operator `OperationContext`
/// override ensures every `Operator` reuses the shared pooled `reqwest::Client`.
pub(crate) fn apply_platform_http_transport(
    op: opendal::Operator,
) -> Result<opendal::Operator, SyncError> {
    let transport = shared_http_transporter()?;
    let ctx = op.context().with_http_transport(transport);
    Ok(op.with_context(ctx))
}

/// Install process-wide OpenDAL defaults (including the shared pooled `HttpTransporter`).
pub(crate) fn install_opendal_defaults() -> Result<(), SyncError> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    let res = INIT.get_or_init(|| {
        if let Ok(transport) = shared_http_transporter() {
            HttpTransporter::install_default(transport);
        }
        opendal::install_default();
        Ok(())
    });
    res.clone().map_err(SyncError::Config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webpki_tls_config_sets_h2_and_http11_alpn_and_builds_transport() {
        let tls = build_webpki_tls_config().unwrap();
        assert_eq!(
            tls.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let client = build_webpki_client_builder().unwrap().build().unwrap();
        let transport = HttpTransporter::new(ReqwestTransport::new(client));
        let tmp = tempfile::tempdir().unwrap();
        let op = opendal::Operator::new(
            opendal::services::Fs::default().root(&tmp.path().to_string_lossy()),
        )
        .unwrap();
        let ctx = op.context().with_http_transport(transport);
        let _op_with_transport = op.with_context(ctx);
    }

    #[test]
    fn shared_http_transporter_attaches_cleanly_to_operator() {
        let tmp = tempfile::tempdir().unwrap();
        let op = opendal::Operator::new(
            opendal::services::Fs::default().root(&tmp.path().to_string_lossy()),
        )
        .unwrap();
        let attached = apply_platform_http_transport(op).unwrap();
        drop(attached);
        install_opendal_defaults().unwrap();
    }
}
