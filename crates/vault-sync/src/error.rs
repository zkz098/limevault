use thiserror::Error;
use vault_crypto::CryptoError;
use vault_store::StoreError;

/// Errors returned by cross-device synchronization operations.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("store error: {0}")]
    Store(Box<StoreError>),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("remote storage error: {}", format_opendal_error(.0))]
    Remote(Box<opendal::Error>),

    #[error("CRDT error: {0}")]
    Crdt(String),

    #[error("remote vault ID does not match local vault")]
    VaultMismatch,

    #[error("invalid remote configuration: {0}")]
    Config(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("remote integrity error: {0}")]
    Integrity(String),

    #[error("OAuth2 error: {0}")]
    OAuth(String),

    #[error("sync deferred by transfer policy: {0}")]
    PolicyDeferred(String),

    #[error("sync cancelled")]
    Cancelled,
}

impl From<StoreError> for SyncError {
    fn from(e: StoreError) -> Self {
        Self::Store(Box::new(e))
    }
}

impl From<opendal::Error> for SyncError {
    fn from(e: opendal::Error) -> Self {
        Self::Remote(Box::new(e))
    }
}

/// Walk an error and its `.source()` chain, joining distinct non-empty messages with `": "`.
pub(crate) fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        let msg = e.to_string();
        if !msg.is_empty() && parts.last() != Some(&msg) {
            parts.push(msg);
        }
        current = e.source();
    }
    parts.join(": ")
}

/// Format an `opendal::Error`, appending any deeper `.source()` causes hidden by `Display`.
pub(crate) fn format_opendal_error(err: &opendal::Error) -> String {
    let base = err.to_string();
    let mut deeper: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    let mut is_first = true;
    while let Some(e) = current {
        let msg = e.to_string();
        if !msg.is_empty() && !(is_first && base.contains(&msg)) && deeper.last() != Some(&msg) {
            deeper.push(msg);
        }
        is_first = false;
        current = e.source();
    }
    if deeper.is_empty() {
        base
    } else {
        format!("{base} (caused by: {})", deeper.join(": "))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use super::*;

    #[derive(Debug)]
    struct InnerCause(&'static str);

    impl fmt::Display for InnerCause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for InnerCause {}

    #[derive(Debug)]
    struct OpaqueOuter {
        inner: InnerCause,
    }

    impl fmt::Display for OpaqueOuter {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("error sending request")
        }
    }

    impl std::error::Error for OpaqueOuter {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.inner)
        }
    }

    #[test]
    fn remote_error_display_surfaces_deep_source_chain() {
        let outer = OpaqueOuter {
            inner: InnerCause("invalid peer certificate: Revoked"),
        };
        let opendal_err = opendal::Error::new(opendal::ErrorKind::Unexpected, "send http request")
            .with_operation("stat")
            .set_source(outer);
        let msg = SyncError::Remote(Box::new(opendal_err)).to_string();
        assert!(
            msg.contains("send http request"),
            "missing opendal msg: {msg}"
        );
        assert!(
            msg.contains("invalid peer certificate: Revoked"),
            "missing deep cause: {msg}"
        );
    }
}
