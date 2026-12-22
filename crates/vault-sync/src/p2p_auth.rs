//! QUIC/TLS 1.3 ephemeral certificates and `MetaLogKey`-bound P2P mutual authentication.

use std::sync::Arc;
use std::time::Duration;

use quinn::TransportConfig;

use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use vault_crypto::MetaLogKey;
use vault_store::encode_hex;

use crate::error::SyncError;

pub const P2P_ALPN: &[u8] = b"pv-sync-1";
pub const P2P_TLS_BINDING_LABEL: &[u8] = b"limevault-p2p-v1";
const CTX_P2P_AUTH: &str = "limevault.v1.p2p-auth";
const CTX_MDNS_TAG: &str = "limevault.v1.mdns-vault-tag";

/// Derive the vault-scoped P2P mutual authentication key from `MetaLogKey`.
pub fn derive_p2p_auth_key(meta_log_key: &MetaLogKey) -> [u8; 32] {
    blake3::derive_key(CTX_P2P_AUTH, meta_log_key.as_bytes())
}

/// Compute a privacy-preserving 16-hex blind tag from `vault_id` for mDNS advertisements.
pub fn compute_blind_vault_tag(vault_id: &[u8; 16]) -> String {
    let digest = blake3::derive_key(CTX_MDNS_TAG, vault_id);
    encode_hex(&digest[..8])
}

/// Compute a TLS-channel-bound keyed BLAKE3 proof of `P2pAuthKey` possession.
pub fn compute_auth_proof(
    auth_key: &[u8; 32],
    role_tag: u8,
    vault_id: &[u8; 16],
    tls_binding: &[u8; 32],
    nonce_a: &[u8; 32],
    nonce_b: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(1 + 16 + 32 + 32 + 32);
    msg.push(role_tag);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(tls_binding);
    msg.extend_from_slice(nonce_a);
    msg.extend_from_slice(nonce_b);
    *blake3::keyed_hash(auth_key, &msg).as_bytes()
}

/// Constant-time verification of a 32-byte authentication proof.
pub fn verify_auth_proof(expected: &[u8; 32], provided: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Build an ephemeral self-signed `quinn::ServerConfig` using `aws-lc-rs`.
pub fn build_quic_server_config() -> Result<quinn::ServerConfig, SyncError> {
    let cert = rcgen::generate_simple_self_signed(vec!["limevault.local".to_string()])
        .map_err(|e| SyncError::Config(format!("failed to generate ephemeral cert: {e}")))?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let cert_der = CertificateDer::from(cert.cert);

    let provider = tls_crypto_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SyncError::Config(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .map_err(|e| SyncError::Config(e.to_string()))?;
    tls.alpn_protocols = vec![P2P_ALPN.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| SyncError::Config(e.to_string()))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    server_cfg.transport_config(p2p_transport_config()?);
    Ok(server_cfg)
}

/// Build an ephemeral `quinn::ClientConfig` (TLS signature verified; identity proven via `P2pAuthKey`).
pub fn build_quic_client_config() -> Result<quinn::ClientConfig, SyncError> {
    let provider = tls_crypto_provider();
    let verifier = Arc::new(EphemeralTlsCertVerifier {
        provider: Arc::clone(&provider),
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SyncError::Config(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![P2P_ALPN.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| SyncError::Config(e.to_string()))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
    client_cfg.transport_config(p2p_transport_config()?);
    Ok(client_cfg)
}

fn p2p_transport_config() -> Result<Arc<TransportConfig>, SyncError> {
    let mut cfg = TransportConfig::default();
    let idle = Duration::from_secs(30)
        .try_into()
        .map_err(|e| SyncError::Config(format!("invalid idle timeout: {e}")))?;
    cfg.max_idle_timeout(Some(idle));
    cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    cfg.max_concurrent_uni_streams(32u32.into());
    cfg.stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
    cfg.receive_window(quinn::VarInt::from_u32(32 * 1024 * 1024));
    cfg.send_window(32 * 1024 * 1024);
    Ok(Arc::new(cfg))
}

fn tls_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[derive(Debug)]
struct EphemeralTlsCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EphemeralTlsCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
