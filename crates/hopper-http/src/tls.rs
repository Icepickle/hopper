//! TLS client configuration and handshake telemetry extraction built on `tokio-rustls`.

use std::sync::Arc;

use hopper_core::{HttpError, TlsInfo};
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    SignatureScheme,
};

const ALPN_PROTOCOLS: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Returns the `ring` TLS crypto provider (chosen over `aws-lc-rs` for CMake/NASM-free
/// Linux & Windows builds and strict permissive licensing).
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

/// Builds a `ClientConfig` trusting the OS native certificate store (Linux & Windows).
pub(crate) fn build_verified_client_config() -> Result<Arc<ClientConfig>, HttpError> {
    let mut root_store = RootCertStore::empty();
    let cert_result = rustls_native_certs::load_native_certs();
    for cert in cert_result.certs {
        let _ = root_store.add(cert);
    }
    if root_store.is_empty() {
        let detail = cert_result
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "no trusted CA certificates found in OS store".to_owned());
        return Err(HttpError::Transport(format!(
            "failed to load OS root certificates: {detail}"
        )));
    }

    let provider = ring_provider();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HttpError::Transport(format!("failed to configure TLS versions: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = ALPN_PROTOCOLS.iter().map(|p| (*p).to_vec()).collect();
    Ok(Arc::new(config))
}

/// Builds a `ClientConfig` that accepts self-signed or unverified server certificates
/// when `HttpExecutionOptions::verify_tls` is explicitly set to `false`.
pub(crate) fn build_insecure_client_config() -> Result<Arc<ClientConfig>, HttpError> {
    let provider = ring_provider();
    let verifier = Arc::new(NoCertificateVerification::new(Arc::clone(&provider)));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HttpError::Transport(format!("failed to configure TLS versions: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = ALPN_PROTOCOLS.iter().map(|p| (*p).to_vec()).collect();
    Ok(Arc::new(config))
}

/// Extracts negotiated TLS version, cipher suite, and ALPN protocol from an active TLS connection.
pub(crate) fn extract_tls_info(conn: &ClientConnection) -> TlsInfo {
    let protocol_version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_owned());
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".to_owned());
    let alpn_protocol = conn
        .alpn_protocol()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .map(str::to_owned);

    TlsInfo {
        protocol_version,
        cipher_suite,
        alpn_protocol,
    }
}

#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl NoCertificateVerification {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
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
    ) -> Result<HandshakeSignatureValid, RustlsError> {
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
