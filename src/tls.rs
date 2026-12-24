// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::version::TLS13;
use rustls::{DEFAULT_VERSIONS, ServerConfig};

/// Load a TLS `ServerConfig` from PEM certificate and key files.
///
/// The certificate file may contain a chain (server cert first, then
/// intermediates) — rustls accepts the full chain in one PEM file.
///
/// When `tls13_only` is set, the server offers only TLS 1.3; TLS 1.2 handshakes
/// are refused. Otherwise both TLS 1.2 and 1.3 are accepted.
pub fn build_tls_config(
    cert_path: &str,
    key_path: &str,
    tls13_only: bool,
) -> anyhow::Result<ServerConfig> {
    // Load certificate chain.
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| anyhow::anyhow!("cannot open cert file '{cert_path}': {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("failed to parse certs from '{cert_path}': {e}"))?;

    if cert_chain.is_empty() {
        return Err(anyhow::anyhow!("no certificates found in '{cert_path}'"));
    }

    // Load the first private key: PKCS#8, RSA (PKCS#1) or EC (SEC1).
    let private_key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| anyhow::anyhow!("no usable private key in '{key_path}': {e}"))?;

    // Restrict the offered protocol versions when requested.
    let versions = if tls13_only {
        &[&TLS13][..]
    } else {
        DEFAULT_VERSIONS
    };

    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .map_err(|e| anyhow::anyhow!("TLS config error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|e| {
            anyhow::anyhow!("cannot use certificate '{cert_path}' with key '{key_path}': {e}")
        })?;

    Ok(config)
}
