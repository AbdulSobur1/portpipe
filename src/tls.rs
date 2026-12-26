use anyhow::{ensure, Result};
use rustls::client::ServerCertVerifier;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::Sha256;
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

pub type TunnelStream = TlsStream<tokio::net::TcpStream>;

pub fn server_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    let certs: Vec<CertificateDer> = pem::parse_many(cert_pem)
        .map_err(|e| anyhow::anyhow!("bad cert PEM: {e}"))?
        .into_iter()
        .map(|p| CertificateDer::from(p.contents.to_vec()))
        .collect();
    ensure!(!certs.is_empty(), "cert PEM contained no certificates");
    let key_pem = pem::parse(key_pem).map_err(|e| anyhow::anyhow!("bad key PEM: {e}"))?;
    let key = rustls_pki_types::PrivateKeyDer::from(key_pem.contents.to_vec());
    let config = ServerConfig::builder()
        .with_cert(certs, key)
        .with_no_client_auth();
    Ok(config)
}

pub fn client_config() -> Result<ClientConfig> {
    let config = ClientConfig::builder()
        .with_certificate_verifier(Arc::new(NoopCertVerifier))
        .with_no_client_auth();
    Ok(config)
}

#[derive(Debug)]
pub struct NoopCertVerifier;

impl ServerCertVerifier for NoopCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::ServerCertVerified::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::digitally_signed::DigitallySignedStruct,
    ) -> Result<rustls::client::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::HandshakeSignatureValid::assertion())
    }
}

pub fn verify_pin(stream: &TunnelStream, expected_pin: &[u8]) -> Result<()> {
    let certs = stream.server_certificate()?;
    let leaf = certs.first().ok_or_else(|| anyhow::anyhow!("server presented no certificate"))?;
    let digest = Sha256::digest(leaf.as_ref());
    ensure!(
        digest.as_slice() == expected_pin,
        "certificate pin mismatch"
    );
    Ok(())
}
