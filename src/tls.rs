use anyhow::{Result, ensure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::sync::Arc;
use tokio_rustls::client::TlsStream;

pub type TunnelStream = TlsStream<tokio::net::TcpStream>;

pub fn server_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    let certs: Vec<CertificateDer> = pem::parse_many(cert_pem)
        .map_err(|e| anyhow::anyhow!("bad cert PEM: {e}"))?
        .into_iter()
        .map(|p| CertificateDer::from(p.contents().to_vec()))
        .collect();
    ensure!(!certs.is_empty(), "cert PEM contained no certificates");
    let key_pem = pem::parse(key_pem).map_err(|e| anyhow::anyhow!("bad key PEM: {e}"))?;
    let key_der = PrivatePkcs8KeyDer::from(key_pem.contents().to_vec());
    let key = PrivateKeyDer::from(key_der);
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(config)
}

pub fn client_config() -> Result<ClientConfig> {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoopCertVerifier))
        .with_no_client_auth();
    Ok(config)
}

#[derive(Debug)]
pub struct NoopCertVerifier;

impl ServerCertVerifier for NoopCertVerifier {
    fn verify_server_cert(
        &self,
        _roots: &CertificateDer<'_>,
        _presented_certs: &[CertificateDer<'_>],
        _dns_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

pub fn verify_pin(server_fingerprint: &str, expected_pin_hex: &str) -> Result<()> {
    ensure!(
        server_fingerprint == expected_pin_hex,
        "certificate pin mismatch"
    );
    Ok(())
}
