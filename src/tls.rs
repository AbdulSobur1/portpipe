use anyhow::{Result, ensure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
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

pub fn client_config(
    pin: Option<&str>,
    tof_store: Option<std::path::PathBuf>,
) -> Result<ClientConfig> {
    let roots = if pin.is_none() && tof_store.is_none() {
        // CA mode: use Mozilla roots.
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        store
    } else {
        RootCertStore::empty()
    };
    let verifier = Arc::new(PortpipeVerifier::new(
        roots,
        pin.map(|s| s.to_string()),
        tof_store,
    ));
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

#[derive(Debug)]
pub struct PortpipeVerifier {
    chain_verifier: Option<Arc<dyn ServerCertVerifier>>,
    sig_verifier: Option<Arc<dyn ServerCertVerifier>>,
    pin: Option<String>,
    tof_store: Option<std::path::PathBuf>,
}

impl PortpipeVerifier {
    pub fn new(
        roots: RootCertStore,
        pin: Option<String>,
        tof_store: Option<std::path::PathBuf>,
    ) -> Self {
        let roots = Arc::new(roots);
        let sig_verifier: Option<Arc<dyn ServerCertVerifier>> = if !roots.is_empty() {
            Some(
                rustls::client::WebPkiServerVerifier::builder(roots.clone())
                    .build()
                    .expect("valid verifier"),
            )
        } else {
            None
        };
        let chain_verifier = if !roots.is_empty() {
            Some(
                rustls::client::WebPkiServerVerifier::builder(roots)
                    .build()
                    .expect("valid verifier"),
            )
            .map(|v| v as Arc<dyn ServerCertVerifier>)
        } else {
            None
        };
        PortpipeVerifier {
            chain_verifier,
            sig_verifier,
            pin,
            tof_store,
        }
    }
}

impl ServerCertVerifier for PortpipeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        dns_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented: Vec<CertificateDer<'_>> = std::iter::once(end_entity.clone())
            .chain(intermediates.iter().cloned())
            .collect();
        if presented.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        // CA mode: validate the chain against trusted roots.
        if let Some(cv) = &self.chain_verifier {
            cv.verify_server_cert(end_entity, intermediates, dns_name, ocsp_response, now)?;
        }
        // Compute the fingerprint of the presented leaf certificate.
        use sha2::{Digest, Sha256};
        let fingerprint = hex::encode(Sha256::digest(end_entity.as_ref()));

        // Pin check (explicit pin).
        if let Some(expected) = &self.pin {
            if fingerprint != *expected {
                return Err(rustls::Error::General("certificate pin mismatch".into()));
            }
        } else if let Some(store) = &self.tof_store {
            // Trust-on-first-use: store on first run, refuse changes.
            match std::fs::read_to_string(store) {
                Ok(stored) => {
                    if stored.trim() != fingerprint {
                        return Err(rustls::Error::General("certificate pin changed".into()));
                    }
                }
                Err(_) => {
                    let _ = std::fs::write(store, &fingerprint);
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.chain_verifier.is_none() {
            return Ok(HandshakeSignatureValid::assertion());
        }
        if let Some(sv) = &self.sig_verifier {
            sv.verify_tls12_signature(message, cert, dss)
        } else {
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.chain_verifier.is_none() {
            return Ok(HandshakeSignatureValid::assertion());
        }
        if let Some(sv) = &self.sig_verifier {
            sv.verify_tls13_signature(message, cert, dss)
        } else {
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        if self.chain_verifier.is_none() {
            return vec![
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ED25519,
            ];
        }
        if let Some(sv) = &self.sig_verifier {
            sv.supported_verify_schemes()
        } else {
            vec![
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ED25519,
            ]
        }
    }
}

pub fn verify_pin(server_fingerprint: &str, expected_pin_hex: &str) -> Result<()> {
    ensure!(
        server_fingerprint == expected_pin_hex,
        "certificate pin mismatch"
    );
    Ok(())
}
