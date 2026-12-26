//! A server that shows the pinned certificate but does not own its private key must be refused.
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[tokio::test]
async fn pinned_certificate_with_wrong_key_is_refused() {
    let real = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = CertificateDer::from(real.serialize_der().unwrap());
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(other.serialize_private_key_der()));
    let key = rustls::crypto::ring::sign::any_supported_type(&key);
    let key = key.unwrap_or_else(|e| panic!("{e}"));
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(
            vec![cert.clone()],
            key,
        )))));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let _ = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(s)
            .await;
    });

    let pin = hex::encode(Sha256::digest(cert.as_ref()));
    let client = portpipe::tls::client_config(Some(&pin), None).unwrap();
    let result = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await;
    assert!(
        result.is_err(),
        "VULNERABLE: handshake succeeded without the private key"
    );
}
