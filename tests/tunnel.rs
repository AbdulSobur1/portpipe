use portpipe::Tunnel;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const TOKEN: &str = "test-token-0123456789";
const WRONG_TOKEN: &str = "wrong-token-9999999999";

async fn bind() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, addr)
}

async fn echo_app() -> String {
    let (l, addr) = bind().await;
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// An echo backend that prepends a tag so the test can tell which tunnel
/// handled a request.
async fn tagged_echo(tag: &[u8]) -> String {
    let (l, addr) = bind().await;
    let tag = tag.to_vec();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let tag = tag.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = timeout(Duration::from_secs(2), s.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let mut resp = tag;
                resp.extend_from_slice(&buf[..n]);
                let _ = s.write_all(&resp).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn tls_server() -> (String, String, String, String) {
    let (c, control) = bind().await;
    let (p, public) = bind().await;
    let (cert_pem, key_pem) = portpipe::cert::generate_self_signed("localhost").unwrap();
    let fingerprint = portpipe::cert::cert_fingerprint(&cert_pem).unwrap();
    let tls_config =
        std::sync::Arc::new(portpipe::tls::server_config(&cert_pem, &key_pem).unwrap());
    let token = TOKEN.to_string();
    tokio::spawn(portpipe::serve(
        c,
        p,
        token,
        tls_config,
        fingerprint.clone(),
    ));
    (control, public, cert_pem, fingerprint)
}

fn leaked(tunnels: Vec<Tunnel>) -> &'static [Tunnel] {
    Box::leak(tunnels.into_boxed_slice())
}

async fn roundtrip(public: &str, data: Vec<u8>) -> Vec<u8> {
    let s = TcpStream::connect(public).await.unwrap();
    let (mut r, mut w) = s.into_split();
    let n = data.len();
    let writer = tokio::spawn(async move {
        w.write_all(&data).await.unwrap();
        w
    });
    let mut out = vec![0; n];
    timeout(Duration::from_secs(5), r.read_exact(&mut out))
        .await
        .unwrap()
        .unwrap();
    drop(writer.await.unwrap());
    out
}

async fn http_roundtrip(public: &str, host: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(public).await.unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn forwards_many_large_connections() {
    let app = echo_app().await;
    let (_control, public, _cert_pem, fingerprint) = tls_server().await;
    let pin = hex::decode(&fingerprint).unwrap();
    let config = portpipe::tls::client_config(Some(&fingerprint), None).unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let server_static: &'static str = Box::leak(_control.clone().into_boxed_str());
    let tls_host_static: &'static str = Box::leak("localhost".to_string().into_boxed_str());
    let tls_host = rustls_pki_types::ServerName::try_from(tls_host_static).unwrap();
    let tunnels: &'static [Tunnel] = leaked(vec![Tunnel::new(app, None)]);
    tokio::spawn(portpipe::run_client(
        server_static,
        tls_host,
        tunnels,
        TOKEN,
        connector,
        Some(pin),
    ));
    sleep(Duration::from_millis(300)).await;

    let tasks: Vec<_> = (0..20u8)
        .map(|i| {
            let public = public.clone();
            tokio::spawn(async move {
                let data = vec![i; 1_000_000];
                assert_eq!(roundtrip(&public, data.clone()).await, data);
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn rejects_wrong_token() {
    let (_control, _public, _cert_pem, fingerprint) = tls_server().await;
    let pin = hex::decode(&fingerprint).unwrap();
    let config = portpipe::tls::client_config(Some(&fingerprint), None).unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let server_static: &'static str = Box::leak(_control.clone().into_boxed_str());
    let tls_host_static: &'static str = Box::leak("localhost".to_string().into_boxed_str());
    let tls_host = rustls_pki_types::ServerName::try_from(tls_host_static).unwrap();
    let tunnels = vec![Tunnel::new("127.0.0.1:1", None)];
    let err = portpipe::run_client(
        server_static,
        tls_host,
        &tunnels,
        WRONG_TOKEN,
        connector,
        Some(pin),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("wrong token"), "{err}");
}

#[tokio::test]
async fn rejects_second_client() {
    let (_control, _public, _cert_pem, fingerprint) = tls_server().await;
    let pin = hex::decode(&fingerprint).unwrap();
    let config = portpipe::tls::client_config(Some(&fingerprint), None).unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let connector2 = connector.clone();
    let server_static: &'static str = Box::leak(_control.clone().into_boxed_str());
    let tls_host_static: &'static str = Box::leak("localhost".to_string().into_boxed_str());
    let tls_host = rustls_pki_types::ServerName::try_from(tls_host_static).unwrap();
    let tunnels = vec![Tunnel::new("127.0.0.1:1", None)];
    let spawn_tunnels: &'static [Tunnel] = leaked(tunnels.clone());
    tokio::spawn(portpipe::run_client(
        server_static,
        tls_host.clone(),
        spawn_tunnels,
        TOKEN,
        connector,
        Some(pin.clone()),
    ));
    sleep(Duration::from_millis(300)).await;
    let err = portpipe::run_client(
        server_static,
        tls_host,
        &tunnels,
        TOKEN,
        connector2,
        Some(pin),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("already connected"), "{err}");
}

#[tokio::test]
async fn says_offline_without_a_client() {
    let (_control, public, _cert_pem, _fingerprint) = tls_server().await;
    let mut s = TcpStream::connect(&public).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    timeout(Duration::from_secs(5), s.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 502"), "{out}");
}

#[tokio::test]
async fn multi_tunnel_routes_by_subdomain() {
    let app = tagged_echo(b"A").await;
    let api = tagged_echo(b"B").await;
    let (_control, public, _cert_pem, fingerprint) = tls_server().await;
    let pin = hex::decode(&fingerprint).unwrap();
    let config = portpipe::tls::client_config(Some(&fingerprint), None).unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let server_static: &'static str = Box::leak(_control.clone().into_boxed_str());
    let tls_host_static: &'static str = Box::leak("localhost".to_string().into_boxed_str());
    let tls_host = rustls_pki_types::ServerName::try_from(tls_host_static).unwrap();
    let tunnels: &'static [Tunnel] = leaked(vec![
        Tunnel::new(app, Some("app".into())),
        Tunnel::new(api, Some("api".into())),
    ]);
    tokio::spawn(portpipe::run_client(
        server_static,
        tls_host,
        tunnels,
        TOKEN,
        connector,
        Some(pin),
    ));
    sleep(Duration::from_millis(300)).await;

    let app_resp = http_roundtrip(&public, "app.example.com").await;
    assert!(
        app_resp.starts_with(b"A"),
        "app routing failed: {app_resp:?}"
    );
    let api_resp = http_roundtrip(&public, "api.example.com").await;
    assert!(
        api_resp.starts_with(b"B"),
        "api routing failed: {api_resp:?}"
    );
}

#[tokio::test]
async fn multi_tunnel_unknown_host_without_default_502() {
    let app = tagged_echo(b"A").await;
    let (_control, public, _cert_pem, fingerprint) = tls_server().await;
    let pin = hex::decode(&fingerprint).unwrap();
    let config = portpipe::tls::client_config(Some(&fingerprint), None).unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let server_static: &'static str = Box::leak(_control.clone().into_boxed_str());
    let tls_host_static: &'static str = Box::leak("localhost".to_string().into_boxed_str());
    let tls_host = rustls_pki_types::ServerName::try_from(tls_host_static).unwrap();
    let tunnels: &'static [Tunnel] = leaked(vec![Tunnel::new(app, Some("app".into()))]);
    tokio::spawn(portpipe::run_client(
        server_static,
        tls_host,
        tunnels,
        TOKEN,
        connector,
        Some(pin),
    ));
    sleep(Duration::from_millis(300)).await;

    // Only "app" is registered; an unknown host is not the single named tunnel's
    // concern, so it must be rejected with 502 (not silently routed).
    let resp = http_roundtrip(&public, "other.example.com").await;
    assert!(
        resp.starts_with(b"HTTP/1.1 502"),
        "expected 502, got {resp:?}"
    );
}
