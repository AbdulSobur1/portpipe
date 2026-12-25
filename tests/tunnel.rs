use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const TOKEN: &str = "test-token-0123456789";

async fn bind() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, addr)
}

/// An "app" that echoes whatever it receives.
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

async fn server() -> (String, String) {
    let (c, control) = bind().await;
    let (p, public) = bind().await;
    tokio::spawn(portpipe::serve(c, p, TOKEN.into()));
    (control, public)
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

#[tokio::test]
async fn forwards_many_large_connections() {
    let app = echo_app().await;
    let (control, public) = server().await;
    tokio::spawn(async move { portpipe::run_client(&control, &app, TOKEN).await });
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
    let (control, _public) = server().await;
    let err = portpipe::run_client(&control, "127.0.0.1:1", "not-the-right-token")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("wrong token"), "{err}");
}

#[tokio::test]
async fn rejects_second_client() {
    let (control, _public) = server().await;
    let first = control.clone();
    tokio::spawn(async move { portpipe::run_client(&first, "127.0.0.1:1", TOKEN).await });
    sleep(Duration::from_millis(300)).await;
    let err = portpipe::run_client(&control, "127.0.0.1:1", TOKEN)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already connected"), "{err}");
}

#[tokio::test]
async fn says_offline_without_a_client() {
    let (_control, public) = server().await;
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
