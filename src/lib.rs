//! portpipe: expose a local TCP port through a server you own.
//!
//! The control and data channels between client and server are encrypted with TLS.
//! The server challenges every connection with a random nonce. The client answers
//! with an HMAC of it, so the token itself never crosses the network.
//!
//! A client can register several tunnels, each addressed by a subdomain (an empty
//! subdomain is the default tunnel). Public HTTP requests are routed by their Host
//! header to the tunnel for that subdomain; other traffic falls back to the default
//! tunnel, or is rejected with 502 when there is none.

use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
        copy_bidirectional,
    },
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc},
    time::{interval, timeout},
};

pub mod cert;
pub mod config;
pub mod tls;

pub use config::Tunnel;

use rustls::ServerConfig;
use rustls_pki_types::ServerName;
use tls::{TunnelStream, verify_pin};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(10);
const DEAD_AFTER: Duration = Duration::from_secs(30);
const MAX_PENDING: usize = 256;
const MAX_HANDSHAKES: usize = 128;
const MAX_INITIAL: usize = 32 * 1024;
const PENDING_TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_TOTAL: Duration = Duration::from_secs(5);

/// Global inspection toggle and log path (set from main).
static INSPECT: AtomicBool = AtomicBool::new(false);
static INSPECT_LOG: StdMutex<Option<std::path::PathBuf>> = StdMutex::new(None);

pub fn set_inspect(enabled: bool) {
    INSPECT.store(enabled, Ordering::Relaxed);
}

pub fn set_inspect_log(path: Option<std::path::PathBuf>) {
    *INSPECT_LOG.lock().unwrap() = path;
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub host: String,
    pub head: String,
}

pub fn inspect_request(buf: &[u8]) {
    if !INSPECT.load(Ordering::Relaxed) {
        return;
    }
    let text = String::from_utf8_lossy(buf);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("").to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut host = String::new();
    for line in lines {
        let lower = line.to_lowercase();
        if lower.starts_with("host:") {
            host = line[5..].trim().to_string();
            break;
        }
    }
    eprintln!("[inspect] {method} {path}  (Host: {host})");

    let log_path = INSPECT_LOG.lock().unwrap().clone();
    if let Some(log_path) = log_path {
        // Redact sensitive headers.
        let mut redacted = String::new();
        for line in text.split("\r\n") {
            let lower = line.to_lowercase();
            if lower.starts_with("authorization:") || lower.starts_with("cookie:") {
                redacted.push_str(line.split(':').next().unwrap_or(line));
                redacted.push_str(": [redacted]\r\n");
            } else {
                redacted.push_str(line);
                redacted.push_str("\r\n");
            }
        }
        // remove trailing extra
        let redacted = redacted.trim_end_matches("\r\n").to_string() + "\r\n";
        let captured = CapturedRequest {
            method,
            path,
            host,
            head: redacted,
        };
        if let Ok(json) = serde_json::to_string(&captured) {
            use std::io::Write;
            if let Ok(meta) = std::fs::metadata(&log_path)
                && meta.len() > 10 * 1024 * 1024
            {
                return;
            }
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
                let _ = writeln!(f, "{json}");
            }
        }
    }
}

#[derive(Default)]
struct State {
    client: Option<mpsc::Sender<String>>,
    tunnels: HashSet<String>,
    pending: HashMap<u64, Pending>,
    next_id: u64,
}

struct Pending {
    visitor: Option<TcpStream>,
    head: Vec<u8>,
}

type Shared = Arc<Mutex<State>>;

fn sign(token: &str, nonce: &str, command: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("any key length works");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(command.as_bytes());
    mac
}

async fn read_line<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
    let mut line = Vec::new();
    loop {
        let byte = stream.read_u8().await?;
        if byte == b'\n' {
            return Ok(String::from_utf8(line)?);
        }
        line.push(byte);
        ensure!(line.len() <= 256, "line too long");
    }
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, line: &str) -> Result<()> {
    stream.write_all(format!("{line}\n").as_bytes()).await?;
    Ok(())
}

pub async fn serve(
    control: TcpListener,
    public: TcpListener,
    token: String,
    tls_config: Arc<ServerConfig>,
    server_fingerprint: String,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    let state = Shared::default();
    let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
    loop {
        tokio::select! {
            conn = control.accept() => {
                let (stream, addr) = conn?;
                let Ok(permit) = handshakes.clone().try_acquire_owned() else { continue };
                let (state, token) = (state.clone(), token.clone());
                let acceptor = acceptor.clone();
                let fingerprint = server_fingerprint.clone();
                tokio::spawn(async move {
                    let stream = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => { eprintln!("{addr}: tls {e:#}"); return; }
                        Err(e) => { eprintln!("{addr}: tls timeout {e:#}"); return; }
                    };
                    let hello = timeout(HANDSHAKE_TIMEOUT, handshake(stream, &token, &fingerprint)).await;
                    drop(permit);
                    let result = match hello {
                        Ok(Ok((stream, command))) => dispatch(stream, &command, state).await,
                        Ok(Err(e)) => Err(e),
                        Err(e) => Err(e.into()),
                    };
                    if let Err(e) = result {
                        eprintln!("{addr}: {e:#}");
                    }
                });
            }
            conn = public.accept() => {
                let (stream, _) = conn?;
                tokio::spawn(offer(stream, state.clone()));
            }
        }
    }
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    token: &str,
    server_fingerprint: &str,
) -> Result<(S, String)> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let nonce = hex::encode(bytes);
    send(&mut stream, &nonce).await?;

    let reply = read_line(&mut stream).await?;
    let (command, mac) = reply.rsplit_once(' ').context("bad handshake")?;
    let mac = hex::decode(mac)?;
    if sign(token, &nonce, command).verify_slice(&mac).is_err() {
        send(&mut stream, "ERR wrong token").await?;
        bail!("wrong token");
    }
    send(&mut stream, &format!("OK {server_fingerprint}")).await?;
    Ok((stream, command.to_owned()))
}

async fn dispatch<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    command: &str,
    state: Shared,
) -> Result<()> {
    if command == "CONTROL" {
        return control_session(stream, state).await;
    }
    let id: u64 = command
        .strip_prefix("DATA ")
        .context("unknown command")?
        .parse()?;
    let Pending { mut visitor, head } = state
        .lock()
        .await
        .pending
        .remove(&id)
        .context("connection expired")?;
    let mut visitor = visitor.take().context("connection expired")?;
    if !head.is_empty() {
        stream.write_all(&head).await?;
    }
    let _ = copy_bidirectional(&mut visitor, &mut stream).await;
    Ok(())
}

async fn control_session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    state: Shared,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<String>(MAX_PENDING);
    {
        let mut s = state.lock().await;
        if s.client.as_ref().is_some_and(|c| !c.is_closed()) {
            drop(s);
            send(&mut wr, "ERR another client is already connected").await?;
            // Drain the inbound registration data so the client receives the
            // error instead of a connection reset.
            let mut buf = [0u8; 256];
            let _ = timeout(Duration::from_secs(2), async {
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            })
            .await;
            bail!("second client rejected");
        }
        s.client = Some(tx);
    }

    let mut reader = BufReader::new(rd);

    // Registration phase: the client lists its tunnels (one "TUNNEL <sub>" per
    // tunnel, empty subdomain for the default) and then sends "READY".
    let mut registered: Vec<String> = Vec::new();
    loop {
        let mut line = String::new();
        match timeout(DEAD_AFTER, reader.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => {
                let line = line
                    .trim_end_matches('\n')
                    .trim_end_matches('\r')
                    .to_string();
                if line == "READY" {
                    break;
                }
                if let Some(rest) = line.strip_prefix("TUNNEL ") {
                    let sub = rest.to_string();
                    if state.lock().await.tunnels.contains(&sub) {
                        let _ = send(&mut wr, &format!("ERR duplicate subdomain: {sub}")).await;
                        state.lock().await.client = None;
                        bail!("duplicate subdomain");
                    }
                    registered.push(sub);
                } else if line == "PONG" {
                    // ignore a stray pong during registration
                } else {
                    let _ = send(&mut wr, &format!("ERR bad registration: {line}")).await;
                    state.lock().await.client = None;
                    bail!("bad registration");
                }
            }
            _ => {
                state.lock().await.client = None;
                bail!("control ended during registration");
            }
        }
    }

    {
        let mut s = state.lock().await;
        for sub in &registered {
            s.tunnels.insert(sub.clone());
        }
    }
    send(&mut wr, &format!("OK {}", registered.len())).await?;
    eprintln!("client connected with {} tunnel(s)", registered.len());

    // Normal operation: the client answers PINGs and the server pushes OPEN lines.
    let (lines_tx, mut lines_rx) = mpsc::channel::<String>(64);
    let reader_task = tokio::spawn(async move {
        let mut reader = reader;
        let mut line = String::new();
        loop {
            line.clear();
            match timeout(DEAD_AFTER, reader.read_line(&mut line)).await {
                Ok(Ok(n)) if n > 0 => {
                    if lines_tx
                        .send(
                            line.trim_end_matches('\n')
                                .trim_end_matches('\r')
                                .to_string(),
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
    });

    let mut ping = interval(PING_EVERY);
    loop {
        let message = tokio::select! {
            Some(line) = lines_rx.recv() => {
                if line == "PONG" {
                    continue;
                }
                break;
            }
            _ = ping.tick() => "PING\n".to_owned(),
            Some(message) = rx.recv() => {
                if message.ends_with('\n') {
                    message
                } else {
                    format!("{message}\n")
                }
            },
        };
        if wr.write_all(message.as_bytes()).await.is_err() {
            break;
        }
    }
    reader_task.abort();

    {
        let mut s = state.lock().await;
        for sub in &registered {
            s.tunnels.remove(sub);
        }
        s.client = None;
    }
    eprintln!("client disconnected");
    Ok(())
}

async fn offer(visitor: TcpStream, state: Shared) {
    let mut visitor = visitor;
    let buf = read_initial(&mut visitor).await.unwrap_or_default();
    inspect_request(&buf);
    let host_sub = host_subdomain(&buf);
    let (target, client) = {
        let s = state.lock().await;
        (
            resolve_target(&s.tunnels, host_sub.as_deref()),
            s.client.clone(),
        )
    };
    let (Some(target), Some(client)) = (target, client) else {
        return offline(visitor).await;
    };

    let mut s = state.lock().await;
    if s.pending.len() >= MAX_PENDING {
        drop(s);
        return offline(visitor).await;
    }
    s.next_id += 1;
    let id = s.next_id;
    let message = format!("OPEN {id} {target}\n");
    if client.try_send(message).is_err() {
        drop(s);
        return offline(visitor).await;
    }
    s.pending.insert(
        id,
        Pending {
            visitor: Some(visitor),
            head: buf,
        },
    );
    drop(s);
    let state2 = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(PENDING_TIMEOUT).await;
        let v = {
            let mut s = state2.lock().await;
            s.pending.remove(&id).and_then(|p| p.visitor)
        };
        if let Some(v) = v {
            offline(v).await;
        }
    });
}

/// Read whatever arrives until the end of an HTTP header block, a cap, or a
/// timeout, and return those bytes (the caller replays them to the tunnel).
async fn read_initial(visitor: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + INITIAL_TOTAL;
    loop {
        if buf.len() >= MAX_INITIAL {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let n = match timeout(remaining, visitor.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        // Non-HTTP traffic: don't hold the connection open waiting for headers.
        let head = String::from_utf8_lossy(&buf);
        if !head.starts_with("GET ")
            && !head.starts_with("POST ")
            && !head.starts_with("PUT ")
            && !head.starts_with("DELETE ")
            && !head.starts_with("HEAD ")
            && !head.starts_with("PATCH ")
            && !head.starts_with("OPTIONS ")
        {
            break;
        }
        if buf.windows(4).any(|w| w == b"\\r\\n\\r\\n") {
            break;
        }
    }
    Ok(buf)
}

/// Extract the routing subdomain from a buffered HTTP request, or None.
fn host_subdomain(buf: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(buf);
    for line in text.split("\r\n") {
        let line = line.trim();
        if line.len() > 5 && line[..5].eq_ignore_ascii_case("host:") {
            let value = line[5..].trim();
            let host = value.split('/').next().unwrap_or(value);
            let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
            let host = host.to_lowercase();
            return Some(host.split('.').next().unwrap_or(&host).to_string());
        }
    }
    None
}

fn resolve_target(tunnels: &HashSet<String>, host_sub: Option<&str>) -> Option<String> {
    if let Some(sub) = host_sub {
        if tunnels.contains(sub) {
            return Some(sub.to_string());
        }
        if tunnels.contains("") {
            // A default tunnel catches unrecognised hosts.
            return Some(String::new());
        }
        // HTTP with an unmatched host and no default: reject rather than guess.
        return None;
    }
    // Non-HTTP or no Host: default if present, else the single tunnel, else 502.
    if tunnels.contains("") {
        return Some(String::new());
    }
    if tunnels.len() == 1 {
        return tunnels.iter().next().map(|s| s.to_string());
    }
    None
}

async fn offline(mut visitor: TcpStream) {
    let _ = visitor
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 17\r\nConnection: close\r\n\r\nTunnel is offline")
        .await;
    let _ = visitor.shutdown().await;
}

async fn connect(
    server: &str,
    tls_host: ServerName<'static>,
    token: &str,
    command: &str,
    connector: &TlsConnector,
    pin: Option<&[u8]>,
) -> Result<TunnelStream> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let tcp = TcpStream::connect(server)
            .await
            .with_context(|| format!("cannot reach {server}"))?;
        let mut stream = connector.connect(tls_host, tcp).await?;
        let nonce = read_line(&mut stream).await?;
        let mac = hex::encode(sign(token, &nonce, command).finalize().into_bytes());
        send(&mut stream, &format!("{command} {mac}")).await?;
        let reply = read_line(&mut stream).await?;
        if let Some(fingerprint) = reply.strip_prefix("OK ") {
            if let Some(pin) = pin {
                let expected_hex = hex::encode(pin);
                verify_pin(fingerprint, &expected_hex)?;
            } else {
                eprintln!("server certificate fingerprint: {fingerprint}");
            }
        } else {
            ensure!(reply == "OK", "server refused: {reply}");
        }
        Ok(stream)
    })
    .await?
}

pub async fn run_client(
    server: &'static str,
    tls_host: ServerName<'static>,
    tunnels: &[Tunnel],
    token: &str,
    connector: TlsConnector,
    pin: Option<Vec<u8>>,
) -> Result<()> {
    let mut local_by_sub: HashMap<String, String> = HashMap::new();
    for t in tunnels {
        ensure!(
            !local_by_sub.contains_key(&t.subdomain),
            "duplicate tunnel subdomain: {:?}",
            t.subdomain
        );
        local_by_sub.insert(t.subdomain.clone(), t.local.clone());
    }

    let mut control = connect(
        server,
        tls_host.clone(),
        token,
        "CONTROL",
        &connector,
        pin.as_deref(),
    )
    .await?;

    for t in tunnels {
        send(&mut control, &format!("TUNNEL {}", t.subdomain)).await?;
    }
    send(&mut control, "READY").await?;
    let confirm = read_line(&mut control).await?;
    ensure!(
        confirm.starts_with("OK"),
        "control session refused: {confirm}"
    );
    eprintln!("tunnel open: {server} -> {} tunnel(s)", tunnels.len());

    loop {
        let line = timeout(DEAD_AFTER, read_line(&mut control))
            .await
            .context("server went quiet")??;
        if line == "PING" {
            send(&mut control, "PONG").await?;
        } else if let Some(rest) = line.strip_prefix("OPEN ") {
            let (id, sub) = match rest.split_once(' ') {
                Some((id, sub)) => (id, sub),
                None => (rest, ""),
            };
            let Some(local) = local_by_sub.get(sub) else {
                eprintln!("no tunnel for subdomain {sub:?}");
                continue;
            };
            let command = format!("DATA {id}");
            let (server, tls_host, local, token) =
                (server, tls_host.clone(), local.clone(), token.to_owned());
            let connector = connector.clone();
            let pin = pin.clone();
            tokio::spawn(async move {
                if let Err(e) = forward(
                    server,
                    tls_host,
                    &local,
                    &token,
                    &command,
                    connector,
                    pin.as_deref(),
                )
                .await
                {
                    eprintln!("forward failed: {e:#}");
                }
            });
        }
    }
}

async fn forward(
    server: &'static str,
    tls_host: ServerName<'static>,
    local: &str,
    token: &str,
    command: &str,
    connector: TlsConnector,
    pin: Option<&[u8]>,
) -> Result<()> {
    let mut app = TcpStream::connect(local)
        .await
        .with_context(|| format!("is your app running on {local}?"))?;
    let mut remote = connect(server, tls_host, token, command, &connector, pin).await?;
    let _ = copy_bidirectional(&mut app, &mut remote).await;
    Ok(())
}
