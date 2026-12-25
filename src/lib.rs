//! portpipe: expose a local TCP port through a server you own.
//!
//! The server challenges every connection with a random nonce. The client answers
//! with an HMAC of it, so the token itself never crosses the network.
//! Each public connection gets its own data connection back to the client.

use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore, mpsc},
    time::{interval, sleep, timeout},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PENDING_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(10);
const DEAD_AFTER: Duration = Duration::from_secs(30);
const MAX_PENDING: usize = 256;
const MAX_HANDSHAKES: usize = 128;

#[derive(Default)]
struct State {
    /// Set while a client is connected; used to ask it for data connections.
    client: Option<mpsc::Sender<u64>>,
    /// Public connections waiting for the client to pick them up.
    pending: HashMap<u64, TcpStream>,
    next_id: u64,
}

type Shared = Arc<Mutex<State>>;

fn sign(token: &str, nonce: &str, command: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("any key length works");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(command.as_bytes());
    mac
}

/// Reads one line a byte at a time, so no tunnelled bytes are swallowed.
async fn read_line(stream: &mut TcpStream) -> Result<String> {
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

async fn send(stream: &mut TcpStream, line: &str) -> Result<()> {
    stream.write_all(format!("{line}\n").as_bytes()).await?;
    Ok(())
}

/// Runs the public side of the tunnel until an accept call fails.
pub async fn serve(control: TcpListener, public: TcpListener, token: String) -> Result<()> {
    let state = Shared::default();
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    loop {
        tokio::select! {
            conn = control.accept() => {
                let (stream, addr) = conn?;
                // Drop newcomers when too many are still authenticating.
                let Ok(permit) = handshakes.clone().try_acquire_owned() else { continue };
                let (state, token) = (state.clone(), token.clone());
                tokio::spawn(async move {
                    let hello = timeout(HANDSHAKE_TIMEOUT, handshake(stream, &token)).await;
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

async fn handshake(mut stream: TcpStream, token: &str) -> Result<(TcpStream, String)> {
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
    Ok((stream, command.to_owned()))
}

async fn dispatch(mut stream: TcpStream, command: &str, state: Shared) -> Result<()> {
    if command == "CONTROL" {
        return control_session(stream, state).await;
    }
    let id: u64 = command
        .strip_prefix("DATA ")
        .context("unknown command")?
        .parse()?;
    let visitor = state.lock().await.pending.remove(&id);
    let mut visitor = visitor.context("connection expired")?;
    send(&mut stream, "OK").await?;
    // Errors here are ordinary disconnects.
    let _ = copy_bidirectional(&mut visitor, &mut stream).await;
    Ok(())
}

async fn control_session(mut stream: TcpStream, state: Shared) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(MAX_PENDING);
    {
        let mut s = state.lock().await;
        if s.client.as_ref().is_some_and(|c| !c.is_closed()) {
            drop(s);
            send(&mut stream, "ERR another client is already connected").await?;
            bail!("second client rejected");
        }
        s.client = Some(tx);
    }
    send(&mut stream, "OK").await?;
    eprintln!("client connected");

    let (read, mut write) = stream.into_split();
    let mut reader = tokio::spawn(async move {
        let mut read = BufReader::new(read.take(u64::MAX));
        let mut line = String::new();
        loop {
            line.clear();
            read.get_mut().set_limit(16);
            match timeout(DEAD_AFTER, read.read_line(&mut line)).await {
                Ok(Ok(n)) if n > 0 && line == "PONG\n" => {}
                _ => return,
            }
        }
    });

    let mut ping = interval(PING_EVERY);
    loop {
        let message = tokio::select! {
            _ = &mut reader => break,
            _ = ping.tick() => "PING\n".to_owned(),
            Some(id) = rx.recv() => format!("OPEN {id}\n"),
        };
        if write.write_all(message.as_bytes()).await.is_err() {
            break;
        }
    }
    reader.abort();
    eprintln!("client disconnected");
    Ok(())
}

/// Parks a public connection and asks the client to come and get it.
async fn offer(visitor: TcpStream, state: Shared) {
    let mut s = state.lock().await;
    let Some(client) = s.client.clone().filter(|c| !c.is_closed()) else {
        drop(s);
        return offline(visitor).await;
    };
    if s.pending.len() >= MAX_PENDING {
        return;
    }
    s.next_id += 1;
    let id = s.next_id;
    if client.try_send(id).is_err() {
        return;
    }
    s.pending.insert(id, visitor);
    drop(s);
    sleep(PENDING_TIMEOUT).await;
    state.lock().await.pending.remove(&id);
}

async fn offline(mut visitor: TcpStream) {
    // Read the request first so closing does not reset the connection.
    let mut buf = [0u8; 4096];
    let _ = timeout(Duration::from_secs(2), visitor.read(&mut buf)).await;
    let _ = visitor
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 17\r\nConnection: close\r\n\r\nTunnel is offline")
        .await;
    let _ = visitor.shutdown().await;
}

async fn connect(server: &str, token: &str, command: &str) -> Result<TcpStream> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let mut stream = TcpStream::connect(server)
            .await
            .with_context(|| format!("cannot reach {server}"))?;
        let nonce = read_line(&mut stream).await?;
        let mac = hex::encode(sign(token, &nonce, command).finalize().into_bytes());
        send(&mut stream, &format!("{command} {mac}")).await?;
        let reply = read_line(&mut stream).await?;
        ensure!(reply == "OK", "server refused: {reply}");
        Ok(stream)
    })
    .await?
}

/// Connects to the server and forwards visitors to `local` until the link drops.
pub async fn run_client(server: &str, local: &str, token: &str) -> Result<()> {
    let mut control = connect(server, token, "CONTROL").await?;
    eprintln!("tunnel open: {server} -> {local}");
    loop {
        let line = timeout(DEAD_AFTER, read_line(&mut control))
            .await
            .context("server went quiet")??;
        if line == "PING" {
            send(&mut control, "PONG").await?;
        } else if let Some(id) = line.strip_prefix("OPEN ") {
            let command = format!("DATA {id}");
            let (server, local, token) = (server.to_owned(), local.to_owned(), token.to_owned());
            tokio::spawn(async move {
                if let Err(e) = forward(&server, &local, &token, &command).await {
                    eprintln!("forward failed: {e:#}");
                }
            });
        }
    }
}

async fn forward(server: &str, local: &str, token: &str, command: &str) -> Result<()> {
    let mut app = TcpStream::connect(local)
        .await
        .with_context(|| format!("is your app running on {local}?"))?;
    let mut remote = connect(server, token, command).await?;
    let _ = copy_bidirectional(&mut app, &mut remote).await;
    Ok(())
}
