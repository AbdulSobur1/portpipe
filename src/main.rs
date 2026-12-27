use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use portpipe::tls::{client_config, server_config};
use portpipe::{CapturedRequest, run_client, serve, set_inspect, set_inspect_log};
use rustls_pki_types::ServerName;
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;

#[derive(Parser)]
#[command(version, about = "Expose a local port through your own server")]
struct Cli {
    #[arg(long, env = "PORTPIPE_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Server {
        #[arg(long, default_value = "0.0.0.0:7835")]
        control: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        public: String,
        #[arg(long, default_value = "server.pem")]
        cert: PathBuf,
        #[arg(long, default_value = "server.key")]
        key: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        inspect: bool,
        #[arg(long)]
        inspect_log: Option<PathBuf>,
    },
    Client {
        port: Option<u16>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long, default_value = "localhost")]
        host: String,
        #[arg(
            long,
            help = "SHA-256 hex fingerprint of the server TLS certificate (TOFU pin)"
        )]
        pin: Option<String>,
        #[arg(long, help = "Use normal certificate authority validation")]
        ca: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Replay {
        file: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        target: String,
        #[arg(long)]
        index: Option<usize>,
    },
}

/// Split a "host:port" endpoint into its host part (for the TLS SNI).
fn endpoint_host(endpoint: &str) -> String {
    if let Some(rest) = endpoint.strip_prefix('[')
        && let Some(pos) = rest.find(']')
    {
        return rest[..pos].to_string();
    }
    endpoint
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(endpoint)
        .to_string()
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let token = cli.token.unwrap_or_default();
    ensure!(
        token.len() >= 16,
        "set PORTPIPE_TOKEN (at least 16 characters)"
    );

    match cli.command {
        Command::Server {
            control,
            public,
            cert,
            key,
            config,
            inspect,
            inspect_log,
        } => {
            set_inspect(inspect || inspect_log.is_some());
            set_inspect_log(inspect_log);
            let (control, public, cert, key) = match config {
                Some(path) => {
                    let c = portpipe::config::ServerConfig::load(&path)?;
                    (c.control, c.public, c.cert.into(), c.key.into())
                }
                None => (control, public, cert, key),
            };
            let (cert_pem, key_pem) = portpipe::cert::load_or_generate(&cert, &key, "localhost")?;
            let tls_config = server_config(&cert_pem, &key_pem)?;
            let server_fingerprint = portpipe::cert::cert_fingerprint(&cert_pem)?;
            eprintln!("certificate fingerprint: {server_fingerprint}");
            let c = TcpListener::bind(&control).await?;
            let p = TcpListener::bind(&public).await?;
            eprintln!("control on {control}, public on {public}");
            serve(c, p, token, Arc::new(tls_config), server_fingerprint).await
        }
        Command::Client {
            port,
            server,
            host,
            pin,
            ca,
            config,
        } => {
            let (endpoint, tunnels, cfg_pin) = match config {
                Some(path) => {
                    let cfg = portpipe::config::ClientConfig::load(&path)?;
                    ensure!(!cfg.tunnels.is_empty(), "config defines no tunnels");
                    let tunnels = cfg.tunnels();
                    (cfg.server, tunnels, cfg.pin)
                }
                None => {
                    let port = port.context("client requires a local port (or --config)")?;
                    let endpoint = server.context("--server is required")?;
                    let tunnels = vec![portpipe::config::Tunnel::new(
                        format!("{host}:{port}"),
                        None,
                    )];
                    (endpoint, tunnels, pin.clone())
                }
            };
            let pin_str = pin.or(cfg_pin);
            let pin_bytes: Option<Vec<u8>> = match &pin_str {
                Some(p) => Some(hex::decode(p).context("pin must be hex")?),
                None => None,
            };
            let tof_store = if pin_str.is_some() || ca {
                None
            } else {
                let base = if cfg!(windows) {
                    std::env::var("APPDATA").map(std::path::PathBuf::from).ok()
                } else {
                    std::env::var("HOME")
                        .map(|h| std::path::PathBuf::from(h).join(".config"))
                        .ok()
                }
                .unwrap_or_else(|| std::path::PathBuf::from("."));
                let dir = base.join("portpipe");
                let _ = std::fs::create_dir_all(&dir);
                Some(dir.join("portpipe.pin"))
            };
            let config = client_config(if ca { None } else { pin_str.as_deref() }, tof_store)?;
            let connector = TlsConnector::from(Arc::new(config));
            let server_static: &'static str = Box::leak(endpoint.clone().into_boxed_str());
            let sni_static: &'static str = Box::leak(endpoint_host(&endpoint).into_boxed_str());
            let tls_host = ServerName::try_from(sni_static).context("invalid TLS hostname")?;
            loop {
                if let Err(e) = run_client(
                    server_static,
                    tls_host.clone(),
                    &tunnels,
                    &token,
                    connector.clone(),
                    pin_bytes.clone(),
                )
                .await
                {
                    eprintln!("{e:#}; retrying in 3s");
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
        Command::Replay {
            file,
            target,
            index,
        } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let mut captured: Vec<CapturedRequest> = Vec::new();
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let c: CapturedRequest =
                    serde_json::from_str(line).with_context(|| format!("parsing {line}"))?;
                captured.push(c);
            }
            ensure!(!captured.is_empty(), "no captured requests in {file:?}");
            let idx = index.unwrap_or(captured.len() - 1);
            ensure!(idx < captured.len(), "index {idx} out of range");
            let c = &captured[idx];

            let endpoint = target
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or(&target)
                .to_string();

            let mut req = String::new();
            req.push_str(&format!("{} {} HTTP/1.1\\r\\n", c.method, c.path));
            let mut body = String::new();
            let mut in_body = false;
            for line in c.head.split("\\r\\n") {
                if in_body {
                    body.push_str(line);
                    body.push_str("\\r\\n");
                    continue;
                }
                if line.is_empty() {
                    in_body = true;
                    continue;
                }
                if line.to_lowercase().starts_with("content-length:") {
                    req.push_str(line);
                    req.push_str("\\r\\n");
                    continue;
                }
                // skip other headers? keep all headers
                req.push_str(line);
                req.push_str("\\r\\n");
            }
            req.push_str("\\r\\n");
            req.push_str(&body);
            eprintln!("replaying: {} {}", c.method, c.path);
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(&endpoint)
                .with_context(|| format!("connecting to {endpoint}"))?;
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            stream.write_all(req.as_bytes())?;
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut resp = Vec::new();
            let _ = stream.read_to_end(&mut resp);
            print!("{}", String::from_utf8_lossy(&resp));
            Ok(())
        }
    }
}
