use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use portpipe::config::{ClientConfig, ServerConfig, Tunnel};
use portpipe::tls::{client_config, server_config};
use portpipe::{run_client, serve};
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
        #[arg(long)]
        config: Option<PathBuf>,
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
        } => {
            let (control, public, cert, key) = match config {
                Some(path) => {
                    let c = ServerConfig::load(&path)?;
                    (c.control, c.public, c.cert.into(), c.key.into())
                }
                None => (control, public, cert, key),
            };
            let cert_pem = std::fs::read_to_string(&cert)
                .with_context(|| format!("reading cert {}", cert.display()))?;
            let key_pem = std::fs::read_to_string(&key)
                .with_context(|| format!("reading key {}", key.display()))?;
            let tls_config = server_config(&cert_pem, &key_pem)?;
            let server_fingerprint = portpipe::cert::cert_fingerprint(&cert_pem)?;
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
            config,
        } => {
            let (endpoint, tunnels, cfg_pin) = match config {
                Some(path) => {
                    let cfg = ClientConfig::load(&path)?;
                    ensure!(!cfg.tunnels.is_empty(), "config defines no tunnels");
                    let tunnels = cfg.tunnels();
                    (cfg.server, tunnels, cfg.pin)
                }
                None => {
                    let port = port.context("client requires a local port (or --config)")?;
                    let endpoint = server.context("--server is required")?;
                    let tunnels = vec![Tunnel::new(format!("{host}:{port}"), None)];
                    (endpoint, tunnels, pin.clone())
                }
            };
            let pin_str = pin.or(cfg_pin);
            let pin_bytes: Option<Vec<u8>> = match &pin_str {
                Some(p) => Some(hex::decode(p).context("pin must be hex")?),
                None => None,
            };
            let config = client_config()?;
            let connector = TlsConnector::from(Arc::new(config));
            // Leak static strings for the TLS connector (requires ServerName<'static>)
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
    }
}
