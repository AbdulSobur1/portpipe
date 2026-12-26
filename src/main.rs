use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;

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
    },
    Client {
        port: u16,
        #[arg(long)]
        server: String,
        #[arg(long, default_value = "localhost")]
        host: String,
        #[arg(
            long,
            help = "SHA-256 hex fingerprint of the server TLS certificate (TOFU pin)"
        )]
        pin: Option<String>,
    },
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
        } => {
            let cert_pem = std::fs::read_to_string(&cert)
                .with_context(|| format!("reading cert {}", cert.display()))?;
            let key_pem = std::fs::read_to_string(&key)
                .with_context(|| format!("reading key {}", key.display()))?;
            let tls_config = server_config(&cert_pem, &key_pem)?;
            let server_fingerprint = portpipe::cert::cert_fingerprint(&cert_pem)?;
            let c = TcpListener::bind(&control).await?;
            let p = TcpListener::bind(&public).await?;
            eprintln!("control on {control}, public on {public}");
            serve(
                c,
                p,
                token,
                std::sync::Arc::new(tls_config),
                server_fingerprint,
            )
            .await
        }
        Command::Client {
            port,
            server,
            host,
            pin,
        } => {
            let config = client_config()?;
            let connector = TlsConnector::from(std::sync::Arc::new(config));
            let pin_bytes: Option<Vec<u8>> = match &pin {
                Some(p) => Some(hex::decode(p).context("pin must be hex")?),
                None => None,
            };
            // Leak static strings for TLS connector (requires ServerName<'static>)
            let server_static: &'static str = Box::leak(server.into_boxed_str());
            let host_static: &'static str = Box::leak(host.into_boxed_str());
            let tls_host = ServerName::try_from(host_static).context("invalid TLS hostname")?;
            let local = format!("{host_static}:{port}");
            loop {
                if let Err(e) = run_client(
                    server_static,
                    tls_host.clone(),
                    &local,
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
