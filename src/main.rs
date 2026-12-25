use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(version, about = "Expose a local port through your own server")]
struct Cli {
    /// Shared secret, at least 16 characters
    #[arg(long, env = "PORTPIPE_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run on your public server
    Server {
        /// Where clients connect
        #[arg(long, default_value = "0.0.0.0:7835")]
        control: String,
        /// Where visitors connect (put an HTTPS proxy in front)
        #[arg(long, default_value = "127.0.0.1:8080")]
        public: String,
    },
    /// Run on your laptop
    Client {
        /// Local port to expose
        port: u16,
        /// Server address, for example tunnel.example.com:7835
        #[arg(long)]
        server: String,
        /// Local host your app listens on
        #[arg(long, default_value = "localhost")]
        host: String,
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
        Command::Server { control, public } => {
            let c = TcpListener::bind(&control).await?;
            let p = TcpListener::bind(&public).await?;
            eprintln!("control on {control}, public on {public}");
            portpipe::serve(c, p, token).await
        }
        Command::Client { port, server, host } => {
            let local = format!("{host}:{port}");
            loop {
                if let Err(e) = portpipe::run_client(&server, &local, &token).await {
                    eprintln!("{e:#}; retrying in 3s");
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}
