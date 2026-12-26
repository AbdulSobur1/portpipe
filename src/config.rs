use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Tunnel {
    pub subdomain: String,
    pub local: String,
}

impl Tunnel {
    pub fn new(local: impl Into<String>, subdomain: Option<String>) -> Self {
        Tunnel {
            subdomain: subdomain.unwrap_or_default(),
            local: local.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ClientConfig {
    pub server: String,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,
}

fn default_host() -> String {
    "localhost".to_string()
}

#[derive(Debug, Deserialize)]
pub struct TunnelConfig {
    pub local: String,
    #[serde(default)]
    pub subdomain: Option<String>,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: ClientConfig =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        Ok(cfg)
    }

    pub fn tunnels(&self) -> Vec<Tunnel> {
        self.tunnels
            .iter()
            .map(|t| Tunnel::new(t.local.clone(), t.subdomain.clone()))
            .collect()
    }
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_control")]
    pub control: String,
    #[serde(default = "default_public")]
    pub public: String,
    #[serde(default = "default_cert")]
    pub cert: String,
    #[serde(default = "default_key")]
    pub key: String,
}

fn default_control() -> String {
    "0.0.0.0:7835".to_string()
}
fn default_public() -> String {
    "127.0.0.1:8080".to_string()
}
fn default_cert() -> String {
    "server.pem".to_string()
}
fn default_key() -> String {
    "server.key".to_string()
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: ServerConfig =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_parses_tunnels_and_defaults() {
        let text = r#"
server = "tunnel.example.com:7835"
host = "localhost"
pin = "abcd"

[[tunnels]]
local = "127.0.0.1:3000"
subdomain = "app"

[[tunnels]]
local = "127.0.0.1:3001"
"#;
        let cfg: ClientConfig = toml::from_str(text).unwrap();
        assert_eq!(cfg.host, "localhost");
        assert_eq!(cfg.pin.as_deref(), Some("abcd"));
        let tunnels = cfg.tunnels();
        assert_eq!(tunnels.len(), 2);
        assert_eq!(tunnels[0].subdomain, "app");
        assert_eq!(tunnels[0].local, "127.0.0.1:3000");
        assert_eq!(tunnels[1].subdomain, "");
        assert_eq!(tunnels[1].local, "127.0.0.1:3001");
    }

    #[test]
    fn server_config_fills_defaults() {
        let cfg: ServerConfig = toml::from_str("control = \"127.0.0.1:1\"\n").unwrap();
        assert_eq!(cfg.control, "127.0.0.1:1");
        assert_eq!(cfg.public, "127.0.0.1:8080");
        assert_eq!(cfg.cert, "server.pem");
        assert_eq!(cfg.key, "server.key");
    }
}
