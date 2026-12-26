# portpipe

Expose a local port through a server you own. Works for HTTP, WebSockets and other TCP traffic.

Think of it like a private, self-hosted version of ngrok: you run **portpipe server** on a machine with a public IP, run **portpipe client** on your laptop, and your local app becomes reachable on the internet through that server — with TLS encryption and token-based authentication.

## Features
- **Self-hosted**: you own the server and the data.
- **Encrypted**: TLS between client and server, with certificate pinning (TOFU).
- **Authenticated**: the token is never sent over the network (HMAC challenge/response).
- **Multiple tunnels**: expose several local apps under different subdomains from one client.
- **Config file**: define tunnels in a TOML file instead of CLI flags.
- **Cross-platform**: Linux, macOS, Windows.

## Install
From crates.io (recommended):
```bash
cargo install portpipe --locked
```
Or from source:
```bash
git clone https://github.com/AbdulSobur1/portpipe.git
cd portpipe
cargo install --path . --locked
```

## Quick start (single tunnel)
You need a shared secret (at least 16 characters). Use the same value on both sides.

1. Start any app on your laptop, e.g. on port 3000:
   ```bash
   python3 -m http.server 3000
   ```
2. On your server (or a second terminal locally):
   ```bash
   export PORTPIPE_TOKEN=your-secret-at-least-16-chars
   portpipe server
   ```
3. On your laptop:
   ```bash
   export PORTPIPE_TOKEN=your-secret-at-least-16-chars
   portpipe client 3000 --server 127.0.0.1:7835
   ```
4. Open http://localhost:8080 (or your public URL). You'll see your local app.

## Multiple tunnels (subdomains)
Expose several local apps at once, each on its own subdomain, using a config file.

Create `portpipe.toml`:
```toml
server = "tunnel.example.com:7835"
host = "localhost"
pin = "your-cert-fingerprint-hex"   # optional, from first run

[[tunnels]]
local = "127.0.0.1:3000"
subdomain = "app"

[[tunnels]]
local = "127.0.0.1:3001"
subdomain = "api"

[[tunnels]]
local = "127.0.0.1:3002"   # no subdomain = default (catch-all)
```

Run:
```bash
PORTPIPE_TOKEN=<secret> portpipe client --config portpipe.toml
```

Now `https://app.tunnel.example.com` goes to port 3000, `https://api.tunnel.example.com` to port 3001, and any other host to port 3002.

## Server config file
Instead of CLI flags, configure the server with a TOML file:
```toml
control = "0.0.0.0:7835"
public = "127.0.0.1:8080"
cert = "server.pem"
key = "server.key"
```
```bash
PORTPIPE_TOKEN=<secret> portpipe server --config server.toml
```

## Security
- The token is never sent over the network (HMAC challenge/response).
- Traffic between client and server is encrypted with TLS; the server's
  certificate fingerprint is pinned by the client (TOFU).
- On first run without `--pin`, the client prints the server's fingerprint —
  pass it back via `--pin` on later runs to prevent man-in-the-middle attacks.
- Anyone who knows your public URL can reach your local app — protect it
  accordingly (e.g. behind auth in your app).

## Request inspection
Run the server with `--inspect` to log each HTTP request (method, path, host) to stderr:
```bash
PORTPIPE_TOKEN=<secret> portpipe server --inspect
```
Add `--inspect-log requests.jsonl` to also append each captured request as a JSON line for later replay:
```bash
PORTPIPE_TOKEN=<secret> portpipe server --inspect --inspect-log requests.jsonl
```
Replay a captured request:
```bash
portpipe replay requests.jsonl --target http://localhost:8080
portpipe replay requests.jsonl --target http://localhost:8080 --index 3
```

## Limits
- One client per server.

## Roadmap
- [x] TLS between client and server
- [x] Multiple tunnels by subdomain
- [x] TOML config file
- [x] Request inspector (logging + JSON capture)
- [x] Replay captured requests
- [ ] Response body capture in inspector

## Deploy (production)
1. Get a Linux VPS with a public IP and a DNS `A` record pointing your domain to it.
2. Install Rust and build tools: `sudo apt install build-essential`.
3. `cargo install --git https://github.com/AbdulSobur1/portpipe --locked`
4. Copy the binary: `sudo cp ~/.cargo/bin/portpipe /usr/local/bin/`
5. Generate a token: `echo "PORTPIPE_TOKEN=$(openssl rand -hex 24)" | sudo tee /etc/portpipe.env`
6. Lock it down: `sudo chmod 600 /etc/portpipe.env`
7. Run as a systemd service (see GUIDE.md).
8. Add HTTPS with Caddy (see GUIDE.md) and open ports 80, 443, 7835 in your firewall.

## Publish / develop
```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo publish --dry-run
cargo publish
```

## License
MIT — see [LICENSE](LICENSE).
```
