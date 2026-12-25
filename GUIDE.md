# Setup and publishing guide

Commands are for Linux and macOS. Replace `tunnel.example.com` with your domain.

## 1. Install Rust

Get rustup from https://rustup.rs, then check with `cargo --version`.
On Windows, install the C++ build tools when the installer asks.

## 2. Build and test

```bash
unzip portpipe.zip
cd portpipe
cargo test
cargo install --path . --locked
```

## 3. Try it on your laptop

Make a secret once with `openssl rand -hex 24`. Use the same value in terminals 2 and 3.

Terminal 1, any app on port 3000:
```bash
python3 -m http.server 3000
```
Terminal 2:
```bash
export PORTPIPE_TOKEN=paste-secret-here
portpipe server
```
Terminal 3:
```bash
export PORTPIPE_TOKEN=paste-secret-here
portpipe client 3000 --server 127.0.0.1:7835
```
Open http://localhost:8080. In PowerShell, set the secret with `$env:PORTPIPE_TOKEN="..."`.

## 4. Push to GitHub

Create an empty public repo called `portpipe`, then:
```bash
git init
git add .
git commit -m "Initial release"
git branch -M main
git remote add origin https://github.com/AbdulSobur1/portpipe.git
git push -u origin main
```
Check that the Actions tab goes green. If your username differs, edit `repository` in `Cargo.toml` first.

## 5. Deploy the server

You need a Linux VPS with a public IP, and a DNS `A` record pointing `tunnel.example.com` to it.
On the VPS, install Rust (step 1) and a compiler (`sudo apt install build-essential`), then:

```bash
cargo install --git https://github.com/AbdulSobur1/portpipe --locked
sudo cp ~/.cargo/bin/portpipe /usr/local/bin/
echo "PORTPIPE_TOKEN=$(openssl rand -hex 24)" | sudo tee /etc/portpipe.env
sudo chmod 600 /etc/portpipe.env
```

Save this as `/etc/systemd/system/portpipe.service`:
```ini
[Unit]
Description=portpipe server
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/portpipe.env
ExecStart=/usr/local/bin/portpipe server
DynamicUser=yes
Restart=always

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now portpipe
```

## 6. Add HTTPS

Install Caddy (https://caddyserver.com/docs/install). Set `/etc/caddy/Caddyfile` to:
```
tunnel.example.com {
    reverse_proxy 127.0.0.1:8080
}
```
Run `sudo systemctl reload caddy`. Open TCP ports 80, 443 and 7835 in your firewall
and your VPS provider's panel. Keep 8080 closed.

On your laptop, set `PORTPIPE_TOKEN` to the value in `/etc/portpipe.env`, then:
```bash
portpipe client 3000 --server tunnel.example.com:7835
```
Visit https://tunnel.example.com. Some dev servers block unknown hosts; in Next.js,
add your domain to `allowedDevOrigins`.

## 7. Publish to crates.io

1. Sign in at https://crates.io with GitHub and verify your email in Account Settings.
2. Create an API token, then run `cargo login` and paste it. Never commit it.
3. Run `cargo publish --dry-run`, then `cargo publish`.

A published version cannot be overwritten or deleted, only yanked. For updates,
raise `version` in `Cargo.toml`, commit, and publish again.

## 8. Tag a release

```bash
git tag v0.1.0
git push origin v0.1.0
```
Then open GitHub, go to Releases, and draft a release from that tag.

## Troubleshooting

| Message | Fix |
|---|---|
| `cannot reach ...` | Check the service is running and port 7835 is open |
| `wrong token` | Use the same token on both sides |
| `another client is already connected` | Stop the other client |
| `Tunnel is offline` | Start the client |
| `is your app running on ...` | Start your app, or pass `--host 127.0.0.1` |
