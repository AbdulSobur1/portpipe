# portpipe

Expose a local port through a server you own. Works for HTTP, WebSockets and other TCP traffic.

```bash
cargo install portpipe --locked   # after it is published

# on your server
PORTPIPE_TOKEN=<secret> portpipe server

# on your laptop
PORTPIPE_TOKEN=<secret> portpipe client 3000 --server tunnel.example.com:7835
```

See [GUIDE.md](GUIDE.md) for setup, HTTPS and publishing.

## Security
- The token is never sent over the network (HMAC challenge and response).
- Traffic between client and server is encrypted with TLS; the server's
  certificate fingerprint is pinned by the client (TOFU).
- Anyone who knows your public URL can reach your local app.

## Limits
One client per server. No request inspector yet.

## Roadmap
- [x] TLS between client and server
- [x] Multiple tunnels by subdomain
- [ ] Request inspector and replay
```
