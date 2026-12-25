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
- Traffic between client and server is **not encrypted**, and an attacker able to
  modify that traffic could hijack a connection. Do not send real user data through it yet.
- Anyone who knows your public URL can reach your local app.

## Limits

One client per server. No request inspector yet.

## Roadmap

- TLS between client and server
- Request inspector and replay
- Multiple tunnels by subdomain
