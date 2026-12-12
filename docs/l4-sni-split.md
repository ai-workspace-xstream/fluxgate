# L4 SNI Split (shared 443)

## Status

Implemented for **single-node** mode (P1-P2). Validation rejects swarm spillover, peer ingress, and REALITY health probe configuration.

## What it does

When `l4_split` is configured:

1. FluxGate binds the public listen address (typically `:443`).
2. For each TCP connection it **peeks** (does not consume/modify) the TLS ClientHello and extracts SNI.
3. If SNI matches a `sni_passthrough` rule's `server_names`, the raw stream is forwarded byte-exact to `local` (usually `127.0.0.1:8443` Xray REALITY).
4. A matching HTTPS site goes to `https_loopback` (default `127.0.0.1:8444`), where Pingora terminates TLS using the existing certificate and HTTP/2 paths. This retains the configured `/split` XHTTP route and HTTP-to-HTTPS redirects.
5. Missing or unknown SNI and a ClientHello that exceeds the time or size limit use `default` (defaults to `https`). Non-TLS and structurally invalid ClientHellos use `non_tls` (defaults to `close`).

When `l4_split` is **not** configured, behavior is unchanged: Pingora binds public `https_port` directly.

## Config sketch

See `examples/conf.d/l4-sni-split.example.conf`.

Validation rejects:

- Duplicate `l4_split` / duplicate rule names / duplicate SNIs across rules
- Overlap between REALITY `server_names` and HTTPS site hosts (including single-level wildcards)
- `https_handoff in_process` (reserved; use `loopback`)
- Overlapping L4, loopback HTTPS and plaintext HTTP ports
- HTTPS handoff or a REALITY `local` target set to anything other than a numeric loopback TCP address

`:443` requires both IPv4 and IPv6. Use `listen 0.0.0.0:443` on IPv4-only hosts. The process fails startup if a requested public address cannot be bound.

`max_client_hello` applies to all peeked TLS record bytes, including record headers (512 bytes to 64 KiB, default 16 KiB). `https_connect_timeout` defaults to 2s and `https_idle_timeout` to 1h. The idle timer counts time without forwarding bytes in either direction.

## Limits (this PR)

- HTTPS handoff uses Way B. Pingora's client address and the `X-Forwarded-For` it sets are loopback addresses. Upstream IP-based access rules, rate limits and logs therefore see all requests as originating from loopback.
- No swarm spillover / internal peer port / gossip / DNS GTM.
- SNI rules and timeouts hot-reload via ArcSwap. A reload that changes the listener topology, including adding or removing `l4_split` or changing `https_loopback`, is rejected and the active configuration is retained until restart.

## Open decisions (design section 9.2)

1. Keep Way B vs later Way A (in-process TLS).
2. Default for unknown / missing SNI: `https` (current) vs `reality <rule>`.
3. Peer network and PROXY protocol for real client IP.
4. REALITY local as TCP vs Unix socket.
5. Whether swarm scheduling waits for the swarm module.
