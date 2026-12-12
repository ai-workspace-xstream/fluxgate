# L4 SNI Split (shared 443)

## Status

Implemented for **single-node** mode (P1-P2). Swarm spillover, peer ingress, and REALITY health probes are parsed from config but **not active** yet.

## What it does

When `l4_split` is configured:

1. FluxGate binds the public listen address (typically `:443`).
2. For each TCP connection it **peeks** (does not consume/modify) the TLS ClientHello and extracts SNI.
3. If SNI matches a `sni_passthrough` rule's `server_names`, the raw stream is forwarded byte-exact to `local` (usually `127.0.0.1:8443` Xray REALITY).
4. Otherwise the stream is forwarded to `https_loopback` (default `127.0.0.1:8444`), where the existing Pingora HTTPS listener terminates TLS (Way B). That path keeps ACME/dynamic certs, HTTP/2, 308 redirects, and `/split` XHTTP to Xray.

When `l4_split` is **not** configured, behavior is unchanged: Pingora binds public `https_port` directly.

## Config sketch

See `examples/conf.d/l4-sni-split.example.conf`.

Validation rejects:

- Duplicate `l4_split` / duplicate rule names / duplicate SNIs across rules
- Overlap between REALITY `server_names` and HTTPS site hosts (including single-level wildcards)
- `https_handoff in_process` (reserved; use `loopback`)
- Identical `listen` and `https_loopback`

## Limits (this PR)

- HTTPS handoff is **loopback only** (Way B). Upstream peers see `127.0.0.1` as client address unless PROXY protocol is added later.
- No swarm spillover / internal peer port / gossip / DNS GTM.
- Health blocks are accepted and logged as inactive.
- Listen / `https_loopback` changes on reload require process restart to rebind; SNI tables hot-reload via ArcSwap.

## Open decisions (design section 9.2)

1. Keep Way B vs later Way A (in-process TLS).
2. Default for unknown / missing SNI: `https` (current) vs `reality <rule>`.
3. Peer network and PROXY protocol for real client IP.
4. REALITY local as TCP vs Unix socket.
5. Whether swarm scheduling waits for the swarm module.
