//! L4 TCP accept loop with TLS ClientHello SNI routing.
//!
//! When l4_split is configured, FluxGate binds the public port (typically 443),
//! peeks the ClientHello SNI without consuming or modifying bytes, then either:
//! - byte-passthroughs to a local REALITY inbound, or
//! - forwards the raw stream to a loopback HTTPS listener (existing Pingora path).
//!
//! Swarm spillover, peer ingress and health probes are reserved for a later release.

pub mod client_hello;
pub mod https_handoff;
pub mod listener;
pub mod pipe;
pub mod router;

pub use listener::L4AcceptService;
pub use router::L4Router;
