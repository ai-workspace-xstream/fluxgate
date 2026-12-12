//! Public TCP accept loop for L4 SNI split.

use crate::config::L4HttpsHandoff;
use crate::l4::client_hello::{peek_client_hello_sni, HelloPeek};
use crate::l4::https_handoff;
use crate::l4::pipe::copy_bidirectional_idle;
use crate::l4::router::{L4Decision, SharedL4Router};
use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

pub struct L4AcceptService {
    pub router: SharedL4Router,
    pub https_handoff: L4HttpsHandoff,
}

#[async_trait]
impl BackgroundService for L4AcceptService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        if let Err(e) = https_handoff::ensure_supported(self.https_handoff) {
            tracing::error!("L4 HTTPS handoff misconfigured: {}", e);
            return;
        }

        let listen = self.router.load().listen.clone();
        let addrs = expand_listen_addrs(&listen);
        let mut listeners = Vec::new();
        for addr in &addrs {
            match TcpListener::bind(addr).await {
                Ok(l) => {
                    tracing::info!("L4 SNI split listening on {}", addr);
                    listeners.push(l);
                }
                Err(e) => tracing::error!("Failed to bind L4 listener {}: {}", addr, e),
            }
        }
        if listeners.is_empty() {
            return;
        }

        let active = Arc::new(AtomicU32::new(0));

        // Support 1 or 2 listeners (IPv4 + IPv6) without extra deps.
        if listeners.len() == 1 {
            let listener = listeners.remove(0);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        tracing::info!("Shutting down L4 accept loop");
                        break;
                    }
                    accept_res = listener.accept() => {
                        self.spawn_conn(accept_res, &active);
                    }
                }
            }
        } else {
            let l0 = listeners.remove(0);
            let l1 = listeners.remove(0);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        tracing::info!("Shutting down L4 accept loop");
                        break;
                    }
                    accept_res = l0.accept() => {
                        self.spawn_conn(accept_res, &active);
                    }
                    accept_res = l1.accept() => {
                        self.spawn_conn(accept_res, &active);
                    }
                }
            }
        }
    }
}

impl L4AcceptService {
    fn spawn_conn(
        &self,
        accept_res: std::io::Result<(TcpStream, std::net::SocketAddr)>,
        active: &Arc<AtomicU32>,
    ) {
        match accept_res {
            Ok((stream, peer)) => {
                let router = self.router.clone();
                let active = active.clone();
                let max = router.load().max_connections;
                if active.load(Ordering::Relaxed) >= max {
                    tracing::warn!("L4 max_connections ({}) reached; dropping {}", max, peer);
                    return;
                }
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(stream, router).await {
                        tracing::debug!("L4 connection from {} ended: {}", peer, e);
                    }
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(e) => tracing::warn!("L4 accept error: {}", e),
        }
    }
}

async fn handle_conn(stream: TcpStream, router: SharedL4Router) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let snap = router.load();
    let hello = peek_client_hello_sni(
        &stream,
        Duration::from_secs(snap.hello_timeout_secs),
        snap.max_client_hello,
    )
    .await;

    let decision = match &hello {
        HelloPeek::Sni(sni) => {
            tracing::debug!(sni = %sni, "L4 ClientHello SNI");
            snap.decide_sni(Some(sni))
        }
        HelloPeek::NoSni => snap.decide_sni(None),
        HelloPeek::NonTls => snap.decide_non_tls(),
        HelloPeek::Incomplete | HelloPeek::Malformed => snap.decide_unknown(),
    };

    match decision {
        L4Decision::Close => Ok(()),
        L4Decision::Https => {
            let loopback = snap.https_loopback.clone();
            drop(snap);
            https_handoff::handoff_loopback(
                stream,
                &loopback,
                Duration::from_secs(2),
                Duration::from_secs(3600),
            )
            .await
            .map(|_| ())
        }
        L4Decision::Reality(target) => {
            let connect_timeout = Duration::from_secs(target.connect_timeout_secs);
            let idle = Duration::from_secs(target.idle_timeout_secs);
            let local = target.local.clone();
            drop(snap);
            let upstream = tokio::time::timeout(connect_timeout, TcpStream::connect(&local))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "reality local connect")
                })??;
            let _ = upstream.set_nodelay(true);
            copy_bidirectional_idle(stream, upstream, idle)
                .await
                .map(|_| ())
        }
    }
}

fn expand_listen_addrs(listen: &str) -> Vec<String> {
    let a = listen.trim();
    if let Some(port) = a.strip_prefix(':') {
        return vec![format!("0.0.0.0:{}", port), format!("[::]:{}", port)];
    }
    vec![a.to_string()]
}
