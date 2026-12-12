//! Public TCP accept loop for L4 SNI split.

use crate::l4::client_hello::{peek_client_hello_sni, HelloPeek};
use crate::l4::https_handoff;
use crate::l4::pipe::copy_bidirectional_idle;
use crate::l4::router::{L4Decision, L4Router, SharedL4Router};
use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener, ToSocketAddrs};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

pub struct L4AcceptService {
    router: SharedL4Router,
    listeners: Mutex<Option<(StdTcpListener, Option<StdTcpListener>)>>,
}

impl L4AcceptService {
    /// Bind every requested address before starting Pingora's background services.
    pub fn bind(router: SharedL4Router) -> io::Result<Self> {
        let listen = router.load().listen.clone();
        let (primary, ipv6) = if let Some(port) = listen.strip_prefix(':') {
            let port = port
                .parse::<u16>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            (
                bind_addr(SocketAddr::from(([0, 0, 0, 0], port)))?,
                Some(bind_addr(SocketAddr::from(([0; 8], port)))?),
            )
        } else {
            let mut result = Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("{listen} resolved to no addresses"),
            ));
            for addr in listen.to_socket_addrs()? {
                result = bind_addr(addr);
                if result.is_ok() {
                    break;
                }
            }
            (result?, None)
        };
        Ok(Self {
            router,
            listeners: Mutex::new(Some((primary, ipv6))),
        })
    }
}

fn bind_addr(addr: SocketAddr) -> io::Result<StdTcpListener> {
    let bind = || -> io::Result<StdTcpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&addr.into())?;
        socket.listen(libc::SOMAXCONN)?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    };
    bind().map_err(|e| io::Error::new(e.kind(), format!("bind L4 listener {addr}: {e}")))
}

#[async_trait]
impl BackgroundService for L4AcceptService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let (primary, ipv6) = self.listeners.lock().unwrap().take().unwrap();
        let listeners = TcpListener::from_std(primary)
            .and_then(|primary| Ok((primary, ipv6.map(TcpListener::from_std).transpose()?)));
        let (primary, ipv6) = listeners.unwrap_or_else(|e| {
            tracing::error!("Failed to register bound L4 listeners: {e}");
            std::process::exit(1);
        });

        tracing::info!(listen = %self.router.load().listen, "L4 SNI split listening");
        let active = Arc::new(AtomicU32::new(0));
        loop {
            let accept = tokio::select! {
                _ = shutdown.changed() => break,
                result = primary.accept() => result,
                result = async {
                    match &ipv6 {
                        Some(listener) => listener.accept().await,
                        None => std::future::pending().await,
                    }
                } => result,
            };
            match accept {
                Ok((stream, peer)) => {
                    let snap = self.router.load_full();
                    if active.load(Ordering::Relaxed) >= snap.max_connections {
                        tracing::debug!(peer = %peer, limit = snap.max_connections, "L4 connection limit reached");
                        continue;
                    }
                    // The single accept loop is the only writer that increments the count.
                    active.fetch_add(1, Ordering::Relaxed);
                    let admission = ActiveConnection(active.clone());
                    tokio::spawn(async move {
                        let _admission = admission;
                        if let Err(e) = handle_conn(stream, &snap).await {
                            tracing::debug!(peer = %peer, "L4 connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("L4 accept error: {e}");
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            }
        }
        tracing::info!("Shutting down L4 accept loop");
    }
}

struct ActiveConnection(Arc<AtomicU32>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_conn(stream: TcpStream, snap: &L4Router) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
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
        HelloPeek::NonTls | HelloPeek::Malformed => snap.decide_non_tls(),
        HelloPeek::Incomplete => snap.decide_unknown(),
        HelloPeek::Closed => L4Decision::Close,
    };

    match decision {
        L4Decision::Close => Ok(()),
        L4Decision::Https => https_handoff::handoff_loopback(
            stream,
            &snap.https_loopback,
            Duration::from_secs(snap.https_connect_timeout_secs),
            Duration::from_secs(snap.https_idle_timeout_secs),
        )
        .await
        .map(|_| ()),
        L4Decision::Reality(target) => {
            let connect_timeout = Duration::from_secs(target.connect_timeout_secs);
            let idle = Duration::from_secs(target.idle_timeout_secs);
            let upstream = tokio::time::timeout(connect_timeout, TcpStream::connect(&target.local))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reality local connect"))??;
            let _ = upstream.set_nodelay(true);
            copy_bidirectional_idle(stream, upstream, idle)
                .await
                .map(|_| ())
        }
    }
}
