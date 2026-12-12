//! HTTPS handoff: loopback forward to the existing Pingora HTTPS listener.

use crate::config::L4HttpsHandoff;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::pipe::copy_bidirectional_idle;

/// Forward a raw client TCP stream to the HTTPS loopback listener.
pub async fn handoff_loopback(
    client: TcpStream,
    loopback_addr: &str,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> std::io::Result<(u64, u64)> {
    let upstream = timeout(connect_timeout, TcpStream::connect(loopback_addr))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "https loopback connect")
        })??;
    let _ = upstream.set_nodelay(true);
    copy_bidirectional_idle(client, upstream, idle_timeout).await
}

pub fn ensure_supported(mode: L4HttpsHandoff) -> Result<(), String> {
    match mode {
        L4HttpsHandoff::Loopback => Ok(()),
        L4HttpsHandoff::InProcess => {
            Err("https_handoff in_process is not implemented; use loopback".to_string())
        }
    }
}
