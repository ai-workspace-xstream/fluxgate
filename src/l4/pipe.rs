//! Bidirectional TCP byte pipe with optional idle timeout.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Pipe bytes in both directions until either side EOF or idle timeout.
/// Half-close is propagated: when one side EOF, the other direction is shut down.
pub async fn copy_bidirectional_idle(
    mut a: TcpStream,
    mut b: TcpStream,
    idle: Duration,
) -> std::io::Result<(u64, u64)> {
    let (mut a_read, mut a_write) = a.split();
    let (mut b_read, mut b_write) = b.split();

    let a_to_b = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = match timeout(idle, a_read.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "idle")),
            };
            timeout(idle, b_write.write_all(&buf[..n]))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle"))??;
            total += n as u64;
        }
        let _ = b_write.shutdown().await;
        Ok::<u64, std::io::Error>(total)
    };

    let b_to_a = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = match timeout(idle, b_read.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "idle")),
            };
            timeout(idle, a_write.write_all(&buf[..n]))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle"))??;
            total += n as u64;
        }
        let _ = a_write.shutdown().await;
        Ok::<u64, std::io::Error>(total)
    };

    let (r1, r2) = tokio::join!(a_to_b, b_to_a);
    Ok((r1.unwrap_or(0), r2.unwrap_or(0)))
}
