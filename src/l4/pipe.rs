//! Bidirectional TCP byte pipe with a connection-wide idle timeout.

use std::io;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Propagate each EOF as a write-half shutdown and let the other direction drain.
/// Any I/O failure or a full period without forwarding bytes closes both sides.
pub async fn copy_bidirectional_idle(
    mut a: TcpStream,
    mut b: TcpStream,
    idle: Duration,
) -> io::Result<(u64, u64)> {
    let (a_read, a_write) = a.split();
    let (b_read, b_write) = b.split();
    let last_activity = Mutex::new(Instant::now());

    tokio::select! {
        result = async {
            tokio::try_join!(
                copy_direction(a_read, b_write, &last_activity),
                copy_direction(b_read, a_write, &last_activity),
            )
        } => result,
        result = wait_until_idle(&last_activity, idle) => result,
    }
}

async fn copy_direction(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    last_activity: &Mutex<Instant>,
) -> io::Result<u64> {
    let mut buf = vec![0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            writer.shutdown().await?;
            return Ok(total);
        }
        let mut bytes = &buf[..n];
        while !bytes.is_empty() {
            let written = writer.write(bytes).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            *last_activity.lock().unwrap() = Instant::now();
            total += written as u64;
            bytes = &bytes[written..];
        }
    }
}

async fn wait_until_idle(last_activity: &Mutex<Instant>, idle: Duration) -> io::Result<(u64, u64)> {
    loop {
        let last = *last_activity.lock().unwrap();
        let remaining = idle.saturating_sub(last.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "L4 connection idle",
            ));
        }
        tokio::time::sleep(remaining).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (dialer, accepted) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        )
        .unwrap();
        (dialer, accepted.0)
    }

    #[tokio::test]
    async fn observes_idle_across_both_directions_and_preserves_half_close() {
        let (mut client, a) = tcp_pair().await;
        let (mut upstream, b) = tcp_pair().await;
        let idle = Duration::from_millis(400);
        let pipe = tokio::spawn(copy_bidirectional_idle(a, b, idle));

        // One-sided progress for longer than the timeout, with both write halves open.
        for byte in 0..6 {
            upstream.write_all(&[byte]).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), byte);
            tokio::time::sleep(idle / 4).await;
        }

        client.shutdown().await.unwrap();
        assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        upstream.write_all(b"tail").await.unwrap();
        let mut tail = [0; 4];
        client.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"tail");

        let result = tokio::time::timeout(idle * 3, pipe).await.unwrap().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }
}
