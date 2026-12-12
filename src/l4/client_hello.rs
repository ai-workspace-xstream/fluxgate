//! Peek TLS ClientHello and extract SNI without consuming socket bytes.

use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Outcome of a ClientHello peek.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloPeek {
    /// SNI host_name found (already lowercased, trailing dot stripped).
    Sni(String),
    /// Valid ClientHello but no server_name extension / empty list.
    NoSni,
    /// First byte is not TLS handshake (0x16), or clearly not a ClientHello.
    NonTls,
    /// Timed out or exceeded max size before a complete ClientHello.
    Incomplete,
    /// Length fields / structure invalid.
    Malformed,
}

/// Peek the TCP stream until a ClientHello is complete (or limits hit), then
/// parse SNI. Uses TcpStream::peek, so the bytes remain available for
/// subsequent reads / passthrough.
pub async fn peek_client_hello_sni(
    stream: &TcpStream,
    timeout: Duration,
    max_bytes: usize,
) -> HelloPeek {
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; max_bytes.clamp(512, 16 * 1024)];

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return HelloPeek::Incomplete;
        }

        let n = match tokio::time::timeout(remaining, stream.peek(&mut buf)).await {
            Ok(Ok(0)) => return HelloPeek::Incomplete,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return HelloPeek::Incomplete,
            Err(_) => return HelloPeek::Incomplete,
        };

        match try_parse_sni(&buf[..n]) {
            ParseProgress::NeedMore => {
                if n >= max_bytes || n >= buf.len() {
                    return HelloPeek::Incomplete;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
            ParseProgress::Done(peek) => return peek,
        }
    }
}

#[derive(Debug)]
enum ParseProgress {
    NeedMore,
    Done(HelloPeek),
}

fn try_parse_sni(data: &[u8]) -> ParseProgress {
    if data.is_empty() {
        return ParseProgress::NeedMore;
    }
    if data[0] != 0x16 {
        return ParseProgress::Done(HelloPeek::NonTls);
    }

    let mut handshake = Vec::new();
    let mut offset = 0usize;
    let mut saw_complete = false;

    while offset < data.len() {
        if data.len() - offset < 5 {
            return ParseProgress::NeedMore;
        }
        let content_type = data[offset];
        if content_type != 0x16 {
            if handshake.is_empty() {
                return ParseProgress::Done(HelloPeek::NonTls);
            }
            return ParseProgress::Done(HelloPeek::Malformed);
        }
        let record_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        let record_end = offset + 5 + record_len;
        if record_end > data.len() {
            return ParseProgress::NeedMore;
        }
        handshake.extend_from_slice(&data[offset + 5..record_end]);
        offset = record_end;

        if handshake.len() >= 4 {
            let msg_type = handshake[0];
            if msg_type != 0x01 {
                return ParseProgress::Done(HelloPeek::NonTls);
            }
            let msg_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if handshake.len() >= 4 + msg_len {
                saw_complete = true;
                handshake.truncate(4 + msg_len);
                break;
            }
        }
    }

    if !saw_complete {
        return ParseProgress::NeedMore;
    }

    ParseProgress::Done(parse_client_hello_body(&handshake))
}

fn parse_client_hello_body(hs: &[u8]) -> HelloPeek {
    if hs.len() < 4 || hs[0] != 0x01 {
        return HelloPeek::NonTls;
    }
    let body = &hs[4..];
    let mut i = 0usize;

    if body.len() < 34 {
        return HelloPeek::Malformed;
    }
    i += 34;

    if i >= body.len() {
        return HelloPeek::Malformed;
    }
    let sid_len = body[i] as usize;
    i += 1;
    if i + sid_len > body.len() {
        return HelloPeek::Malformed;
    }
    i += sid_len;

    if i + 2 > body.len() {
        return HelloPeek::Malformed;
    }
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if i + cs_len > body.len() {
        return HelloPeek::Malformed;
    }
    i += cs_len;

    if i >= body.len() {
        return HelloPeek::Malformed;
    }
    let comp_len = body[i] as usize;
    i += 1;
    if i + comp_len > body.len() {
        return HelloPeek::Malformed;
    }
    i += comp_len;

    if i == body.len() {
        return HelloPeek::NoSni;
    }
    if i + 2 > body.len() {
        return HelloPeek::Malformed;
    }
    let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if i + ext_len > body.len() {
        return HelloPeek::Malformed;
    }
    let exts = &body[i..i + ext_len];
    extract_sni(exts)
}

fn extract_sni(exts: &[u8]) -> HelloPeek {
    let mut i = 0usize;
    while i + 4 <= exts.len() {
        let typ = u16::from_be_bytes([exts[i], exts[i + 1]]);
        let len = u16::from_be_bytes([exts[i + 2], exts[i + 3]]) as usize;
        i += 4;
        if i + len > exts.len() {
            return HelloPeek::Malformed;
        }
        let data = &exts[i..i + len];
        i += len;

        if typ == 0x0000 {
            if data.len() < 2 {
                return HelloPeek::Malformed;
            }
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            if 2 + list_len > data.len() {
                return HelloPeek::Malformed;
            }
            let mut j = 2usize;
            let end = 2 + list_len;
            while j + 3 <= end {
                let name_type = data[j];
                let name_len = u16::from_be_bytes([data[j + 1], data[j + 2]]) as usize;
                j += 3;
                if j + name_len > end {
                    return HelloPeek::Malformed;
                }
                if name_type == 0 {
                    let raw = match std::str::from_utf8(&data[j..j + name_len]) {
                        Ok(s) => s,
                        Err(_) => return HelloPeek::Malformed,
                    };
                    let normalized = normalize_sni(raw);
                    if normalized.is_empty() || !is_plausible_hostname(&normalized) {
                        return HelloPeek::Malformed;
                    }
                    return HelloPeek::Sni(normalized);
                }
                j += name_len;
            }
            return HelloPeek::NoSni;
        }
    }
    HelloPeek::NoSni
}

fn normalize_sni(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_plausible_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Build a minimal TLS ClientHello (record + handshake) for tests.
pub fn build_client_hello_for_test(sni: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    if let Some(name) = sni {
        let host = name.as_bytes();
        let mut sni_list = Vec::new();
        sni_list.push(0);
        sni_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(host);
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(&sni_list);
        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let len = body.len();
    handshake.push(((len >> 16) & 0xff) as u8);
    handshake.push(((len >> 8) & 0xff) as u8);
    handshake.push((len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sni() {
        let hello = build_client_hello_for_test(Some("Example.COM."));
        match try_parse_sni(&hello) {
            ParseProgress::Done(HelloPeek::Sni(s)) => assert_eq!(s, "example.com"),
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn parses_no_sni() {
        let hello = build_client_hello_for_test(None);
        match try_parse_sni(&hello) {
            ParseProgress::Done(HelloPeek::NoSni) => {}
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn non_tls() {
        match try_parse_sni(b"GET / HTTP/1.1\r\n") {
            ParseProgress::Done(HelloPeek::NonTls) => {}
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn truncated_needs_more() {
        let hello = build_client_hello_for_test(Some("a.example.com"));
        let partial = &hello[..hello.len() / 2];
        match try_parse_sni(partial) {
            ParseProgress::NeedMore => {}
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn split_across_records() {
        let hello = build_client_hello_for_test(Some("split.example.com"));
        assert_eq!(hello[0], 0x16);
        let hs = &hello[5..];
        let mid = hs.len() / 2;
        let mut combined = Vec::new();
        for chunk in [&hs[..mid], &hs[mid..]] {
            combined.push(0x16);
            combined.extend_from_slice(&[0x03, 0x03]);
            combined.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            combined.extend_from_slice(chunk);
        }
        match try_parse_sni(&combined) {
            ParseProgress::Done(HelloPeek::Sni(s)) => assert_eq!(s, "split.example.com"),
            other => panic!("unexpected {:?}", other),
        }
    }
}
