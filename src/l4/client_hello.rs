//! Peek TLS ClientHello and extract SNI without consuming socket bytes.

use std::time::Duration;
use tokio::net::TcpStream;

/// Outcome of a ClientHello peek.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloPeek {
    /// SNI host_name found (already lowercased, trailing dot stripped).
    Sni(String),
    /// Valid ClientHello without a server_name extension.
    NoSni,
    /// First byte is not TLS handshake (0x16), or clearly not a ClientHello.
    NonTls,
    /// Timed out or exceeded max size before a complete ClientHello.
    Incomplete,
    /// Length fields / structure invalid.
    Malformed,
    /// The peer disconnected before the first bytes, or the socket failed.
    Closed,
}

/// Peek the TCP stream until a ClientHello is complete (or limits hit), then
/// parse SNI. Uses TcpStream::peek, so the bytes remain available for
/// subsequent reads / passthrough.
pub async fn peek_client_hello_sni(
    stream: &TcpStream,
    timeout: Duration,
    max_bytes: usize,
) -> HelloPeek {
    tokio::time::timeout(timeout, peek_until_classified(stream, max_bytes))
        .await
        .unwrap_or(HelloPeek::Incomplete)
}

async fn peek_until_classified(stream: &TcpStream, max_bytes: usize) -> HelloPeek {
    if max_bytes == 0 {
        return HelloPeek::Incomplete;
    }
    // A partial peek leaves the socket readable. Retry quickly when the prefix grows
    // and back off when it stalls, without consuming the bytes that must be relayed.
    let mut buf = vec![0u8; max_bytes];
    let mut last_len = 0;
    let mut retry = Duration::from_millis(1);
    loop {
        let n = match stream.peek(&mut buf).await {
            Ok(0) | Err(_) => return HelloPeek::Closed,
            Ok(n) => n,
        };

        if n != last_len {
            if let ParseProgress::Done(outcome) = try_parse_sni(&buf[..n]) {
                return outcome;
            }
            if n == max_bytes {
                return HelloPeek::Incomplete;
            }
            last_len = n;
            retry = Duration::from_millis(1);
        }
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(Duration::from_millis(8));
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
        if record_len == 0 || record_len > 16 * 1024 {
            return ParseProgress::Done(HelloPeek::Malformed);
        }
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
    if sid_len > 32 || i + sid_len > body.len() {
        return HelloPeek::Malformed;
    }
    i += sid_len;

    if i + 2 > body.len() {
        return HelloPeek::Malformed;
    }
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if cs_len == 0 || cs_len & 1 != 0 || i + cs_len > body.len() {
        return HelloPeek::Malformed;
    }
    i += cs_len;

    if i >= body.len() {
        return HelloPeek::Malformed;
    }
    let comp_len = body[i] as usize;
    i += 1;
    if comp_len == 0 || i + comp_len > body.len() {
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
    if i + ext_len != body.len() {
        return HelloPeek::Malformed;
    }
    let exts = &body[i..i + ext_len];
    extract_sni(exts)
}

fn extract_sni(exts: &[u8]) -> HelloPeek {
    let mut i = 0usize;
    let mut sni = None;
    while i < exts.len() {
        if i + 4 > exts.len() {
            return HelloPeek::Malformed;
        }
        let typ = u16::from_be_bytes([exts[i], exts[i + 1]]);
        let len = u16::from_be_bytes([exts[i + 2], exts[i + 3]]) as usize;
        i += 4;
        if i + len > exts.len() {
            return HelloPeek::Malformed;
        }
        let data = &exts[i..i + len];
        i += len;

        if typ == 0x0000 {
            if sni.is_some() || data.len() < 5 {
                return HelloPeek::Malformed;
            }
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            if 2 + list_len != data.len() || data[2] != 0 {
                return HelloPeek::Malformed;
            }
            let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
            if 5 + name_len != data.len() {
                return HelloPeek::Malformed;
            }
            let Ok(raw) = std::str::from_utf8(&data[5..]) else {
                return HelloPeek::Malformed;
            };
            let normalized = normalize_sni(raw);
            if !is_plausible_hostname(&normalized) {
                return HelloPeek::Malformed;
            }
            sni = Some(normalized);
        }
    }
    sni.map_or(HelloPeek::NoSni, HelloPeek::Sni)
}

pub(crate) fn normalize_sni(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

pub(crate) fn is_plausible_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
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
    fn rejects_inconsistent_records_and_extensions() {
        let hello = build_client_hello_for_test(Some("valid.example"));
        let extensions = &hello[52..];
        assert_eq!(
            extract_sni(extensions),
            HelloPeek::Sni("valid.example".into())
        );

        let mut duplicate = extensions.repeat(2);
        assert_eq!(extract_sni(&duplicate), HelloPeek::Malformed);
        duplicate.truncate(extensions.len());
        duplicate.push(0);
        assert_eq!(extract_sni(&duplicate), HelloPeek::Malformed);

        let mut invalid_record = hello;
        invalid_record[3..5].copy_from_slice(&16385u16.to_be_bytes());
        assert!(matches!(
            try_parse_sni(&invalid_record),
            ParseProgress::Done(HelloPeek::Malformed)
        ));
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
