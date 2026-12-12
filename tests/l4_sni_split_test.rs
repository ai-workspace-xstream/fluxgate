use fluxgate::config::{load_config, L4DefaultAction, L4HttpsHandoff, L4NonTlsAction};
use fluxgate::l4::client_hello::{build_client_hello_for_test, peek_client_hello_sni, HelloPeek};
use fluxgate::l4::router::{L4Decision, L4Router};
use std::fs;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn parses_l4_split_config() {
    let dir = tempdir().unwrap();
    let conf_d = dir.path().join("conf.d");
    fs::create_dir_all(&conf_d).unwrap();

    fs::write(
        conf_d.join("l4.conf"),
        r#"
{
    l4_split {
        listen              :9443
        hello_timeout       3s
        max_client_hello    16KiB
        https_handoff       loopback
        https_loopback      127.0.0.1:8444
        https_connect_timeout 4s
        https_idle_timeout  2m
        default             https
        non_tls             close
        max_connections     100

        sni_passthrough reality_main {
            server_names    www.cloudflare.com
            local           127.0.0.1:8443
            connect_timeout 2s
            idle_timeout    1h
        }
    }
}
"#,
    )
    .unwrap();

    fs::write(
        conf_d.join("site.conf"),
        r#"
download.example.com {
    tls /tmp/cert.pem /tmp/key.pem
    respond "ok"
}
"#,
    )
    .unwrap();

    let main_file = dir.path().join("Fluxgatefile");
    fs::write(
        &main_file,
        r#"
{
    grace_period 15s
}
import conf.d/*.conf
"#,
    )
    .unwrap();

    // Static TLS paths need not exist at parse time for this test — validation
    // only warns on missing ACME/static during doctor. load_config validates L4.
    // Site tls with missing files is allowed at validate (loaded at runtime).
    let cfg = load_config(&main_file).unwrap();
    let l4 = cfg.global.l4.as_ref().unwrap();
    assert_eq!(l4.listen, ":9443");
    assert_eq!(l4.hello_timeout_secs, 3);
    assert_eq!(l4.max_client_hello, 16 * 1024);
    assert_eq!(l4.https_handoff, L4HttpsHandoff::Loopback);
    assert_eq!(l4.https_loopback, "127.0.0.1:8444");
    assert_eq!(l4.https_connect_timeout_secs, 4);
    assert_eq!(l4.https_idle_timeout_secs, 120);
    assert_eq!(l4.default_action, L4DefaultAction::Https);
    assert_eq!(l4.non_tls, L4NonTlsAction::Close);
    assert_eq!(l4.rules.len(), 1);
    assert_eq!(l4.rules[0].server_names, vec!["www.cloudflare.com"]);
    assert_eq!(l4.rules[0].local, "127.0.0.1:8443");
    assert_eq!(l4.rules[0].idle_timeout_secs, 3600);

    let router = L4Router::compile(&cfg).unwrap();
    match router.decide_sni(Some("www.cloudflare.com")) {
        L4Decision::Reality(t) => assert_eq!(t.local, "127.0.0.1:8443"),
        other => panic!("{:?}", other),
    }
    assert_eq!(
        router.decide_sni(Some("download.example.com")),
        L4Decision::Https
    );
}

#[test]
fn rejects_sni_overlap_with_https_site() {
    let dir = tempdir().unwrap();
    let main_file = dir.path().join("Fluxgatefile");
    fs::write(
        &main_file,
        r#"
{
    l4_split {
        listen :443
        https_loopback 127.0.0.1:8444
        sni_passthrough reality_main {
            server_names download.example.com
            local 127.0.0.1:8443
        }
    }
}

download.example.com {
    tls /tmp/cert.pem /tmp/key.pem
    respond "ok"
}
"#,
    )
    .unwrap();

    let err = load_config(&main_file).unwrap_err().to_string();
    assert!(
        err.contains("overlaps HTTPS") || err.contains("overlap"),
        "unexpected err: {}",
        err
    );
}

#[test]
fn rejects_in_process_handoff() {
    let dir = tempdir().unwrap();
    let main_file = dir.path().join("Fluxgatefile");
    fs::write(
        &main_file,
        r#"
{
    l4_split {
        listen :443
        https_handoff in_process
        https_loopback 127.0.0.1:8444
        sni_passthrough reality_main {
            server_names www.cloudflare.com
            local 127.0.0.1:8443
        }
    }
}

download.example.com {
    tls /tmp/cert.pem /tmp/key.pem
    respond "ok"
}
"#,
    )
    .unwrap();

    let err = load_config(&main_file).unwrap_err().to_string();
    assert!(
        err.contains("in_process") || err.contains("not implemented"),
        "{}",
        err
    );
}

#[tokio::test]
async fn peek_sni_over_tcp_leaves_all_fragments_available() {
    let mut hello = build_client_hello_for_test(Some("Peek.Example.com."));
    let mut handshake = hello.split_off(5);
    // Append a large padding extension. Its two records exceed the old 16 KiB cap.
    const PADDING: usize = 17_000;
    const EXT_LENGTH_OFFSET: usize = 45;
    let extensions = u16::from_be_bytes([
        handshake[EXT_LENGTH_OFFSET],
        handshake[EXT_LENGTH_OFFSET + 1],
    ]);
    handshake[EXT_LENGTH_OFFSET..EXT_LENGTH_OFFSET + 2]
        .copy_from_slice(&(extensions + 4 + PADDING as u16).to_be_bytes());
    handshake.extend_from_slice(&[0, 21]);
    handshake.extend_from_slice(&(PADDING as u16).to_be_bytes());
    handshake.resize(handshake.len() + PADDING, 0);
    let len = ((handshake.len() - 4) as u32).to_be_bytes();
    handshake[1..4].copy_from_slice(&len[1..]);
    hello.clear();
    for fragment in handshake.chunks(16 * 1024) {
        hello.extend_from_slice(&[0x16, 0x03, 0x01]);
        hello.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        hello.extend_from_slice(fragment);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload = hello.clone();

    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&payload[..7]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        s.write_all(&payload[7..]).await.unwrap();
    });

    let (mut stream, _) = listener.accept().await.unwrap();
    let peek = peek_client_hello_sni(&stream, Duration::from_secs(2), 16 * 1024).await;
    assert_eq!(peek, HelloPeek::Incomplete);
    let peek = peek_client_hello_sni(&stream, Duration::from_secs(2), 32 * 1024).await;
    assert_eq!(peek, HelloPeek::Sni("peek.example.com".into()));
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, hello);
    client.await.unwrap();
}

#[test]
fn validates_l4_routing_and_bindings() {
    let dir = tempdir().unwrap();
    let main_file = dir.path().join("Fluxgatefile");
    let valid = r#"
{
    l4_split {
        listen :443
        https_loopback 127.0.0.1:8444
        sni_passthrough reality_main {
            server_names front.example.com
            local 127.0.0.1:8443
        }
    }
}

*.cdn.example.com:443 {
    tls /tmp/cert.pem /tmp/key.pem
    respond "ok"
}
"#;
    fs::write(&main_file, valid).unwrap();
    assert_eq!(
        L4Router::compile(&load_config(&main_file).unwrap())
            .unwrap()
            .decide_sni(Some("edge.cdn.example.com")),
        L4Decision::Https
    );
    for (old, new, expected) in [
        ("front.example.com", "EDGE.cdn.example.com.", "overlaps HTTPS"),
        ("front.example.com", "*.example.com", "invalid server_name"),
        ("front.example.com", "front.example.com FRONT.EXAMPLE.COM.", "Duplicate SNI"),
        ("127.0.0.1:8444", "0.0.0.0:8444", "numeric loopback"),
        ("127.0.0.1:8444", "127.0.0.1:443", "distinct ports"),
        ("127.0.0.1:8443", "127.0.0.1:443", "conflicts with a Fluxgate listener"),
        ("127.0.0.1:8443", "/tmp/xray.sock", "numeric loopback"),
        ("local 127.0.0.1:8443", "local 127.0.0.1:8443\n            swarm_spillover {\n                enabled true\n            }", "unsupported in single-node mode"),
    ] {
        fs::write(&main_file, valid.replace(old, new)).unwrap();
        let error = load_config(&main_file).unwrap_err().to_string();
        assert!(error.contains(expected), "{new}: {error}");
    }
}
