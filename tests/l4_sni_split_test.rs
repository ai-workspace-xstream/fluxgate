use fluxgate::config::{load_config, L4DefaultAction, L4HttpsHandoff, L4NonTlsAction};
use fluxgate::l4::client_hello::{build_client_hello_for_test, peek_client_hello_sni, HelloPeek};
use fluxgate::l4::router::{L4Decision, L4Router};
use std::fs;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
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
async fn peek_sni_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hello = build_client_hello_for_test(Some("Peek.Example.com."));

    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&hello).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let (stream, _) = listener.accept().await.unwrap();
    let peek = peek_client_hello_sni(&stream, Duration::from_secs(2), 16 * 1024).await;
    assert_eq!(peek, HelloPeek::Sni("peek.example.com".into()));
    // Bytes must still be readable after peek
    let mut buf = vec![0u8; 8];
    let n = stream.peek(&mut buf).await.unwrap();
    assert!(n >= 1);
    assert_eq!(buf[0], 0x16);
    let _ = client.await;
}
