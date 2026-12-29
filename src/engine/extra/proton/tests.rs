use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn server(name: &str, cc: &str, ip: &str) -> Server {
    let e = |t, ports: &[u16]| (t, ip.to_string(), ports.to_vec());
    Server {
        name: name.into(),
        country: cc.into(),
        city: String::new(),
        load: 0,
        score: 1.0,
        entries: vec![e(Transport::Udp, &[443, 88]), e(Transport::Tls, &[443]), e(Transport::Tcp, &[443])],
    }
}

#[test]
fn a_proxy_allows_only_tcp_transports() {
    assert_eq!(transports("", true), [Transport::Tls, Transport::Tcp]);
    assert_eq!(transports("udp", true), [Transport::Tls, Transport::Tcp]);
    assert_eq!(transports("tcp", false), [Transport::Tcp]);
}

#[test]
fn a_round_spreads_transports_over_servers() {
    let list = [server("a", "NL", "192.0.2.1"), server("b", "NL", "192.0.2.2"), server("c", "NL", "192.0.2.3"), server("d", "DE", "192.0.2.4")];
    let rounds = plan(&list, "NL", &transports("", false));
    assert_eq!(rounds.len(), 3);
    for r in &rounds {
        let mut names: Vec<&str> = r.iter().map(|a| a.server.as_str()).collect();
        names.sort();
        assert_eq!(names, ["a", "b", "c"]);
    }
    assert_eq!((rounds[0][0].port, rounds[1][0].port), (443, 88));
    assert_eq!(bypass_of(&list).len(), 4);
}

/// Against the stand-in Proton server of `scripts/test-proton.py`.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn live() {
    let fix = PathBuf::from(std::env::var("PROTON_TEST_DIR").expect("run scripts/test-proton.py"));
    let upstream: u16 = std::env::var("PROTON_TEST_UPSTREAM").unwrap().parse().unwrap();
    for f in ["session.json", "wg_cert.json", "servers.json"] {
        std::fs::copy(fix.join(f), dir().join(f)).unwrap();
    }
    assert!(logged_in().await);
    let list = servers().await.unwrap();
    let quiet = |m: String| println!("{m}");

    for (choice, via) in [("udp", None), ("tls", None), ("tcp", None), ("tls", Some(upstream)), ("tcp", Some(upstream))] {
        let t = bring_up(&list, "NL", choice, via, &quiet).await.unwrap_or_else(|e| panic!("{choice} {via:?}: {e}"));
        assert_eq!(t.transport.id(), choice);
        println!("ok {choice} via proxy: {}", via.is_some());
        t.stop().await;
    }
    // DE's server has no working UDP: automatic must fall through to a TCP transport
    let t = bring_up(&list, "DE", "", None, &quiet).await.unwrap();
    assert_ne!(t.transport, Transport::Udp);
    println!("ok fallback from blocked UDP: {}", t.transport.label());
    t.stop().await;

    let cfg = ProtonCfg::default();
    let mut r = start(&Store::open(), &cfg, &quiet).await.unwrap();
    opera::verify(r.port).await.unwrap();
    assert!(r.alive() && !r.bypass.is_empty());
    let port = r.port;
    let (mut r, res) = switch(&Store::open(), r, "DE").await;
    res.unwrap();
    assert_eq!((r.port, r.loc.as_str()), (port, "DE"));
    opera::verify(port).await.unwrap();
    println!("ok location switch, same port");

    // the system proxy path: engine -> meter -> HTTP gateway
    let metered = crate::engine::meter::start(port).await.unwrap();
    crate::engine::share::start(metered, false, crate::engine::share::DEFAULT_HTTP_PORT, crate::engine::share::DEFAULT_SOCKS_PORT).await.unwrap();
    let http = crate::engine::share::info().unwrap().http;
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    c.write_all(b"GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut answer = [0u8; 12];
    c.read_exact(&mut answer).await.unwrap();
    assert!(answer.ends_with(b"204"), "{}", String::from_utf8_lossy(&answer));
    crate::engine::share::stop().await;
    crate::engine::meter::stop();
    println!("ok system proxy (HTTP gateway)");
    assert!(r.alive());
    r.tunnel.take().unwrap().stop().await;
    assert!(!r.alive());

    let added = add_openvpn("NL", true).await.unwrap();
    let data = custom::load();
    let p = data.configs.iter().find(|c| c.proto == "openvpn").unwrap();
    assert!(p.ovpn_raw.contains("proto tcp") && p.ovpn_raw.contains("remote 127.0.0.1 443") && p.ovpn_raw.contains("<tls-crypt>"));
    println!("ok {added}");
}
