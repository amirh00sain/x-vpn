use super::*;
use serde_json::json;

fn list() -> Value {
    json!({
        "options": { "outbounds": [
            { "type": "shadowsocks", "tag": "a", "server": "192.0.2.1", "server_port": 443, "method": "chacha20-ietf-poly1305", "password": "p" },
            { "type": "samizdat", "tag": "b", "server": "192.0.2.2", "server_port": 443 },
            { "type": "vless", "tag": "c", "server": "192.0.2.3", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
              "tls": { "enabled": true, "reality": { "enabled": true } } },
            { "type": "direct", "tag": "direct" },
            { "type": "trojan", "tag": "hidden", "server": "192.0.2.4", "server_port": 443, "password": "p", "tls": { "enabled": true } }
        ]},
        "non_selectable_outbounds": ["hidden"],
        "outbound_locations": { "a": { "country_code": "nl" } }
    })
}

#[test]
fn only_servers_we_can_speak_to_are_used() {
    let (servers, total) = servers_of(&list());
    assert_eq!(total, 3);
    assert_eq!(servers.len(), 1);
    assert_eq!((servers[0].tag.as_str(), servers[0].cc.as_str()), ("a", "NL"));
}

/// Real servers (Xray, ss-server) started by `scripts/test-lantern.py`, which passes their list here.
#[tokio::test]
#[ignore]
async fn live() {
    let dir = std::path::PathBuf::from(std::env::var("LANTERN_TEST_DIR").expect("run scripts/test-lantern.py"));
    let config: Value = serde_json::from_slice(&std::fs::read(dir.join("list.json")).unwrap()).unwrap();
    let upstream: u16 = std::env::var("LANTERN_TEST_UPSTREAM").unwrap().parse().unwrap();
    let (mut servers, total) = servers_of(&config);
    assert_eq!(servers.len(), total, "every test server must be understood");
    for s in &mut servers {
        s.addrs = tokio::net::lookup_host((s.host.as_str(), s.port)).await.unwrap().collect();
    }
    for via in [None, Some(upstream)] {
        for s in &servers {
            probe(s, via).await.unwrap_or_else(|e| panic!("{} (via {via:?}): {e}", s.tag));
            // 1 MiB both ways, across many AEAD chunks
            let mut c = proto::connect(s, via, "127.0.0.1", 18081).await.unwrap();
            let sent: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
            let (mut r, mut w) = tokio::io::split(&mut c);
            let mut got = vec![0u8; sent.len()];
            let (a, b) = tokio::join!(async { w.write_all(&sent).await?; w.flush().await }, r.read_exact(&mut got));
            a.unwrap();
            b.unwrap_or_else(|e| panic!("{}: {e}", s.tag));
            assert_eq!(got, sent, "{}", s.tag);
            println!("ok {} via {via:?}", s.tag);
        }
    }
    // the whole engine: rank, local SOCKS5 port, location switch, stop
    let ranked = rank(servers, None).await;
    assert!(!ranked.is_empty());
    let pool = Arc::new(Pool { servers: ranked.into_iter().map(|(s, _)| s).collect(), current: AtomicUsize::new(0), upstream: None });
    let engine = Instance::open(pool, Duration::from_millis(1)).await.unwrap();
    crate::engine::opera::verify(engine.socks_port).await.unwrap();
    for l in engine.locations() {
        engine.select_location(&l.id);
        assert_eq!(engine.current_location(), l.id);
        crate::engine::opera::verify(engine.socks_port).await.unwrap();
    }
    assert!(!engine.bypass_cidrs().is_empty());
    // as the inbound of a chain the relay port becomes our own: the engine must not dial through itself
    crate::engine::relay::set_hop(Some(engine.socks_port));
    let through_self = timeout(Duration::from_secs(10), crate::engine::opera::verify(engine.socks_port)).await;
    crate::engine::relay::set_hop(None);
    through_self.expect("the engine dialled through itself").unwrap();
    // what the system proxy uses: engine -> meter -> the HTTP gateway
    let metered = crate::engine::meter::start(engine.socks_port).await.unwrap();
    crate::engine::share::start(metered, false, crate::engine::share::DEFAULT_HTTP_PORT, crate::engine::share::DEFAULT_SOCKS_PORT).await.unwrap();
    let http = crate::engine::share::info().expect("the gateway is up").http;
    let mut c = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    c.write_all(b"GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut answer = [0u8; 12];
    c.read_exact(&mut answer).await.unwrap();
    assert!(answer.ends_with(b"204"), "HTTP proxy: {}", String::from_utf8_lossy(&answer));
    crate::engine::share::stop().await;
    crate::engine::meter::stop();
    println!("ok system proxy (HTTP gateway)");

    let port = engine.socks_port;
    engine.stop().await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
}
