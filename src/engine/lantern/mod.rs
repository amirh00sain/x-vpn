//! The Lantern type, written in Rust: Lantern's server list (`api.rs`), its protocols (`proto.rs`) and, here, the
//! engine: every server is tested, the fastest one carries the local SOCKS5 port, with fail-over to the next.
//! It runs inside the app; no helper program and nothing to bundle.

mod api;
mod proto;

use crate::engine::{relay, Loc, Say};
use proto::{Server, Stream};
use serde_json::Value;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

struct Pool {
    /// Working servers, fastest first.
    servers: Vec<Server>,
    current: AtomicUsize,
    /// The relay / chain inbound at the time of the start. Kept, not asked again: when this engine is itself the
    /// inbound of a chain, `relay::port()` later points at our own port.
    upstream: Option<u16>,
}

impl Pool {
    fn current(&self) -> &Server {
        &self.servers[self.current.load(Ordering::Relaxed) % self.servers.len()]
    }

    /// Through the current server; when the server itself can't be reached, the next ones get a turn.
    async fn dial(&self, host: &str, port: u16) -> Result<Stream, String> {
        let start = self.current.load(Ordering::Relaxed);
        let mut last = String::from("no server");
        for i in 0..self.servers.len().min(3) {
            let at = (start + i) % self.servers.len();
            match proto::connect(&self.servers[at], self.upstream, host, port).await {
                Ok(s) => {
                    if i > 0 {
                        self.current.store(at, Ordering::Relaxed);
                    }
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

pub struct Instance {
    pub socks_port: u16,
    pool: Arc<Pool>,
    best: Duration,
    tasks: Vec<JoinHandle<()>>,
}

/// An HTTP 204 page by name through the server: proves the password, the protocol and the way out.
async fn probe(server: &Server, upstream: Option<u16>) -> Result<Duration, String> {
    let t = Instant::now();
    let work = async {
        let host = "cp.cloudflare.com";
        let mut s = proto::connect(server, upstream, host, 80).await?;
        s.write_all(format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())?;
        let mut b = [0u8; 12];
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        if b.ends_with(b"204") {
            Ok(())
        } else {
            Err("unexpected answer".to_string())
        }
    };
    timeout(Duration::from_secs(10), work).await.map_err(|_| "timed out".to_string())??;
    Ok(t.elapsed())
}

/// All servers side by side; after the first good one the others get a short grace period.
async fn rank(servers: Vec<Server>, upstream: Option<u16>) -> Vec<(Server, Duration)> {
    let mut set = JoinSet::new();
    for s in servers {
        set.spawn(async move { probe(&s, upstream).await.map(|d| (s, d)) });
    }
    let hard = tokio::time::Instant::now() + Duration::from_secs(12);
    let mut cut = hard;
    let mut ok = Vec::new();
    while let Ok(Some(r)) = tokio::time::timeout_at(cut, set.join_next()).await {
        if let Ok(Ok(good)) = r {
            ok.push(good);
            if cut == hard {
                cut = (tokio::time::Instant::now() + Duration::from_millis(1500)).min(hard);
            }
        }
    }
    ok.sort_by_key(|(_, d)| *d);
    ok
}

/// The usable servers of a list, and how many it had altogether.
fn servers_of(config: &Value) -> (Vec<Server>, usize) {
    let countries = api::countries(config);
    let hidden: Vec<&str> = config["non_selectable_outbounds"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let all: Vec<&Value> = config["options"]["outbounds"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|o| !matches!(o["type"].as_str(), Some("direct" | "block" | "selector" | "urltest" | "dns") | None))
                .filter(|o| !hidden.contains(&o["tag"].as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();
    let total = all.len() + config["options"]["endpoints"].as_array().map_or(0, Vec::len);
    let usable = all
        .into_iter()
        .filter_map(|o| proto::parse(o, countries.get(o["tag"].as_str().unwrap_or("")).cloned().unwrap_or_default()))
        .collect();
    (usable, total)
}

impl Instance {
    /// `via`: a SOCKS5 port (Tor) used only to fetch the list. The servers are reached directly, or through the
    /// relay / chain inbound when one is on.
    pub async fn start(root: &Path, via: Option<u16>, say: Say<'_>) -> Result<Instance, String> {
        let upstream = relay::port();
        say("Getting Lantern's server list…".into());
        let config = api::config(root, via).await?;
        let (mut servers, total) = servers_of(&config);
        if servers.is_empty() {
            return Err(format!(
                "Lantern gave {total} servers, none with a protocol this app speaks (Shadowsocks, Trojan, VLESS)"
            ));
        }
        if upstream.is_none() {
            for s in &mut servers {
                if let Ok(Ok(a)) = timeout(Duration::from_secs(4), tokio::net::lookup_host((s.host.as_str(), s.port))).await {
                    s.addrs = a.collect();
                }
            }
        }
        say(format!("Testing {} Lantern servers…", servers.len()));
        let ranked = rank(servers, upstream).await;
        let Some(best) = ranked.first().map(|(_, d)| *d) else {
            return Err("None of the Lantern servers carried traffic".into());
        };
        let pool = Arc::new(Pool { servers: ranked.into_iter().map(|(s, _)| s).collect(), current: AtomicUsize::new(0), upstream });
        Self::open(pool, best).await
    }

    async fn open(pool: Arc<Pool>, best: Duration) -> Result<Instance, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("Can't open the local proxy port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let serve = tokio::spawn(serve(listener, pool.clone()));
        let watch = tokio::spawn(watch(pool.clone()));
        Ok(Instance { socks_port, pool, best, tasks: vec![serve, watch] })
    }

    pub fn alive(&self) -> bool {
        self.tasks.iter().all(|t| !t.is_finished())
    }

    pub fn label(&self) -> String {
        let s = self.pool.current();
        format!("Lantern · {} {} · {} ms", s.cc, s.kind, self.best.as_millis())
    }

    pub fn locations(&self) -> Vec<Loc> {
        let mut out: Vec<Loc> = Vec::new();
        for s in &self.pool.servers {
            if !s.cc.is_empty() && !out.iter().any(|l| l.id == s.cc) {
                out.push(Loc { id: s.cc.clone(), name: crate::engine::country_name(&s.cc) });
            }
        }
        out
    }

    pub fn current_location(&self) -> String {
        self.pool.current().cc.clone()
    }

    /// The fastest server of that country takes over; open connections stay on the old one.
    pub fn select_location(&self, id: &str) {
        if let Some(i) = self.pool.servers.iter().position(|s| s.cc == id) {
            self.pool.current.store(i, Ordering::Relaxed);
        }
    }

    /// What TUN mode must keep outside the tunnel: every server fail-over may pick.
    pub fn bypass_cidrs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for ip in self.pool.servers.iter().flat_map(|s| s.addrs.iter().map(SocketAddr::ip)) {
            let c = match ip {
                IpAddr::V4(a) => format!("{a}/32"),
                IpAddr::V6(a) => format!("{a}/128"),
            };
            if !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }

    pub async fn stop(self) {
        for t in &self.tasks {
            t.abort();
        }
        sleep(Duration::from_millis(50)).await;
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// A server can stop working while still accepting TCP (Shadowsocks just goes quiet): test the one in use every
/// minute and move on when it fails twice.
async fn watch(pool: Arc<Pool>) {
    let mut failed = 0;
    loop {
        sleep(Duration::from_secs(60)).await;
        let at = pool.current.load(Ordering::Relaxed);
        match probe(pool.current(), pool.upstream).await {
            Ok(_) => failed = 0,
            Err(e) => {
                failed += 1;
                if failed >= 2 {
                    crate::applog::warn("lantern", format!("The server stopped answering ({e}), trying the next one"));
                    pool.current.store((at + 1) % pool.servers.len(), Ordering::Relaxed);
                    failed = 0;
                }
            }
        }
    }
}

async fn serve(listener: TcpListener, pool: Arc<Pool>) {
    // connections die with the engine: dropping the set aborts them
    let mut set = JoinSet::new();
    loop {
        tokio::select! {
            a = listener.accept() => {
                let Ok((c, _)) = a else { sleep(Duration::from_millis(100)).await; continue };
                let pool = pool.clone();
                set.spawn(async move { let _ = client(c, pool).await; });
            }
            Some(_) = set.join_next() => {}
        }
    }
}

/// SOCKS5 CONNECT (TCP only).
async fn client(mut c: TcpStream, pool: Arc<Pool>) -> Result<(), String> {
    let e = |x: std::io::Error| x.to_string();
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await.map_err(e)?;
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await.map_err(e)?;
    c.write_all(&[5, 0]).await.map_err(e)?;
    let mut r = [0u8; 4];
    c.read_exact(&mut r).await.map_err(e)?;
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    if r[1] != 1 {
        c.write_all(&reply(7)).await.map_err(e)?;
        return Ok(());
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a).await.map_err(e)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a).await.map_err(e)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            c.read_exact(&mut n).await.map_err(e)?;
            let mut name = vec![0u8; n[0] as usize];
            c.read_exact(&mut name).await.map_err(e)?;
            String::from_utf8(name).map_err(|x| x.to_string())?
        }
        _ => return Ok(()),
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p).await.map_err(e)?;
    match pool.dial(&host, u16::from_be_bytes(p)).await {
        Ok(mut s) => {
            c.write_all(&reply(0)).await.map_err(e)?;
            let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
        }
        Err(_) => c.write_all(&reply(5)).await.map_err(e)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests;
