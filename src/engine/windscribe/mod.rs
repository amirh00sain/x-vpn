// SPDX-License-Identifier: GPL-3.0-or-later
//! The Windscribe type: the user's own account, over Windscribe's HTTPS proxies (port 443). The account side is
//! `api.rs`; here: login, the saved session, server tests and the local SOCKS5 port (TCP only).

mod api;

use crate::engine::{opera::tls, relay, Loc, Say};
use api::DataCenter;
use base64::Engine as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use tokio_rustls::client::TlsStream;

pub use api::Captcha;

/// What is kept between runs. The account password is never saved.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    username: String,
    hash: String,
    proxy_user: String,
    proxy_pass: String,
    plan: String,
    servers: Vec<DataCenter>,
}

fn file() -> PathBuf {
    super::store::Store::open().root().join("windscribe.json")
}

fn load() -> Saved {
    std::fs::read(file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(s: &Saved) -> Result<(), String> {
    use std::io::Write as _;
    let b = serde_json::to_vec(s).map_err(|e| e.to_string())?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(file()).and_then(|mut f| f.write_all(&b)).map_err(|e| format!("Can't save the session ({e})"))
}

/// The UI's calls run on the engine's runtime (the UI executor has no sockets or timers on every platform).
async fn on_rt<T: Send + 'static>(f: impl Future<Output = Result<T, String>> + Send + 'static) -> Result<T, String> {
    super::rt().spawn(f).await.map_err(|e| e.to_string())?
}

/// `(user name, plan text)` of the saved session.
pub fn account() -> Option<(String, String)> {
    let s = load();
    (!s.hash.is_empty()).then_some((s.username, s.plan))
}

pub enum Login {
    Done,
    Puzzle { token: String, captcha: Captcha },
}

pub async fn login(user: String, pass: String, code: String) -> Result<Login, String> {
    on_rt(async move {
        let (token, captcha) = api::auth_token(&user, &pass).await?;
        if let Some(captcha) = captcha {
            return Ok(Login::Puzzle { token, captcha });
        }
        finish(&user, &pass, &token, None, &code).await?;
        Ok(Login::Done)
    })
    .await
}

/// After the user moved the puzzle piece themselves.
pub async fn solve(user: String, pass: String, code: String, token: String, x: i32, xs: Vec<i32>, ys: Vec<i32>) -> Result<(), String> {
    on_rt(async move { finish(&user, &pass, &token, Some((x, xs, ys)), &code).await }).await
}

async fn finish(user: &str, pass: &str, token: &str, solution: Option<(i32, Vec<i32>, Vec<i32>)>, code: &str) -> Result<(), String> {
    let sess = api::create_session(user, pass, token, solution, code).await?;
    let (proxy_user, proxy_pass) = api::credentials(&sess.hash).await?;
    let servers = api::servers(&sess).await.unwrap_or_default();
    let username = if sess.username.is_empty() { user.to_string() } else { sess.username.clone() };
    save(&Saved { username, hash: sess.hash.clone(), proxy_user, proxy_pass, plan: plan(&sess), servers })
}

fn plan(s: &api::Session) -> String {
    let name = if s.premium { "Pro" } else { "Free" };
    if s.traffic_max < 0.0 {
        format!("{name} · unlimited data")
    } else {
        format!("{name} · {:.2} of {:.0} GB used", s.traffic_used / 1e9, s.traffic_max / 1e9)
    }
}

pub async fn logout() -> Result<(), String> {
    on_rt(async {
        let s = load();
        if !s.hash.is_empty() {
            let _ = api::delete_session(&s.hash).await;
        }
        match std::fs::remove_file(file()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    })
    .await
}

/// Fresh account data, credentials and server list; the cached ones when the API can't be reached.
async fn refresh() -> Result<Saved, String> {
    let mut s = load();
    if s.hash.is_empty() {
        return Err("Log in to Windscribe first (Settings → Windscribe)".into());
    }
    let fresh = async {
        let sess = api::session(&s.hash).await?;
        let creds = api::credentials(&sess.hash).await?;
        let servers = api::servers(&sess).await?;
        Ok::<_, api::Error>((sess, creds, servers))
    };
    match fresh.await {
        Ok((sess, (u, p), servers)) => {
            s.plan = plan(&sess);
            (s.proxy_user, s.proxy_pass, s.servers) = (u, p, servers);
            save(&s)?;
        }
        Err(api::Error::Network(e)) if !s.servers.is_empty() => {
            crate::applog::warn("windscribe", format!("API unreachable, using the saved server list ({e})"));
        }
        Err(e) => return Err(e.into()),
    }
    Ok(s)
}

#[derive(Clone)]
struct Server {
    cc: String,
    city: String,
    host: String,
    addr: SocketAddr,
    ping: Duration,
}

async fn open_tls(s: &Server, upstream: Option<u16>) -> Result<TlsStream<TcpStream>, String> {
    let name = ServerName::try_from(s.host.clone()).map_err(|e| e.to_string())?;
    tls::connect_direct(upstream, s.addr, tls::std_config(), name, 8).await
}

/// TLS to the proxy, then `CONNECT`. Returns the stream and whatever followed the answer's headers.
async fn connect(s: &Server, upstream: Option<u16>, auth: &str, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
    let mut t = open_tls(s, upstream).await?;
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
    let e = |x: std::io::Error| x.to_string();
    let work = async {
        t.write_all(req.as_bytes()).await.map_err(e)?;
        t.flush().await.map_err(e)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let code = String::from_utf8_lossy(&buf[..end]).split_whitespace().nth(1).unwrap_or("").to_string();
                return match code.as_str() {
                    "200" => Ok(buf.split_off(end + 4)),
                    "407" => Err("the proxy refused the credentials (407)".to_string()),
                    c => Err(format!("the proxy answered {c} for {target}")),
                };
            }
            let n = t.read(&mut chunk).await.map_err(e)?;
            if n == 0 || buf.len() > 8192 {
                return Err("bad answer from the proxy".to_string());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };
    let early = timeout(Duration::from_secs(10), work).await.map_err(|_| "the proxy didn't answer".to_string())??;
    Ok((t, early))
}

/// An HTTP 204 page through the server: proves the credentials and the way out.
async fn probe(s: &Server, upstream: Option<u16>, auth: &str) -> Result<(), String> {
    let work = async {
        let host = "cp.cloudflare.com";
        let (mut t, _) = connect(s, upstream, auth, host, 80).await?;
        t.write_all(format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        t.flush().await.map_err(|e| e.to_string())?;
        let mut b = [0u8; 12];
        t.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        if b.ends_with(b"204") { Ok(()) } else { Err("unexpected answer".to_string()) }
    };
    timeout(Duration::from_secs(10), work).await.map_err(|_| "timed out".to_string())?
}

/// TLS handshake time to every data center, fastest first. A plain TCP connect can be answered locally by a
/// filter; a verified handshake needs the real server.
async fn rank(dcs: Vec<DataCenter>, upstream: Option<u16>) -> Vec<Server> {
    let limit = Arc::new(Semaphore::new(16));
    let mut set = JoinSet::new();
    for dc in dcs {
        let limit = limit.clone();
        set.spawn(async move {
            let _permit = limit.acquire_owned().await.ok()?;
            for host in dc.hosts.iter().take(2) {
                let lookup = tokio::net::lookup_host((host.as_str(), 443));
                let Ok(Ok(addrs)) = timeout(Duration::from_secs(4), lookup).await else { continue };
                let Some(addr) = addrs.into_iter().find(SocketAddr::is_ipv4) else { continue };
                let mut s = Server { cc: dc.cc.clone(), city: dc.city.clone(), host: host.clone(), addr, ping: Duration::ZERO };
                let t = Instant::now();
                if open_tls(&s, upstream).await.is_ok() {
                    s.ping = t.elapsed();
                    return Some(s);
                }
            }
            None
        });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut ok = Vec::new();
    while let Ok(Some(r)) = tokio::time::timeout_at(deadline, set.join_next()).await {
        if let Ok(Some(s)) = r {
            ok.push(s);
        }
    }
    ok.sort_by_key(|s| s.ping);
    ok
}

struct Pool {
    /// Fastest first.
    servers: Vec<Server>,
    current: AtomicUsize,
    auth: RwLock<String>,
    /// The relay / chain inbound at the time of the start (see `lantern::Pool`).
    upstream: Option<u16>,
}

impl Pool {
    fn current(&self) -> &Server {
        &self.servers[self.current.load(Ordering::Relaxed) % self.servers.len()]
    }

    fn auth(&self) -> String {
        self.auth.read().map(|a| a.clone()).unwrap_or_default()
    }
}

fn basic(s: &Saved) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", s.proxy_user, s.proxy_pass))
}

pub struct Instance {
    pub socks_port: u16,
    pool: Arc<Pool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Instance {
    pub async fn start(say: Say<'_>) -> Result<Instance, String> {
        let upstream = relay::port();
        say("Signing in to Windscribe…".into());
        let saved = refresh().await?;
        let auth = basic(&saved);
        say(format!("Testing {} Windscribe locations…", saved.servers.len()));
        let mut servers = rank(saved.servers, upstream).await;
        let mut last = String::from("no server answered");
        let mut good = None;
        for (i, s) in servers.iter().take(6).enumerate() {
            match probe(s, upstream, &auth).await {
                Ok(()) => {
                    good = Some(i);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let Some(good) = good else {
            return Err(format!("Windscribe's servers didn't carry traffic ({last})"));
        };
        servers.drain(..good);
        let pool = Arc::new(Pool { servers, current: AtomicUsize::new(0), auth: RwLock::new(auth), upstream });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("Can't open the local proxy port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let tasks = vec![tokio::spawn(serve(listener, pool.clone())), tokio::spawn(watch(pool.clone()))];
        Ok(Instance { socks_port, pool, tasks })
    }

    pub fn alive(&self) -> bool {
        self.tasks.iter().all(|t| !t.is_finished())
    }

    pub fn label(&self) -> String {
        let s = self.pool.current();
        format!("Windscribe · {} {} · {} ms", s.cc.to_uppercase(), s.city, s.ping.as_millis())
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

    /// The fastest server of that country takes over.
    pub fn select_location(&self, id: &str) {
        if let Some(i) = self.pool.servers.iter().position(|s| s.cc == id) {
            self.pool.current.store(i, Ordering::Relaxed);
        }
    }

    /// What TUN mode must keep outside the tunnel.
    pub fn bypass_cidrs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in &self.pool.servers {
            if let IpAddr::V4(a) = s.addr.ip() {
                let c = format!("{a}/32");
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        }
        out
    }

    pub async fn stop(self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Tests the server in use every minute; after two failures renews the credentials and moves to the next one.
async fn watch(pool: Arc<Pool>) {
    let mut failed = 0;
    loop {
        sleep(Duration::from_secs(60)).await;
        let at = pool.current.load(Ordering::Relaxed);
        match probe(pool.current(), pool.upstream, &pool.auth()).await {
            Ok(()) => failed = 0,
            Err(e) => {
                failed += 1;
                if failed >= 2 {
                    crate::applog::warn("windscribe", format!("The server stopped answering ({e}), trying the next one"));
                    if let Ok(s) = refresh().await {
                        if let Ok(mut a) = pool.auth.write() {
                            *a = basic(&s);
                        }
                    }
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
async fn client(mut c: TcpStream, pool: Arc<Pool>) -> std::io::Result<()> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await?;
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await?;
    c.write_all(&[5, 0]).await?;
    let mut r = [0u8; 4];
    c.read_exact(&mut r).await?;
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    if r[1] != 1 {
        return c.write_all(&reply(7)).await;
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        3 => {
            let n = c.read_u8().await?;
            let mut name = vec![0u8; n as usize];
            c.read_exact(&mut name).await?;
            match String::from_utf8(name) {
                // nothing that could add lines to the CONNECT request
                Ok(s) if !s.contains(|ch: char| ch.is_control() || ch == ' ') => s,
                _ => return c.write_all(&reply(8)).await,
            }
        }
        _ => return c.write_all(&reply(8)).await,
    };
    let port = c.read_u16().await?;
    match connect(pool.current(), pool.upstream, &pool.auth(), &host, port).await {
        Ok((mut s, early)) => {
            c.write_all(&reply(0)).await?;
            c.write_all(&early).await?;
            tokio::io::copy_bidirectional(&mut c, &mut s).await?;
        }
        Err(_) => c.write_all(&reply(5)).await?,
    }
    Ok(())
}
