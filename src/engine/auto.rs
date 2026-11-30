//! Type "Auto": every method is started side by side on the real network (Aether, Psiphon, Opera, VeePN, Tor);
//! each one that comes up is measured (ping = a warm HTTP 204 request, speed = a short plain-HTTP download, both
//! through its own SOCKS5 port) and shown to the user, who taps the one to use. The others are shut down then.
//!
//! Nothing is routed while this runs: system proxy / TUN are only set up for the method that was chosen
//! (`engine::imp::connect`), so the tests can't loop back into a tunnel.
//!
//! Tor starts after Opera and VeePN have settled: both fall back to a private Tor of their own when their API is
//! blocked, and two Tors must not share a data directory.

use super::{aether, launch_engine, store::Store, Kind, Launched, Prefs, Say};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

#[derive(Clone, PartialEq, Debug)]
pub enum State {
    Testing(String),
    /// `bps` = bytes per second (0 = the speed test got nothing, the connection still works).
    Ready { ping_ms: u64, bps: u64, detail: String },
    Failed(String),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    pub kind: Kind,
    pub state: State,
}

static ROWS: Mutex<Vec<Row>> = Mutex::new(Vec::new());
/// Engines that are up and waiting for the user's choice.
static POOL: Mutex<Vec<Launched>> = Mutex::new(Vec::new());
static PICK: Mutex<Option<Kind>> = Mutex::new(None);

pub fn rows() -> Vec<Row> {
    ROWS.lock().map(|g| g.clone()).unwrap_or_default()
}

fn set_state(kind: Kind, state: State) {
    if let Ok(mut g) = ROWS.lock() {
        match g.iter_mut().find(|r| r.kind == kind) {
            Some(r) => r.state = state,
            None => g.push(Row { kind, state }),
        }
    }
}

/// The user tapped a row.
pub fn choose(kind: Kind) {
    let ready = rows().iter().any(|r| r.kind == kind && matches!(r.state, State::Ready { .. }));
    if ready {
        if let Ok(mut g) = PICK.lock() {
            *g = Some(kind);
        }
    }
}

fn take_pick() -> Option<Kind> {
    PICK.lock().ok().and_then(|mut g| g.take())
}

/// Stops every engine that is still waiting for a choice and forgets the list.
pub async fn stop_all() {
    let pool: Vec<Launched> = POOL.lock().map(|mut g| g.drain(..).collect()).unwrap_or_default();
    for l in pool {
        l.active.stop(false).await;
    }
    if let Ok(mut g) = ROWS.lock() {
        g.clear();
    }
    let _ = take_pick();
}

fn settled(kinds: &[Kind]) -> bool {
    let r = rows();
    kinds.iter().all(|k| r.iter().find(|x| x.kind == *k).map_or(true, |x| !matches!(x.state, State::Testing(_))))
}

/// How long Auto waits for one method to come up.
const PER_METHOD: Duration = Duration::from_secs(60);

async fn one(kind: Kind, prefs: Prefs) {
    if kind == Kind::Tor {
        // wait for Opera / VeePN / Firefox (they may be using their own Tor)
        let t = Instant::now();
        while !settled(&[Kind::Opera, Kind::Veepn, Kind::Firefox]) && t.elapsed() < Duration::from_secs(150) {
            sleep(Duration::from_millis(300)).await;
        }
    }
    let store = Store::open();
    let say = move |s: String| set_state(kind, State::Testing(s));
    // One minute per method: a method that has not connected by then may never connect, and the others must not
    // wait for it. Dropping the future kills whatever it had started (every child is `kill_on_drop`).
    let launched = match timeout(PER_METHOD, launch_engine(kind, prefs, &store, &say)).await {
        Ok(r) => r,
        Err(_) => Err(format!("No connection after {} s, stopped waiting", PER_METHOD.as_secs())),
    };
    match launched {
        Ok(l) => {
            let (port, detail) = (l.port, l.note.clone());
            // no `.await` between launch and the pool: an abort can't leave a running engine nobody owns
            if let Ok(mut g) = POOL.lock() {
                g.push(l);
            }
            set_state(kind, State::Testing("Measuring ping and speed…".into()));
            let (ping, bps) = measure(port).await;
            set_state(kind, State::Ready { ping_ms: ping.unwrap_or(0), bps, detail });
        }
        Err(e) => set_state(kind, State::Failed(e)),
    }
}

/// Starts every method, then waits for the user's choice; returns the chosen engine (all others are stopped).
pub(super) async fn run(prefs: Prefs, say: Say<'_>) -> Result<Launched, String> {
    stop_all().await;
    let kinds = [Kind::Aether, Kind::Psiphon, Kind::Opera, Kind::Veepn, Kind::Firefox, Kind::Tor];
    for k in kinds {
        set_state(k, State::Testing("Starting…".into()));
    }
    let mut set = tokio::task::JoinSet::new();
    for k in kinds {
        set.spawn(one(k, prefs));
    }
    loop {
        if let Some(k) = take_pick() {
            let chosen = POOL.lock().ok().and_then(|mut g| g.iter().position(|l| l.kind == k).map(|i| g.remove(i)));
            drop(set); // stops the tests that are still running
            stop_all().await;
            return chosen.ok_or_else(|| "That connection is no longer available".to_string());
        }
        let r = rows();
        let ready = r.iter().filter(|x| matches!(x.state, State::Ready { .. })).count();
        let testing = r.iter().filter(|x| matches!(x.state, State::Testing(_))).count();
        if testing == 0 && ready == 0 {
            drop(set);
            let why: Vec<String> = r.iter().map(|x| match &x.state {
                State::Failed(e) => format!("{}: {}", x.kind.name(), e),
                _ => x.kind.name().to_string(),
            }).collect();
            stop_all().await;
            return Err(format!("None of the methods connected. {}", why.join(" · ")));
        }
        say(match (ready, testing) {
            (0, t) => format!("Testing {t} methods…"),
            (n, 0) => format!("{n} ready — tap one to connect"),
            (n, t) => format!("{n} ready, {t} still testing — tap one to connect"),
        });
        tokio::select! {
            _ = set.join_next(), if !set.is_empty() => {}
            _ = sleep(Duration::from_millis(250)) => {}
        }
    }
}

// ---------------------------------------------------------------- ping and speed

async fn socks_connect(port: u16, host: &str, dport: u16) -> Result<TcpStream, String> {
    let io = |x: std::io::Error| x.to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(io)?;
    s.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    if r != [5, 0] {
        return Err("SOCKS handshake failed".into());
    }
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&dport.to_be_bytes());
    s.write_all(&req).await.map_err(io)?;
    let mut h = [0u8; 10];
    s.read_exact(&mut h).await.map_err(io)?;
    if h[1] != 0 {
        return Err(format!("refused (code {})", h[1]));
    }
    Ok(s)
}

/// Plain HTTP (no TLS stack needed, also on Android): about 6 s of a file, speed counted from the first byte.
async fn download(port: u16, host: &str, path: &str) -> Option<u64> {
    let mut s = socks_connect(port, host, 80).await.ok()?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.ok()?;
    let mut buf = vec![0u8; 64 * 1024];
    let t = Instant::now();
    let (mut total, mut first_at, mut first_len) = (0u64, None::<Instant>, 0u64);
    loop {
        let left = Duration::from_secs(6).saturating_sub(t.elapsed());
        if left.is_zero() {
            break;
        }
        match timeout(left, s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if first_at.is_none() {
                    first_at = Some(Instant::now());
                    first_len = n as u64;
                }
                total += n as u64;
            }
            _ => break,
        }
    }
    let secs = first_at?.elapsed().as_secs_f64().max(0.3);
    let body = total.saturating_sub(first_len);
    if body < 20_000 {
        return None;
    }
    Some((body as f64 / secs) as u64)
}

async fn measure(port: u16) -> (Option<u64>, u64) {
    let mut ping = None;
    for host in ["cp.cloudflare.com", "connectivitycheck.gstatic.com"] {
        if let Ok(Ok(d)) = timeout(Duration::from_secs(8), aether::probe_once(port, host)).await {
            ping = Some(d.as_millis() as u64);
            break;
        }
    }
    let mut bps = 0;
    for (host, path) in [("cachefly.cachefly.net", "/10mb.test"), ("speedtest.tele2.net", "/10MB.zip")] {
        if let Ok(Some(b)) = timeout(Duration::from_secs(14), download(port, host, path)).await {
            bps = b;
            break;
        }
    }
    (ping, bps)
}
