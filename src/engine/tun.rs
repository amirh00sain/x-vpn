//! TUN mode on desktop. Creating a TUN device and changing routes needs administrator rights, so that part
//! runs in a small elevated helper (`helper/`, tun2proxy inside). This module
//!   * works out which addresses must bypass the tunnel (Tor's own connections to its bridge / guards),
//!   * launches the helper and talks to it over a loopback control socket,
//!   * tests the finished tunnel end to end, and tears it down.
//! Closing the control socket (also when this app crashes) makes the helper restore routes and exit.

use super::{bridges::Bridge, helper, store::Store, tor::Instance, Say};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    process::Child,
    time::{sleep, timeout},
};

pub struct Session {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    _child: Child,
    kill_switch: bool,
    dead: bool,
}

impl Session {
    /// False once the helper said `DEAD` (tun2proxy ended) or closed the control socket. Never blocks.
    pub fn healthy(&mut self) -> bool {
        if self.dead {
            return false;
        }
        let mut buf = [0u8; 64];
        match self.r.get_ref().try_read(&mut buf) {
            Ok(0) => self.dead = true,
            Ok(n) => {
                if String::from_utf8_lossy(&buf[..n]).contains("DEAD") {
                    self.dead = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => self.dead = true,
        }
        !self.dead
    }
}

/// What the end-to-end test of the finished tunnel looks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verify {
    /// Tor: also ask check.torproject.org (it must not say `IsTor:false`).
    Tor,
    /// Any other engine: just prove that traffic and name resolution go through the tunnel.
    Generic,
}

fn cidr(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v) => format!("{v}/32"),
        std::net::IpAddr::V6(v) => format!("{v}/128"),
    }
}

/// `host[:port]` of a `key=https://host[:port]/path` token in a bridge line.
fn url_host(line: &str, key: &str) -> Option<String> {
    let v = line.split_whitespace().find_map(|t| t.strip_prefix(key))?;
    let h = v.split("://").nth(1).unwrap_or(v).split('/').next()?;
    Some(h.to_string())
}

async fn resolve(hosts: Vec<String>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        let target = if h.contains(':') { h.clone() } else { format!("{h}:443") };
        let addrs = tokio::net::lookup_host(target.clone())
            .await
            .map_err(|e| format!("Can't resolve {h} ({e})"))?;
        for a in addrs {
            let c = cidr(a.ip());
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    if out.is_empty() {
        Err("no addresses to keep outside the tunnel".into())
    } else {
        Ok(out)
    }
}

/// Addresses Tor itself talks to. They must keep using the normal route, otherwise Tor's traffic would
/// enter the tunnel, reach our SOCKS port and loop. Computed while Tor is up and the tunnel is not.
pub async fn bypass_list(bridge: &Option<Bridge>, inst: &Instance) -> Result<Vec<String>, String> {
    let Some(b) = bridge else {
        return inst
            .guard_ips()
            .await
            .map_err(|e| format!("Can't tell which relays Tor uses, so TUN can't keep them outside the tunnel ({e})"));
    };
    match b.transport.as_str() {
        "vanilla" | "obfs4" | "scramblesuit" => {
            // The primary plus the fail-over bridges in this Tor's torrc: Tor may switch to any of them.
            let list: Vec<&Bridge> = if inst.bridges.is_empty() { vec![b] } else { inst.bridges.iter().collect() };
            let mut out: Vec<String> = Vec::new();
            for x in list {
                let t = x.probe_target().ok_or("the bridge line has no address")?;
                let sa: std::net::SocketAddr = t.parse().map_err(|_| format!("bad bridge address {t}"))?;
                let c = cidr(sa.ip());
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            Ok(out)
        }
        "webtunnel" => resolve(url_host(&b.line, "url=").into_iter().collect()).await,
        "meek_lite" => {
            let hosts: Vec<String> = [url_host(&b.line, "url="), url_host(&b.line, "front=")].into_iter().flatten().collect();
            resolve(hosts).await
        }
        t => Err(format!("{t} can't be kept outside a TUN tunnel on desktop — use the system proxy mode")),
    }
}

fn token() -> String {
    use std::{
        collections::hash_map::RandomState,
        hash::{BuildHasher, Hasher},
    };
    let mut s = String::new();
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i ^ u64::from(std::process::id()));
        s.push_str(&format!("{:016x}", h.finish()));
    }
    s
}

/// `GET` over a plain TCP connection (address or `host:port`), returns the first bytes of the answer.
async fn get(target: &str, host: &str, path: &str) -> Result<Vec<u8>, String> {
    let e = |x: std::io::Error| x.to_string();
    let mut s = TcpStream::connect(target).await.map_err(e)?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .map_err(e)?;
    let mut body = Vec::new();
    (&mut s).take(16 * 1024).read_to_end(&mut body).await.map_err(e)?;
    Ok(body)
}

fn is_http(b: &[u8]) -> bool {
    b.starts_with(b"HTTP/")
}

/// tun2proxy's virtual DNS hands out addresses from 198.18.0.0/15.
fn is_virtual(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[0] == 198 && (v.octets()[1] & 0xFE) == 18)
}

fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_unspecified() || v.is_link_local() || v.octets()[0] == 0,
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified(),
    }
}

/// Stage 1 — traffic: connect to fixed public IPs (no DNS involved) and see an HTTP answer. This only
/// works if packets reach tun2proxy, go on to the engine's SOCKS port and out through the engine.
/// All targets are tried AT THE SAME TIME and the first HTTP answer wins: through Tor the first stream of a
/// fresh circuit can take 10+ s, and trying the targets one after the other (8 s each) used to burn the
/// whole budget on slow-but-working Tor circuits.
async fn stage_traffic(say: Say<'_>) -> Result<(), String> {
    const TARGETS: [(&str, &str); 4] = [("1.1.1.1:80", "1.1.1.1"), ("8.8.8.8:80", "8.8.8.8"), ("9.9.9.9:80", "9.9.9.9"), ("208.67.222.222:80", "208.67.222.222")];
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut last = String::from("no answer");
    let mut round = 0u32;
    while Instant::now() < deadline {
        let mut set = tokio::task::JoinSet::new();
        for (t, h) in TARGETS {
            set.spawn(async move {
                match timeout(Duration::from_secs(15), get(t, h, "/")).await {
                    Ok(Ok(b)) if is_http(&b) => Ok(()),
                    Ok(Ok(_)) => Err(format!("{t} answered with something that isn't HTTP")),
                    Ok(Err(e)) => Err(format!("{t}: {e}")),
                    Err(_) => Err(format!("{t}: timed out")),
                }
            });
        }
        while let Some(r) = set.join_next().await {
            match r {
                Ok(Ok(())) => return Ok(()), // dropping the set aborts the other attempts
                Ok(Err(e)) => last = e,
                Err(e) => last = e.to_string(),
            }
        }
        round += 1;
        say(format!("Testing the tunnel… traffic (try {})", round + 1));
        sleep(Duration::from_secs(1)).await;
    }
    Err(format!(
        "The tunnel is up but traffic doesn't get through it ({last}). The engine's SOCKS port isn't carrying data, or the engine's own connection is being routed into the tunnel."
    ))
}

/// Stage 2 — names: the system resolver must be answered by the tunnel's virtual DNS. Returns a warning
/// when the name resolved but not through the tunnel (DNS leak), an error when it can't resolve at all or
/// got a private address (a typical censor / router block page).
async fn stage_dns(name: &str) -> Result<Option<String>, String> {
    let r = timeout(Duration::from_secs(10), tokio::net::lookup_host(format!("{name}:80"))).await;
    let ips: Vec<IpAddr> = match r {
        Ok(Ok(it)) => it.map(|a| a.ip()).collect(),
        Ok(Err(e)) => return Err(format!("Name resolution doesn't work through the tunnel ({e})")),
        Err(_) => return Err("Name resolution timed out: DNS queries aren't reaching the tunnel".into()),
    };
    if ips.is_empty() {
        return Err("Name resolution returned no address".into());
    }
    if ips.iter().any(is_virtual) {
        return Ok(None);
    }
    if ips.iter().all(is_private) {
        return Err(format!(
            "System DNS bypasses the tunnel and answered with {} (a block page or the router). Names would not work.",
            ips[0]
        ));
    }
    Ok(Some(" · DNS isn't going through the tunnel (possible leak)".into()))
}

/// The only page-stage result that is fatal: the check page explicitly says we are not on Tor.
const NOT_TOR: &str = "the check page says traffic isn't going through Tor";

/// Runs `fut` and keeps the status line moving (one tick per second) so a slow stage never looks frozen.
async fn ticking<T>(say: Say<'_>, label: &str, fut: impl std::future::Future<Output = T>) -> T {
    let ticker = async {
        let mut n = 0u32;
        loop {
            sleep(Duration::from_secs(1)).await;
            n += 1;
            say(format!("Testing the tunnel… {label} ({n}s)"));
        }
    };
    tokio::select! {
        r = fut => r,
        _ = ticker => unreachable!(),
    }
}

/// Stage 3 — the engine-specific page, by name.
async fn stage_page(kind: Verify) -> Result<(), String> {
    match kind {
        Verify::Tor => {
            let b = get("check.torproject.org:80", "check.torproject.org", "/api/ip").await?;
            if super::socks::verdict(&b) {
                Ok(())
            } else {
                Err(NOT_TOR.into())
            }
        }
        Verify::Generic => {
            for (t, h, p) in [("cp.cloudflare.com:80", "cp.cloudflare.com", "/generate_204"), ("connectivitycheck.gstatic.com:80", "connectivitycheck.gstatic.com", "/generate_204")] {
                if let Ok(Ok(b)) = timeout(Duration::from_secs(12), get(t, h, p)).await {
                    if is_http(&b) {
                        return Ok(());
                    }
                }
            }
            Err("test pages didn't answer by name".into())
        }
    }
}

fn log_line(store: &Store, t0: Instant, m: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(store.root().join("tun-test.log")) {
        let _ = writeln!(f, "[{:>5.1}s] {m}", t0.elapsed().as_secs_f32());
    }
}

/// After a failed traffic stage: does the engine still work when asked directly on its SOCKS port?
/// That separates "the engine's own connection now loops into the tunnel" from "packets never reach the engine".
async fn engine_direct(kind: Verify, port: u16) -> bool {
    match kind {
        Verify::Tor => timeout(Duration::from_secs(25), super::socks::check(port)).await.map(|r| r.is_ok()).unwrap_or(false),
        Verify::Generic => timeout(Duration::from_secs(25), super::opera::verify(port)).await.map(|r| r.is_ok()).unwrap_or(false),
    }
}

/// Runs the three stages and says which one is running (with the seconds spent), so a failure names the
/// broken part instead of leaving the UI on a vague "testing". Every step is also written to `tun-test.log`
/// in the config folder. The whole test is capped by `start()` so it can never hang the UI.
///
/// Traffic and names must work (they prove the tunnel carries data and resolves names through the engine).
/// The final page check is only fatal when the page explicitly says "not Tor"; if it merely can't be reached
/// (a slow exit, the page being blocked) the tunnel is kept and a note is added.
async fn selftest(kind: Verify, port: u16, store: &Store, say: Say<'_>) -> Result<String, String> {
    let t0 = Instant::now();
    let log_path = store.root().join("tun-test.log");
    let _ = std::fs::remove_file(&log_path);
    let fail = |m: String| -> String { format!("{m} (details: {})", log_path.display()) };
    log_line(store, t0, &format!("start, engine SOCKS port {port}, kind {kind:?}"));

    // Stage 1: traffic.
    say("Testing the tunnel… traffic".into());
    if let Err(e) = ticking(say, "traffic", stage_traffic(say)).await {
        log_line(store, t0, &format!("traffic stage FAILED: {e}"));
        say("Testing the tunnel… asking the engine directly".into());
        let ok = engine_direct(kind, port).await;
        log_line(store, t0, &format!("engine answers on its own SOCKS port: {ok}"));
        let why = if ok {
            "The engine works on its own, but packets from the tunnel don't reach it (routes / tun2proxy)."
        } else {
            "The engine stopped working once the tunnel came up: its own connection is probably being routed into the tunnel (bypass route not applied)."
        };
        return Err(fail(format!("{why} {e}")));
    }
    log_line(store, t0, "traffic stage ok");

    // Stage 2: names (the system resolver must be answered by the tunnel's virtual DNS).
    let name = if kind == Verify::Tor { "check.torproject.org" } else { "cp.cloudflare.com" };
    let mut warn = String::new();
    let mut last = String::new();
    let mut ok = false;
    for _ in 0..3 {
        match ticking(say, "names", stage_dns(name)).await {
            Ok(w) => {
                warn = w.unwrap_or_default();
                ok = true;
                break;
            }
            Err(e) => {
                log_line(store, t0, &format!("names stage: {e}"));
                last = e;
            }
        }
        sleep(Duration::from_secs(2)).await;
    }
    if !ok {
        return Err(fail(last));
    }
    log_line(store, t0, &format!("names stage ok{warn}"));

    // Stage 3: the engine's own check page, by name. Short budget: traffic and names already work.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last = String::from("no answer");
    while Instant::now() < deadline {
        match ticking(say, "page", timeout(Duration::from_secs(12), stage_page(kind))).await {
            Ok(Ok(())) => {
                log_line(store, t0, "page stage ok");
                return Ok(warn);
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = "timed out".into(),
        }
        log_line(store, t0, &format!("page stage: {last}"));
        if last == NOT_TOR {
            // With a DNS leak the page was looked up through the system resolver, so the answer may come from a
            // poisoned / hijacked address and says nothing about the tunnel. Cross-check on the engine itself:
            // if it really is Tor, keep the tunnel and only warn. Without a leak the verdict is trusted and fatal.
            if !warn.is_empty() && kind == Verify::Tor {
                if let Ok((_, true)) = super::socks::check(port).await {
                    log_line(store, t0, "page stage: tunnel check said not Tor, but the engine itself is Tor (DNS leak); keeping the tunnel");
                    return Ok(format!("{warn} · check page unverified through the tunnel"));
                }
            }
            return Err(fail(format!("Traffic flows, but {last}")));
        }
        sleep(Duration::from_secs(2)).await;
    }
    log_line(store, t0, &format!("page stage gave up ({last}); keeping the tunnel"));
    Ok(format!("{warn} · check page unreachable"))
}

/// A helper that was killed (SIGKILL, crash, power loss) leaves its kill-switch rules behind; they block
/// everything, including the next connection attempt.
pub fn stale_killswitch() -> bool {
    helper::stale_killswitch()
}

pub async fn cleanup_stale(store: &Store) -> Result<(), String> {
    let path = helper::locate(store.root())?;
    helper::cleanup(&path).await
}

/// Returns the session and a (possibly empty) warning to append to the status note.
pub async fn start(
    socks_port: u16,
    bypass: &[String],
    kill_switch: bool,
    verify: Verify,
    store: &Store,
    say: Say<'_>,
) -> Result<(Session, String), String> {
    let helper_path = helper::locate(store.root())?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let token = token();

    let mut args: Vec<String> = vec![
        "--control".into(),
        addr.to_string(),
        "--token".into(),
        token.clone(),
        "--socks".into(),
        socks_port.to_string(),
    ];
    for b in bypass {
        args.push("--bypass".into());
        args.push(b.clone());
    }
    if kill_switch {
        args.push("--killswitch".into());
    }

    say("Waiting for administrator permission…".into());
    let mut child = helper::spawn_elevated(&helper_path, &args)?;

    // Wait for the helper to call back (the user may take a while to answer the prompt).
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut child_done = false;
    let (mut r, w) = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            a = timeout(left, listener.accept()) => {
                let s = match a {
                    Ok(Ok((s, _))) => s,
                    Ok(Err(e)) => return Err(e.to_string()),
                    Err(_) => return Err("Timed out waiting for the administrator prompt".into()),
                };
                let (rd, wr) = s.into_split();
                let mut rd = BufReader::new(rd);
                let mut line = String::new();
                let got = timeout(Duration::from_secs(5), rd.read_line(&mut line)).await;
                if matches!(got, Ok(Ok(n)) if n > 0) && line.trim() == format!("HELLO {token}") {
                    break (rd, wr);
                }
            }
            st = child.wait(), if !child_done => {
                child_done = true;
                let ok = matches!(&st, Ok(s) if s.success());
                // pkexec only exits when the helper does; PowerShell exits right after launching it
                if !ok || cfg!(unix) {
                    return Err("Administrator permission was denied, or the TUN helper couldn't start".into());
                }
            }
        }
    };

    say("Setting up the tunnel…".into());
    let mut line = String::new();
    match timeout(Duration::from_secs(60), r.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => {}
        _ => return Err("The TUN helper didn't answer".into()),
    }
    let line = line.trim().to_string();
    if let Some(m) = line.strip_prefix("ERR ") {
        return Err(format!("TUN setup failed: {m}"));
    }
    if line != "READY" {
        return Err(format!("Unexpected answer from the TUN helper: {line}"));
    }

    let session = Session { r, w, _child: child, kill_switch, dead: false };
    // Hard cap: whatever a stage does, the UI is never left on "Testing the tunnel…" for more than ~100 s.
    let tested = match timeout(Duration::from_secs(100), selftest(verify, socks_port, store, say)).await {
        Ok(r) => r,
        Err(_) => Err(format!("The tunnel test took too long (details: {})", store.root().join("tun-test.log").display())),
    };
    match tested {
        Ok(warn) => Ok((session, warn)),
        Err(e) => {
            stop(session).await;
            Err(e)
        }
    }
}

/// Asks the helper to restore routes/DNS and waits (bounded) for its goodbye. If the helper is already
/// gone (it died, or was killed) its kill-switch rules may still be in place: remove them.
pub async fn stop(mut s: Session) {
    let _ = s.w.write_all(b"STOP\n").await;
    let _ = s.w.flush().await;
    let mut bye = false;
    {
        let wait = async {
            let mut line = String::new();
            loop {
                line.clear();
                match s.r.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.trim() == "BYE" {
                            bye = true;
                            break;
                        }
                    }
                }
            }
        };
        let _ = timeout(Duration::from_secs(15), wait).await;
    }
    if !bye && (s.kill_switch || helper::stale_killswitch()) {
        let store = Store::open();
        if let Ok(p) = helper::locate(store.root()) {
            let _ = helper::cleanup(&p).await;
        }
    }
}
