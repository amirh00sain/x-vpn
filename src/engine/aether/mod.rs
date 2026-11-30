//! Aether engine: Aether (github.com/CluvexStudio/Aether, a Cloudflare WARP client with WireGuard, MASQUE h3/h2,
//! ECH, obfuscation and a built-in Psiphon driver) run as a child process, exactly like Tor. It ends up as a
//! SOCKS5 listener on 127.0.0.1, so system proxy and TUN work the same as for every other engine.
//!
//! Two engine types live here:
//!   * `Instance::start`   (type "Aether"): decides between WireGuard and MASQUE (h3 / h2, with or without ECH,
//!     fragmenting, other SNI) by *racing* real tunnels on the user's network, using the endpoints the Scan tab
//!     saved. Registers itself (masque + wireguard identities) when that has not happened yet.
//!   * `Instance::start_psiphon` (type "Psiphon"): `aether --psiphon-only`; the SNI / IP lists of the Settings
//!     accordion go to Psiphon's CDN (domain-fronting) scan, and only there.
//!
//! No prompts can block a child: stdin is /dev/null and every question Aether could ask is answered by a variable.

mod bin;
pub(super) mod scan;

use super::{store::Store, AetherProto, Say};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    task::JoinHandle,
    time::{sleep, timeout},
};

pub const NOT_REGISTERED: &str = "Aether isn't registered yet and Cloudflare's API can't be reached from here. \
Connect once with another type (Tor, Opera or VeePN): Aether registers itself right after that";

/// WARP API addresses Aether talks to when it (re-)registers an identity; kept out of a TUN tunnel.
const API_IPS: [&str; 4] = ["162.159.137.105", "162.159.138.105", "104.24.4.6", "104.18.0.6"];

/// Aether's own Psiphon bootstrap deadline. Shorter than Aether's 180 s default so a shape that cannot come up
/// gives way to the other shapes quickly; the app's wait below leaves room for that deadline plus clean-up.
const PSIPHON_READY_SECS: u64 = 60;
const PSIPHON_WAIT_SECS: u64 = 80;

// ---------------------------------------------------------------- files / registration state

/// `<config>/x-vpn/aether/`: identities (`aether.toml` = WireGuard, `aether-masque.toml`), saved endpoints,
/// Psiphon's data directory.
pub(super) fn dir(store: &Store) -> PathBuf {
    let d = store.root().join("aether");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub(super) fn base_config(store: &Store) -> String {
    dir(store).join("aether.toml").to_string_lossy().into_owned()
}

fn has_file(store: &Store, name: &str) -> bool {
    std::fs::metadata(dir(store).join(name)).map(|m| m.len() > 0).unwrap_or(false)
}

pub fn has_masque(store: &Store) -> bool {
    has_file(store, "aether-masque.toml")
}

pub fn has_wg(store: &Store) -> bool {
    has_file(store, "aether.toml")
}

/// Psiphon needs no account: "registered" means its data directory has bootstrapped once (server list fetched).
pub fn psiphon_ok(store: &Store) -> bool {
    dir(store).join("psiphon.ok").exists()
}

fn mark_psiphon(store: &Store) {
    let _ = std::fs::write(dir(store).join("psiphon.ok"), "1");
}

/// What the Settings pills show.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Reg {
    pub masque: bool,
    /// WARP over WireGuard registered (the second Settings pill).
    pub wg: bool,
    pub psiphon: bool,
    /// A background registration is running right now.
    pub busy: bool,
}

pub fn status() -> Reg {
    let st = Store::open();
    Reg { masque: has_masque(&st), wg: has_wg(&st), psiphon: psiphon_ok(&st), busy: BUSY.load(Ordering::Relaxed) }
}

fn remember(store: &Store, name: &str) {
    let _ = std::fs::write(dir(store).join("last_variant.txt"), name);
}

fn remembered(store: &Store) -> Option<String> {
    std::fs::read_to_string(dir(store).join("last_variant.txt")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------- Psiphon domain-fronting lists

/// SNI names and edge IPs the user added in Settings → Psiphon. They only reach Psiphon's CDN fronting scan
/// (`AETHER_PSIPHON_CDN_SNI` / `AETHER_PSIPHON_CDN_IPS`).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Front {
    pub snis: Vec<String>,
    pub ips: Vec<String>,
}

impl Front {
    pub fn load(store: &Store) -> Front {
        let mut f = Front::default();
        for l in std::fs::read_to_string(store.root().join("psiphon_front.txt")).unwrap_or_default().lines() {
            match l.split_once(' ') {
                Some(("sni", v)) if valid_sni(v.trim()) => f.snis.push(v.trim().to_string()),
                Some(("ip", v)) if valid_ip(v.trim()) => f.ips.push(v.trim().to_string()),
                _ => {}
            }
        }
        f
    }

    pub fn save(&self, store: &Store) {
        let mut body: Vec<String> = self.snis.iter().map(|s| format!("sni {s}")).collect();
        body.extend(self.ips.iter().map(|s| format!("ip {s}")));
        let _ = std::fs::write(store.root().join("psiphon_front.txt"), body.join("\n"));
    }

    pub fn is_empty(&self) -> bool {
        self.snis.is_empty() && self.ips.is_empty()
    }
}

pub fn valid_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

pub fn valid_sni(s: &str) -> bool {
    s.len() <= 253 && s.contains('.') && !s.starts_with('.') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

// ---------------------------------------------------------------- child process

fn free_ports(n: usize) -> Vec<u16> {
    // all listeners are held until every port is known, so the ports are distinct
    let ls: Vec<std::net::TcpListener> = (0..n).filter_map(|_| std::net::TcpListener::bind("127.0.0.1:0").ok()).collect();
    ls.iter().filter_map(|l| l.local_addr().ok()).map(|a| a.port()).collect()
}

fn free_port() -> Result<u16, String> {
    free_ports(1).first().copied().ok_or_else(|| "No free local port".to_string())
}

async fn bins(store: &Store) -> Result<bin::Bins, String> {
    let root = bin::prepare(store.root()).await;
    bin::find_bins(root.as_deref())
}

type Env = Vec<(String, String)>;

fn e(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_string(), v.into())
}

/// A command with a clean `AETHER_*` environment (nothing from the outer shell leaks in), no console window
/// on Windows, no stdin (so no prompt can ever wait for an answer).
fn command(bin: &Path, env: &Env, cwd: &Path) -> Command {
    let mut cmd = Command::new(bin);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("AETHER_") {
            cmd.env_remove(&k);
        }
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    cmd
}

/// `addr_after("... edge 1.2.3.4:443 ...", "edge ")` -> 1.2.3.4
fn addr_after(line: &str, marker: &str) -> Option<IpAddr> {
    let rest = &line[line.find(marker)? + marker.len()..];
    let tok = rest.split_whitespace().next()?.trim_matches(|c| c == '"' || c == ',' || c == ';');
    tok.parse::<SocketAddr>().map(|a| a.ip()).ok().or_else(|| tok.parse::<IpAddr>().ok())
}

pub(super) struct Proc {
    child: Child,
    pub port: u16,
    log: Arc<Mutex<VecDeque<String>>>,
    /// Server / edge addresses Aether or Psiphon reported (kept outside a TUN tunnel).
    servers: Arc<Mutex<Vec<IpAddr>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

fn pump<R: AsyncRead + Unpin + Send + 'static>(r: R, log: Arc<Mutex<VecDeque<String>>>, servers: Arc<Mutex<Vec<IpAddr>>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            for m in ["using cloudflare edge ", "using forced peer ", "reached a server at "] {
                if let Some(ip) = addr_after(&l, m) {
                    if let Ok(mut g) = servers.lock() {
                        if !g.contains(&ip) {
                            g.push(ip);
                        }
                    }
                }
            }
            if let Ok(mut g) = log.lock() {
                if g.len() >= 80 {
                    g.pop_front();
                }
                g.push_back(l);
            }
        }
    })
}

impl Proc {
    fn spawn(store: &Store, bin: &Path, env: &Env, port: u16) -> Result<Proc, String> {
        let mut child = command(bin, env, &dir(store)).spawn().map_err(|x| format!("Can't start aether ({x})"))?;
        let log = Arc::new(Mutex::new(VecDeque::new()));
        let servers = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        if let Some(o) = child.stdout.take() {
            tasks.push(pump(o, log.clone(), servers.clone()));
        }
        if let Some(o) = child.stderr.take() {
            tasks.push(pump(o, log.clone(), servers.clone()));
        }
        Ok(Proc { child, port, log, servers, tasks })
    }

    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// The most useful recent line: the last `[-]` / error line, else the last line. Aether's own wrapper message
    /// ("psiphon stopped before it was ready") hides why the tunnel core died, so the latest line that came from the
    /// core itself is appended to it.
    fn problem(&self) -> String {
        let g = match self.log.lock() {
            Ok(g) => g,
            Err(_) => return "stopped".into(),
        };
        let short = |l: &str| -> String {
            let t = l.split(']').last().unwrap_or(l).trim();
            if t.chars().count() > 160 { format!("{}…", t.chars().take(160).collect::<String>()) } else { t.to_string() }
        };
        let pick = g.iter().rev().find(|l| l.contains("[-]") || l.contains("Error") || l.contains("ERROR")).or_else(|| g.back());
        let Some(l) = pick else { return "stopped without output".into() };
        let mut out = short(l);
        if l.contains("stopped before") {
            let cause = g.iter().rev().filter(|x| *x != l).find(|x| {
                let lc = x.to_ascii_lowercase();
                lc.contains("psiphon") || lc.contains("notice") || lc.contains("tunnel") || lc.contains("fail") || lc.contains("refused") || lc.contains("denied")
            });
            if let Some(c) = cause {
                out = format!("{out}; before that: {}", short(c));
            }
        }
        out
    }

    /// Writes the child's recent output next to its config (`aether/last-run.log`) so a failure can be read in full.
    fn dump(&self, store: &Store) {
        if let Ok(g) = self.log.lock() {
            let body = g.iter().cloned().collect::<Vec<_>>().join("\n");
            let _ = std::fs::write(dir(store).join("last-run.log"), body);
        }
    }

    fn servers(&self) -> Vec<IpAddr> {
        self.servers.lock().map(|g| g.clone()).unwrap_or_default()
    }

    async fn stop(mut self) {
        let _ = self.child.kill().await;
    }
}

// ---------------------------------------------------------------- readiness check

/// One plain HTTP 204 request through a SOCKS5 port, by *name* (so it also proves the proxy resolves names).
pub(super) async fn probe_once(port: u16, host: &str) -> Result<Duration, String> {
    let io = |x: std::io::Error| x.to_string();
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(io)?;
    s.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    if r != [5, 0] {
        return Err("SOCKS handshake failed".into());
    }
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.map_err(io)?;
    let mut h = [0u8; 10];
    s.read_exact(&mut h).await.map_err(io)?;
    if h[1] != 0 {
        return Err(format!("the proxy refused the stream (code {})", h[1]));
    }
    s.write_all(format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(io)?;
    let mut b = [0u8; 128];
    let n = s.read(&mut b).await.map_err(io)?;
    if String::from_utf8_lossy(&b[..n]).starts_with("HTTP/") {
        Ok(t.elapsed())
    } else {
        Err("not an HTTP answer".into())
    }
}

/// Waits until traffic really flows through the child's SOCKS port (Aether only serves after its own data-plane
/// check, so a connect that answers an HTTP request means the tunnel works). Returns the ping.
async fn wait_ready(p: &mut Proc, limit: Duration, say: Option<Say<'_>>, what: &str) -> Result<Duration, String> {
    let start = Instant::now();
    let hosts = ["cp.cloudflare.com", "connectivitycheck.gstatic.com"];
    let mut i = 0usize;
    let mut last_tick = 0u64;
    loop {
        if !p.alive() {
            return Err(p.problem());
        }
        let el = start.elapsed();
        if el >= limit {
            return Err(format!("no answer in {} s ({})", limit.as_secs(), p.problem()));
        }
        if let Some(say) = say {
            if el.as_secs() != last_tick {
                last_tick = el.as_secs();
                say(format!("{what} · {} s", last_tick));
            }
        }
        if TcpStream::connect(("127.0.0.1", p.port)).await.is_ok() {
            if let Ok(Ok(d)) = timeout(Duration::from_secs(4), probe_once(p.port, hosts[i % 2])).await {
                // Median of three warm requests: a realistic ping, not the luckiest single sample.
                let mut samples = vec![d];
                for _ in 0..2 {
                    if let Ok(Ok(x)) = timeout(Duration::from_secs(4), probe_once(p.port, hosts[i % 2])).await {
                        samples.push(x);
                    }
                }
                samples.sort();
                return Ok(samples[samples.len() / 2]);
            }
            i += 1;
        }
        sleep(Duration::from_millis(250)).await;
    }
}

// ---------------------------------------------------------------- the running engine

pub struct Instance {
    pub socks_port: u16,
    proc: Proc,
    name: String,
    pub ping_ms: u64,
    pinned: Option<IpAddr>,
    /// Tunnels this one runs through (Psiphon, or the first WARP of "WARP in WARP"); they live as long as it does.
    chain: Vec<Proc>,
}

impl Instance {
    pub fn alive(&mut self) -> bool {
        self.proc.alive()
    }

    /// Short description for the UI note.
    pub fn label(&self) -> String {
        format!("Aether · {} · {} ms", self.name, self.ping_ms)
    }

    pub fn route_name(&self) -> &str {
        &self.name
    }

    /// Everything Aether must reach *outside* a TUN tunnel: the edge / Psiphon server it uses and the WARP API.
    pub fn bypass_cidrs(&self) -> Vec<String> {
        let mut v: Vec<IpAddr> = self.pinned.into_iter().collect();
        v.extend(self.proc.servers());
        for c in &self.chain {
            v.extend(c.servers());
        }
        v.extend(API_IPS.iter().filter_map(|s| s.parse::<IpAddr>().ok()));
        let mut out: Vec<String> = Vec::new();
        for ip in v {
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
        self.proc.stop().await;
        for c in self.chain {
            c.stop().await;
        }
    }
}

// ---------------------------------------------------------------- one candidate: protocol + carrier + ECH ...

/// What a variant runs *through* (its `AETHER_UPSTREAM`).
#[derive(Clone, Debug)]
pub enum Via {
    /// Psiphon first, then WARP inside it.
    Psiphon,
    /// A first WARP tunnel, then a second WARP inside it ("WARP in WARP").
    Warp(Box<Variant>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Masque,
    Wg,
}

/// ECH resolvers tried one after another (`--ech auto` + `--ech-dns`): a plain UDP lookup is what a filter
/// poisons first, so DNS-over-HTTPS to a fixed IP (with and without another name in the ClientHello) and TCP DNS
/// come next. Whichever lets the tunnel come up is used and remembered.
pub const ECH_LIST: &[(&str, &str)] = &[
    ("ECH", "auto"),
    ("ECH·DoH CF", "https://cloudflare-dns.com/dns-query@address=1.1.1.1"),
    ("ECH·DoH Google", "https://dns.google/dns-query@address=8.8.8.8"),
    ("ECH·DoH Quad9", "https://dns.quad9.net/dns-query@address=9.9.9.9"),
    ("ECH·DoH fronted", "https://doq.dns4all.eu/dns-query@address=2.2.2.2@sni=google.com"),
    ("ECH·TCP DNS", "tcp://1.1.1.1"),
];

#[derive(Clone, Debug)]
pub struct Variant {
    pub name: String,
    pub proto: Proto,
    pub h2: bool,
    /// Pinned gateway (`ip:port`) from the Scan tab; `None` = Aether scans / quick-reconnects by itself.
    pub peer: Option<String>,
    /// `Some("auto")` or an `--ech-dns` value.
    pub ech: Option<&'static str>,
    pub sni: Option<&'static str>,
    pub fragment: bool,
    pub noize: Option<&'static str>,
    pub via: Option<Via>,
}

impl Variant {
    fn new(name: &str, proto: Proto, h2: bool, peer: Option<String>) -> Variant {
        Variant { name: name.to_string(), proto, h2, peer, ech: None, sni: None, fragment: false, noize: None, via: None }
    }

    /// `upstream` = SOCKS5 port of the parent tunnel when this variant is chained.
    fn env(&self, store: &Store, port: u16, upstream: Option<u16>) -> Env {
        let mut v = vec![
            e("AETHER_CONFIG", base_config(store)),
            e("AETHER_SOCKS", format!("127.0.0.1:{port}")),
            e("AETHER_IP", "4"),
            e("AETHER_SCAN", "balanced"),
            e("AETHER_LOG_LEVEL", "info"),
        ];
        match self.proto {
            Proto::Masque => {
                v.push(e("AETHER_PROTOCOL", "masque"));
                v.push(e("AETHER_MASQUE_HTTP2", if self.h2 { "1" } else { "0" }));
                match &self.peer {
                    Some(p) => v.push(e("AETHER_PEER", p.clone())),
                    None => v.push(e("AETHER_QUICK_RECONNECT", "1")),
                }
            }
            Proto::Wg => {
                v.push(e("AETHER_PROTOCOL", "wg"));
                match &self.peer {
                    Some(p) => v.push(e("AETHER_WG_PEER", p.clone())),
                    None => v.push(e("AETHER_QUICK_RECONNECT", "1")),
                }
            }
        }
        if let Some(spec) = self.ech {
            v.push(e("AETHER_ECH", "auto"));
            if spec != "auto" {
                v.push(e("AETHER_ECH_DNS", spec));
            }
        }
        if let Some(s) = self.sni {
            v.push(e("AETHER_MASQUE_SNI", s));
        }
        if self.fragment {
            v.push(e("AETHER_MASQUE_H2_FRAGMENT", "1"));
        }
        if let Some(n) = self.noize {
            v.push(e("AETHER_NOIZE", n));
        }
        if let Some(p) = upstream {
            v.push(e("AETHER_UPSTREAM", format!("socks5://127.0.0.1:{p}")));
        }
        v
    }
}

fn par() -> usize {
    if cfg!(target_os = "android") { 4 } else { 6 }
}

/// The plan: stages that run one after another, plus how many of the first ones are *direct* (plain WireGuard /
/// MASQUE, nothing tuned). Those come first and the connect ends at the first one that carries traffic. Only when
/// none does, the tuning stages follow: h2 with fragmenting / other SNI / ECH (every resolver of `ECH_LIST`),
/// h3 with ECH, obfuscated WireGuard, WARP in WARP, and WARP through Psiphon. Saved Scan-tab endpoints are pinned
/// when the scanner is on (and the same setups are tried again unpinned before anything gets tuned).
fn plan(store: &Store, scanner: bool, masque: bool, wg: bool, pref: AetherProto) -> (Vec<Vec<Variant>>, usize) {
    let saved = if scanner { scan::load(store) } else { scan::Saved::default() };
    let first = |l: &[scan::Found]| l.first().map(|f| f.addr.clone());
    let direct = |pinned: bool| -> Vec<Variant> {
        let pick = |l: &[scan::Found]| if pinned { first(l) } else { None };
        let mut v: Vec<Variant> = Vec::new();
        // The transport chosen by the last Connect tap goes first and alone in the direct stage, so the button
        // is a real WireGuard ↔ MASQUE switch. Everything after it is still the existing automatic tuning.
        match pref {
            AetherProto::Wg if wg => v.push(Variant::new("WireGuard", Proto::Wg, false, pick(&saved.wg))),
            AetherProto::Masque if masque => {
                v.push(Variant::new("MASQUE h3", Proto::Masque, false, pick(&saved.h3)));
                v.push(Variant::new("MASQUE h2", Proto::Masque, true, pick(&saved.h2)));
            }
            _ => {
                if wg {
                    v.push(Variant::new("WireGuard", Proto::Wg, false, pick(&saved.wg)));
                }
                if masque {
                    v.push(Variant::new("MASQUE h3", Proto::Masque, false, pick(&saved.h3)));
                    v.push(Variant::new("MASQUE h2", Proto::Masque, true, pick(&saved.h2)));
                }
            }
        }
        v
    };
    let mut stages: Vec<Vec<Variant>> = Vec::new();
    if scanner && !saved.is_empty() {
        stages.push(direct(true));
    }
    stages.push(direct(false));
    // the one that won last time goes first inside the first stage
    if let Some(last) = remembered(store) {
        if let Some(i) = stages[0].iter().position(|x| x.name == last) {
            let x = stages[0].remove(i);
            stages[0].insert(0, x);
        }
    }
    let n_direct = stages.len();
    if !masque {
        return (stages, n_direct);
    }

    let h2 = first(&saved.h2);
    let h3 = first(&saved.h3);
    let mk = |name: String, h2f: bool, ech: Option<&'static str>, sni: Option<&'static str>, frag: bool| {
        let mut v = Variant::new(&name, Proto::Masque, h2f, if h2f { h2.clone() } else { h3.clone() });
        v.ech = ech;
        v.sni = sni;
        v.fragment = frag;
        v
    };
    let mut s2 = vec![mk("MASQUE h2 + fragment".into(), true, None, None, true)];
    let mut s3 = Vec::new();
    for (i, (label, spec)) in ECH_LIST.iter().enumerate() {
        let v = mk(format!("MASQUE h2 + {label}"), true, Some(*spec), None, false);
        if i < 2 { s2.push(v) } else { s3.push(v) }
    }
    s2.push(mk("MASQUE h2 + other SNI".into(), true, None, Some("consumer-masque.cloudflareclient.com"), false));
    let mut s4 = vec![
        mk("MASQUE h3 + ECH".into(), false, Some(ECH_LIST[0].1), None, false),
        mk("MASQUE h3 + ECH·DoH CF".into(), false, Some(ECH_LIST[1].1), None, false),
        mk("MASQUE h2 + ECH + fragment".into(), true, Some(ECH_LIST[1].1), None, true),
    ];
    let mut noized = None;
    if wg {
        let mut w = Variant::new("WireGuard + gfw noize", Proto::Wg, false, first(&saved.wg));
        w.noize = Some("gfw");
        s4.push(w.clone());
        noized = Some(w);
    }
    stages.push(s2);
    stages.push(s3);
    stages.push(s4);

    // WARP in WARP: a WireGuard tunnel first (obfuscated), a MASQUE h2 tunnel inside it. The inner one runs over
    // TCP, which is what can be carried through the outer one's SOCKS5 port (WireGuard and h3 are UDP).
    if let Some(outer) = noized {
        let mut inner = mk("WARP in WARP".into(), true, None, None, false);
        inner.peer = None;
        inner.via = Some(Via::Warp(Box::new(outer)));
        stages.push(vec![inner]);
    }
    // WARP through Psiphon: Psiphon is the carrier, WARP (MASQUE h2, plain or fragmenting) runs inside it.
    let mut p1 = mk("Psiphon + MASQUE h2".into(), true, None, None, false);
    let mut p2 = mk("Psiphon + MASQUE h2 + fragment".into(), true, None, None, true);
    for p in [&mut p1, &mut p2] {
        p.peer = None;
        p.via = Some(Via::Psiphon);
    }
    stages.push(vec![p1, p2]);

    // A tuned setup that won last time is tried first among the tuning stages (it costs one race, not four).
    if let Some(last) = remembered(store) {
        let mut hit = None;
        for st in stages.iter_mut().skip(n_direct) {
            if let Some(i) = st.iter().position(|x| x.name == last) {
                hit = Some(st.remove(i));
                break;
            }
        }
        if let Some(v) = hit {
            stages.insert(n_direct, vec![v]);
        }
        stages.retain(|s| !s.is_empty());
    }
    (stages, n_direct)
}

/// Starts one Aether tunnel (behind its parent tunnel, if the setup is chained) and waits until traffic flows.
async fn run(store: &Store, v: &Variant, port: u16, secs: u64, say: Option<Say<'_>>) -> Result<Instance, String> {
    let bins = bins(store).await?;
    let mut chain: Vec<Proc> = Vec::new();
    let mut upstream: Option<u16> = None;
    match &v.via {
        Some(Via::Psiphon) => {
            let pp = free_port()?;
            let env = psiphon_env(store, &bins, &Front::load(store), "auto", pp, None)?;
            let mut p = Proc::spawn(store, &bins.aether, &env, pp)?;
            wait_ready(&mut p, Duration::from_secs(secs), None, "Psiphon").await.map_err(|x| format!("Psiphon: {x}"))?;
            mark_psiphon(store);
            upstream = Some(pp);
            chain.push(p);
        }
        Some(Via::Warp(outer)) => {
            let pp = free_port()?;
            let mut p = Proc::spawn(store, &bins.aether, &outer.env(store, pp, None), pp)?;
            wait_ready(&mut p, Duration::from_secs(secs), None, &outer.name).await.map_err(|x| format!("{}: {x}", outer.name))?;
            upstream = Some(pp);
            chain.push(p);
        }
        None => {}
    }
    // the inner tunnel only has to get through the outer one: it needs less time than the outer one did
    let inner_secs = if chain.is_empty() { secs } else { 45 };
    let mut p = Proc::spawn(store, &bins.aether, &v.env(store, port, upstream), port)?;
    let ping = wait_ready(&mut p, Duration::from_secs(inner_secs), say, &v.name).await?;
    let pinned = v.peer.as_deref().and_then(|s| s.parse::<SocketAddr>().ok()).map(|a| a.ip());
    Ok(Instance { socks_port: port, proc: p, name: v.name.clone(), ping_ms: ping.as_millis() as u64, pinned, chain })
}

/// Races the given setups side by side on the real network; the first tunnel that carries traffic wins and
/// the others are killed (their `Proc`s are dropped with the aborted tasks).
async fn race(vs: Vec<Variant>) -> Option<Instance> {
    let ports = free_ports(vs.len());
    let mut set = tokio::task::JoinSet::new();
    for (v, port) in vs.into_iter().zip(ports) {
        set.spawn(async move {
            let store = Store::open();
            let secs = if v.peer.is_some() { 22 } else { 42 };
            run(&store, &v, port, secs, None).await
        });
    }
    let mut winner = None;
    while let Some(r) = set.join_next().await {
        if let Ok(Ok(i)) = r {
            winner = Some(i);
            break;
        }
    }
    drop(set); // aborts the rest
    winner
}

impl Instance {
    /// Type "Aether": plain WireGuard / MASQUE first, straight away; when none of them carries traffic the
    /// tuning stages take over (h2 / h3 with fragmenting, SNI, ECH, WARP in WARP, WARP through Psiphon).
    pub async fn start(store: &Store, scanner: bool, pref: AetherProto, say: Say<'_>) -> Result<Instance, String> {
        cancel_prepare();
        bins(store).await?;
        if !has_masque(store) || !has_wg(store) {
            say("Registering Aether…".into());
            let _ = register(store, None, say).await;
        }
        let (m, w) = (has_masque(store), has_wg(store));
        if !m && !w {
            return Err(NOT_REGISTERED.into());
        }
        let used = if scanner && !scan::load(store).is_empty() { "saved endpoints" } else { "its own scan" };
        let (stages, n_direct) = plan(store, scanner, m, w, pref);
        for (si, stage) in stages.into_iter().enumerate() {
            for chunk in stage.chunks(par()) {
                let names: Vec<&str> = chunk.iter().map(|v| v.name.as_str()).collect();
                if si < n_direct {
                    say(format!("Connecting {} ({used})…", names.join(" · ")));
                } else {
                    say(format!("Direct setups failed, tuning: {}…", names.join(" · ")));
                }
                if let Some(inst) = race(chunk.to_vec()).await {
                    remember(store, &inst.name);
                    return Ok(inst);
                }
            }
        }
        Err("No Aether setup (WireGuard, MASQUE, ECH, fragmenting, WARP in WARP, Psiphon chain) gets through on this network".into())
    }

    /// Type "Psiphon": `aether --psiphon-only`, Psiphon picks its own locations. Domain-fronting entries from
    /// Settings go to Psiphon's CDN scan; if the automatic attempt fails and entries exist, a second attempt
    /// uses fronted meek only.
    pub async fn start_psiphon(store: &Store, say: Say<'_>) -> Result<Instance, String> {
        cancel_prepare();
        let bins = bins(store).await?;
        let front = Front::load(store);
        // CDN fronting is the shape that survives the harshest filters, so it is tried first — and all shapes
        // are raced side by side instead of one after the other, with a fresh data folder for each one.
        let modes: Vec<(&str, &'static str)> = if front.is_empty() {
            vec![("cdn", "Psiphon (CDN fronting)"), ("auto", "Psiphon"), ("direct", "Psiphon (direct)")]
        } else {
            vec![("cdn", "Psiphon (your CDN fronting)"), ("auto", "Psiphon")]
        };
        say(format!("Starting Psiphon: {} in parallel…", modes.iter().map(|(_, w)| *w).collect::<Vec<_>>().join(" · ")));
        let ports = free_ports(modes.len());
        let mut set = tokio::task::JoinSet::new();
        for ((mode, what), port) in modes.into_iter().zip(ports) {
            let env = psiphon_env(store, &bins, &front, mode, port, None)?;
            let mut p = Proc::spawn(store, &bins.aether, &env, port)?;
            set.spawn(async move {
                let result = wait_ready(&mut p, Duration::from_secs(PSIPHON_WAIT_SECS), None, what).await;
                (what.to_string(), port, p, result)
            });
        }
        let mut errors: Vec<String> = Vec::new();
        while let Some(joined) = set.join_next().await {
            let (what, port, p, result) = match joined {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("Psiphon task failed: {e}"));
                    continue;
                }
            };
            match result {
                Ok(d) => {
                    mark_psiphon(store);
                    set.abort_all();
                    return Ok(Instance { socks_port: port, proc: p, name: what, ping_ms: d.as_millis() as u64, pinned: None, chain: Vec::new() });
                }
                Err(e) => {
                    p.dump(store);
                    errors.push(format!("{what}: {e}"));
                    say(format!("{what} didn't answer; the others are still trying…"));
                }
            }
        }
        let last = errors.join(" · ");
        let low = last.to_ascii_lowercase();
        let hint = if low.contains("datastore") || low.contains("opendb") || (low.contains("timeout") && low.contains("psiphon")) {
            " Psiphon's local database could not be opened; every attempt gets a fresh data folder, so retry once more."
        } else {
            ""
        };
        Err(format!("Psiphon didn't connect ({last}).{hint} Full output: aether/last-run.log in the app's config folder"))
    }
}

/// Psiphon keeps its datastore in `AETHER_PSIPHON_DIR`. A lock left behind by a killed/crashed run (or two
/// processes sharing one folder) makes `psiphon.TryDatastoreOpenDB` time out, and `psiphon-tunnel-core` exits
/// immediately with "psiphon stopped before it was ready". Every launch therefore gets a fresh directory, and
/// directories from previous launches are removed. Attempts inside this process use distinct sub-folders, so a
/// background bootstrap and a foreground connect can never contend for the same database.
fn fresh_psiphon_dir(store: &Store) -> Result<PathBuf, String> {
    let root = dir(store).join("psiphon");
    std::fs::create_dir_all(&root).map_err(|x| format!("Can't create Psiphon's data folder {} ({x})", root.display()))?;
    let prefix = format!("run-{}-", std::process::id());
    if let Ok(rd) = std::fs::read_dir(&root) {
        for entry in rd.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && entry.file_name().to_string_lossy().starts_with("run-")
                && !entry.file_name().to_string_lossy().starts_with(&prefix)
            {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let p = root.join(format!("{prefix}{}", SEQ.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&p).map_err(|x| format!("Can't create Psiphon's data folder {} ({x})", p.display()))?;
    Ok(p)
}

fn psiphon_env(store: &Store, bins: &bin::Bins, front: &Front, mode: &str, port: u16, via: Option<u16>) -> Result<Env, String> {
    let psi = bins.psiphon.as_ref().ok_or_else(|| "Psiphon isn't in this build (psiphon-tunnel-core is missing)".to_string())?;
    let pdir = fresh_psiphon_dir(store)?;
    let mut v = vec![
        e("AETHER_CONFIG", base_config(store)),
        e("AETHER_PSIPHON", "only"),
        e("AETHER_SOCKS", format!("127.0.0.1:{port}")),
        e("AETHER_PSIPHON_BIN", psi.to_string_lossy().into_owned()),
        e("AETHER_PSIPHON_DIR", pdir.to_string_lossy().into_owned()),
        e("AETHER_PSIPHON_MODE", mode),
        e("AETHER_PSIPHON_READY_SECS", PSIPHON_READY_SECS.to_string()),
        e("AETHER_LOG_LEVEL", "info"),
    ];
    if !front.ips.is_empty() {
        v.push(e("AETHER_PSIPHON_CDN_IPS", front.ips.join(",")));
    }
    if !front.snis.is_empty() {
        v.push(e("AETHER_PSIPHON_CDN_SNI", front.snis.join(",")));
    }
    if let Some(p) = via {
        v.push(e("AETHER_UPSTREAM", format!("socks5://127.0.0.1:{p}")));
    }
    Ok(v)
}

// ---------------------------------------------------------------- registration (masque + wireguard + psiphon)

/// Extra settings tried in turn when the WARP API can't be reached directly: plain, ClientHello fragmenting,
/// ECH, both. (These apply to the calls to the API whatever the transport.)
const REG_ATTEMPTS: [&[(&str, &str)]; 4] = [
    &[],
    &[("AETHER_MASQUE_H2_FRAGMENT", "1")],
    &[("AETHER_ECH", "auto")],
    &[("AETHER_MASQUE_H2_FRAGMENT", "1"), ("AETHER_ECH", "auto")],
];

/// Registers the missing identities (`aether --register …`). With `via` (a live SOCKS5 port of another engine) the
/// API is reached through that tunnel: that is the "register right after the first connect" path.
pub(super) async fn register(store: &Store, via: Option<u16>, say: Say<'_>) -> Result<(), String> {
    let bins = bins(store).await?;
    let mut failed: Vec<&str> = Vec::new();
    for (what, flag) in [("MASQUE", "masque"), ("WireGuard", "wg")] {
        let have = |s: &Store| if flag == "masque" { has_masque(s) } else { has_wg(s) };
        if have(store) {
            continue;
        }
        say(format!("Registering {what}…"));
        for extra in REG_ATTEMPTS {
            let mut env = vec![e("AETHER_CONFIG", base_config(store)), e("AETHER_REGISTER", flag), e("AETHER_LOG_LEVEL", "info")];
            if let Some(p) = via {
                env.push(e("AETHER_UPSTREAM", format!("socks5://127.0.0.1:{p}")));
            }
            env.extend(extra.iter().map(|(k, v)| e(k, *v)));
            let mut child = match command(&bins.aether, &env, &dir(store)).spawn() {
                Ok(c) => c,
                Err(x) => return Err(format!("Can't start aether ({x})")),
            };
            let _ = timeout(Duration::from_secs(30), child.wait()).await;
            let _ = child.kill().await;
            if have(store) {
                break;
            }
        }
        if !have(store) {
            failed.push(what);
        }
    }
    if failed.is_empty() { Ok(()) } else { Err(format!("Couldn't register {}", failed.join(" and "))) }
}

static BUSY: AtomicBool = AtomicBool::new(false);
static PREP: Mutex<Option<tokio::task::AbortHandle>> = Mutex::new(None);

struct BusyGuard;
impl BusyGuard {
    fn new() -> Self {
        BUSY.store(true, Ordering::Relaxed);
        BusyGuard
    }
}
impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Relaxed);
    }
}

pub fn busy() -> bool {
    BUSY.load(Ordering::Relaxed)
}

pub fn set_prep(h: tokio::task::AbortHandle) {
    if let Ok(mut g) = PREP.lock() {
        *g = Some(h);
    }
}

/// Stops a background registration (a connect needs the data directories and the CPU).
pub fn cancel_prepare() {
    if let Ok(mut g) = PREP.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
    BUSY.store(false, Ordering::Relaxed);
}

/// Background job: registers whatever is missing (MASQUE + WireGuard identities, Psiphon's first bootstrap).
/// Runs at the first launch and again right after a successful connect with any engine (`via` = that engine's
/// SOCKS5 port), because the first direct attempt may have been blocked.
pub async fn prepare(via: Option<u16>) {
    let store = Store::open();
    let _guard = BusyGuard::new();
    let Ok(bins) = bins(&store).await else { return };
    if !has_masque(&store) || !has_wg(&store) {
        let _ = register(&store, via, &|_| {}).await;
    }
    if !psiphon_ok(&store) && bins.psiphon.is_some() {
        let Ok(port) = free_port() else { return };
        let Ok(env) = psiphon_env(&store, &bins, &Front::load(&store), "auto", port, via) else { return };
        if let Ok(mut p) = Proc::spawn(&store, &bins.aether, &env, port) {
            if wait_ready(&mut p, Duration::from_secs(PSIPHON_WAIT_SECS), None, "").await.is_ok() {
                mark_psiphon(&store);
            }
            p.stop().await;
        }
    }
}
