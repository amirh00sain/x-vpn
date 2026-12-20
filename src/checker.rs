//! Checker tab: live checks of the connection (IP, geo, speed, latency, usage, services, leak, route, countries) and of
//! this computer (CPU, RAM, DNS), plus the Rules switch for ".ir" sites. The boxes can be moved, removed and added back
//! (Edit layout); the layout is kept in localStorage.

use crate::checkhost;
use crate::dnsset;
use crate::engine::{self, Status};
use crate::flags;
use crate::trace::{self, Hop};
use crate::Ctx;
use dioxus::prelude::*;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Samples kept for the speed chart (one per second) and the ping chart (one per ping).
const SPEED_HIST: usize = 60;
const PING_HIST: usize = 30;

const GEO_URL: &str = "https://ipwho.is/";
const V4_URL: &str = "https://api4.ipify.org";
const V6_URL: &str = "https://api6.ipify.org";
/// Reachability: a small icon of each site, fetched through the tunnel. Any HTTP success counts as reachable.
const SERVICES: [(&str, &str); 4] = [
    ("X", "https://x.com/favicon.ico"),
    ("Telegram", "https://telegram.org/favicon.ico"),
    ("Instagram", "https://www.instagram.com/favicon.ico"),
    ("YouTube", "https://www.youtube.com/favicon.ico"),
];

const I_LEFT: &str = "M15 6l-6 6 6 6";
const I_RIGHT: &str = "M9 6l6 6-6 6";
const I_CLOSE: &str = "M6 6l12 12M18 6L6 18";

/// Result of one check. `Good` = green, `Bad` = red, `Info` = neutral note, `Busy` = running.
#[derive(Clone, PartialEq, Debug)]
pub enum Ans {
    Idle,
    Busy,
    Good(String),
    Bad(String),
    Info(String),
}

/// Country and provider of the exit address (from ipwho.is, asked through the tunnel).
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Geo {
    pub ip: String,
    pub country: String,
    pub code: String,
    pub region: String,
    pub city: String,
    pub lat: f64,
    pub lon: f64,
    pub isp: String,
    pub org: String,
    pub asn: u64,
    pub domain: String,
}

/// This computer's numbers. Linux reads /proc; other systems leave them empty and the boxes say n/a.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Machine {
    pub cpu: Option<f32>,
    pub ram_used: Option<u64>,
    pub ram_total: Option<u64>,
    pub dns: Vec<String>,
}

#[derive(Clone, PartialEq, Debug)]
pub enum RouteUi {
    Idle,
    Busy,
    Done(Vec<Hop>),
    Fail(String),
}

#[derive(Clone, PartialEq, Debug)]
pub enum CheckUi {
    Idle,
    Busy,
    Done(Vec<checkhost::Row>),
    Fail(String),
}

/// The boxes of the tab. The order in the layout is the order on screen.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum BoxId {
    Status,
    Ip,
    Speed,
    Ping,
    Services,
    Leak,
    Rules,
    Dns,
    Route,
    CheckHost,
    Machine,
}

const ALL: [BoxId; 11] = [
    BoxId::Status,
    BoxId::Ip,
    BoxId::Speed,
    BoxId::Ping,
    BoxId::Services,
    BoxId::Leak,
    BoxId::Rules,
    BoxId::Dns,
    BoxId::Route,
    BoxId::CheckHost,
    BoxId::Machine,
];

impl BoxId {
    fn key(self) -> &'static str {
        match self {
            BoxId::Status => "status",
            BoxId::Ip => "ip",
            BoxId::Speed => "speed",
            BoxId::Ping => "ping",
            BoxId::Services => "services",
            BoxId::Leak => "leak",
            BoxId::Rules => "rules",
            BoxId::Dns => "dns",
            BoxId::Route => "route",
            BoxId::CheckHost => "checkhost",
            BoxId::Machine => "machine",
        }
    }

    fn from_key(s: &str) -> Option<BoxId> {
        ALL.iter().copied().find(|b| b.key() == s)
    }

    fn title(self) -> &'static str {
        match self {
            BoxId::Status => "Status",
            BoxId::Ip => "IP & country",
            BoxId::Speed => "Speed & usage",
            BoxId::Ping => "Ping & jitter",
            BoxId::Services => "Services",
            BoxId::Leak => "IP leak",
            BoxId::Rules => "Rules",
            BoxId::Dns => "DNS",
            BoxId::Route => "Route to target",
            BoxId::CheckHost => "Countries (check-host)",
            BoxId::Machine => "This computer",
        }
    }

    /// Columns of the six-column grid (2, 4 or 6).
    fn span(self) -> u8 {
        match self {
            BoxId::Status | BoxId::Speed | BoxId::Services | BoxId::Dns | BoxId::CheckHost => 4,
            BoxId::Ip | BoxId::Ping | BoxId::Leak | BoxId::Rules | BoxId::Machine => 2,
            BoxId::Route => 6,
        }
    }
}

/// Default order: wide and narrow boxes side by side, so the rows are not all the same size.
const DEFAULT_LAYOUT: [BoxId; 11] = ALL;

/// Shared handles for the checks. Every signal is `Copy`, so the board can be copied into event handlers.
#[derive(Clone, Copy)]
struct Board {
    geo: Signal<Option<Geo>>,
    v4: Signal<Ans>,
    v6: Signal<Ans>,
    leak: Signal<Ans>,
    services: Signal<Vec<(&'static str, Ans)>>,
    /// The provider of this computer's own connection (asked directly, not through the tunnel).
    real: Signal<Option<Geo>>,
    /// Bumped by every run, so results of an older run are dropped.
    gen: Signal<u64>,
}

/// Every piece of state the boxes read or change.
#[derive(Clone, Copy)]
struct Ctl {
    board: Board,
    layout: Signal<Vec<BoxId>>,
    editing: Signal<bool>,
    route_target: Signal<String>,
    route: Signal<RouteUi>,
    custom_dns: Signal<String>,
    dns_msg: Signal<String>,
    prefs: Signal<engine::Prefs>,
    checkhost: Signal<CheckUi>,
}

// ---------- machine stats ----------

/// (idle, total) of the previous CPU sample; the CPU % is the difference between two samples.
static CPU_LAST: Mutex<Option<(u64, u64)>> = Mutex::new(None);

/// CPU % from a cumulative (idle, total) pair.
fn cpu_pct(idle: u64, total: u64) -> Option<f32> {
    let mut last = CPU_LAST.lock().ok()?;
    let prev = last.replace((idle, total));
    let (pi, pt) = prev?; // first sample: nothing to compare with yet
    let dt = total.saturating_sub(pt);
    if dt == 0 {
        return Some(0.0);
    }
    Some((1.0 - idle.saturating_sub(pi) as f32 / dt as f32) * 100.0)
}

/// Linux and Android: the first line of /proc/stat.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_cpu() -> Option<f32> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let line = s.lines().next()?;
    let v: Vec<u64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 5 {
        return None;
    }
    cpu_pct(v[3] + v[4], v.iter().sum()) // idle + iowait, all
}

#[cfg(windows)]
fn read_cpu() -> Option<f32> {
    let (idle, total) = winsys::times()?;
    cpu_pct(idle, total)
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn read_cpu() -> Option<f32> {
    None
}

/// Linux and Android: MemTotal and MemAvailable from /proc/meminfo.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_mem() -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/meminfo").ok()?;
    let (mut total, mut avail) = (None, None);
    for l in s.lines() {
        let mut it = l.split_whitespace();
        match it.next() {
            Some("MemTotal:") => total = it.next().and_then(|x| x.parse::<u64>().ok()),
            Some("MemAvailable:") => avail = it.next().and_then(|x| x.parse::<u64>().ok()),
            _ => {}
        }
    }
    let t = total? * 1024;
    let a = avail? * 1024;
    Some((t.saturating_sub(a), t))
}

#[cfg(windows)]
fn read_mem() -> Option<(u64, u64)> {
    winsys::mem()
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn read_mem() -> Option<(u64, u64)> {
    None
}

/// Linux (and Android when the file is readable): nameserver lines of /etc/resolv.conf.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_dns() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("nameserver"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn read_dns() -> Vec<String> {
    Vec::new()
}

fn read_machine() -> Machine {
    let (ram_used, ram_total) = match read_mem() {
        Some((u, t)) => (Some(u), Some(t)),
        None => (None, None),
    };
    Machine { cpu: read_cpu(), ram_used, ram_total, dns: read_dns() }
}

/// Windows: memory and CPU times from kernel32 (no extra crate).
#[cfg(windows)]
mod winsys {
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }

    impl FileTime {
        fn ticks(&self) -> u64 {
            ((self.hi as u64) << 32) | self.lo as u64
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct MemStatusEx {
        len: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page: u64,
        avail_page: u64,
        total_virt: u64,
        avail_virt: u64,
        avail_ext: u64,
    }

    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemStatusEx) -> i32;
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    }

    pub fn mem() -> Option<(u64, u64)> {
        let mut m = MemStatusEx { len: std::mem::size_of::<MemStatusEx>() as u32, ..Default::default() };
        if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 {
            return None;
        }
        Some((m.total_phys.saturating_sub(m.avail_phys), m.total_phys))
    }

    /// (idle, total) in 100 ns ticks. Kernel time includes idle time, so total = kernel + user.
    pub fn times() -> Option<(u64, u64)> {
        let (mut i, mut k, mut u) = (FileTime::default(), FileTime::default(), FileTime::default());
        if unsafe { GetSystemTimes(&mut i, &mut k, &mut u) } == 0 {
            return None;
        }
        Some((i.ticks(), k.ticks() + u.ticks()))
    }
}

// ---------- parsing and small helpers ----------

fn json_str(v: &serde_json::Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// ipwho.is answer -> Geo. `None` when the service says it failed or the text is not JSON.
fn parse_geo(text: &str) -> Option<Geo> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    if v["success"].as_bool() == Some(false) {
        return None;
    }
    Some(Geo {
        ip: json_str(&v["ip"]),
        country: json_str(&v["country"]),
        code: json_str(&v["country_code"]),
        region: json_str(&v["region"]),
        city: json_str(&v["city"]),
        lat: v["latitude"].as_f64().unwrap_or(0.0),
        lon: v["longitude"].as_f64().unwrap_or(0.0),
        isp: json_str(&v["connection"]["isp"]),
        org: json_str(&v["connection"]["org"]),
        asn: v["connection"]["asn"].as_u64().unwrap_or(0),
        domain: json_str(&v["connection"]["domain"]),
    })
}

/// A plain IP address in the body of an ipify-style answer.
async fn ip_text(url: &str, direct: bool) -> Result<String, String> {
    let mut last = Err("no answer".to_string());
    for _ in 0..2 {
        match engine::probe(url.to_string(), direct, Duration::from_secs(15)).await {
            Ok(t) => {
                let s = t.trim();
                if !s.is_empty() && s.len() <= 64 && !s.contains(char::is_whitespace) {
                    return Ok(s.to_string());
                }
                last = Err("not an address".to_string());
            }
            Err(e) => last = Err(e),
        }
    }
    last
}

/// Jitter: the mean change between neighbouring ping samples, in ms.
fn jitter(v: &[u64]) -> Option<u64> {
    if v.len() < 2 {
        return None;
    }
    let d: Vec<u64> = v.windows(2).map(|w| w[0].abs_diff(w[1])).collect();
    Some(d.iter().sum::<u64>() / d.len() as u64)
}

/// SVG points for a sparkline in a `w` x `h` box; `max` is the value at the top.
fn spark(vals: &[u64], max: f64, w: f64, h: f64) -> String {
    if vals.len() < 2 {
        return String::new();
    }
    let step = w / (vals.len() - 1) as f64;
    vals.iter()
        .enumerate()
        .map(|(i, v)| format!("{:.1},{:.1}", i as f64 * step, h - (*v as f64 / max) * (h - 4.0) - 2.0))
        .collect::<Vec<_>>()
        .join(" ")
}

/// "12.3 MB" from bytes.
fn bytes_txt(n: u64) -> String {
    let b = n as f64;
    if b < 1024.0 {
        format!("{n} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", b / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB", b / 1024.0 / 1024.0 / 1024.0)
    }
}

fn parse_usage(s: &str) -> (u64, u64) {
    let mut it = s.split(',').map(|x| x.trim().parse::<u64>().ok());
    match (it.next().flatten(), it.next().flatten()) {
        (Some(u), Some(d)) => (u, d),
        _ => (0, 0),
    }
}

fn parse_layout(s: &str) -> Vec<BoxId> {
    let mut out = Vec::new();
    for k in s.split(',') {
        if let Some(b) = BoxId::from_key(k.trim()) {
            if !out.contains(&b) {
                out.push(b);
            }
        }
    }
    out
}

fn save_layout(list: &[BoxId]) {
    let keys: Vec<&str> = list.iter().map(|b| b.key()).collect();
    let _ = document::eval(&format!("localStorage.setItem('xvlayout','{}')", keys.join(",")));
}

fn txt(a: &Ans) -> String {
    match a {
        Ans::Idle => "—".into(),
        Ans::Busy => "…".into(),
        Ans::Good(s) | Ans::Bad(s) | Ans::Info(s) => s.clone(),
    }
}

fn dot(a: &Ans) -> &'static str {
    match a {
        Ans::Good(_) => "ok",
        Ans::Bad(_) => "bad",
        Ans::Busy => "busy",
        _ => "",
    }
}

/// Private, loopback and link-local addresses: the hops on this computer's own network.
fn is_private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => {
            let s = a.segments()[0];
            a.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// The headline: is the internet usable through the tunnel right now?
fn verdict(on: bool, v4: &Ans, svc: &[(&str, Ans)]) -> (&'static str, &'static str) {
    if !on {
        return ("Not connected", "");
    }
    if matches!(v4, Ans::Idle | Ans::Busy) || svc.iter().any(|(_, a)| matches!(a, Ans::Idle | Ans::Busy)) {
        return ("Checking…", "wait");
    }
    let ok = svc.iter().filter(|(_, a)| matches!(a, Ans::Good(_))).count();
    if matches!(v4, Ans::Good(_)) && ok == svc.len() {
        ("Internet works", "ok")
    } else if ok > 0 || matches!(v4, Ans::Good(_)) {
        ("Partly reachable", "wait")
    } else {
        ("No internet through the tunnel", "bad")
    }
}

/// One row of the route box, ready to show.
struct HopRow {
    n: u32,
    label: &'static str,
    kind: &'static str,
    ip: String,
    time: String,
    width: String,
}

fn hop_rows(hops: &[Hop]) -> Vec<HopRow> {
    let max = hops.iter().filter_map(|h| h.rtt).fold(1.0f64, f64::max);
    let last = hops.len().saturating_sub(1);
    let mut prev: Option<f64> = None;
    let mut isp_done = false;
    hops.iter()
        .enumerate()
        .map(|(i, h)| {
            let (kind, label) = match &h.ip {
                None => ("timeout", "No reply"),
                Some(_) if i == last => ("destination", "Destination"),
                Some(ip) if is_private(ip) => ("local", "Local network"),
                Some(_) => {
                    if isp_done {
                        ("transit", "Transit")
                    } else {
                        isp_done = true;
                        ("isp", "ISP (first public hop)")
                    }
                }
            };
            let time = match h.rtt {
                Some(r) => {
                    let d = match prev {
                        Some(p) if h.ip.is_some() => format!("  +{:.1}", (r - p).max(0.0)),
                        _ => String::new(),
                    };
                    format!("{r:.1} ms{d}")
                }
                None => "*".into(),
            };
            if let Some(r) = h.rtt {
                prev = Some(r);
            }
            HopRow {
                n: h.n,
                label,
                kind,
                ip: h.ip.clone().unwrap_or_else(|| "—".into()),
                time,
                width: format!("{:.0}%", h.rtt.unwrap_or(0.0) / max * 100.0),
            }
        })
        .collect()
}

// ---------- the checks ----------

/// Runs every check for the connection. When not connected, the results are cleared instead.
fn run_checks(b: Board, on: bool) {
    let mut gen = b.gen;
    let id = *gen.peek() + 1;
    gen.set(id);
    let (mut geo, mut v4, mut v6, mut leak, mut services) = (b.geo, b.v4, b.v6, b.leak, b.services);
    let current = move || *gen.peek() == id;

    let mut real = b.real;
    if !on {
        geo.set(None);
        real.set(None);
        v4.set(Ans::Idle);
        v6.set(Ans::Idle);
        leak.set(Ans::Idle);
        services.set(SERVICES.iter().map(|(n, _)| (*n, Ans::Idle)).collect());
        return;
    }

    geo.set(None);
    v4.set(Ans::Busy);
    v6.set(Ans::Busy);
    leak.set(Ans::Busy);
    services.set(SERVICES.iter().map(|(n, _)| (*n, Ans::Busy)).collect());

    // This computer's own provider, asked directly: the real ISP next to the exit's ISP.
    spawn(async move {
        if let Ok(t) = engine::probe(GEO_URL.to_string(), true, Duration::from_secs(20)).await {
            if let Some(g) = parse_geo(&t) {
                if current() {
                    real.set(Some(g));
                }
            }
        }
    });

    // Country and provider. The engine can take a moment after connecting, so a few tries.
    spawn(async move {
        for _ in 0..3 {
            if let Ok(t) = engine::probe(GEO_URL.to_string(), false, Duration::from_secs(20)).await {
                if let Some(g) = parse_geo(&t) {
                    if current() {
                        geo.set(Some(g));
                    }
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !current() {
                return;
            }
        }
    });

    spawn(async move {
        let r = ip_text(V4_URL, false).await;
        if current() {
            v4.set(match r {
                Ok(ip) => Ans::Good(ip),
                Err(_) => Ans::Bad("no IPv4".into()),
            });
        }
    });

    spawn(async move {
        let r = ip_text(V6_URL, false).await;
        if current() {
            v6.set(match r {
                Ok(ip) => Ans::Good(ip),
                Err(_) => Ans::Bad("no IPv6 route".into()),
            });
        }
    });

    // Leak: the address seen directly (no tunnel) against the address seen through the tunnel.
    // Caveat for TUN / OpenVPN modes: direct traffic also goes through the tunnel there, so both match.
    spawn(async move {
        let direct = ip_text(V4_URL, true).await;
        let tunnel = ip_text(V4_URL, false).await;
        if !current() {
            return;
        }
        let r = match (direct, tunnel) {
            (Ok(d), Ok(t)) if d == t => Ans::Bad("Real IP is visible".into()),
            (Ok(_), Ok(_)) => Ans::Good("Real IP is hidden".into()),
            (Err(_), _) => Ans::Info("Direct check failed".into()),
            (_, Err(_)) => Ans::Info("Tunnel check failed".into()),
        };
        leak.set(r);
    });

    // Services, one request each, timed.
    for (i, (_, url)) in SERVICES.iter().enumerate() {
        let url = url.to_string();
        spawn(async move {
            let t = Instant::now();
            let r = engine::probe(url, false, Duration::from_secs(15)).await;
            let a = match r {
                Ok(_) => Ans::Good(format!("{} ms", t.elapsed().as_millis())),
                Err(_) => Ans::Bad("unreachable".into()),
            };
            if current() {
                let mut s = services;
                let mut v = s.write();
                if let Some(row) = v.get_mut(i) {
                    row.1 = a;
                }
            }
        });
    }
}

fn run_route(ctl: Ctl, target: String) {
    let mut r = ctl.route;
    if !trace::valid_target(&target) {
        r.set(RouteUi::Fail("Not a valid address or name".into()));
        return;
    }
    r.set(RouteUi::Busy);
    spawn(async move {
        let res = tokio::task::spawn_blocking(move || trace::run(&target)).await;
        let st = match res {
            Ok(Ok(h)) => RouteUi::Done(h),
            Ok(Err(e)) => RouteUi::Fail(e),
            Err(e) => RouteUi::Fail(e.to_string()),
        };
        let mut r = ctl.route;
        r.set(st);
    });
}

fn run_checkhost(ctl: Ctl, target: String) {
    let mut c = ctl.checkhost;
    c.set(CheckUi::Busy);
    spawn(async move {
        let st = match checkhost::run(&target).await {
            Ok(rows) => CheckUi::Done(rows),
            Err(e) => CheckUi::Fail(e),
        };
        let mut c = ctl.checkhost;
        c.set(st);
    });
}

#[cfg(not(target_os = "android"))]
fn apply_dns(ctl: Ctl, servers: Vec<String>) {
    let mut m = ctl.dns_msg;
    m.set("Applying…".into());
    spawn(async move {
        let res = tokio::task::spawn_blocking(move || dnsset::apply(&servers)).await;
        let text = match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => e,
            Err(e) => e.to_string(),
        };
        let mut m = ctl.dns_msg;
        m.set(text);
    });
}

/// The Rules switch is the same switch as Settings -> Bypass .ir sites (`prefs.bypass_ir`): it is saved with the
/// other settings and applied at once to the connection that is running.
fn set_ir(ctl: Ctl, on: bool) {
    let mut prefs = ctl.prefs;
    let mut n = prefs();
    n.bypass_ir = on;
    prefs.set(n);
    crate::save(n);
    engine::apply_ir(on);
}

fn move_box(mut layout: Signal<Vec<BoxId>>, i: usize, dir: isize) {
    let n = layout.peek().len();
    let j = i as isize + dir;
    if j < 0 || j >= n as isize {
        return;
    }
    layout.write().swap(i, j as usize);
    save_layout(&layout.peek());
}

fn remove_box(mut layout: Signal<Vec<BoxId>>, id: BoxId) {
    layout.write().retain(|b| *b != id);
    save_layout(&layout.peek());
}

fn add_box(mut layout: Signal<Vec<BoxId>>, id: BoxId) {
    if !layout.peek().contains(&id) {
        layout.write().push(id);
    }
    save_layout(&layout.peek());
}

/// A small icon drawn with SVG (no emoji or text arrows).
fn ico(d: &'static str) -> Element {
    rsx! {
        svg { class: "ckico", view_box: "0 0 24 24", path { d: d } }
    }
}

// ---------- what each box shows ----------

/// Everything the boxes need, computed once per render.
#[derive(Clone)]
struct V {
    on: bool,
    label: String,
    verdict_txt: &'static str,
    verdict_cls: &'static str,
    v4: Ans,
    v6: Ans,
    leak: Ans,
    ping: Ans,
    jit: String,
    flag: String,
    country: String,
    city: String,
    isp: String,
    geo_ip: String,
    target_ip: String,
    down_txt: String,
    up_txt: String,
    life_up_txt: String,
    life_down_txt: String,
    up_pts: String,
    down_pts: String,
    ping_pts: String,
    svc: Vec<(&'static str, Ans)>,
    cpu_txt: String,
    cpu_w: String,
    ram_txt: String,
    ram_w: String,
    dns_txt: String,
    geo: Option<Geo>,
    real: Option<Geo>,
    ctl: Ctl,
}

fn box_status(v: &V) -> Element {
    let board = v.ctl.board;
    let on = v.on;
    let V { verdict_txt, verdict_cls, label, .. } = v;
    rsx! {
        h3 { "Status" }
        div { class: "big ck-{verdict_cls}", "{verdict_txt}" }
        div { class: "sub", "{label}" }
        button { class: "ckbtn", r#type: "button", onclick: move |_| run_checks(board, on), "Check again" }
    }
}

fn dash(s: &str) -> String {
    if s.is_empty() {
        "—".into()
    } else {
        s.to_string()
    }
}

fn box_ip(v: &V) -> Element {
    let V { flag, .. } = v;
    let v4t = txt(&v.v4);
    let v6t = txt(&v.v6);
    let g = v.geo.clone().unwrap_or_default();
    let real_txt = match &v.real {
        Some(r) => format!("{} · {}", dash(&r.isp), dash(&r.country)),
        None => "—".into(),
    };
    let asn_txt = if g.asn > 0 { format!("AS{}", g.asn) } else { "—".into() };
    let place = [g.city.as_str(), g.region.as_str()]
        .iter()
        .filter(|x| !x.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let coords = if g.lat != 0.0 || g.lon != 0.0 { format!("{:.3}, {:.3}", g.lat, g.lon) } else { "—".into() };
    let country = dash(&g.country);
    let isp = dash(&g.isp);
    let org = dash(&g.org);
    let domain = dash(&g.domain);
    let place = dash(&place);
    rsx! {
        h3 { "IP & country" }
        div { class: "ckrow",
            span { class: "ckflag", dangerous_inner_html: flag.clone() }
            span { class: "big", "{country}" }
        }
        div { class: "ckrow", span { "IPv4" } span { "{v4t}" } }
        div { class: "ckrow", span { "IPv6" } span { "{v6t}" } }
        div { class: "ckrow", span { "Exit ISP" } span { "{isp}" } }
        div { class: "ckrow", span { "Organization" } span { "{org}" } }
        div { class: "ckrow", span { "ASN" } span { "{asn_txt}" } }
        div { class: "ckrow", span { "Domain" } span { "{domain}" } }
        div { class: "ckrow", span { "ISP location" } span { "{place}" } }
        div { class: "ckrow", span { "Coordinates" } span { "{coords}" } }
        div { class: "ckrow", span { "Your real ISP" } span { "{real_txt}" } }
        div { class: "sub ck-note", "Location is from the IP address (accurate to the city, not the street)." }
    }
}

fn box_speed(v: &V) -> Element {
    let V { down_txt, up_txt, life_down_txt, life_up_txt, down_pts, up_pts, .. } = v;
    rsx! {
        h3 { "Speed & usage" }
        div { class: "ckrow", span { "Download" } span { "{down_txt}" } }
        div { class: "ckrow", span { "Upload" } span { "{up_txt}" } }
        svg { class: "ckchart", view_box: "0 0 300 70", preserve_aspect_ratio: "none",
            polyline { points: "{down_pts}", stroke: "var(--green)" }
            polyline { points: "{up_pts}", stroke: "var(--acc)" }
        }
        div { class: "ckrow", span { "Total VPN download" } span { "{life_down_txt}" } }
        div { class: "ckrow", span { "Total VPN upload" } span { "{life_up_txt}" } }
    }
}

fn box_ping(v: &V) -> Element {
    let V { jit, ping_pts, .. } = v;
    let pt = txt(&v.ping);
    rsx! {
        h3 { "Ping & jitter" }
        div { class: "big", "{pt}" }
        div { class: "ckrow", span { "Jitter" } span { "{jit}" } }
        svg { class: "ckchart ck-small", view_box: "0 0 300 50", preserve_aspect_ratio: "none",
            polyline { points: "{ping_pts}", stroke: "var(--acc)" }
        }
    }
}

fn box_services(v: &V) -> Element {
    let rows: Vec<(String, &'static str, String)> =
        v.svc.iter().map(|(n, a)| (n.to_string(), dot(a), txt(a))).collect();
    rsx! {
        h3 { "Services" }
        for (name, d, t) in rows.iter() {
            div { class: "ckrow",
                span { span { class: "ckdot {d}" } "{name}" }
                span { "{t}" }
            }
        }
    }
}

fn box_leak(v: &V) -> Element {
    let leak_dot = dot(&v.leak);
    let leak_txt = txt(&v.leak);
    rsx! {
        h3 { "IP leak" }
        div { class: "ckrow", span { span { class: "ckdot {leak_dot}" } "Check" } }
        div { class: "sub", "{leak_txt}" }
        div { class: "sub ck-note", "In TUN or OpenVPN mode the direct check goes through the tunnel too, so it can't tell." }
    }
}

fn box_rules(v: &V) -> Element {
    let ctl = v.ctl;
    let on = (ctl.prefs)().bypass_ir;
    let note = if on {
        "Sites ending in .ir open directly from this computer, not through the VPN."
    } else {
        "Off: every site goes through the VPN."
    };
    rsx! {
        h3 { "Rules" }
        div { class: "ckrow",
            span { ".ir sites direct" }
            button { class: if on { "ckswitch on" } else { "ckswitch" }, r#type: "button",
                title: "Turn the .ir rule on or off",
                onclick: move |_| set_ir(ctl, !on),
                i {}
            }
        }
        div { class: "sub", "{note}" }
        div { class: "sub ck-note", "Same switch as Settings → Bypass .ir sites. Not used in TUN mode on desktop." }
    }
}

#[cfg(not(target_os = "android"))]
fn box_dns(v: &V) -> Element {
    let mut ctl = v.ctl;
    let custom = (ctl.custom_dns)();
    let msg = (ctl.dns_msg)();
    let V { dns_txt, .. } = v;
    let presets: Vec<(&'static str, Vec<String>)> = dnsset::PRESETS
        .iter()
        .map(|(n, ips)| (*n, ips.iter().map(|s| s.to_string()).collect()))
        .collect();
    rsx! {
        h3 { "DNS" }
        div { class: "ckrow", span { "Now" } span { "{dns_txt}" } }
        div { class: "ckchips",
            for (name, ips) in presets.into_iter() {
                button { class: "ckchip", r#type: "button", onclick: move |_| apply_dns(ctl, ips.clone()), "{name}" }
            }
        }
        div { class: "ckrow",
            input { class: "ckinput", r#type: "text", placeholder: "1.1.1.1, 8.8.8.8", value: "{custom}",
                oninput: move |e| ctl.custom_dns.set(e.value()) }
            button { class: "ckchip", r#type: "button",
                onclick: move |_| match dnsset::parse_servers(&(ctl.custom_dns)()) {
                    Ok(list) if !list.is_empty() => apply_dns(ctl, list),
                    Ok(_) => { let mut m = ctl.dns_msg; m.set("Enter at least one address".into()); }
                    Err(e) => { let mut m = ctl.dns_msg; m.set(e); }
                },
                "Apply"
            }
        }
        if !msg.is_empty() {
            div { class: "sub", "{msg}" }
        }
        div { class: "sub ck-note", "Windows asks for administrator permission, Linux asks for the password." }
    }
}

#[cfg(target_os = "android")]
fn box_dns(v: &V) -> Element {
    let V { dns_txt, .. } = v;
    rsx! {
        h3 { "DNS" }
        div { class: "ckrow", span { "Now" } span { "{dns_txt}" } }
        div { class: "sub", "On Android the VPN sets its own DNS, so it can't be changed here." }
    }
}

fn box_route(v: &V) -> Element {
    let mut ctl = v.ctl;
    let state = (ctl.route)();
    let target = (ctl.route_target)();
    let busy = matches!(state, RouteUi::Busy);
    let default_target = if v.geo_ip.is_empty() { "8.8.8.8".to_string() } else { v.geo_ip.clone() };
    let placeholder = default_target.clone();
    let info = match &state {
        RouteUi::Idle => "Every hop to the target, with its time. Empty target = the exit address (8.8.8.8 when not connected).".to_string(),
        RouteUi::Busy => "Tracing…".to_string(),
        RouteUi::Fail(e) => e.clone(),
        RouteUi::Done(h) => format!("{} hops", h.len()),
    };
    let items: Vec<(String, &'static str, &'static str, String, String, String)> = match &state {
        RouteUi::Done(h) => hop_rows(h)
            .into_iter()
            .map(|r| (r.n.to_string(), r.label, r.kind, r.ip, r.time, r.width))
            .collect(),
        _ => Vec::new(),
    };
    rsx! {
        h3 { "Route to target" }
        div { class: "ckrow",
            input { class: "ckinput", r#type: "text", placeholder: "{placeholder}", value: "{target}",
                oninput: move |e| ctl.route_target.set(e.value()) }
            button { class: "ckchip", r#type: "button", disabled: busy,
                onclick: move |_| {
                    let s = (ctl.route_target)().trim().to_string();
                    run_route(ctl, if s.is_empty() { default_target.clone() } else { s });
                },
                "Trace"
            }
        }
        div { class: "sub", "{info}" }
        div { class: "ckhops",
            for (n, label, kind, ip, time, width) in items.iter() {
                div { class: "ckhop {kind}",
                    span { class: "ckhop-n", "{n}" }
                    div { class: "ckhop-main",
                        div { class: "ckrow", span { "{label}" } span { "{ip}" } }
                        div { class: "ckbar", i { style: "width:{width}" } }
                    }
                    span { class: "ckhop-t", "{time}" }
                }
            }
        }
    }
}

fn box_checkhost(v: &V) -> Element {
    let ctl = v.ctl;
    let state = (ctl.checkhost)();
    let busy = matches!(state, CheckUi::Busy);
    let target = v.target_ip.clone();
    let has_target = !target.is_empty();
    let head = if has_target { "Target" } else { "No exit address yet" };
    let info = match &state {
        CheckUi::Idle => "Asks check-host.net nodes in many countries whether this computer's exit address answers, and shows the share per country.".to_string(),
        CheckUi::Busy => "Checking… about 15 to 30 seconds.".to_string(),
        CheckUi::Fail(e) => e.clone(),
        CheckUi::Done(_) => String::new(),
    };
    let rows: Vec<(String, String, String, String, String)> = match &state {
        CheckUi::Done(r) => r
            .iter()
            .map(|x| {
                (
                    flags::svg(&x.code),
                    x.name.clone(),
                    format!("{:.0}%", x.pct()),
                    format!("{:.0}%", x.pct()),
                    format!("{} of {} checks", x.ok, x.total),
                )
            })
            .collect(),
        _ => Vec::new(),
    };
    rsx! {
        h3 { "Countries (check-host)" }
        div { class: "ckrow", span { "{head}" } span { "{target}" } }
        button { class: "ckchip", r#type: "button", disabled: busy || !has_target,
            onclick: move |_| run_checkhost(ctl, target.clone()),
            "Check countries"
        }
        if !info.is_empty() {
            div { class: "sub", "{info}" }
        }
        div { class: "ckcountries",
            for (svg, name, pct, width, count) in rows.iter() {
                div { class: "ckcountry",
                    span { class: "ckflag", dangerous_inner_html: svg.clone() }
                    div { class: "ckhop-main",
                        div { class: "ckrow", span { "{name}" } span { "{pct}" } }
                        div { class: "ckbar", i { style: "width:{width}" } }
                        div { class: "sub", "{count}" }
                    }
                }
            }
        }
    }
}

fn box_machine(v: &V) -> Element {
    let V { cpu_txt, cpu_w, ram_txt, ram_w, .. } = v;
    rsx! {
        h3 { "This computer" }
        div { class: "ckrow", span { "CPU" } span { "{cpu_txt}" } }
        div { class: "ckbar", i { style: "width:{cpu_w}" } }
        div { class: "ckrow", span { "RAM" } span { "{ram_txt}" } }
        div { class: "ckbar", i { style: "width:{ram_w}" } }
    }
}

fn render_box(id: BoxId, v: &V) -> Element {
    match id {
        BoxId::Status => box_status(v),
        BoxId::Ip => box_ip(v),
        BoxId::Speed => box_speed(v),
        BoxId::Ping => box_ping(v),
        BoxId::Services => box_services(v),
        BoxId::Leak => box_leak(v),
        BoxId::Rules => box_rules(v),
        BoxId::Dns => box_dns(v),
        BoxId::Route => box_route(v),
        BoxId::CheckHost => box_checkhost(v),
        BoxId::Machine => box_machine(v),
    }
}

// ---------- the tab ----------

#[component]
pub fn CheckerTab(active: bool) -> Element {
    let ctx: Ctx = use_context();
    // Pings only run while this tab is on screen. The value is copied into a signal so the loop can see it.
    let mut act = use_signal(|| false);
    if *act.peek() != active {
        act.set(active);
    }

    let machine = use_signal(Machine::default);
    let hist = use_signal(Vec::<(u64, u64)>::new); // (upload, download) bytes per second
    let lifetime = use_signal(|| (0u64, 0u64)); // (upload, download) bytes, kept across runs
    let ping = use_signal(|| Ans::Idle);
    let ping_hist = use_signal(Vec::<u64>::new);
    let board = Board {
        geo: use_signal(|| None::<Geo>),
        v4: use_signal(|| Ans::Idle),
        v6: use_signal(|| Ans::Idle),
        leak: use_signal(|| Ans::Idle),
        services: use_signal(|| SERVICES.iter().map(|(n, _)| (*n, Ans::Idle)).collect::<Vec<_>>()),
        real: use_signal(|| None::<Geo>),
        gen: use_signal(|| 0u64),
    };
    let ctl = Ctl {
        board,
        layout: use_signal(|| DEFAULT_LAYOUT.to_vec()),
        editing: use_signal(|| false),
        route_target: use_signal(String::new),
        route: use_signal(|| RouteUi::Idle),
        custom_dns: use_signal(String::new),
        dns_msg: use_signal(String::new),
        prefs: ctx.prefs,
        checkhost: use_signal(|| CheckUi::Idle),
    };

    // Checks run when the connection comes up or goes down.
    use_effect(move || {
        let on = (ctx.status)() == Status::On;
        run_checks(board, on);
    });

    // Saved layout, once at start.
    use_future(move || async move {
        let mut layout = ctl.layout;
        let mut ev = document::eval("dioxus.send(localStorage.getItem('xvlayout')||'')");
        if let Ok(s) = ev.recv::<String>().await {
            let l = parse_layout(&s);
            if !l.is_empty() {
                layout.set(l);
            }
        }
    });

    // Speed, usage totals and machine stats, once a second.
    use_future(move || async move {
        let mut life = lifetime;
        let mut hist = hist;
        let mut machine = machine;
        // The saved usage totals.
        let mut ev = document::eval("dioxus.send(localStorage.getItem('xvusage')||'')");
        if let Ok(s) = ev.recv::<String>().await {
            life.set(parse_usage(&s));
        }
        let mut last = engine::traffic();
        let mut ticks: u32 = 0;
        let mut saved = (u64::MAX, u64::MAX);
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            ticks = ticks.wrapping_add(1);

            let on = *ctx.status.peek() == Status::On;
            let cur = engine::traffic();
            // A new connection starts the meter again: a smaller reading is a new baseline, not negative traffic.
            if cur.0 < last.0 || cur.1 < last.1 {
                last = cur;
            }
            let (du, dd) = (cur.0 - last.0, cur.1 - last.1);
            last = cur;
            if on && (du > 0 || dd > 0) {
                let mut t = life.write();
                t.0 += du;
                t.1 += dd;
            }

            let (up, down) = *ctx.speed.peek();
            {
                let mut h = hist.write();
                h.push((up, down));
                let n = h.len();
                if n > SPEED_HIST {
                    h.drain(..n - SPEED_HIST);
                }
            }

            if ticks % 2 == 0 {
                machine.set(read_machine());
            }
            if ticks % 10 == 0 {
                let t = *life.peek();
                if t != saved {
                    let _ = document::eval(&format!("localStorage.setItem('xvusage','{},{}')", t.0, t.1));
                    saved = t;
                }
            }
        }
    });

    // Ping and jitter, every few seconds while the tab is open and the VPN is on.
    use_future(move || async move {
        let mut ping = ping;
        let mut ph = ping_hist;
        loop {
            tokio::time::sleep(Duration::from_secs(4)).await;
            if !*act.peek() || *ctx.status.peek() != Status::On {
                continue;
            }
            match engine::live_ping().await {
                Ok(ms) => {
                    ping.set(Ans::Good(format!("{ms} ms")));
                    let mut h = ph.write();
                    h.push(ms);
                    let n = h.len();
                    if n > PING_HIST {
                        h.drain(..n - PING_HIST);
                    }
                }
                Err(_) => ping.set(Ans::Bad("no reply".into())),
            }
        }
    });

    // ---- values for the boxes ----
    let on = (ctx.status)() == Status::On;
    let label = if on { engine::live_label().unwrap_or_else(|| "Connected".into()) } else { "Not connected".into() };
    let m = machine();
    let h = hist();
    let (life_up, life_down) = lifetime();
    let g = (board.geo)();
    let svc = (board.services)();
    let v4_now = (board.v4)();
    let (verdict_txt, verdict_cls) = verdict(on, &v4_now, &svc);
    let (up_now, down_now) = h.last().copied().unwrap_or((0, 0));
    let max_speed = h.iter().map(|(u, d)| (*u).max(*d)).max().unwrap_or(1).max(1) as f64;
    let up_pts = spark(&h.iter().map(|x| x.0).collect::<Vec<_>>(), max_speed, 300.0, 70.0);
    let down_pts = spark(&h.iter().map(|x| x.1).collect::<Vec<_>>(), max_speed, 300.0, 70.0);
    let ph = ping_hist();
    let jit = jitter(&ph[ph.len().saturating_sub(10)..]);
    let ping_max = ph.iter().copied().max().unwrap_or(1).max(1) as f64;
    let ping_pts = spark(&ph, ping_max, 300.0, 50.0);
    let ram_pct = match (m.ram_used, m.ram_total) {
        (Some(u), Some(t)) if t > 0 => (u as f64 / t as f64 * 100.0).round(),
        _ => 0.0,
    };
    let geo_ip = g.as_ref().map(|g| g.ip.clone()).unwrap_or_default();
    let target_ip = if geo_ip.is_empty() {
        match &v4_now {
            Ans::Good(ip) => ip.clone(),
            _ => String::new(),
        }
    } else {
        geo_ip.clone()
    };
    let v = V {
        on,
        label,
        verdict_txt,
        verdict_cls,
        v4: v4_now.clone(),
        v6: (board.v6)(),
        leak: (board.leak)(),
        ping: ping(),
        jit: jit.map(|j| format!("{j} ms")).unwrap_or_else(|| "—".into()),
        flag: flags::svg(g.as_ref().map(|g| g.code.as_str()).unwrap_or("")),
        country: g
            .as_ref()
            .map(|g| g.country.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| "—".into()),
        city: g.as_ref().map(|g| g.city.clone()).unwrap_or_default(),
        isp: g.as_ref().map(|g| g.isp.clone()).unwrap_or_else(|| "—".into()),
        geo_ip,
        target_ip,
        down_txt: crate::rate(down_now),
        up_txt: crate::rate(up_now),
        life_up_txt: bytes_txt(life_up),
        life_down_txt: bytes_txt(life_down),
        up_pts,
        down_pts,
        ping_pts,
        svc,
        cpu_txt: match m.cpu {
            Some(c) => format!("{c:.0}%"),
            None => "n/a".into(),
        },
        cpu_w: format!("{:.0}%", m.cpu.unwrap_or(0.0)),
        ram_txt: match (m.ram_used, m.ram_total) {
            (Some(u), Some(t)) => format!("{} / {}", bytes_txt(u), bytes_txt(t)),
            _ => "n/a".into(),
        },
        ram_w: format!("{:.0}%", ram_pct),
        dns_txt: if m.dns.is_empty() { "n/a".to_string() } else { m.dns.join(", ") },
        geo: g.clone(),
        real: (board.real)(),
        ctl,
    };

    let layout_now = (ctl.layout)();
    let editing = (ctl.editing)();
    let items: Vec<(usize, BoxId, String)> = layout_now
        .iter()
        .enumerate()
        .map(|(i, b)| (i, *b, format!("ckb ck-w{}", b.span())))
        .collect();
    let removed: Vec<(BoxId, &'static str)> =
        ALL.iter().filter(|b| !layout_now.contains(b)).map(|b| (*b, b.title())).collect();
    let edit_label = if editing { "Done" } else { "Edit layout" };
    let last = layout_now.len().saturating_sub(1);

    rsx! {
        div { class: "scroll",
            div { class: "ckbar-top",
                button { class: "ckbtn", r#type: "button",
                    onclick: move |_| { let cur = *ctl.editing.peek(); let mut e = ctl.editing; e.set(!cur); },
                    "{edit_label}"
                }
                if editing {
                    for (id, title) in removed.into_iter() {
                        button { class: "ckchip", r#type: "button", onclick: move |_| add_box(ctl.layout, id),
                            "+ {title}"
                        }
                    }
                }
            }
            div { class: "ckg",
                for (i, id, cls) in items.into_iter() {
                    section { class: "{cls}",
                        if editing {
                            div { class: "ckedit",
                                button { class: "ckmini", r#type: "button", title: "Move left or up",
                                    disabled: i == 0, onclick: move |_| move_box(ctl.layout, i, -1),
                                    {ico(I_LEFT)}
                                }
                                button { class: "ckmini", r#type: "button", title: "Move right or down",
                                    disabled: i == last, onclick: move |_| move_box(ctl.layout, i, 1),
                                    {ico(I_RIGHT)}
                                }
                                button { class: "ckmini", r#type: "button", title: "Remove this box",
                                    onclick: move |_| remove_box(ctl.layout, id),
                                    {ico(I_CLOSE)}
                                }
                            }
                        }
                        {render_box(id, &v)}
                    }
                }
            }
        }
    }
}
