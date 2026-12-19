//! Scan tab, WireGuard and MASQUE: one button. Aether's own scanner is run (`AETHER_SCAN=balanced`, never a
//! prompt) and its log is read as it goes: every `candidate ok <ip:port> rtt=…` is a gateway that answered a
//! real handshake. When Aether picks its best one (or the time is up) the process is killed and the fastest
//! three of each kind are saved. MASQUE is scanned twice, over HTTP/3 (QUIC) and over HTTP/2 (TCP 443), because
//! which of the two a network lets through is exactly what differs. The Manual screen scans only the version picked
//! there (h3 or h2) and Connect follows that choice for the SNI saved with it.
//!
//! Saved in `aether/endpoints.txt` as `<kind>\t<ms>\t<ip:port>` (kind = h3 | h2 | wg). Type "Aether" pins them
//! when the scanner is on.

use super::{
    bins, cancel_prepare, command, dir, e, free_port, has_masque, has_wg, par, register, run, sni_pool, valid_sni, CfgDir,
    Proto, Variant, NOT_REGISTERED,
};
use crate::engine::{session::ScanBest, store::Store, Say};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    time::timeout,
};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Found {
    pub addr: String,
    pub ms: u64,
}

#[derive(Clone, Default, Debug)]
pub struct Saved {
    pub h3: Vec<Found>,
    pub h2: Vec<Found>,
    pub wg: Vec<Found>,
}

impl Saved {
    pub fn is_empty(&self) -> bool {
        self.h3.is_empty() && self.h2.is_empty() && self.wg.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    Masque,
    Wg,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    H3,
    H2,
    Wg,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::H3 => "h3",
            Kind::H2 => "h2",
            Kind::Wg => "wg",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Kind::H3 => "MASQUE h3",
            Kind::H2 => "MASQUE h2",
            Kind::Wg => "WireGuard",
        }
    }
}

fn file(store: &Store) -> std::path::PathBuf {
    dir(store).join("endpoints.txt")
}

pub fn load(store: &Store) -> Saved {
    let mut s = Saved::default();
    for l in std::fs::read_to_string(file(store)).unwrap_or_default().lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() != 3 {
            continue;
        }
        let (Ok(ms), true) = (f[1].trim().parse::<u64>(), f[2].trim().parse::<std::net::SocketAddr>().is_ok()) else { continue };
        let item = Found { addr: f[2].trim().to_string(), ms };
        match f[0] {
            "h3" => s.h3.push(item),
            "h2" => s.h2.push(item),
            "wg" => s.wg.push(item),
            _ => {}
        }
    }
    s
}

fn save(store: &Store, s: &Saved) {
    let mut out: Vec<String> = Vec::new();
    for (k, l) in [("h3", &s.h3), ("h2", &s.h2), ("wg", &s.wg)] {
        out.extend(l.iter().map(|f| format!("{k}\t{}\t{}", f.ms, f.addr)));
    }
    let _ = std::fs::write(file(store), out.join("\n"));
}

/// The fastest saved endpoint of this scan tab, for the tab to show.
pub fn saved_best(store: &Store, which: Which) -> Option<ScanBest> {
    let s = load(store);
    let mut all: Vec<(Kind, &Found)> = Vec::new();
    match which {
        Which::Masque => {
            all.extend(s.h3.iter().map(|f| (Kind::H3, f)));
            all.extend(s.h2.iter().map(|f| (Kind::H2, f)));
        }
        Which::Wg => all.extend(s.wg.iter().map(|f| (Kind::Wg, f))),
    }
    all.into_iter().min_by_key(|(_, f)| f.ms).map(|(k, f)| ScanBest { transport: k.label().into(), addr: f.addr.clone(), ms: f.ms })
}

/// "42.3ms" / "1.2s" / "812µs" (Rust's `Duration` Debug) -> whole milliseconds.
pub(super) fn parse_ms(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches(|c| c == ',' || c == ')' || c == ';');
    let i = s.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let v: f64 = s[..i].parse().ok()?;
    let ms = match &s[i..] {
        "ms" => v,
        "s" => v * 1000.0,
        "µs" | "us" => v / 1000.0,
        "ns" => v / 1_000_000.0,
        _ => return None,
    };
    Some(ms.round().max(1.0) as u64)
}

/// `[+] candidate ok 162.159.198.1:443 rtt=42.3ms` -> (addr, ms). Also reads `best gateway …` / `wg endpoint …`.
fn parse_hit(line: &str) -> Option<(String, u64)> {
    for m in ["candidate ok ", "best gateway ", "wg endpoint "] {
        if let Some(i) = line.find(m) {
            let rest = &line[i + m.len()..];
            let addr = rest.split_whitespace().next()?;
            addr.parse::<std::net::SocketAddr>().ok()?;
            let ms = rest.split("rtt=").nth(1).and_then(|r| r.split_whitespace().next()).and_then(parse_ms)?;
            return Some((addr.to_string(), ms));
        }
    }
    None
}

fn is_final(line: &str) -> bool {
    line.contains("best gateway ") || line.contains("wg endpoint ")
}

fn forward<R: AsyncRead + Unpin + Send + 'static>(r: R, tx: tokio::sync::mpsc::UnboundedSender<String>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            if tx.send(l).is_err() {
                break;
            }
        }
    })
}

async fn scan_one(store: &Store, kind: Kind, limit: Duration, sni: Option<&str>, say: Say<'_>) -> Result<Vec<Found>, String> {
    let bins = bins(store).await?;
    let port = free_port()?;
    // own copy of the config: the h3 and h2 scans run at the same time
    let cfgd = CfgDir::new(store)?;
    let mut env = vec![
        e("AETHER_CONFIG", cfgd.config()),
        e("AETHER_SOCKS", format!("127.0.0.1:{port}")),
        e("AETHER_IP", "4"),
        e("AETHER_SCAN", "balanced"),
        e("AETHER_QUICK_RECONNECT", "0"),
        e("AETHER_LOG_LEVEL", "info"),
    ];
    match kind {
        Kind::Wg => env.push(e("AETHER_PROTOCOL", "wg")),
        Kind::H3 | Kind::H2 => {
            env.push(e("AETHER_PROTOCOL", "masque"));
            env.push(e("AETHER_MASQUE_HTTP2", if kind == Kind::H2 { "1" } else { "0" }));
            // Scan tab -> MASQUE -> Manual with only an SNI: look for gateways that work with this name
            if let Some(n) = sni {
                env.push(e("AETHER_MASQUE_SNI", n));
            }
        }
    }
    let mut child = command(&bins.aether, &env, &dir(store)).spawn().map_err(|x| format!("Can't start aether ({x})"))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut tasks = Vec::new();
    if let Some(o) = child.stdout.take() {
        tasks.push(forward(o, tx.clone()));
    }
    if let Some(o) = child.stderr.take() {
        tasks.push(forward(o, tx.clone()));
    }
    drop(tx);

    say(format!("{} · scanning…", kind.label()));
    let mut end = Instant::now() + limit;
    let mut capped = false;
    let mut found: Vec<Found> = Vec::new();
    let mut last_line = String::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match timeout(left, rx.recv()).await {
            Ok(Some(l)) => {
                if let Some((addr, ms)) = parse_hit(&l) {
                    match found.iter_mut().find(|f| f.addr == addr) {
                        Some(f) => f.ms = f.ms.min(ms),
                        None => found.push(Found { addr, ms }),
                    }
                    say(format!("{} · {} answered", kind.label(), found.len()));
                    // three are saved: once three answered, a short grace for faster ones, then stop (not 55 s)
                    if found.len() >= 3 && !capped {
                        capped = true;
                        end = end.min(Instant::now() + Duration::from_millis(2500));
                    }
                    if is_final(&l) {
                        break;
                    }
                } else if l.contains("[-]") || l.contains("Error") {
                    last_line = l;
                }
            }
            _ => break,
        }
    }
    let _ = child.kill().await;
    for t in tasks {
        t.abort();
    }
    found.sort_by_key(|f| f.ms);
    found.truncate(3);
    if found.is_empty() {
        let why = last_line.split(']').last().unwrap_or("").trim().to_string();
        return Err(if why.is_empty() { format!("No {} gateway answered", kind.label()) } else { format!("No {} gateway answered ({why})", kind.label()) });
    }
    Ok(found)
}

/// The Scan tab button. Needs the matching identity (registered here if it isn't yet) and a normal network.
pub async fn scan(which: Which, say: Say<'_>) -> Result<(ScanBest, String), String> {
    cancel_prepare();
    let store = Store::open();
    bins(&store).await?;
    let ready = |s: &Store| if which == Which::Masque { has_masque(s) } else { has_wg(s) };
    if !ready(&store) {
        say("Registering Aether…".into());
        let _ = register(&store, None, say).await;
        if !ready(&store) {
            return Err(NOT_REGISTERED.into());
        }
    }
    let kinds: &[Kind] = if which == Which::Masque { &[Kind::H3, Kind::H2] } else { &[Kind::Wg] };
    let mut saved = load(&store);
    let mut best: Option<(Kind, Found)> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut last_err = String::from("nothing answered");
    // MASQUE's h3 (QUIC) and h2 (TCP) scans run side by side: which of the two a network lets through is what
    // differs, and both are needed, so they no longer wait for each other.
    let results: Vec<(Kind, Result<Vec<Found>, String>)> = if kinds.len() == 2 {
        let (a, b) = tokio::join!(
            scan_one(&store, kinds[0], Duration::from_secs(55), None, say),
            scan_one(&store, kinds[1], Duration::from_secs(55), None, say)
        );
        vec![(kinds[0], a), (kinds[1], b)]
    } else {
        vec![(kinds[0], scan_one(&store, kinds[0], Duration::from_secs(55), None, say).await)]
    };
    for (k, r) in results {
        match r {
            Ok(list) => {
                notes.push(format!("{} {}", k.key(), list.len()));
                if best.as_ref().map_or(true, |(_, b)| list[0].ms < b.ms) {
                    best = Some((k, list[0].clone()));
                }
                match k {
                    Kind::H3 => saved.h3 = list,
                    Kind::H2 => saved.h2 = list,
                    Kind::Wg => saved.wg = list,
                }
            }
            Err(x) => last_err = x,
        }
    }
    let Some((k, f)) = best else { return Err(last_err) };
    save(&store, &saved);
    Ok((ScanBest { transport: k.label().into(), addr: f.addr, ms: f.ms }, format!("{} gateways answered", notes.join(" · "))))
}

// ---------------------------------------------------------------- Scan tab -> "⋯" -> Manual

fn sni_file(store: &Store) -> std::path::PathBuf {
    dir(store).join("masque_sni.txt")
}

/// The SNI the user typed under MASQUE -> Manual (or that the manual SNI scan picked) and the HTTP version it was
/// saved with: `(name, h2)`. `plan()` races it first, over that version. The file holds `h2` or `h3` on its first line
/// and the name on the second; one written before the choice existed holds only the name and means h2.
pub fn load_sni(store: &Store) -> Option<(String, bool)> {
    let s = std::fs::read_to_string(sni_file(store)).ok()?;
    let mut lines = s.lines().map(str::trim).filter(|l| !l.is_empty());
    let (h2, name) = match lines.next()? {
        "h2" => (true, lines.next()?),
        "h3" => (false, lines.next()?),
        name => (true, name),
    };
    let name = name.to_string();
    valid_sni(&name).then_some((name, h2))
}

fn save_sni(store: &Store, sni: Option<&str>, h2: bool) {
    match sni {
        Some(s) => {
            let _ = std::fs::write(sni_file(store), format!("{}\n{s}", if h2 { "h2" } else { "h3" }));
        }
        None => {
            let _ = std::fs::remove_file(sni_file(store));
        }
    }
}

/// `ip:port`, `[v6]:port`, or a bare IP (then `default_port` is used).
pub fn parse_endpoint(s: &str, default_port: u16) -> Option<std::net::SocketAddr> {
    use std::net::{IpAddr, SocketAddr};
    let s = s.trim();
    if let Ok(a) = s.parse::<SocketAddr>() {
        return (a.port() != 0).then_some(a);
    }
    let ip: IpAddr = s.trim_matches(|c| c == '[' || c == ']').parse().ok()?;
    Some(SocketAddr::new(ip, default_port))
}

/// Puts a hand-entered endpoint first in a saved list (ms 0 = "entered by hand"), no duplicates, three at most.
fn put_first(list: &mut Vec<Found>, addr: &str) {
    list.retain(|f| f.addr != addr);
    list.insert(0, Found { addr: addr.to_string(), ms: 0 });
    list.truncate(3);
}

/// WireGuard -> Manual: the endpoint is saved as if a scan had found it; Connect (scanner on) pins it.
pub fn manual_wg(text: &str) -> Result<ScanBest, String> {
    let a = parse_endpoint(text, 2408).ok_or_else(|| "Enter the endpoint as IP:port, e.g. 162.159.192.1:2408".to_string())?;
    let store = Store::open();
    let mut saved = load(&store);
    put_first(&mut saved.wg, &a.to_string());
    save(&store, &saved);
    Ok(ScanBest { transport: Kind::Wg.label().into(), addr: a.to_string(), ms: 0 })
}

/// The saved endpoint list of the picked HTTP version: h2 = TCP 443, h3 = QUIC.
fn list_mut(s: &mut Saved, h2: bool) -> &mut Vec<Found> {
    if h2 { &mut s.h2 } else { &mut s.h3 }
}

/// MASQUE -> Manual with h3 (QUIC) picked: MASQUE over HTTP/3 needs no SNI (the UI hides that field), so only the
/// endpoint matters. Given: it is saved first in the h3 list, nothing is scanned. Empty: h3 gateways are scanned
/// (without any SNI) and the fastest ones saved. A saved SNI that belonged to h3 is dropped, so Connect doesn't pin a
/// name h3 never needed; a saved h2 SNI stays as it is.
async fn manual_masque_h3(endpoint: &str, say: Say<'_>) -> Result<(ScanBest, String), String> {
    let endpoint = endpoint.trim();
    let ep: Option<std::net::SocketAddr> = if endpoint.is_empty() {
        None
    } else {
        Some(parse_endpoint(endpoint, 443).ok_or_else(|| "The endpoint must be IP:port, e.g. 162.159.198.1:443".to_string())?)
    };
    let store = Store::open();
    bins(&store).await?;
    if matches!(load_sni(&store), Some((_, false))) {
        save_sni(&store, None, false);
    }
    let mut saved = load(&store);
    match ep {
        Some(ep) => {
            let a = ep.to_string();
            put_first(&mut saved.h3, &a);
            save(&store, &saved);
            Ok((ScanBest { transport: Kind::H3.label().into(), addr: a, ms: 0 }, "saved by hand (h3, no SNI needed)".into()))
        }
        None => {
            if !has_masque(&store) {
                say("Registering Aether…".into());
                let _ = register(&store, None, say).await;
                if !has_masque(&store) {
                    return Err(NOT_REGISTERED.into());
                }
            }
            let list = scan_one(&store, Kind::H3, Duration::from_secs(55), None, say).await?;
            saved.h3 = list.clone();
            save(&store, &saved);
            Ok((
                ScanBest { transport: Kind::H3.label().into(), addr: list[0].addr.clone(), ms: list[0].ms },
                format!("{} h3 gateways answered (no SNI needed)", list.len()),
            ))
        }
    }
}

/// MASQUE -> Manual. SNI and endpoint are both optional (at least one is needed):
///   * both          -> saved as they are, nothing is scanned;
///   * SNI only      -> gateways are scanned with this SNI, over the picked HTTP version, and the fastest ones saved;
///   * endpoint only -> the endpoint is saved, then the SNI names of the pool are tried through it and the best one saved.
/// `h2` is the HTTP version picked under the SNI field (`true` = h2 / TCP 443, `false` = h3 / QUIC): the scan runs over
/// it and it is saved with the SNI, so Connect follows the same choice.
pub async fn manual_masque(sni: &str, endpoint: &str, h2: bool, say: Say<'_>) -> Result<(ScanBest, String), String> {
    cancel_prepare();
    if !h2 {
        return manual_masque_h3(endpoint, say).await;
    }
    let sni = sni.trim().to_ascii_lowercase();
    let sni: Option<String> = (!sni.is_empty()).then_some(sni);
    if let Some(n) = &sni {
        if !valid_sni(n) {
            return Err("The SNI must be a domain name, e.g. www.cloudflare.com".into());
        }
    }
    let endpoint = endpoint.trim();
    let ep: Option<std::net::SocketAddr> = if endpoint.is_empty() {
        None
    } else {
        Some(parse_endpoint(endpoint, 443).ok_or_else(|| "The endpoint must be IP:port, e.g. 162.159.198.1:443".to_string())?)
    };
    if sni.is_none() && ep.is_none() {
        return Err("Enter an SNI, an endpoint, or both".into());
    }

    let store = Store::open();
    bins(&store).await?;
    if sni.is_none() || ep.is_none() {
        // something has to be scanned: needs the identity
        if !has_masque(&store) {
            say("Registering Aether…".into());
            let _ = register(&store, None, say).await;
            if !has_masque(&store) {
                return Err(NOT_REGISTERED.into());
            }
        }
    }
    let mut saved = load(&store);
    let kind = if h2 { Kind::H2 } else { Kind::H3 };

    match (ep, sni) {
        // both given: save, no scan
        (Some(ep), Some(sni)) => {
            let a = ep.to_string();
            // only the picked version's list: that is the gateway Connect pins for this SNI
            put_first(list_mut(&mut saved, h2), &a);
            save(&store, &saved);
            save_sni(&store, Some(&sni), h2);
            Ok((ScanBest { transport: format!("{} + SNI {sni}", kind.label()), addr: a, ms: 0 }, "saved by hand".into()))
        }
        // SNI only: scan for gateways that work with it
        (None, Some(sni)) => {
            let list = scan_one(&store, kind, Duration::from_secs(55), Some(&sni), say).await?;
            *list_mut(&mut saved, h2) = list.clone();
            save(&store, &saved);
            save_sni(&store, Some(&sni), h2);
            Ok((
                ScanBest { transport: format!("{} + SNI {sni}", kind.label()), addr: list[0].addr.clone(), ms: list[0].ms },
                format!("{} gateways answered with SNI {sni}", list.len()),
            ))
        }
        // endpoint only: keep it, then look for the SNI that works through it
        (Some(ep), None) => {
            let a = ep.to_string();
            put_first(&mut saved.h3, &a);
            put_first(&mut saved.h2, &a);
            save(&store, &saved);
            let names = sni_pool::candidates(&store, 12);
            let total = names.len();
            let mut best: Option<(String, u64)> = None;
            let mut tested = 0usize;
            // Sliding window: as soon as one name fails the next starts, and the first name that works wins
            // (the others are dropped, which kills their tunnels) instead of waiting for a whole batch.
            let mut queue = names.into_iter();
            let mut set = tokio::task::JoinSet::new();
            let spawn_next = |set: &mut tokio::task::JoinSet<(String, Result<u64, String>)>, queue: &mut std::vec::IntoIter<String>| {
                if let (Some(n), Ok(port)) = (queue.next(), free_port()) {
                    let a = a.clone();
                    set.spawn(async move {
                        let st = Store::open();
                        let mut v = Variant::new(&format!("{} + SNI {n}", kind.label()), Proto::Masque, h2, Some(a));
                        v.sni = Some(n.clone());
                        // the tunnel is dropped (killed) as soon as its ping is known
                        let r = run(&st, &v, port, 14, None).await.map(|i| i.ping_ms);
                        (n, r)
                    });
                }
            };
            for _ in 0..par() {
                spawn_next(&mut set, &mut queue);
            }
            while let Some(r) = set.join_next().await {
                tested += 1;
                if let Ok((n, Ok(ms))) = r {
                    best = Some((n, ms));
                    set.abort_all();
                    break;
                }
                say(format!("{} · SNI {tested}/{total} tested", kind.label()));
                spawn_next(&mut set, &mut queue);
            }
            match best {
                Some((n, ms)) => {
                    save_sni(&store, Some(&n), h2);
                    sni_pool::record(&store, &n, true);
                    Ok((ScanBest { transport: format!("{} + SNI {n}", kind.label()), addr: a, ms }, format!("{tested} SNI names tested · {n} works")))
                }
                None => Ok((
                    ScanBest { transport: kind.label().into(), addr: a, ms: 0 },
                    format!("endpoint saved · none of {tested} SNI names got through it"),
                )),
            }
        }
        (None, None) => Err("Enter an SNI, an endpoint, or both".into()),
    }
}
