//! Proton VPN through proton-bridge and sing-box.
//!
//! Login caches the session, the certificate and the server list. Connect tries Proton's transports until one
//! really carries traffic: WireGuard over UDP, over TLS ("Stealth") and over TCP, on several servers and ports.
//! sing-box speaks WireGuard; for TLS / TCP the bridge stays running and carries the packets. The rest of the app
//! talks to a fixed local port that forwards to whichever sing-box is up, so switching the country keeps the system
//! proxy, TUN and a chain working.
//!
//! Behind a relay or as the outbound of a chain only TCP goes through, so only TLS and TCP are tried.
//! OpenVPN profiles are handed to the app's own OpenVPN engine (`add_openvpn`); that one is a system-wide tunnel.

use super::{find_bin, free_port, jstr, missing, run_json, state_dir, Proc, ProtonCfg, Running};
use crate::engine::store::Store;
use crate::engine::{country_name, custom, opera, relay, Loc, Say};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU16, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

const BRIDGE_HINT: &str = "It is packed into release builds. When building yourself, use --features embed-extra (CI builds core-go/proton-bridge) or set X_VPN_PROTON_BRIDGE_BIN.";
const SINGBOX_HINT: &str = "It is packed into release builds. When building yourself, use --features embed-extra or set X_VPN_SING_BOX_BIN.";

/// Servers per country that fail-over may use (and that TUN mode keeps outside the tunnel).
const PER_COUNTRY: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Transport {
    Udp,
    Tls,
    Tcp,
}

impl Transport {
    fn id(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tls => "tls",
            Transport::Tcp => "tcp",
        }
    }
    fn api_name(self) -> &'static str {
        match self {
            Transport::Udp => "WireGuardUDP",
            Transport::Tls => "WireGuardTLS",
            Transport::Tcp => "WireGuardTCP",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Transport::Udp => "WireGuard",
            Transport::Tls => "Stealth",
            Transport::Tcp => "WireGuard TCP",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub name: String,
    pub country: String,
    pub city: String,
    pub load: i64,
    pub score: f64,
    /// (transport, entry address, ports)
    entries: Vec<(Transport, String, Vec<u16>)>,
}

impl Server {
    fn entry(&self, t: Transport) -> Option<(&str, &[u16])> {
        self.entries.iter().find(|(x, _, p)| *x == t && !p.is_empty()).map(|(_, ip, p)| (ip.as_str(), p.as_slice()))
    }
}

fn dir() -> PathBuf {
    state_dir("proton")
}

fn bridge() -> Result<PathBuf, String> {
    find_bin("proton-bridge").ok_or_else(|| missing("proton-bridge", BRIDGE_HINT))
}

/// The bridge's command line for `cmd`, state folder included.
fn args(cmd: &str, more: &[&str]) -> Vec<String> {
    let mut a = vec![cmd.to_string(), "--state-dir".to_string(), dir().display().to_string()];
    a.extend(more.iter().map(|s| s.to_string()));
    a
}

/// Proton's API goes through the relay / chain inbound when one is on, else through a live connection.
fn api_proxy(port: Option<u16>) -> Vec<String> {
    port.map(|p| vec!["--api-proxy".to_string(), format!("socks5://127.0.0.1:{p}")]).unwrap_or_default()
}

/// The API errors people actually hit, said plainly.
fn explain(e: String) -> String {
    if e.contains("code 9001") {
        "Proton asks for a human verification (CAPTCHA), which only its own apps and website can show. Sign in once on account.protonvpn.com from the same network, or connect another type first and log in again.".into()
    } else if e.contains("code 5003") || e.contains("code 5005") {
        format!("Proton no longer accepts this app version; X VPN needs an update. ({e})")
    } else {
        e
    }
}

/// Logs in. The password is passed through the environment, never on the command line.
pub async fn login(user: &str, password: &str, totp: &str) -> Result<String, String> {
    if user.trim().is_empty() || password.is_empty() {
        return Err("Enter the Proton e-mail and password.".into());
    }
    let bin = bridge()?;
    let mut a = args("login", &["--username", user.trim(), "--password-env", "PROTON_PASS"]);
    if !totp.trim().is_empty() {
        a.extend(["--totp".to_string(), totp.trim().to_string()]);
    }
    a.extend(api_proxy(relay::port().or_else(crate::engine::socks)));
    let envs = vec![("PROTON_PASS".to_string(), password.to_string())];
    let v = run_json(&bin, &a, &envs, Duration::from_secs(90)).await.map_err(explain)?;
    let plan = jstr(&v, "plan");
    let count = v.get("server_count").and_then(Value::as_u64).unwrap_or(0);
    Ok(format!("Logged in · {plan} · {count} servers"))
}

/// Whether a session is cached (no network call).
pub async fn logged_in() -> bool {
    let Ok(bin) = bridge() else { return false };
    run_json(&bin, &args("status", &[]), &[], Duration::from_secs(15))
        .await
        .ok()
        .and_then(|v| v.get("logged_in").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn parse_server(s: &Value) -> Server {
    let entries = [Transport::Udp, Transport::Tls, Transport::Tcp]
        .into_iter()
        .filter_map(|t| {
            let e = &s["entries"][t.api_name()];
            let ip = e["ip"].as_str()?.to_string();
            let ports = e["ports"].as_array()?.iter().filter_map(|p| u16::try_from(p.as_u64()?).ok()).collect();
            Some((t, ip, ports))
        })
        .collect();
    Server {
        name: jstr(s, "name"),
        country: jstr(s, "country").trim().to_uppercase(),
        city: jstr(s, "city"),
        load: s.get("load").and_then(Value::as_i64).unwrap_or(0),
        score: s.get("score").and_then(Value::as_f64).unwrap_or(0.0),
        entries,
    }
}

/// The cached server list, best score first.
pub async fn servers() -> Result<Vec<Server>, String> {
    let bin = bridge()?;
    let v = run_json(&bin, &args("servers", &[]), &[], Duration::from_secs(30)).await?;
    let mut out: Vec<Server> = v.get("servers").and_then(Value::as_array).map(|a| a.iter().map(parse_server).collect()).unwrap_or_default();
    out.sort_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal));
    Ok(out)
}

pub async fn logout() -> Result<(), String> {
    let bin = bridge()?;
    run_json(&bin, &args("logout", &[]), &[], Duration::from_secs(20)).await.map(|_| ())
}

/// Renews the certificate and the server list when they are old. A failure is only logged: the cached ones may
/// still work.
async fn refresh(upstream: Option<u16>) {
    let Ok(bin) = bridge() else { return };
    let mut a = args("refresh", &[]);
    a.extend(api_proxy(upstream));
    if let Err(e) = run_json(&bin, &a, &[], Duration::from_secs(30)).await {
        crate::applog::warn("proton", format!("Couldn't refresh the Proton certificate / server list: {}", explain(e)));
    }
}

/// Saves the best server's OpenVPN profile (of `country`, "" = any) to the Config tab, where the app's OpenVPN
/// engine runs it.
pub async fn add_openvpn(country: &str, tcp: bool) -> Result<String, String> {
    let bin = bridge()?;
    refresh(relay::port().or_else(crate::engine::socks)).await;
    let list = servers().await?;
    let want = country.trim().to_uppercase();
    let server = list.iter().find(|s| want.is_empty() || s.country == want).ok_or("No Proton server there (log in first)")?;
    let proto = if tcp { "tcp" } else { "udp" };
    let out = dir().join("profile.ovpn");
    let out_s = out.display().to_string();
    run_json(&bin, &args("ovpn", &["--server", &server.name, "--proto", proto, "--out", &out_s]), &[], Duration::from_secs(30)).await?;
    let text = std::fs::read_to_string(&out).map_err(|e| format!("Can't read the profile ({e})"));
    let _ = std::fs::remove_file(&out); // it holds the private key; the copy lives in the config list
    let mut cfg = custom::parse_ovpn_conf(&text?)?;
    cfg.name = format!("Proton {} · OpenVPN {}", server.name, proto.to_uppercase());
    let name = cfg.name.clone();
    let mut data = custom::load();
    if let Some(old) = data.configs.iter().find(|c| c.name == name) {
        cfg.id = old.id.clone(); // a newer certificate replaces the old profile
    }
    data.upsert(cfg);
    custom::save(&data);
    Ok(format!("Added \"{name}\" to the Config tab"))
}

// ---------------------------------------------------------------- bringing the tunnel up

/// One running tunnel.
pub struct Tunnel {
    pub sing: Proc,
    /// The bridge carrying WireGuard over TLS / TCP.
    pub helper: Option<Proc>,
    port: u16,
    server: String,
    country: String,
    transport: Transport,
}

#[derive(Clone, Debug, PartialEq)]
struct Attempt {
    server: String,
    country: String,
    transport: Transport,
    ip: String,
    port: u16,
}

/// The transports to try, in order. `choice`: "" = all.
fn transports(choice: &str, behind_proxy: bool) -> Vec<Transport> {
    let all: &[Transport] = if behind_proxy { &[Transport::Tls, Transport::Tcp] } else { &[Transport::Udp, Transport::Tls, Transport::Tcp] };
    let chosen: Vec<Transport> = all.iter().copied().filter(|t| choice.is_empty() || t.id() == choice).collect();
    // a choice that can't go through a proxy (UDP) falls back to those that can
    if chosen.is_empty() {
        all.to_vec()
    } else {
        chosen
    }
}

/// Three rounds. Within a round every transport gets a different server (where there are enough): the same key
/// talking to one server over two transports at once would make the two handshakes knock each other out.
fn plan(list: &[Server], country: &str, kinds: &[Transport]) -> Vec<Vec<Attempt>> {
    let servers: Vec<&Server> = list.iter().filter(|s| country.is_empty() || s.country == country).take(PER_COUNTRY).collect();
    if servers.is_empty() {
        return Vec::new();
    }
    (0..PER_COUNTRY)
        .map(|round| {
            kinds
                .iter()
                .enumerate()
                .filter_map(|(i, t)| {
                    let s = servers[(round + i) % servers.len()];
                    let (ip, ports) = s.entry(*t)?;
                    Some(Attempt { server: s.name.clone(), country: s.country.clone(), transport: *t, ip: ip.to_string(), port: ports[round % ports.len()] })
                })
                .collect()
        })
        .collect()
}

/// Every address a plan for any country can use.
fn bypass_of(list: &[Server]) -> Vec<String> {
    let mut seen: Vec<(String, usize)> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for s in list {
        let n = match seen.iter_mut().find(|(c, _)| *c == s.country) {
            Some(x) => {
                x.1 += 1;
                x.1
            }
            None => {
                seen.push((s.country.clone(), 1));
                1
            }
        };
        if n > PER_COUNTRY {
            continue;
        }
        for (_, ip, _) in &s.entries {
            let cidr = match ip.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(a)) => format!("{a}/32"),
                Ok(std::net::IpAddr::V6(a)) => format!("{a}/128"),
                Err(_) => continue,
            };
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

static RUN: AtomicUsize = AtomicUsize::new(0);

async fn attempt(a: Attempt, upstream: Option<u16>) -> Result<Tunnel, String> {
    let bin = bridge()?;
    let sing = find_bin("sing-box").ok_or_else(|| missing("sing-box", SINGBOX_HINT))?;
    let port = free_port()?;
    let cfg = dir().join(format!("run-{}-{}.json", std::process::id(), RUN.fetch_add(1, Ordering::Relaxed)));
    let cfg_s = cfg.display().to_string();
    let (socks_port, entry_port) = (port.to_string(), a.port.to_string());
    let mut run = args(
        "connect",
        &["--singbox-config", &cfg_s, "--socks-port", &socks_port, "--server", &a.server, "--mode", a.transport.id(), "--ip", &a.ip, "--port", &entry_port],
    );
    if let Some(p) = upstream {
        run.extend(["--dial-proxy".to_string(), format!("socks5://127.0.0.1:{p}")]);
    }
    let helper = if a.transport == Transport::Udp {
        run_json(&bin, &run, &[], Duration::from_secs(20)).await?;
        None
    } else {
        // stays running; the config file appears once its connection to the server is open
        let mut helper = Proc::spawn(&bin, &run, &[], &dir(), Vec::new())?;
        let ready = async {
            while !cfg.is_file() {
                if !helper.alive() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return Err(helper.last_lines());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(())
        };
        timeout(Duration::from_secs(12), ready).await.map_err(|_| "no connection".to_string())??;
        Some(helper)
    };
    let sdir = sing.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let mut proc = Proc::spawn(&sing, &["run".to_string(), "-c".to_string(), cfg_s], &[], &sdir, vec![cfg])?;
    proc.wait_port(port, "sing-box").await?;
    // the proof: a page comes back through the tunnel
    timeout(Duration::from_secs(10), opera::verify(port)).await.map_err(|_| "no traffic".to_string())?.map_err(|_| "no traffic".to_string())?;
    Ok(Tunnel { sing: proc, helper, port, server: a.server, country: a.country, transport: a.transport })
}

/// The first attempt of the plan that carries traffic. Within a round each one gets a head start over the next.
async fn bring_up(list: &[Server], country: &str, choice: &str, upstream: Option<u16>, say: Say<'_>) -> Result<Tunnel, String> {
    let rounds = plan(list, country, &transports(choice, upstream.is_some()));
    if rounds.is_empty() {
        return Err("No Proton server there".into());
    }
    let mut errors: Vec<String> = Vec::new();
    for round in rounds {
        let names: Vec<&str> = round.iter().map(|a| a.transport.label()).collect();
        say(format!("Trying Proton: {}…", names.join(", ")));
        let mut set = JoinSet::new();
        for (i, a) in round.into_iter().enumerate() {
            set.spawn(async move {
                tokio::time::sleep(Duration::from_millis(2500 * i as u64)).await;
                let what = format!("{} {}:{}", a.transport.label(), a.server, a.port);
                attempt(a, upstream).await.map_err(|e| format!("{what}: {e}"))
            });
        }
        while let Some(r) = set.join_next().await {
            match r {
                // dropping the set stops the others
                Ok(Ok(t)) => return Ok(t),
                Ok(Err(e)) => {
                    crate::applog::warn("proton", e.clone());
                    errors.push(e);
                }
                Err(e) => errors.push(e.to_string()),
            }
        }
    }
    let last = errors.last().cloned().unwrap_or_default();
    Err(format!("No Proton transport carried traffic ({} tries; last: {last}). Details are in the log", errors.len()))
}

/// Forwards the fixed local port to the sing-box that is up.
async fn forward(listener: TcpListener, target: Arc<AtomicU16>) {
    let mut set = JoinSet::new();
    loop {
        tokio::select! {
            a = listener.accept() => {
                let Ok((mut c, _)) = a else { tokio::time::sleep(Duration::from_millis(100)).await; continue };
                let port = target.load(Ordering::Relaxed);
                set.spawn(async move {
                    if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
                    }
                });
            }
            Some(_) = set.join_next() => {}
        }
    }
}

fn label(t: &Tunnel) -> String {
    format!("Proton · {} · {}", t.server, t.transport.label())
}

fn locations(list: &[Server]) -> Vec<Loc> {
    let mut ccs: Vec<&str> = Vec::new();
    for s in list {
        if !s.country.is_empty() && !ccs.contains(&s.country.as_str()) {
            ccs.push(&s.country);
        }
    }
    ccs.into_iter().map(|cc| Loc { name: country_name(cc), id: cc.to_string() }).collect()
}

/// Connects through the best server that works.
pub async fn start(_store: &Store, c: &ProtonCfg, say: Say<'_>) -> Result<Running, String> {
    if !logged_in().await {
        return Err("Log in to Proton first (Settings → Proton VPN → Log in).".into());
    }
    // taken once: when Proton is the inbound of a chain, relay::port() later points at its own port
    let upstream = relay::port();
    say("Checking the Proton certificate…".into());
    refresh(upstream).await;
    let list = servers().await?;
    let tunnel = bring_up(&list, "", &c.protocol, upstream, say).await?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("Can't open the local proxy port ({e})"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let target = Arc::new(AtomicU16::new(tunnel.port));
    let forwarder = tokio::spawn(forward(listener, target.clone()));
    Ok(Running {
        name: "Proton",
        label: label(&tunnel),
        port,
        loc: tunnel.country.clone(),
        locs: locations(&list),
        bypass: if upstream.is_some() { Vec::new() } else { bypass_of(&list) },
        tunnel: Some(tunnel),
        target,
        forwarder,
        upstream,
        choice: c.protocol.clone(),
    })
}

/// Moves the tunnel to another country; the local port stays. When the new country doesn't come up the old one is
/// brought back. Only when both fail is there no tunnel, and the Home screen reports it as stopped.
pub async fn switch(_store: &Store, mut r: Running, country: &str) -> (Running, Result<(), String>) {
    if let Some(t) = r.tunnel.take() {
        t.stop().await;
    }
    let quiet = |_: String| {};
    let list = match servers().await {
        Ok(l) => l,
        Err(e) => return (r, Err(e)),
    };
    let want = country.trim().to_uppercase();
    let (tunnel, result) = match bring_up(&list, &want, &r.choice, r.upstream, &quiet).await {
        Ok(t) => (Some(t), Ok(())),
        Err(e) => match bring_up(&list, &r.loc, &r.choice, r.upstream, &quiet).await {
            Ok(t) => (Some(t), Err(format!("{e} · stayed on the previous location"))),
            Err(e2) => (None, Err(format!("{e}; the previous location didn't come back either ({e2})"))),
        },
    };
    if let Some(t) = tunnel {
        r.target.store(t.port, Ordering::Relaxed);
        r.label = label(&t);
        r.loc = t.country.clone();
        r.tunnel = Some(t);
    }
    (r, result)
}

impl Tunnel {
    pub fn alive(&mut self) -> bool {
        self.sing.alive() && self.helper.as_mut().is_none_or(|h| h.alive())
    }

    pub async fn stop(self) {
        self.sing.stop().await;
        if let Some(h) = self.helper {
            h.stop().await;
        }
    }
}

#[cfg(test)]
mod tests;
