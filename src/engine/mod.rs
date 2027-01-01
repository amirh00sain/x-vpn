//! Engines: Tor (with bridges), Opera (Opera's free VPN, see opera/), VeePN (veepn/), Aether (WireGuard / MASQUE /
//! ECH through Cloudflare WARP, aether/), Psiphon (through Aether's driver, aether/) and Auto (auto.rs: tries them
//! all and lets the user pick). The UI only talks to `connect()` / `disconnect()` / `recover()` / `health()`.
//! Every engine ends up as a SOCKS5 listener on 127.0.0.1, so the system proxy works the same for all.
//!
//! Desktop connect: find a route to the engine, verify it, then set the system proxy (sysproxy.rs).
//! Android: the same Tor start-up, then the VpnService's TUN fd goes to tun2proxy (tun_android.rs).
//! The proxy itself only listens on 127.0.0.1; Android never sets a system proxy.



mod aether;
mod auto;
mod bridges;
mod bundle;
pub mod custom;
pub mod extra;
mod lantern;
mod meter;
mod mitm;
mod opera;
pub mod openvpn;
mod firefox;
mod ptprobe;
pub mod relay;
mod remote;
mod session;
mod share;
mod socks;
mod store;
mod tor;
mod update;
mod veepn;
pub mod windscribe;

#[cfg(not(target_os = "android"))]
mod moat;
/// No circumvention-API client on Android (it would drag an HTTPS stack into the build): bridges come
/// from bridges.txt, the Tor bundle's pt_config.json and bridges/builtin.txt.
#[cfg(target_os = "android")]
mod moat {
    use std::{path::PathBuf, time::Duration};
    pub async fn fetch(_: Option<u16>, _: Duration) -> Result<Vec<String>, String> {
        Err("not available on Android".into())
    }
    pub fn spawn_refresh(_: u16, _: PathBuf) {}
}

#[cfg(not(target_os = "android"))]
mod sysproxy;
#[cfg(target_os = "android")]
mod tun_android;
// Desktop TUN mode (Windows / Linux): tun.rs drives the elevated helper, helper.rs finds and starts it.
#[cfg(not(target_os = "android"))]
mod helper;
#[cfg(not(target_os = "android"))]
mod tun;
// Remote addresses of a process (for TUN bypass routes). Used by the TUN start-up once the engine's pid is known.
mod upstream;

pub use session::{ScanBest, ScanSummary};
pub use update::Release;

/// Total bytes `(uploaded, downloaded)` through the tunnel since the connection started (the UI turns the
/// difference between two readings into a speed).
pub fn traffic() -> (u64, u64) {
    meter::totals()
}

/// Public IP address as seen from outside, read through the engine (so it is the exit / server address).
#[cfg(not(feature = "demo"))]
pub async fn public_ip() -> Result<String, String> {
    // OpenVPN has no SOCKS port: its TUN carries the system's own traffic, so the lookup goes out directly.
    let port = match socks() {
        Some(p) => Some(p),
        None if openvpn::is_up() => None,
        None => return Err("Not connected".into()),
    };
    match rt().spawn(ip_lookup(port)).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

#[cfg(feature = "demo")]
pub async fn public_ip() -> Result<String, String> {
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    // No made-up IP: demo mode routes nothing, so there is nothing real to report.
    Err("Demo mode has no network".into())
}

/// A plain HTTP GET for the Checker tab. `direct` skips the tunnel (the machine's own connection, used for the IP
/// leak check); otherwise the request goes through the connected engine, the same way the IP lookup does.
#[cfg(not(feature = "demo"))]
pub async fn probe(url: String, direct: bool, limit: std::time::Duration) -> Result<String, String> {
    let port = if direct {
        None
    } else {
        match socks() {
            Some(p) => Some(p),
            None if openvpn::is_up() => None,
            None => return Err("Not connected".into()),
        }
    };
    match rt().spawn(async move { remote::get_raw(&url, port, limit).await }).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Like `probe`, but asks for JSON. Always direct (`direct` = true) when used by the Checker's check-host box.
#[cfg(not(feature = "demo"))]
pub async fn probe_json(url: String, direct: bool, limit: std::time::Duration) -> Result<String, String> {
    let port = if direct {
        None
    } else {
        match socks() {
            Some(p) => Some(p),
            None if openvpn::is_up() => None,
            None => return Err("Not connected".into()),
        }
    };
    match rt().spawn(async move { remote::get_json(&url, port, limit).await }).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

#[cfg(feature = "demo")]
pub async fn probe_json(_: String, _: bool, _: std::time::Duration) -> Result<String, String> {
    Err("Demo mode has no network".into())
}

/// True while a desktop TUN session carries the system: a direct connection of this app would enter the tunnel again.
static TUN_LIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The one switch behind Settings -> Bypass .ir sites and the Checker's Rules: when on, requests for hosts ending in
/// ".ir" leave this computer directly instead of going into the tunnel. Every engine's traffic passes the traffic
/// meter (engine/meter.rs), which does the splitting, so a change applies to new connections at once, for every
/// engine, while connected. (Not while a desktop TUN session runs: a direct connection would loop into the tunnel.)
pub fn apply_ir(bypass_ir: bool) {
    meter::set_ir_direct(bypass_ir && !TUN_LIVE.load(std::sync::atomic::Ordering::Relaxed));
}

#[cfg(feature = "demo")]
pub async fn probe(_: String, _: bool, _: std::time::Duration) -> Result<String, String> {
    Err("Demo mode has no network".into())
}

#[cfg(not(feature = "demo"))]
async fn ip_lookup(port: Option<u16>) -> Result<String, String> {
    const URLS: [&str; 3] = ["https://api.ipify.org", "https://icanhazip.com", "https://check.torproject.org/api/ip"];
    let mut set = tokio::task::JoinSet::new();
    for u in URLS {
        // `None` = OpenVPN: straight out (no relay fallback, the TUN is the way out)
        set.spawn(async move { remote::get_raw(u, port, std::time::Duration::from_secs(20)).await });
    }
    while let Some(r) = set.join_next().await {
        if let Ok(Ok(text)) = r {
            if let Some(ip) = parse_ip(&text) {
                set.abort_all();
                return Ok(ip);
            }
        }
    }
    Err("Couldn't read the public IP".into())
}

/// Plain-text answer (`1.2.3.4`) or the Tor check API's JSON (`{"IsTor":true,"IP":"1.2.3.4"}`).
fn parse_ip(t: &str) -> Option<String> {
    let t = t.trim();
    let cand = match t.find("\"IP\"") {
        Some(i) => t[i + 4..].split('"').nth(1)?.to_string(),
        None => t.lines().next()?.trim().to_string(),
    };
    cand.parse::<std::net::IpAddr>().ok().map(|a| a.to_string())
}

/// Tor's SOCKS5 port while connected (0 = not connected): the updater goes through it when it is up.
pub(crate) static SOCKS: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

pub(crate) fn socks() -> Option<u16> {
    match SOCKS.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

/// Which engine is connected right now (255 = none). The UI shows that engine's ports, not the saved setting
/// (the setting can be changed while connected).
static LIVE_KIND: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(255);

pub fn live_kind() -> Option<Kind> {
    match LIVE_KIND.load(std::sync::atomic::Ordering::Relaxed) {
        0 => Some(Kind::Tor),
        1 => Some(Kind::Opera),
        2 => Some(Kind::Veepn),
        3 => Some(Kind::Aether),
        4 => Some(Kind::Psiphon),
        6 => Some(Kind::Firefox),
        7 => Some(Kind::Direct),
        8 => Some(Kind::Mitm),
        9 => Some(Kind::Custom),
        10 => Some(Kind::Proton),
        11 => Some(Kind::Lantern),
        12 => Some(Kind::Windscribe),
        _ => None,
    }
}

/// The engine's own SOCKS5 port (Tor's SocksPort / the Opera engine's listener), loopback only. `None` while off.
pub fn engine_port() -> Option<u16> {
    socks()
}

/// Progress callback. `Sync` because the engine runs on its own runtime (see `rt()`).
pub(crate) type Say<'a> = &'a (dyn Fn(String) + Sync);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Off,
    Connecting,
    On,
}

/// Which engine carries the traffic.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Kind {
    #[default]
    Tor,
    Opera,
    Veepn,
    /// Cloudflare WARP through Aether: WireGuard or MASQUE (h3 / h2, ECH ...), decided by what the network allows.
    Aether,
    /// Psiphon, driven by Aether (`--psiphon-only`).
    Psiphon,
    /// Mozilla's free built-in VPN (a Firefox Account's 50 GB/month), over Fastly's CONNECT proxies.
    Firefox,
    /// Local TLS MITM proxy: benign SNI upstream, dynamic certs signed by a local CA.
    Mitm,
    /// The user's own Xray configs (VLESS, VMess, Trojan, ...): made by hand, pasted, scanned or from a subscription.
    Custom,
    /// Tries every method, shows the ones that connected with ping and speed, the user picks.
    Auto,
    /// Only with a relay (Settings -> Advanced -> Relay): no engine of its own, the relay itself is the way out.
    Direct,
    /// Proton VPN through proton-bridge (login with a Proton account, WireGuard over sing-box).
    Proton,
    /// Lantern's free servers (its API and protocols, in Rust: `lantern/`).
    Lantern,
    /// The user's Windscribe account over its HTTPS proxies (`windscribe/`).
    Windscribe,
}

impl Kind {
    // Display order for the Type menu; `code()`/`from_code()` below are the persisted values and don't change
    // when this order changes. Direct and Mitm sit between Tor and Opera.
    pub const ALL: [Kind; 13] = [Kind::Tor, Kind::Direct, Kind::Mitm, Kind::Lantern, Kind::Windscribe, Kind::Opera, Kind::Veepn, Kind::Aether, Kind::Psiphon, Kind::Firefox, Kind::Custom, Kind::Auto, Kind::Proton];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Tor => "Tor",
            Kind::Opera => "Opera",
            Kind::Veepn => "VeePN",
            Kind::Aether => "Aether",
            Kind::Psiphon => "Psiphon",
            Kind::Firefox => "Firefox",
            Kind::Mitm => "MITM",
            Kind::Custom => "Custom",
            Kind::Auto => "Auto",
            Kind::Direct => "Direct",
            Kind::Proton => "Proton",
            Kind::Lantern => "Lantern",
            Kind::Windscribe => "Windscribe",
        }
    }


    /// Command-line / menu name (`tor`, `opera`, `veepn`, `aether`, `psiphon`, `firefox`, `mitm`, `auto`) to a type.
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name().eq_ignore_ascii_case(s.trim()))
    }

    fn code(self) -> u8 {
        match self {
            Kind::Tor => 0,
            Kind::Opera => 1,
            Kind::Veepn => 2,
            Kind::Aether => 3,
            Kind::Psiphon => 4,
            Kind::Firefox => 6,
            Kind::Mitm => 8,
            Kind::Custom => 9,
            Kind::Auto => 5,
            Kind::Direct => 7,
            Kind::Proton => 10,
            Kind::Lantern => 11,
            Kind::Windscribe => 12,
        }
    }

    fn from_code(s: &str) -> Kind {
        match s {
            "1" => Kind::Opera,
            "2" => Kind::Veepn,
            "3" => Kind::Aether,
            "4" => Kind::Psiphon,
            "5" => Kind::Auto,
            "6" => Kind::Firefox,
            "7" => Kind::Direct,
            "8" => Kind::Mitm,
            "9" => Kind::Custom,
            "10" => Kind::Proton,
            "11" => Kind::Lantern,
            "12" => Kind::Windscribe,
            _ => Kind::Tor,
        }
    }
}

/// Which transports the Aether type may use. Chosen explicitly on Home (a three-way selector next to the Connect
/// button); Connect itself never changes it.
///   * `Auto`: WireGuard, MASQUE h3 and MASQUE h2 are tried side by side, then the tuned setups.
///   * `Wg`: WireGuard only (plain, then obfuscated).
///   * `Masque`: MASQUE only; h3 and h2 (plain, fragmenting, other SNI, ECH, through Psiphon) are tried side by side.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AetherProto {
    #[default]
    Auto,
    Wg,
    Masque,
}

impl AetherProto {
    pub const ALL: [AetherProto; 3] = [AetherProto::Auto, AetherProto::Wg, AetherProto::Masque];

    pub fn name(self) -> &'static str {
        match self {
            AetherProto::Auto => "Auto",
            AetherProto::Wg => "WireGuard",
            AetherProto::Masque => "MASQUE",
        }
    }


    fn code(self) -> &'static str {
        match self {
            AetherProto::Auto => "a",
            AetherProto::Wg => "w",
            AetherProto::Masque => "m",
        }
    }

    /// Old versions saved 0 / 1 (the last Connect-tap flip, not a deliberate choice): those become Auto.
    fn from_code(s: &str) -> AetherProto {
        match s {
            "w" => AetherProto::Wg,
            "m" => AetherProto::Masque,
            _ => AetherProto::Auto,
        }
    }
}

/// What a connect does with the computer's traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnMode {
    /// Only the local HTTP / SOCKS5 gateway; the OS proxy is left untouched.
    Proxy,
    /// The OS proxy points at the gateway while connected and is restored on disconnect.
    System,
    /// Whole-computer tunnel.
    Tun,
}

impl ConnMode {
    // 0 and 1 match the old TUN off / on switch, so saved settings keep their meaning.
    fn code(self) -> u8 {
        match self {
            ConnMode::System => 0,
            ConnMode::Tun => 1,
            ConnMode::Proxy => 2,
        }
    }
    fn from_code(s: &str) -> Self {
        match s {
            "1" => ConnMode::Tun,
            "2" => ConnMode::Proxy,
            _ => ConnMode::System,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefs {
    /// Settings -> Advanced -> Connection mode. Always `Tun` on Android.
    pub mode: ConnMode,
    /// Local HTTP / SOCKS5 gateway ports.
    pub http_port: u16,
    pub socks_port: u16,
    pub bypass_ir: bool,
    pub auto_connect: bool,
    pub kind: Kind,
    /// TUN only: block everything that isn't going through the tunnel (or to the engine's own servers).
    pub kill_switch: bool,
    /// Gateway ports listen on all interfaces, so other devices on the LAN can use the proxy.
    pub share_lan: bool,
    /// Scan tab on: Tor connects through the bridge the last scan saved instead of searching by itself.
    pub scanner: bool,
    /// Aether transports allowed (Auto / WireGuard / MASQUE), set by the selector on Home.
    pub aether_proto: AetherProto,
    /// Settings → Log: adds the Log tab (left of Home).
    pub log: bool,
    /// Opera / VeePN / Firefox / Psiphon: when they can't connect directly, start Tor to fetch their servers
    /// (Psiphon runs through it). On by default.
    pub tor_fallback: bool,
    /// Settings -> Advanced -> Relay: carry all of the app's traffic through a relay on Railway / Vercel / Cloudflare.
    pub relay: relay::Mode,
    /// Connect takes the fastest location. Off: it goes back to the location last picked on Home. On by default.
    pub auto_loc: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            // Android can only do TUN (VpnService)
            mode: if cfg!(target_os = "android") { ConnMode::Tun } else { ConnMode::System },
            http_port: 20809,
            socks_port: 20808,
            bypass_ir: true,
            auto_connect: false,
            kind: Kind::Tor,
            kill_switch: !cfg!(target_os = "android"),
            share_lan: false,
            scanner: false,
            aether_proto: AetherProto::default(),
            log: false,
            tor_fallback: true,
            relay: relay::Mode::Mine,
            auto_loc: true,
        }
    }
}

impl Prefs {
    pub fn encode(&self) -> String {
        format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            self.mode.code(),
            self.bypass_ir as u8,
            self.auto_connect as u8,
            self.kind.code(),
            self.kill_switch as u8,
            self.share_lan as u8,
            self.scanner as u8,
            self.aether_proto.code(),
            self.log as u8,
            self.tor_fallback as u8,
            self.relay.code(),
            self.auto_loc as u8,
            self.http_port,
            self.socks_port
        )
    }

    /// Accepts the old 3/5/6/7/8/9-field formats too (saved by earlier versions).
    pub fn decode(s: &str) -> Option<Self> {
        let v: Vec<&str> = s.trim().split(',').collect();
        if !matches!(v.len(), 3 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 14) {
            return None;
        }
        let b = |x: &str| x == "1";
        let mut p = Self { mode: ConnMode::from_code(v[0]), bypass_ir: b(v[1]), auto_connect: b(v[2]), ..Self::default() };
        if v.len() >= 5 {
            p.kind = Kind::from_code(v[3]);
            p.kill_switch = b(v[4]);
        }
        if v.len() >= 6 {
            p.share_lan = b(v[5]);
        }
        if v.len() >= 7 {
            p.scanner = b(v[6]);
        }
        if v.len() >= 8 {
            p.aether_proto = AetherProto::from_code(v[7]);
        }
        if v.len() >= 9 {
            p.log = b(v[8]);
        }
        if v.len() >= 10 {
            p.tor_fallback = b(v[9]);
        }
        if v.len() >= 11 {
            p.relay = relay::Mode::from_code(v[10]);
        }
        if v.len() >= 12 {
            p.auto_loc = b(v[11]);
        }
        if v.len() >= 14 {
            p.http_port = v[12].parse().ok().filter(|n| *n > 0).unwrap_or(p.http_port);
            p.socks_port = v[13].parse().ok().filter(|n| *n > 0).unwrap_or(p.socks_port);
        }
        // Android is always VpnService. TUN exists elsewhere only on Windows and Linux, where the elevated helper
        // is shipped.
        if cfg!(target_os = "android") {
            p.mode = ConnMode::Tun;
        } else if p.mode == ConnMode::Tun && !cfg!(any(windows, target_os = "linux")) {
            p.mode = ConnMode::System;
        }
        Some(p)
    }
}

/// The running engine.
pub(crate) enum Active {
    Tor(tor::Instance),
    Opera(opera::Instance),
    Veepn(veepn::Instance),
    Aether(aether::Instance),
    Psiphon(aether::Instance),
    Firefox(firefox::Instance),
    Mitm(mitm::Instance),
    Custom(custom::Instance),
    /// Custom type, a chain: (inbound, outbound). The outbound runs through the inbound.
    Chain(Box<Active>, Box<Active>),
    /// Kind::Direct: the relay's own port is the engine port; there is nothing to run.
    Direct,
    /// Custom type, an OpenVPN profile: the only engine on TUN (no SOCKS port, no system proxy).
    OpenVpn(openvpn::Instance),
    /// Proton: a helper process that carries traffic on a local SOCKS port.
    Extra(extra::Running),
    Lantern(lantern::Instance),
    Windscribe(windscribe::Instance),
}

impl Active {
    fn name(&self) -> &'static str {
        match self {
            Active::Extra(r) => r.name,
            Active::Lantern(_) => "The Lantern engine",
            Active::Windscribe(_) => "The Windscribe engine",
            Active::Tor(_) => "Tor",
            Active::Opera(_) => "The Opera engine",
            Active::Veepn(_) => "The VeePN engine",
            Active::Aether(_) => "Aether",
            Active::Psiphon(_) => "Psiphon",
            Active::Firefox(_) => "The Firefox engine",
            Active::Mitm(_) => "The MITM engine",
            Active::Custom(_) => "Xray",
            Active::Chain(..) => "The chain",
            Active::Direct => "The relay",
            Active::OpenVpn(_) => "OpenVPN",
        }
    }

    fn alive(&mut self) -> bool {
        match self {
            Active::Tor(i) => i.alive(),
            Active::Opera(i) => i.alive(),
            Active::Veepn(i) => i.alive(),
            Active::Aether(i) | Active::Psiphon(i) => i.alive(),
            Active::Firefox(i) => i.alive(),
            Active::Mitm(i) => i.alive(),
            Active::Custom(i) => i.alive(),
            Active::Chain(a, b) => a.alive() && b.alive(),
            Active::Direct => relay::active(),
            Active::OpenVpn(i) => i.alive(),
            Active::Extra(r) => r.alive(),
            Active::Lantern(i) => i.alive(),
            Active::Windscribe(i) => i.alive(),
        }
    }

    /// The locations the user can switch between while connected (empty for engines without a choice).
    fn locations(&self) -> Vec<Loc> {
        match self {
            Active::Opera(i) => i.locations(),
            Active::Veepn(i) => i.locations(),
            Active::Firefox(i) => i.locations(),
            Active::Extra(r) => r.locs.clone(),
            Active::Lantern(i) => i.locations(),
            Active::Windscribe(i) => i.locations(),
            Active::Chain(_, o) => o.locations(),
            _ => Vec::new(),
        }
    }

    fn current_location(&self) -> String {
        match self {
            Active::Opera(i) => i.current_location(),
            Active::Veepn(i) => i.current_location(),
            Active::Firefox(i) => i.current_location(),
            Active::Extra(r) => r.loc.clone(),
            Active::Lantern(i) => i.current_location(),
            Active::Windscribe(i) => i.current_location(),
            Active::Chain(_, o) => o.current_location(),
            _ => String::new(),
        }
    }

    fn select_location(&self, id: &str) {
        match self {
            Active::Opera(i) => i.select_location(id),
            Active::Veepn(i) => i.select_location(id),
            Active::Firefox(i) => i.select_location(id),
            Active::Lantern(i) => i.select_location(id),
            Active::Windscribe(i) => i.select_location(id),
            Active::Chain(_, o) => o.select_location(id),
            _ => {}
        }
    }

    /// What the Home screen shows for the live connection, read NOW (current location, current config name, the
    /// bridge in use), without the ping that was measured at connect time (`live_ping` measures a fresh one).
    fn live_label(&self) -> String {
        match self {
            Active::Tor(i) => format!("Tor · {}", i.bridges.first().map(|b| b.short()).unwrap_or_else(|| "direct (no bridge)".into())),
            Active::Opera(i) => strip_ms(&i.label()),
            Active::Veepn(i) => strip_ms(&i.label()),
            Active::Firefox(i) => strip_ms(&i.label()),
            Active::Aether(i) | Active::Psiphon(i) => strip_ms(&i.label()),
            Active::Mitm(i) => strip_ms(&i.label()),
            // the config may have been renamed / edited since the connect: read the saved data again
            Active::Custom(i) => custom::selected_name().map(|n| format!("Xray · {n}")).unwrap_or_else(|| i.label()),
            Active::Chain(..) => custom::selected_name().unwrap_or_else(|| "Chain".into()),
            Active::Direct => "Direct".into(),
            Active::Extra(r) => r.label.clone(),
            Active::Lantern(i) => strip_ms(&i.label()),
            Active::Windscribe(i) => strip_ms(&i.label()),
            Active::OpenVpn(i) => match custom::selected_name() {
                Some(n) => format!("OpenVPN · {n}"),
                None => strip_ms(&i.label()),
            },
        }
    }

    /// `graceful`: Tor saves its state on a normal exit (guards, circuit timeouts); a failed attempt just kills it.
    async fn stop(self, graceful: bool) {
        match self {
            Active::Tor(i) => {
                if graceful {
                    i.stop_graceful().await
                } else {
                    i.stop().await
                }
            }
            Active::Opera(i) => i.stop().await,
            Active::Veepn(i) => i.stop().await,
            Active::Aether(i) | Active::Psiphon(i) => i.stop().await,
            Active::Firefox(i) => i.stop().await,
            Active::Mitm(i) => i.stop().await,
            Active::Custom(i) => i.stop().await,
            Active::Extra(r) => r.stop().await,
            Active::Lantern(i) => i.stop().await,
            Active::Windscribe(i) => i.stop().await,
            Active::Chain(inbound, outbound) => {
                // the outbound first (it runs inside the inbound), then the inbound
                Box::pin((*outbound).stop(graceful)).await;
                relay::set_hop(None);
                Box::pin((*inbound).stop(graceful)).await;
            }
            Active::Direct => {}
            Active::OpenVpn(i) => i.stop().await,
        }
    }
}

/// The engine has its own multi-thread runtime: it needs timers, sockets and child processes, and must
/// not depend on which executor the UI happens to poll its futures on.
fn rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            // tun2proxy forwards ALL the device's traffic on this runtime (Android), next to Tor's control
            // connections and the bridge tests: two threads were a throughput bottleneck.
            .worker_threads(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(4, 8))
            .thread_name("x-vpn-engine")
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// What `connect()` returns when `cancel()` stopped it; the UI must not show that as an error.
pub const CANCELLED: &str = "Cancelled";

static JOB: std::sync::Mutex<Option<tokio::task::AbortHandle>> = std::sync::Mutex::new(None);
static CANCELLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub async fn connect(prefs: Prefs, say: &dyn Fn(String)) -> Result<String, String> {
    crate::applog::info("connect", format!("Connecting · {}", prefs.kind.name()));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    // A UI that was swiped away may have left a connect running: never run two at once.
    if let Some(h) = JOB.lock().ok().and_then(|mut g| g.take()) {
        h.abort();
    }
    let mut job = rt().spawn(async move {
        let say = move |s: String| {
            let _ = tx.send(s);
        };
        // The relay chain comes first: every engine below dials out through it (My network = no relay).
        let note = match relay::start(prefs.relay, &say).await {
            Ok(n) => n,
            Err(e) => return Err(e),
        };
        match imp::connect(prefs, &say).await {
            Ok(m) if note.is_empty() => Ok(m),
            Ok(m) => Ok(format!("{m} · {note}")),
            Err(e) => {
                relay::stop().await;
                Err(e)
            }
        }
    });
    if let Ok(mut g) = JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("connect", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Ok(note) => crate::applog::ok("connect", format!("Connected · {note}")),
                    Err(e) if e == CANCELLED => crate::applog::info("connect", "Cancelled"),
                    Err(e) => crate::applog::error("connect", e),
                }
                if out.is_ok() {
                    aether_after_connect();
                }
                return out;
            }
        }
    }
}

/// Stops a connect that is still running (the user tapped the button again): aborts the job, which drops
/// every Tor / lyrebird child it started (they are `kill_on_drop`), then undoes anything half-applied.
pub async fn cancel() {
    use std::sync::atomic::Ordering;
    if CANCELLING.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Ok(mut g) = JOB.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
    let _ = rt()
        .spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            imp::disconnect().await;
            relay::set_hop(None);
            relay::stop().await;
        })
        .await;
    CANCELLING.store(false, Ordering::SeqCst);
}

pub async fn disconnect() {
    crate::applog::info("connect", "Disconnecting");
    let _ = rt()
        .spawn(async {
            imp::disconnect().await;
            relay::set_hop(None);
            relay::stop().await;
        })
        .await;
    crate::applog::info("connect", "Disconnected");
}

/// The app's own data folder (%APPDATA%/x-vpn, ~/.config/x-vpn, ...): the single-instance control file lives here.
pub fn app_dir() -> std::path::PathBuf {
    store::Store::open().root().to_path_buf()
}

/// Settings -> Reset: disconnects and forgets every saved setting: relay tokens / deployments / custom proxy
/// (the device id stays), the Firefox sign-in, Psiphon's fronting lists, the saved scan results and last route.
/// The UI resets its own preferences (stored in the webview) at the same time.
pub async fn reset_all() {
    disconnect().await;
    let st = store::Store::open();
    for f in ["last_route.txt", "scan_best.txt", "good.txt", "psiphon_front.txt", "aether/endpoints.txt"] {
        let _ = std::fs::remove_file(st.root().join(f));
    }
    firefox::sign_out(st.root());
    firefox::cancel_signin();
    firefox::clear_signin();
    relay::reset();
}

pub fn recover() {
    update::cleanup();
    imp::recover()
}

/// Last-moment cleanup before a forced exit (any thread, never blocks long): the system proxy is undone, so a quit
/// that couldn't finish its normal disconnect never leaves the computer pointing at a dead proxy.
pub fn emergency_cleanup() {
    #[cfg(all(not(feature = "demo"), not(target_os = "android")))]
    sysproxy::disable(&store::Store::open());
}

/// Desktop: calls `f` (from an engine thread) when the process gets SIGTERM, SIGINT or SIGHUP. The handler runs on
/// the engine runtime, so it still works while the UI thread is busy or stuck.
pub fn on_exit_signal(f: fn()) {
    #[cfg(all(unix, not(target_os = "android")))]
    rt().spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut a), Ok(mut b), Ok(mut c)) =
            (signal(SignalKind::terminate()), signal(SignalKind::interrupt()), signal(SignalKind::hangup()))
        else {
            return;
        };
        tokio::select! {
            _ = a.recv() => {}
            _ = b.recv() => {}
            _ = c.recv() => {}
        }
        crate::applog::info("app", "Exit signal received");
        f();
    });
    #[cfg(not(all(unix, not(target_os = "android"))))]
    let _ = f;
}

pub use share::Info as Proxies;

/// Local proxy ports while connected (`None` otherwise): HTTP, SOCKS5, and whether they are shared on the LAN.
pub fn proxies() -> Option<Proxies> {
    share::info()
}

/// One location the connected engine can use (VeePN: a country / state, Opera: a region, Firefox: a city).
#[derive(Clone, PartialEq, Debug)]
pub struct Loc {
    /// What `select_location` takes.
    pub id: String,
    /// What the chip shows.
    pub name: String,
}

/// Country name for the two-letter codes the engines use; unknown codes are shown upper-cased.
pub(crate) fn country_name(cc: &str) -> String {
    let n = match cc.to_ascii_lowercase().as_str() {
        "ae" => "UAE", "ar" => "Argentina", "at" => "Austria", "au" => "Australia", "be" => "Belgium", "bg" => "Bulgaria",
        "br" => "Brazil", "ca" => "Canada", "ch" => "Switzerland", "cl" => "Chile", "co" => "Colombia", "cz" => "Czechia",
        "de" => "Germany", "dk" => "Denmark", "ee" => "Estonia", "es" => "Spain", "fi" => "Finland", "fr" => "France",
        "gb" | "uk" => "United Kingdom", "gr" => "Greece", "hk" => "Hong Kong", "hr" => "Croatia", "hu" => "Hungary",
        "id" => "Indonesia", "ie" => "Ireland", "il" => "Israel", "in" => "India", "is" => "Iceland", "it" => "Italy",
        "jp" => "Japan", "kr" => "South Korea", "lt" => "Lithuania", "lu" => "Luxembourg", "lv" => "Latvia", "md" => "Moldova",
        "mx" => "Mexico", "my" => "Malaysia", "nl" => "Netherlands", "no" => "Norway", "nz" => "New Zealand", "pe" => "Peru",
        "ph" => "Philippines", "pl" => "Poland", "pt" => "Portugal", "ro" => "Romania", "rs" => "Serbia", "se" => "Sweden",
        "sg" => "Singapore", "sk" => "Slovakia", "th" => "Thailand", "tr" => "Turkey", "tw" => "Taiwan", "ua" => "Ukraine",
        "us" => "United States", "vn" => "Vietnam", "za" => "South Africa",
        "eu" => "Europe", "am" => "Americas", "as" => "Asia",
        _ => return cc.to_ascii_uppercase(),
    };
    n.to_string()
}

/// `us-va` -> "United States · VA", `nl` -> "Netherlands", `nl/ams` -> "Netherlands · AMS".
pub(crate) fn place_name(id: &str) -> String {
    let mut it = id.splitn(2, |c| c == '-' || c == '/');
    let cc = it.next().unwrap_or(id);
    match it.next() {
        Some(rest) if !rest.is_empty() => format!("{} · {}", country_name(cc), rest.to_ascii_uppercase()),
        _ => country_name(cc),
    }
}

/// Drops the "· 123 ms" parts of an engine label (those are the ping measured at connect time).
fn strip_ms(label: &str) -> String {
    label
        .split(" · ")
        .filter(|p| !(p.ends_with(" ms") && p[..p.len() - 3].trim().chars().all(|c| c.is_ascii_digit())))
        .collect::<Vec<&str>>()
        .join(" · ")
}

/// The live connection's label as it is NOW: the location picked on Home, the config name after an edit, the bridge in
/// use. `None` while nothing is connected.
pub fn live_label() -> Option<String> {
    imp::live_label()
}

/// A fresh ping of the live connection: the time of one real HTTP request (generate_204) through the tunnel, best of
/// two. OpenVPN has no SOCKS port: there the TCP connect time through the TUN is measured instead.
pub async fn live_ping() -> Result<u64, String> {
    let port = socks();
    match rt()
        .spawn(async move {
            match port {
                Some(p) => {
                    let a = opera::verify(p).await;
                    let b = opera::verify(p).await;
                    match (a, b) {
                        (Ok(x), Ok(y)) => Ok(x.min(y)),
                        (Ok(x), Err(_)) | (Err(_), Ok(x)) => Ok(x),
                        (Err(e), Err(_)) => Err(e.replace("Opera connected but traffic", "Traffic")),
                    }
                }
                None if openvpn::is_up() => {
                    let t = std::time::Instant::now();
                    match tokio::time::timeout(std::time::Duration::from_secs(8), tokio::net::TcpStream::connect(("1.1.1.1", 443))).await {
                        Ok(Ok(_)) => Ok(t.elapsed()),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("timed out".into()),
                    }
                }
                None => Err("Not connected".into()),
            }
        })
        .await
    {
        Ok(r) => r.map(|d| d.as_millis() as u64),
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// The locations of the connected engine and the one in use. Empty list = this engine has no choice.
pub fn locations() -> (Vec<Loc>, String) {
    imp::locations()
}

/// Switches the connected engine to another location (new connections go there at once). Proton restarts its tunnel
/// in the new country, which takes a few seconds; the others switch in place.
pub async fn select_location(id: String) {
    if let Some(kind) = live_kind() {
        save_location(kind, &id);
    }
    let _ = rt().spawn(async move { imp::select_location(&id).await }).await;
}

fn location_file(kind: Kind) -> std::path::PathBuf {
    store::Store::open().root().join(format!("location-{}.txt", kind.code()))
}

/// The location picked for this type, kept for when automatic selection is off.
fn save_location(kind: Kind, id: &str) {
    if let Err(e) = std::fs::write(location_file(kind), id) {
        crate::applog::warn("app", format!("Can't save the location ({e})"));
    }
}

fn saved_location(kind: Kind) -> Option<String> {
    let s = std::fs::read_to_string(location_file(kind)).ok()?;
    Some(s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Automatic selection was just switched off: the location in use now is the one to keep.
pub fn keep_current_location() {
    let (_, current) = locations();
    if let Some(kind) = live_kind().filter(|_| !current.is_empty()) {
        save_location(kind, &current);
    }
}

/// Automatic selection off: moves the freshly started engine (which took the fastest location) to the saved one,
/// before the system proxy / TUN is set up. If that location doesn't carry traffic, the fastest one stays.
#[cfg(not(feature = "demo"))]
async fn pin_location(mut l: Launched, prefs: Prefs, say: Say<'_>) -> Launched {
    if prefs.auto_loc {
        return l;
    }
    let Some(id) = saved_location(l.kind) else { return l };
    let fastest = l.active.current_location();
    let list = l.active.locations();
    if fastest.is_empty() || fastest == id {
        return l;
    }
    if !list.iter().any(|x| x.id == id) {
        l.note = format!("{} · your location isn't available, using the fastest", l.note);
        return l;
    }
    say("Switching to your location…".into());
    let ok = match l.active {
        // Proton has to restart its tunnel (and brings the old one back by itself when the new one fails)
        Active::Extra(r) if r.name == "Proton" => {
            let (next, res) = extra::proton::switch(&store::Store::open(), r, &id).await;
            l.active = Active::Extra(next);
            res.is_ok()
        }
        _ => {
            l.active.select_location(&id);
            let ok = l.active.current_location() == id && opera::verify(l.port).await.is_ok();
            if !ok {
                l.active.select_location(&fastest);
            }
            ok
        }
    };
    l.note = if ok {
        format!("{} · your location", l.active.live_label())
    } else {
        format!("{} · your location didn't work, using the fastest", l.note)
    };
    l
}

/// Bumped by every disconnect. A location switch that is still running when it changes drops its new tunnel instead
/// of putting it back into the slot (the user has disconnected, or connected something else, meanwhile).
static LOC_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// While a Proton location switch runs the engine slot is empty: the Home chips keep their list and the chosen
/// location from here, so they don't vanish for the few seconds the tunnel takes to come back.
static LOC_HOLD: std::sync::Mutex<Option<(Vec<Loc>, String)>> = std::sync::Mutex::new(None);

fn held_locations() -> (Vec<Loc>, String) {
    LOC_HOLD.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

/// Switches the connected engine to another location, in the slot `slot` (desktop or Android). Engines switch in place
/// (`Active::select_location`). Proton has to restart its tunnel, so it is taken out of the slot while that runs.
async fn switch_location(slot: &std::sync::Mutex<Option<Active>>, id: &str) {
    use std::sync::atomic::Ordering::SeqCst;
    let gen = LOC_GEN.load(SeqCst);
    let taken = {
        let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
        let is_proton = matches!(g.as_ref(), Some(Active::Extra(r)) if r.name == "Proton" && r.loc != id);
        if is_proton {
            g.take()
        } else {
            if let Some(a) = g.as_ref() {
                a.select_location(id);
            }
            None
        }
    };
    let Some(Active::Extra(r)) = taken else { return };
    *LOC_HOLD.lock().unwrap_or_else(|e| e.into_inner()) = Some((r.locs.clone(), id.to_string()));
    let (next, res) = extra::proton::switch(&store::Store::open(), r, id).await;
    if let Err(e) = res {
        crate::applog::warn("proton", e);
    }
    let keep = {
        let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
        if LOC_GEN.load(SeqCst) == gen && g.is_none() {
            *g = Some(Active::Extra(next));
            None
        } else {
            Some(next)
        }
    };
    // Disconnected (or connected something else) while the switch ran: the new tunnel must not stay up.
    if let Some(next) = keep {
        next.stop().await;
    }
    *LOC_HOLD.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Switches "Share on LAN" while connected (same ports, other bind address).
pub async fn set_share_lan(on: bool) -> Result<Proxies, String> {
    match rt().spawn(share::set_lan(on)).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Polled by the UI while connected. `Some(message)` = the engine or the TUN helper died on its own.
/// (With the kill switch on, traffic stays blocked until the user reconnects or disconnects.)
pub fn health(prefs: Prefs) -> Option<String> {
    if let Some(m) = relay::health() {
        return Some(m);
    }
    imp::health(prefs)
}

pub fn current_version() -> &'static str {
    update::current()
}

/// `Ok(None)`: already on the latest release.
pub async fn update_check() -> Result<Option<Release>, String> {
    match rt().spawn(update::check(socks())).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Downloads and installs `rel`. On desktop it restarts the app (and never returns) once the new files are in
/// place; on Android it returns after handing the APK to the system installer.
pub async fn update_install(rel: Release, say: &dyn Fn(String)) -> Result<String, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        update::install(rel, &move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("update", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                return match r {
                    Ok(res) => res,
                    Err(e) => Err(format!("Internal error: {e}")),
                };
            }
        }
    }
}


// ---------------------------------------------------------------- Bridge scanner (Scan tab)

static SCAN_JOB: std::sync::Mutex<Option<tokio::task::AbortHandle>> = std::sync::Mutex::new(None);

/// The bridge the last scan saved (`None` = never scanned).
pub fn scan_saved() -> Option<ScanBest> {
    session::saved_best(&store::Store::open())
}

#[cfg(not(feature = "demo"))]
async fn scan_impl(say: Say<'_>) -> Result<ScanSummary, String> {
    let store = store::Store::open();
    say("Preparing…".into());
    let (paths, bundle_dir) = tor_paths(&store).await?;
    session::scan(&paths, &store, bundle_dir.as_deref(), say).await
}

#[cfg(feature = "demo")]
async fn scan_impl(say: Say<'_>) -> Result<ScanSummary, String> {
    for s in ["Updating bridge lists…", "Testing bridges… 96/240 · 7 answered", "Testing bridges… 240/240 · 19 answered"] {
        say(s.into());
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    }
    Ok(ScanSummary {
        best: ScanBest { transport: "obfs4".into(), addr: "203.0.113.7:443".into(), ms: 142 },
        tested: 240,
        alive: 19,
        confirmed: 3,
    })
}

/// Tests every bridge and saves the fastest. Runs on the engine runtime; `scan_cancel()` stops it.
pub async fn scan(say: &dyn Fn(String)) -> Result<ScanSummary, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        scan_impl(&move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    if let Ok(mut g) = SCAN_JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("scan", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = SCAN_JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Err(e) if e == CANCELLED => crate::applog::info("scan", "Scan cancelled"),
                    Err(e) => crate::applog::error("scan", e),
                    Ok(_) => crate::applog::ok("scan", "Scan finished"),
                }
                return out;
            }
        }
    }
}

/// Aborts a running scan (its lyrebird child is `kill_on_drop`).
pub async fn scan_cancel() {
    if let Ok(mut g) = SCAN_JOB.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
}

// ---------------------------------------------------------------- Opera with the "try with Tor" fallback

#[cfg(not(target_os = "android"))]
async fn tor_paths(store: &store::Store) -> Result<(tor::Paths, Option<std::path::PathBuf>), String> {
    let bundle_dir = bundle::prepare(store.root()).await;
    let paths = tor::find_paths(bundle_dir.as_deref())?;
    Ok((paths, bundle_dir))
}

#[cfg(target_os = "android")]
async fn tor_paths(_store: &store::Store) -> Result<(tor::Paths, Option<std::path::PathBuf>), String> {
    Ok((tor::find_paths(None)?, None))
}

/// Starts the Opera engine. Opera is tried directly first: API discovery, server test AND an end-to-end check.
/// If ANY of those fails (the API is blocked, DNS is poisoned, or - when a saved API address makes discovery
/// succeed on later runs - the servers themselves don't carry traffic), the page says so ("try with Tor"),
/// Tor is started, and the API / server discovery is repeated through it. This happens on every failed
/// attempt, not only the first one. As soon as the servers and credentials are in hand Tor is stopped again
/// and Opera connects to them directly: only Opera is left running. Returns the engine and whether Tor helped.
async fn start_opera(store: &store::Store, bypass_ir: bool, tor_fallback: bool, say: Say<'_>) -> Result<(opera::Instance, bool), String> {
    say("Preparing Opera…".into());
    let direct: Result<opera::Instance, String> = async {
        let p = opera::prepare(store.root(), None, say).await?;
        let inst = opera::Instance::launch(p, bypass_ir, say).await?;
        say("Checking the connection…".into());
        match opera::verify(inst.socks_port).await {
            Ok(_) => Ok(inst),
            Err(e) => {
                inst.stop().await;
                Err(e)
            }
        }
    }
    .await;
    let first = match direct {
        Ok(inst) => return Ok((inst, false)),
        Err(e) => e,
    };
    if !tor_fallback {
        return Err(format!("{first} (Connect via Tor is off in Settings)"));
    }

    say(format!("Can't connect to Opera directly ({first}) — try with Tor…"));
    tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
    let via = |s: String| say(format!("Opera via Tor · {s}"));
    let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
    let (inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
        .await
        .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
    via("Tor is up, asking Opera for its servers…".into());
    let res = opera::prepare(store.root(), Some(inst.socks_port), &via).await;
    inst.stop_graceful().await; // Tor's only job was to fetch the server list: it is shut down here
    let prepared = res.map_err(|e| format!("Opera's servers couldn't be fetched even through Tor ({e})"))?;
    say("Got Opera's servers through Tor. Tor is off, connecting to Opera…".into());
    let inst = opera::Instance::launch(prepared, bypass_ir, say)
        .await
        .map_err(|e| format!("{e} (the servers were found through Tor, but they can't be reached directly)"))?;
    Ok((inst, true))
}

/// Starts the Firefox engine (Mozilla's free built-in VPN). Mozilla's Remote Settings (server list),
/// Firefox Accounts, and Guardian are tried directly first. If any of those is blocked, Tor is started
/// just long enough to fetch them, then the app connects to the (fastest) Mozilla server directly —
/// the data path never goes through Tor, only this one-time discovery.
async fn start_firefox(store: &store::Store, bypass_ir: bool, tor_fallback: bool, say: Say<'_>) -> Result<(firefox::Instance, bool), String> {
    say("Preparing Firefox…".into());
    let (prepared, via_tor) = match firefox::prepare(store.root(), None, say).await {
        Ok(p) => (p, false),
        Err(first) => {
            if !tor_fallback {
                return Err(format!("{first} (Connect via Tor is off in Settings)"));
            }
            say(format!("Can't reach Mozilla's servers directly ({first}) — try with Tor…"));
            tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
            let via = |s: String| say(format!("Firefox via Tor · {s}"));
            let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
            let (inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
                .await
                .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
            via("Tor is up, asking Mozilla for the server list…".into());
            let res = firefox::prepare(store.root(), Some(inst.socks_port), &via).await;
            inst.stop_graceful().await; // Tor's only job was discovery: it is shut down here
            match res {
                Ok(p) => (p, true),
                Err(e) => return Err(format!("Mozilla's servers couldn't be reached even through Tor ({e})")),
            }
        }
    };
    if via_tor {
        say("Got Mozilla's servers through Tor. Tor is off, connecting to Firefox's servers…".into());
    }
    let inst = firefox::Instance::launch(store.root().to_path_buf(), prepared, bypass_ir, say).await.map_err(|e| {
        if via_tor {
            format!("{e} (the servers were found through Tor, but they can't be reached directly)")
        } else {
            e
        }
    })?;
    Ok((inst, via_tor))
}

/// Starts the VeePN engine, fully automatic: the API, the guest login and the location are all chosen from what
/// the network allows. If VeePN's API can't be reached directly (blocked domains, poisoned DNS) Tor is started
/// just long enough to fetch the server lists, then VeePN connects to the (fastest) servers directly.
async fn start_veepn(store: &store::Store, bypass_ir: bool, tor_fallback: bool, say: Say<'_>) -> Result<(veepn::Instance, bool), String> {
    say("Preparing VeePN…".into());
    let (prepared, via_tor) = match veepn::prepare(store.root(), None, say).await {
        Ok(p) => (p, false),
        Err(first) => {
            if !tor_fallback {
                return Err(format!("{first} (Connect via Tor is off in Settings)"));
            }
            say(format!("Can't get VeePN's servers ({first}) — try with Tor…"));
            tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
            let via = |s: String| say(format!("VeePN via Tor · {s}"));
            let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
            let (inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
                .await
                .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
            via("Tor is up, asking VeePN for its servers…".into());
            let res = veepn::prepare(store.root(), Some(inst.socks_port), &via).await;
            inst.stop_graceful().await; // Tor's only job was to fetch the server lists
            match res {
                Ok(p) => (p, true),
                Err(e) => return Err(format!("VeePN's servers couldn't be fetched even through Tor ({e})")),
            }
        }
    };
    if via_tor {
        say("Got VeePN's servers through Tor. Tor is off, connecting to VeePN…".into());
    }
    let inst = veepn::Instance::launch(prepared, bypass_ir, say).await.map_err(|e| {
        if via_tor {
            format!("{e} (the servers were found through Tor, but they can't be reached directly)")
        } else {
            e
        }
    })?;
    Ok((inst, via_tor))
}

/// Starts Psiphon. Direct first (all shapes raced). If none comes up and `tor_fallback` is on, Tor is started and
/// Psiphon is run *through* it (`AETHER_UPSTREAM`): unlike the other engines, Psiphon can't fetch its servers
/// once and let go, so Tor stays up for as long as Psiphon runs. Returns the engine and whether Tor carries it.
/// Lantern: fetch the list directly (or through the relay); when that fails, through a temporary Tor.
async fn start_lantern(store: &store::Store, tor_fallback: bool, say: Say<'_>) -> Result<(lantern::Instance, bool), String> {
    let first = match lantern::Instance::start(store.root(), None, say).await {
        Ok(i) => return Ok((i, false)),
        Err(e) => e,
    };
    if !tor_fallback {
        return Err(first);
    }
    say(format!("{first} · trying through Tor…"));
    let (paths, bundle_dir) = tor_paths(store).await?;
    let (tor, _) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, say).await?;
    let res = lantern::Instance::start(store.root(), Some(tor.socks_port), say).await;
    tor.stop().await;
    res.map(|i| (i, true))
}

async fn start_psiphon(store: &store::Store, tor_fallback: bool, say: Say<'_>) -> Result<(aether::Instance, bool), String> {
    let first = match aether::Instance::start_psiphon(store, say).await {
        Ok(inst) => return Ok((inst, false)),
        Err(e) => e,
    };
    if !tor_fallback {
        return Err(format!("{first} (Connect via Tor is off in Settings)"));
    }
    say("Can't connect to Psiphon directly — try with Tor…".into());
    tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
    let via = |s: String| say(format!("Psiphon via Tor · {s}"));
    let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
    let (tor_inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
        .await
        .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
    via("Tor is up, starting Psiphon through it…".into());
    let inst = aether::Instance::start_psiphon_via_tor(store, tor_inst, &via)
        .await
        .map_err(|e| format!("{first}. Psiphon through Tor didn't connect either ({e})"))?;
    Ok((inst, true))
}

// ---------------------------------------------------------------- Custom chains
/// One end of a chain: an engine type (all its usual start-up, Connect via Tor and the relay included) or a config.
async fn start_hop(h: &custom::Hop, data: &custom::Data, prefs: Prefs, store: &store::Store, say: Say<'_>) -> Result<(Active, u16, String), String> {
    if h.kind == "config" {
        let cfg = data.find(&h.config).cloned().ok_or("A config of this chain was deleted")?;
        let inst = custom::Instance::start_with(store, &cfg, say).await?;
        let port = inst.socks_port;
        say("Checking the connection…".into());
        if let Err(e) = opera::verify(port).await {
            inst.stop().await;
            return Err(format!("{} doesn't carry traffic ({e})", cfg.title()));
        }
        let note = inst.label();
        return Ok((Active::Custom(inst), port, note));
    }
    let k = Kind::parse(&h.kind).filter(|k| !matches!(k, Kind::Custom | Kind::Auto)).ok_or("Pick a type for this end of the chain")?;
    let l = Box::pin(launch_engine(k, prefs, store, say)).await?;
    Ok((l.active, l.port, l.note))
}

/// Connects the inbound and keeps it up, then starts the outbound with every connection it makes going through the
/// inbound (`relay::set_hop`): the relay chain below the inbound, and Connect via Tor for either end, work as usual.
async fn start_chain(ch: custom::Chain, data: custom::Data, prefs: Prefs, store: &store::Store, say: Say<'_>) -> Result<Launched, String> {
    if ch.inbound.kind.is_empty() || ch.outbound.kind.is_empty() {
        return Err("This chain needs an inbound and an outbound (Server tab → edit the chain)".to_string());
    }
    say(format!("Chain {} · connecting the inbound…", ch.name));
    let (a_in, p_in, n_in) = start_hop(&ch.inbound, &data, prefs, store, &|s: String| say(format!("Inbound · {s}"))).await?;
    relay::set_hop(Some(p_in));
    say("Chain · the inbound is up, connecting the outbound through it…".into());
    match start_hop(&ch.outbound, &data, prefs, store, &|s: String| say(format!("Outbound · {s}"))).await {
        Ok((a_out, p_out, n_out)) => Ok(Launched {
            kind: Kind::Custom,
            active: Active::Chain(Box::new(a_in), Box::new(a_out)),
            port: p_out,
            note: format!("Chain · {n_in} → {n_out}"),
            bridge: None,
        }),
        Err(e) => {
            relay::set_hop(None);
            a_in.stop(false).await;
            Err(format!("The outbound couldn't connect through the inbound: {e}"))
        }
    }
}

// ---------------------------------------------------------------- Aether / Psiphon / Auto: API for the UI

/// Which Aether scanner a Scan sub-tab runs (WireGuard or MASQUE; the Tor sub-tab uses `scan()`).
pub use aether::scan::Which as AScan;
/// What the Settings pills show: MASQUE registered, Psiphon ready, a registration running.
pub use aether::Reg;
/// Psiphon's domain-fronting lists (Settings -> Psiphon).
pub use aether::Front as PsiphonFront;
/// One line of the Auto list.
pub use auto::{Row as AutoRow, State as AutoState};

pub fn aether_status() -> Reg {
    aether::status()
}

/// Registers what is missing, in the background: MASQUE + WireGuard identities and Psiphon's first bootstrap.
/// `via` = a SOCKS5 port of a working connection to go through (after a connect), `None` = direct (first launch).
pub fn aether_prepare(via: Option<u16>) {
    let st = aether::status();
    if aether::busy() || (st.masque && st.psiphon && via.is_none()) {
        return;
    }
    let h = rt().spawn(aether::prepare(via));
    aether::set_prep(h.abort_handle());
}

/// Settings -> MASQUE / WARP pill: register now, or re-register when it is already registered. Goes through the live
/// connection when there is one.
pub async fn aether_register(which: AScan) -> Result<String, String> {
    let flag = match which {
        AScan::Masque => "masque",
        AScan::Wg => "wg",
    };
    let via = socks();
    crate::applog::info("aether", format!("Registration requested from Settings: {flag}{}", if via.is_some() { " (through the live connection)" } else { "" }));
    let r = match rt().spawn(async move { aether::register_one(flag, via).await }).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    };
    match &r {
        Ok(m) => crate::applog::ok("aether", m),
        Err(e) => crate::applog::error("aether", e),
    }
    r
}

/// After any successful connect: whatever Aether still lacks is registered through the live connection.
fn aether_after_connect() {
    let st = aether::status();
    if st.masque && st.psiphon {
        return;
    }
    if let Some(p) = socks() {
        aether_prepare(Some(p));
    }
}

/// The account's own Firefox Account email, if they signed in (Settings -> Firefox); `None` while the
/// app's built-in default account is in use.
pub fn firefox_signed_in_email() -> Option<String> {
    firefox::signed_in_email(store::Store::open().root())
}

pub use firefox::{SignInStep, SignInView};

/// Starts Arman-style Firefox Account sign-in: email + password, then the dialog follows FxA's prompts (email
/// code, authenticator code, unblock code, confirmation link or an image CAPTCHA). The whole flow runs on the
/// engine runtime; the UI polls `firefox_signin_state()` and answers with `firefox_signin_answer()`.
pub fn firefox_signin_start(email: String, password: String) -> Result<SignInView, String> {
    firefox::start_login(store::Store::open().root(), &email, &password)
}

/// Arman's browser sign-in: the codes and CAPTCHAs are handled on accounts.firefox.com itself. Use this when
/// Mozilla's bot check blocks the direct sign-in from this network.
pub fn firefox_signin_browser() -> Result<SignInView, String> {
    firefox::start_browser_login(store::Store::open().root())
}

/// The current sign-in step (including the CAPTCHA image when FxA asks for one).
pub fn firefox_signin_state() -> Option<SignInView> {
    firefox::signin_state()
}

/// Delivers the person's answer to the current prompt.
pub fn firefox_signin_answer(value: String) -> Result<(), String> {
    firefox::answer(value)
}

/// Cancels an in-progress sign-in (also called when starting a new one).
pub fn firefox_signin_cancel() {
    firefox::cancel_signin()
}

/// Clears a finished sign-in from the dialog.
pub fn firefox_signin_clear() {
    firefox::clear_signin()
}

/// Forgets the account signed in here; the app's built-in default account is used again.
pub fn firefox_sign_out() {
    firefox::sign_out(store::Store::open().root());
}

/// Opens the system CA installer again on Android (the user confirms in the system dialog).
pub fn mitm_install_ca() -> Result<(), String> {
    mitm::install_request(&store::Store::open())
}


pub fn psiphon_front() -> PsiphonFront {
    aether::Front::load(&store::Store::open())
}

pub fn set_psiphon_front(f: &PsiphonFront) {
    f.save(&store::Store::open());
}

pub fn valid_front_ip(s: &str) -> bool {
    aether::valid_ip(s)
}

pub fn valid_front_sni(s: &str) -> bool {
    aether::valid_sni(s)
}

/// The fastest endpoint the last WireGuard / MASQUE scan saved.
pub fn scan_saved_aether(which: AScan) -> Option<ScanBest> {
    aether::scan::saved_best(&store::Store::open(), which)
}

#[cfg(not(feature = "demo"))]
async fn scan_aether_impl(which: AScan, say: Say<'_>) -> Result<(ScanBest, String), String> {
    aether::scan::scan(which, say).await
}

#[cfg(feature = "demo")]
async fn scan_aether_impl(which: AScan, say: Say<'_>) -> Result<(ScanBest, String), String> {
    for s in ["Registering Aether…", "Scanning…", "3 answered"] {
        say(s.into());
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let (t, a) = if which == AScan::Wg { ("WireGuard", "162.159.192.1:2408") } else { ("MASQUE h3", "162.159.198.1:443") };
    Ok((ScanBest { transport: t.into(), addr: a.into(), ms: 0 }, "demo — no real scan".into()))
}

/// WireGuard / MASQUE scan: finds the fastest gateways, saves the best three of each kind. `scan_cancel()` stops it.
pub async fn scan_aether(which: AScan, say: &dyn Fn(String)) -> Result<(ScanBest, String), String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        scan_aether_impl(which, &move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    if let Ok(mut g) = SCAN_JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("scan", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = SCAN_JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Err(e) if e == CANCELLED => crate::applog::info("scan", "Scan cancelled"),
                    Err(e) => crate::applog::error("scan", e),
                    Ok(_) => crate::applog::ok("scan", "Scan finished"),
                }
                return out;
            }
        }
    }
}

/// Scan tab -> Tor -> Manual: saves the pasted bridge line(s) as the bridge Connect uses (scanner on).
pub fn manual_tor(text: &str) -> Result<ScanBest, String> {
    session::save_manual(&store::Store::open(), text)
}

/// Scan tab -> WireGuard -> Manual: saves the typed endpoint as the saved WireGuard endpoint.
pub fn manual_wg(text: &str) -> Result<ScanBest, String> {
    aether::scan::manual_wg(text)
}

/// Scan tab -> MASQUE -> Manual: SNI and/or endpoint (either may be empty, not both). What is missing is scanned for,
/// over the HTTP version picked under the SNI field (`h2` = TCP 443, `false` = h3 / QUIC). `scan_cancel()` stops it.
pub async fn manual_masque(sni: String, endpoint: String, h2: bool, say: &dyn Fn(String)) -> Result<(ScanBest, String), String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        aether::scan::manual_masque(&sni, &endpoint, h2, &move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    if let Ok(mut g) = SCAN_JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("scan", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = SCAN_JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Err(e) if e == CANCELLED => crate::applog::info("scan", "Manual MASQUE cancelled"),
                    Err(e) => crate::applog::error("scan", e),
                    Ok(_) => crate::applog::ok("scan", "Manual MASQUE saved"),
                }
                return out;
            }
        }
    }
}

/// The Auto list while a connect in Auto mode is running.
pub fn auto_rows() -> Vec<AutoRow> {
    auto::rows()
}

/// The user tapped a method in the Auto list.
pub fn auto_choose(kind: Kind) {
    auto::choose(kind)
}

// ---------------------------------------------------------------- Custom (Xray configs): API for the Server tab
// Network work runs on the engine runtime, like everything else here (the UI executor is not meant for it).

/// TCP ping of one config in ms. `Err("udp")` = UDP based, nothing to measure.
pub async fn custom_ping(c: custom::Config) -> Result<u64, String> {
    match rt().spawn(async move { custom::ping(&c).await }).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Downloads a subscription and returns its configs (through the live connection when there is one).
pub async fn custom_fetch_sub(url: String) -> Result<Vec<custom::Config>, String> {
    match rt().spawn(async move { custom::fetch_sub(&url).await }).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Reads a QR code out of one camera frame / picked image sent by the scan sheet (`w,h,base64 grey bytes`).
pub async fn custom_scan_frame(msg: String) -> Option<String> {
    rt().spawn_blocking(move || custom::decode_frame(&msg)).await.ok().flatten()
}

// ---------------------------------------------------------------- starting one engine (shared by every platform)


/// An engine that is up and verified, before system proxy / TUN is set up for it.
pub(crate) struct Launched {
    pub kind: Kind,
    pub active: Active,
    pub port: u16,
    pub note: String,
    /// Tor only: the bridge in use (the TUN bypass list needs it).
    pub bridge: Option<bridges::Bridge>,
}

/// Starts one engine and proves traffic flows through it. Used by every connect and by Auto's parallel tests.
async fn launch_engine(kind: Kind, prefs: Prefs, store: &store::Store, say: Say<'_>) -> Result<Launched, String> {
    let tun_flag = prefs.mode == ConnMode::Tun && cfg!(not(target_os = "android"));
    match kind {
        Kind::Tor => {
            say("Preparing Tor…".into());
            let (paths, bundle_dir) = tor_paths(store).await?;
            // TUN mode can only keep Tor's own traffic out of the tunnel by destination IP (no Snowflake).
            // Scanner on: Tor uses ONLY the bridge(s) the Scan tab found, one Bridge line per torrc, and never falls
            // back to the automatic search (that fallback is what made Tor end up on some other bridge). Scanner off:
            // the usual automatic search.
            let (inst, bridge, source) = if prefs.scanner {
                match session::bootstrap_pinned(&paths, store, say, session::PINNED_LIMIT).await? {
                    Some((i, b)) => (i, b, "scanned bridge"),
                    None => {
                        return Err("Scanner is on, but no bridge is saved yet. Open the Scan tab and tap Scan.".into())
                    }
                }
            } else {
                let (i, b) = session::bootstrap(&paths, store, bundle_dir.as_deref(), tun_flag, say).await?;
                (i, b, "automatic search")
            };
            let route = session::describe_route(&bridge);
            // Which bridge Tor is really using: with UseBridges its entry guards are the bridges themselves.
            let mut via_ok = true;
            if let Some(fp) = bridge.as_ref().and_then(|b| b.fingerprint()) {
                match inst.entry_guard_fps(true).await {
                    Ok(g) if !g.is_empty() && !g.contains(&fp) => {
                        via_ok = false;
                        crate::applog::warn("tor", format!("Tor reports other entry guards ({}) than the chosen bridge {fp}", g.join(", ")));
                    }
                    Ok(g) if !g.is_empty() => crate::applog::ok("tor", format!("Tor is connected through bridge {fp} (confirmed by Tor)")),
                    _ => {}
                }
            }
            crate::applog::info(
                "tor",
                format!(
                    "Connection method: {} · {source}{}",
                    bridge.as_ref().map(|b| format!("{} bridge {}", b.transport, b.line)).unwrap_or_else(|| "direct (no bridge)".into()),
                    if via_ok { "" } else { " · WARNING: guard mismatch" }
                ),
            );
            let port = inst.socks_port;
            let note = match session::verify(&inst, &format!("{route} · {source}"), say).await {
                Ok(n) => n,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            Ok(Launched { kind, active: Active::Tor(inst), port, note, bridge })
        }
        Kind::Opera => {
            // `.ir` is split by the traffic meter in front of every engine (live switch), not inside the engine.
            let (inst, via_tor) = start_opera(store, false, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match opera::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · servers found via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Opera(inst), port, note, bridge: None })
        }
        Kind::Veepn => {
            let (inst, via_tor) = start_veepn(store, false, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match veepn::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · servers found via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Veepn(inst), port, note, bridge: None })
        }
        Kind::Firefox => {
            let (inst, via_tor) = start_firefox(store, false, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match firefox::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · servers found via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Firefox(inst), port, note, bridge: None })
        }
        Kind::Mitm => {
            let inst = mitm::Instance::start(store, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match mitm::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms", inst.label(), ms.as_millis());
            Ok(Launched { kind, active: Active::Mitm(inst), port, note, bridge: None })
        }
        Kind::Custom => {
            let data = custom::load();
            if let Some(ch) = data.selected_chain().cloned() {
                return Box::pin(start_chain(ch, data, prefs, store, say)).await;
            }
            let cfg = custom::selected_or_err(&data)?;
            if cfg.proto == "openvpn" {
                // Desktop connects OpenVPN in `imp::connect` (its own TUN); here only Auto / Android end up.
                return Err(if cfg!(target_os = "android") {
                    "OpenVPN isn't supported on Android yet (desktop only)".to_string()
                } else {
                    "OpenVPN runs on its own system-wide TUN: connect it with the Custom type, not through Auto".to_string()
                });
            }
            let inst = custom::Instance::start_with(store, &cfg, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match opera::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(format!("The server doesn't carry traffic ({e})"));
                }
            };
            let note = format!("{} · check {} ms", inst.label(), ms.as_millis());
            Ok(Launched { kind, active: Active::Custom(inst), port, note, bridge: None })
        }
        Kind::Aether => {
            // already verified: the engine only counts as up once an HTTP request went through it.
            // The Connect button picked the transport; Aether's own automatic tuning stays in place.
            let inst = aether::Instance::start(store, prefs.scanner, prefs.aether_proto, say).await?;
            let (port, note) = (inst.socks_port, inst.label());
            Ok(Launched { kind, active: Active::Aether(inst), port, note, bridge: None })
        }
        Kind::Psiphon => {
            let (inst, via_tor) = start_psiphon(store, prefs.tor_fallback, say).await?;
            let (port, note) = (inst.socks_port, format!("{}{}", inst.label(), if via_tor { " · through Tor" } else { "" }));
            Ok(Launched { kind, active: Active::Psiphon(inst), port, note, bridge: None })
        }
        Kind::Direct => {
            let Some(port) = relay::port() else {
                return Err("Direct needs a relay: pick Railway, Vercel, Worker Cloudflare or Custom in Settings → Advanced → Relay".to_string());
            };
            say("Checking the relay…".into());
            let ms = opera::verify(port).await.map_err(|e| format!("The relay is up but traffic doesn't flow ({e})"))?;
            let note = format!("Direct · check {} ms", ms.as_millis());
            Ok(Launched { kind, active: Active::Direct, port, note, bridge: None })
        }
        Kind::Lantern => {
            let (inst, via_tor) = start_lantern(store, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match opera::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(format!("Lantern's server doesn't carry traffic ({e})"));
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · list fetched via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Lantern(inst), port, note, bridge: None })
        }
        Kind::Windscribe => {
            let inst = windscribe::Instance::start(say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match opera::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(format!("Windscribe's server doesn't carry traffic ({e})"));
                }
            };
            let note = format!("{} · check {} ms", inst.label(), ms.as_millis());
            Ok(Launched { kind, active: Active::Windscribe(inst), port, note, bridge: None })
        }
        Kind::Proton => {
            let s = extra::load();
            let run = extra::proton::start(store, &s.proton, say).await?;
            say("Checking the connection…".into());
            let ms = match opera::verify(run.port).await {
                Ok(d) => d,
                Err(e) => {
                    run.stop().await;
                    return Err(format!("The server doesn't carry traffic ({e})"));
                }
            };
            let port = run.port;
            let note = format!("{} · check {} ms", run.label, ms.as_millis());
            Ok(Launched { kind, active: Active::Extra(run), port, note, bridge: None })
        }
        // not an engine of its own: `imp::connect` runs `auto::run`, which launches the others through here
        Kind::Auto => Err("Auto picks one of the other methods".to_string()),
    }
}

// ---------------------------------------------------------------- demo (UI preview)
#[cfg(feature = "demo")]
mod imp {
    use super::{Kind, Prefs, Say};
    use std::time::Duration;

    pub async fn connect(p: Prefs, say: Say<'_>) -> Result<String, String> {
        let steps: [&str; 3] = if p.kind == Kind::Aether {
            ["Registering Aether…", "Testing the chosen transport…", "Connected through the fastest working setup"]
        } else if p.kind == Kind::Psiphon {
            ["Starting Psiphon…", "Psiphon · 12 s", "Psiphon · 84 ms"]
        } else if p.kind == Kind::Auto {
            ["Testing 5 methods…", "2 ready, 3 still testing…", "5 ready — demo has no list"]
        } else if p.kind == Kind::Opera {
            ["Discovering servers…", "Testing 9 servers…", "Fastest: eu5.sec-tunnel.com"]
        } else if p.kind == Kind::Veepn {
            ["Listing the locations…", "Testing 56 servers in all locations…", "Fastest location: NL (48 ms)"]
        } else if p.kind == Kind::Firefox {
            ["Signing in to the Firefox account…", "Testing Mozilla's servers…", "Fastest: nl/ams (52 ms)"]
        } else if p.kind == Kind::Mitm {
            ["Preparing MITM certificate authority…", "Installing CA certificate…", "MITM proxy ready"]
        } else {
            ["Testing bridges…", "Racing transports…", "Bootstrapping… 70%"]
        };
        for s in steps {
            say(s.into());
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        Ok("Demo mode — nothing is routed".into())
    }
    pub async fn disconnect() {}
    pub fn recover() {}
    pub fn health(_: Prefs) -> Option<String> {
        None
    }
    pub fn locations() -> (Vec<super::Loc>, String) {
        let l = |id: &str| super::Loc { id: id.into(), name: super::place_name(id) };
        (vec![l("nl"), l("de"), l("us-va"), l("jp"), l("gb"), l("fr"), l("ca")], "nl".into())
    }
    pub async fn select_location(_: &str) {}
    pub fn live_label() -> Option<String> {
        Some("Demo".into())
    }
}

// ---------------------------------------------------------------- Android
#[cfg(all(not(feature = "demo"), target_os = "android"))]
mod imp {
    use super::{store::Store, tun_android, Active, Kind, Prefs, Say};
    use crate::platform::android as jni_bridge;
    use std::{sync::Mutex, time::Duration};
    use tokio::time::sleep;

    static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
    static TUN: Mutex<Option<tun_android::Handle>> = Mutex::new(None);

    pub async fn connect(prefs: Prefs, say: Say<'_>) -> Result<String, String> {
        disconnect().await;

        // Ask for the VPN consent first: nothing else works without it, and the dialog needs the user.
        say("Waiting for VPN permission…".into());
        vpn_permission().await?;

        let store = Store::open();
        // The whole app is excluded from the VPN (addDisallowedApplication), so every engine and its transports
        // keep their own network path and need no bypass list.
        let l = if prefs.kind == Kind::Auto {
            super::auto::run(prefs, say).await?
        } else {
            super::launch_engine(prefs.kind, prefs, &store, say).await?
        };
        let l = super::pin_location(l, prefs, say).await;
        let (active, port, note, kind) = (l.active, l.port, l.note, l.kind);

        // Everything (TUN, gateway) goes through the traffic meter in front of the engine's port.
        let port = match super::meter::start(port).await {
            Ok(p) => p,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        super::apply_ir(prefs.bypass_ir);

        // The engine is up and listening; only now create the TUN. The whole app is excluded from the VPN
        // (addDisallowedApplication), so Tor / Opera and their transports keep their own network path.
        say("Starting the VPN…".into());
        let fd = match start_vpn().await {
            Ok(fd) => fd,
            Err(e) => {
                let _ = jni_bridge::vpn_stop();
                active.stop(false).await;
                return Err(e);
            }
        };
        match tun_android::start(fd, port) {
            Ok(h) => {
                if let Err(e) = super::share::start(port, prefs.share_lan, prefs.http_port, prefs.socks_port, false).await {
                    h.stop().await;
                    let _ = jni_bridge::vpn_stop();
                    active.stop(false).await;
                    return Err(e);
                }
                *TUN.lock().unwrap() = Some(h);
                if matches!(active, Active::Tor(_)) {
                    super::remote::spawn_refresh(port);
                }
                *ACTIVE.lock().unwrap() = Some(active);
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                super::LIVE_KIND.store(kind.code(), std::sync::atomic::Ordering::Relaxed);
                Ok(format!("{note} · VPN is on"))
            }
            Err(e) => {
                let _ = jni_bridge::vpn_stop();
                active.stop(false).await;
                Err(e)
            }
        }
    }

    async fn vpn_permission() -> Result<(), String> {
        if !jni_bridge::vpn_needs_permission()? {
            return Ok(());
        }
        jni_bridge::vpn_request_permission()?;
        for _ in 0..600 {
            match jni_bridge::vpn_permission_state()? {
                1 => return Ok(()),
                -1 => return Err("VPN permission was denied".into()),
                _ => {}
            }
            sleep(Duration::from_millis(200)).await;
        }
        Err("Timed out waiting for VPN permission".into())
    }

    async fn start_vpn() -> Result<i32, String> {
        jni_bridge::vpn_start()?;
        for _ in 0..100 {
            let fd = jni_bridge::vpn_fd()?;
            if fd >= 0 {
                return Ok(fd);
            }
            let e = jni_bridge::vpn_error()?;
            if !e.is_empty() {
                return Err(format!("VpnService: {e}"));
            }
            sleep(Duration::from_millis(100)).await;
        }
        Err("The VPN interface didn't come up".into())
    }

    pub async fn disconnect() {
        super::LOC_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        super::SOCKS.store(0, std::sync::atomic::Ordering::Relaxed);
        super::LIVE_KIND.store(255, std::sync::atomic::Ordering::Relaxed);
        super::auto::stop_all().await;
        super::share::stop().await;
        super::meter::stop();
        let t = TUN.lock().unwrap().take();
        if let Some(t) = t {
            t.stop().await; // stop forwarding before the interface goes away
        }
        let _ = jni_bridge::vpn_stop();
        let a = ACTIVE.lock().unwrap().take();
        if let Some(a) = a {
            a.stop(true).await;
        }
    }

    pub fn recover() {}

    /// The VpnService interface stays up when the engine dies, so nothing can leak (the system blocks the
    /// app's traffic into a dead proxy) — the user only needs to know.
    pub fn health(_: Prefs) -> Option<String> {
        let mut g = ACTIVE.lock().ok()?;
        let a = g.as_mut()?;
        if a.alive() {
            None
        } else {
            Some(format!("{} stopped. Tap to reconnect.", a.name()))
        }
    }

    pub fn locations() -> (Vec<super::Loc>, String) {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(a) => (a.locations(), a.current_location()),
            None => super::held_locations(),
        }
    }

    pub async fn select_location(id: &str) {
        super::switch_location(&ACTIVE, id).await;
    }

    pub fn live_label() -> Option<String> {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|a| a.live_label())
    }
}

// ---------------------------------------------------------------- Linux / Windows
#[cfg(all(not(feature = "demo"), not(target_os = "android")))]
mod imp {
    use super::{moat, share, store::Store, sysproxy, tun, Active, ConnMode, Kind, Launched, Loc, Prefs, Say};
    use std::sync::Mutex;

    static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
    /// The running TUN session (Windows / Linux, TUN mode on). Its helper owns the routes until it is stopped.
    static TUN: Mutex<Option<tun::Session>> = Mutex::new(None);

    pub async fn connect(prefs: Prefs, say: Say<'_>) -> Result<String, String> {
        disconnect().await;
        let store = Store::open();

        // TUN is for OpenVPN only: a selected OpenVPN profile skips the SOCKS / system-proxy path entirely.
        if prefs.kind == Kind::Custom {
            let data = super::custom::load();
            if data.selected_chain().is_none() {
                if let Some(cfg) = data.selected_cfg().filter(|c| c.proto == "openvpn").cloned() {
                    // OpenVPN is always a whole-computer tunnel, which "Proxy only" promises not to do.
                    if prefs.mode == super::ConnMode::Proxy {
                        return Err("OpenVPN tunnels the whole computer. Choose another Connection mode in Settings → Advanced.".into());
                    }
                    return connect_openvpn(prefs, cfg, &store, say).await;
                }
            }
        }

        let l = if prefs.kind == Kind::Auto {
            super::auto::run(prefs, say).await?
        } else {
            super::launch_engine(prefs.kind, prefs, &store, say).await?
        };
        let l = super::pin_location(l, prefs, say).await;
        let Launched { kind, active, port, note, bridge, .. } = l;
        if prefs.mode == ConnMode::Tun {
            return finish_tun(Prefs { kind, ..prefs }, active, port, note, bridge, say).await;
        }
        finish(Prefs { kind, ..prefs }, active, port, note, &store).await
    }

    async fn connect_openvpn(prefs: Prefs, cfg: super::custom::Config, store: &Store, say: Say<'_>) -> Result<String, String> {
        let inst = super::openvpn::Instance::start(store, &cfg, say).await?;
        let msg = inst.label();
        *ACTIVE.lock().unwrap() = Some(Active::OpenVpn(inst));
        super::LIVE_KIND.store(prefs.kind.code(), std::sync::atomic::Ordering::Relaxed);
        Ok(msg)
    }

    /// TUN mode: an elevated helper sends the whole system's traffic into the engine's SOCKS port (through the
    /// traffic meter) instead of setting the system proxy. The engine's own connections (Tor: its bridge and guard
    /// addresses; the other engines: the servers they are connected to) stay outside the tunnel, otherwise they
    /// would loop back into it. Works with every engine.
    /// The server addresses an engine (or either end of a chain) knows it needs.
    fn known_bypass(a: &Active) -> Vec<String> {
        match a {
            Active::Lantern(i) => i.bypass_cidrs(),
            Active::Windscribe(i) => i.bypass_cidrs(),
            Active::Extra(r) => r.bypass.clone(),
            Active::Chain(inbound, outbound) => [known_bypass(inbound), known_bypass(outbound)].concat(),
            _ => Vec::new(),
        }
    }

    async fn finish_tun(
        prefs: Prefs,
        active: Active,
        port: u16,
        note: String,
        bridge: Option<super::bridges::Bridge>,
        say: Say<'_>,
    ) -> Result<String, String> {
        let store = Store::open();
        // Tor knows its bridge / guards exactly; every other engine is asked which servers it is connected to.
        let bypass = match &active {
            Active::Tor(inst) => tun::bypass_list(&bridge, inst).await,
            // Lantern and Proton know their servers (Proton's WireGuard is UDP, which the socket list can miss)
            other => {
                let known = known_bypass(other);
                match tun::bypass_snapshot(other.name()).await {
                    Ok(mut seen) => {
                        seen.extend(known.into_iter().filter(|c| !seen.contains(c)).collect::<Vec<_>>());
                        Ok(seen)
                    }
                    Err(_) if !known.is_empty() => Ok(known),
                    Err(e) => Err(e),
                }
            }
        };
        let bypass = match bypass {
            Ok(b) => b,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        let tport = match super::meter::start(port).await {
            Ok(p) => p,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        // The kill switch is not finished yet (docs/not-done.svg), so TUN runs without it for now.
        let (session, warn) = match tun::start(tport, &bypass, false, if matches!(&active, Active::Tor(_)) { tun::Verify::Tor } else { tun::Verify::Generic }, &store, say).await {
            Ok(v) => v,
            Err(e) => {
                super::meter::stop();
                active.stop(false).await;
                return Err(e);
            }
        };
        if matches!(&active, Active::Tor(_)) {
            moat::spawn_refresh(tport, store.moat_cache());
            super::remote::spawn_refresh(tport);
        }
        *TUN.lock().unwrap() = Some(session);
        super::TUN_LIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        super::apply_ir(prefs.bypass_ir);
        *ACTIVE.lock().unwrap() = Some(active);
        super::SOCKS.store(tport, std::sync::atomic::Ordering::Relaxed);
        super::LIVE_KIND.store(prefs.kind.code(), std::sync::atomic::Ordering::Relaxed);
        let msg = format!("{note} · TUN mode is on");
        Ok(if warn.is_empty() { msg } else { format!("{msg} · {warn}") })
    }

    /// Same last step for the proxy modes: the local gateway and, in System proxy mode, the OS proxy pointed at it.
    async fn finish(prefs: Prefs, active: Active, port: u16, note: String, store: &Store) -> Result<String, String> {
        let tor_extras = matches!(active, Active::Tor(_));
        // Everything (system proxy gateway) goes through the traffic meter in front of the engine's port.
        let port = match super::meter::start(port).await {
            Ok(p) => p,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        super::apply_ir(prefs.bypass_ir);
        // HTTP + SOCKS5 ports (optionally shared on the LAN) in front of the engine: the system proxy uses them.
        let gw = match share::start(port, prefs.share_lan, prefs.http_port, prefs.socks_port, prefs.mode == super::ConnMode::Proxy).await {
            Ok(i) => i,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        // The OS-level ".ir" exception is not used: it could not be switched off while connected. The meter splits `.ir`.
        let routed = if prefs.mode == super::ConnMode::Proxy {
            Ok(format!("Proxy only: HTTP 127.0.0.1:{} · SOCKS5 127.0.0.1:{}", gw.http, gw.socks))
        } else {
            sysproxy::enable(gw.http, gw.socks, false, store)
        };
        match routed.map(|r| format!("{note} · {r}")) {
            Ok(msg) => {
                *ACTIVE.lock().unwrap() = Some(active);
                if tor_extras {
                    moat::spawn_refresh(port, store.moat_cache());
                    super::remote::spawn_refresh(port);
                }
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                super::LIVE_KIND.store(prefs.kind.code(), std::sync::atomic::Ordering::Relaxed);
                Ok(msg)
            }
            Err(e) => {
                share::stop().await;
                super::meter::stop();
                active.stop(false).await;
                Err(e)
            }
        }
    }

    pub async fn disconnect() {
        super::LOC_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        super::SOCKS.store(0, std::sync::atomic::Ordering::Relaxed);
        super::LIVE_KIND.store(255, std::sync::atomic::Ordering::Relaxed);
        super::auto::stop_all().await;
        // TUN first: the helper restores routes and DNS while the engine's port is still up.
        let t = TUN.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = t {
            tun::stop(t).await;
        }
        super::TUN_LIVE.store(false, std::sync::atomic::Ordering::Relaxed);
        share::stop().await;
        super::meter::stop();
        sysproxy::disable(&Store::open());
        let a = ACTIVE.lock().unwrap().take();
        if let Some(a) = a {
            a.stop(true).await;
        }
    }

    /// Call once at startup: if a previous run died with the system proxy still set, undo it.
    pub fn recover() {
        sysproxy::disable(&Store::open());
        // an OpenVPN tunnel a crashed run left up (its routes would still point into the TUN)
        super::rt().spawn(async { super::openvpn::recover(&Store::open()).await });
        // a TUN helper that was killed can leave its kill-switch rules behind: remove them
        if tun::stale_killswitch() {
            super::rt().spawn(async { let _ = tun::cleanup_stale(&Store::open()).await; });
        }
    }

    pub fn health(_: Prefs) -> Option<String> {
        // The TUN helper (its routes and tun2proxy) died on its own: say so, so the user can reconnect.
        if let Ok(mut g) = TUN.lock() {
            if let Some(t) = g.as_mut() {
                if !t.healthy() {
                    return Some("TUN mode stopped. Tap to reconnect.".into());
                }
            }
        }
        let mut g = ACTIVE.lock().ok()?;
        let a = g.as_mut()?;
        if a.alive() {
            None
        } else {
            Some(format!("{} stopped. Tap to reconnect.", a.name()))
        }
    }

    pub fn locations() -> (Vec<Loc>, String) {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(a) => (a.locations(), a.current_location()),
            None => super::held_locations(),
        }
    }

    pub async fn select_location(id: &str) {
        super::switch_location(&ACTIVE, id).await;
    }

    pub fn live_label() -> Option<String> {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|a| a.live_label())
    }
}

#[cfg(test)]
mod live_tests {
    #[test]
    fn strip_ms_drops_only_the_connect_time_ping() {
        assert_eq!(super::strip_ms("Opera · NL Amsterdam · 123 ms"), "Opera · NL Amsterdam");
        assert_eq!(super::strip_ms("VeePN · US-VA · 48 ms"), "VeePN · US-VA");
        assert_eq!(super::strip_ms("Xray · My server"), "Xray · My server");
        assert_eq!(super::strip_ms("Aether · MASQUE h3 · 0 ms"), "Aether · MASQUE h3");
        assert_eq!(super::strip_ms("Firefox · 5 ms club · 70 ms"), "Firefox · 5 ms club");
    }
}
