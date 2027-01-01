//! Custom type: the user's own Xray configs (VLESS, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2, SOCKS, HTTP),
//! typed in by hand, pasted / scanned as share links, or pulled from a subscription URL.
//!
//! Connect = write an Xray client config for the selected config, run `xray run -c <file>` on a free loopback
//! port, wait until its SOCKS5 inbound answers. Like every other engine it then is "a SOCKS5 port on 127.0.0.1".
//! Everything the user made lives in `<config>/x-vpn/custom.json`.

pub mod bin;
mod model;
mod qr;

pub use model::*;
pub use qr::{decode_frame, svg as qr_svg};

use super::{store::Store, Say};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::{Child, Command},
    task::JoinHandle,
};

// ---------------------------------------------------------------------- saved data

/// A subscription: its link and the configs it gave last time.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sub {
    pub id: String,
    pub name: String,
    pub url: String,
    pub configs: Vec<Config>,
    /// Unix seconds of the last update.
    pub updated: u64,
}

/// One end of a chain: an engine type (`kind` = its name, e.g. "Tor") or one of the user's configs (`kind` = "config").
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hop {
    pub kind: String,
    pub config: String,
}

/// Connect to the inbound first, keep it up, and reach the outbound through it: the outbound is what the world sees.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Chain {
    pub id: String,
    pub name: String,
    pub inbound: Hop,
    pub outbound: Hop,
}

/// The built-in, read-only "Free" subscription: always this id, always this link. The user can refresh it but not
/// edit, rename, re-point or delete it, and its configs have no editor (see server.rs).
pub const FREE_ID: &str = "free";
pub const FREE_URL: &str = "https://raw.githubusercontent.com/amirh00sain/freesub/refs/heads/main/verified.txt";
/// Refresh the Free list by itself when it is older than this (seconds).
pub const FREE_MAX_AGE: u64 = 6 * 3600;
/// A subscription (the Free list included) has no cap on how many lines it can grow to upstream, and every
/// config in it becomes its own row in the UI with no virtualization — a sudden spike in the remote list's
/// size (a bad scrape, a merge of several sources) turns into thousands of rows cloned and re-rendered in
/// one go, which is heavy enough to crash a phone. Keeping the first N bounds that regardless of what the
/// source does.
pub const MAX_SUB_CONFIGS: usize = 500;

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    /// Configs made by hand or imported one by one (the "Configs" accordion).
    pub configs: Vec<Config>,
    pub subs: Vec<Sub>,
    pub chains: Vec<Chain>,
    /// Id of the config or chain Connect uses ("" = none).
    pub selected: String,
}

impl Data {
    /// Makes sure the Free subscription exists and still points at `FREE_URL` (a hand-edited custom.json can't change
    /// it). Returns true when something was changed.
    pub fn ensure_free(&mut self) -> bool {
        let mut changed = false;
        match self.subs.iter().position(|s| s.id == FREE_ID) {
            Some(i) => {
                let s = &mut self.subs[i];
                if s.url != FREE_URL || s.name != "Free" {
                    s.url = FREE_URL.to_string();
                    s.name = "Free".to_string();
                    changed = true;
                }
                // always listed first among the subscriptions
                if i != 0 {
                    let s = self.subs.remove(i);
                    self.subs.insert(0, s);
                    changed = true;
                }
            }
            None => {
                self.subs.insert(0, Sub { id: FREE_ID.to_string(), name: "Free".to_string(), url: FREE_URL.to_string(), configs: Vec::new(), updated: 0 });
                changed = true;
            }
        }
        changed
    }

    pub fn is_locked_cfg(&self, id: &str) -> bool {
        self.subs.iter().any(|s| s.id == FREE_ID && s.configs.iter().any(|c| c.id == id))
    }

    pub fn all(&self) -> impl Iterator<Item = &Config> {
        self.configs.iter().chain(self.subs.iter().flat_map(|s| s.configs.iter()))
    }

    pub fn find(&self, id: &str) -> Option<&Config> {
        if id.is_empty() {
            return None;
        }
        self.all().find(|c| c.id == id)
    }

    pub fn selected_cfg(&self) -> Option<&Config> {
        self.find(&self.selected)
    }

    pub fn selected_chain(&self) -> Option<&Chain> {
        if self.selected.is_empty() {
            return None;
        }
        self.chains.iter().find(|c| c.id == self.selected)
    }

    pub fn upsert_chain(&mut self, c: Chain) {
        match self.chains.iter_mut().find(|x| x.id == c.id) {
            Some(x) => *x = c,
            None => self.chains.push(c),
        }
    }

    /// Replaces the config with this id (wherever it lives); a new one goes to "Configs".
    pub fn upsert(&mut self, c: Config) {
        if self.is_locked_cfg(&c.id) {
            return; // Free configs are read-only
        }
        if let Some(x) = self.configs.iter_mut().find(|x| x.id == c.id) {
            *x = c;
            return;
        }
        for s in self.subs.iter_mut() {
            if let Some(x) = s.configs.iter_mut().find(|x| x.id == c.id) {
                *x = c;
                return;
            }
        }
        self.configs.push(c);
    }

    /// Fixes `selected` after configs were removed: falls back to the first config, or to nothing.
    pub fn fix_selected(&mut self) {
        let ok = self.find(&self.selected).is_some() || self.chains.iter().any(|c| c.id == self.selected);
        if !ok {
            // computed first, then assigned: `all()` borrows `self` until the iterator is dropped (E0506)
            let next: String = {
                let first = self.all().next().map(|c| c.id.clone());
                first.or_else(|| self.chains.first().map(|c| c.id.clone())).unwrap_or_default()
            };
            self.selected = next;
        }
    }

    /// A refreshed subscription: configs that are still there keep their id (so selection and pings survive).
    pub fn replace_sub(&mut self, sid: &str, fresh: Vec<Config>) {
        if let Some(s) = self.subs.iter_mut().find(|s| s.id == sid) {
            let mut fresh = fresh;
            for n in fresh.iter_mut() {
                if let Some(o) = s.configs.iter().find(|o| o.key() == n.key()) {
                    n.id = o.id.clone();
                }
            }
            s.configs = fresh;
            s.updated = now();
        }
        self.fix_selected();
    }
}

fn data_path() -> PathBuf {
    Store::open().root().join("custom.json")
}

pub fn load() -> Data {
    std::fs::read_to_string(data_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn save(d: &Data) {
    if let Ok(t) = serde_json::to_string(d) {
        let _ = std::fs::write(data_path(), t);
    }
}

/// Name of the config Connect would use (for the Home screen).
pub fn selected_name() -> Option<String> {
    let d = load();
    match d.selected_chain() {
        Some(c) => Some(format!("{} (chain)", c.name)),
        None => d.selected_cfg().map(|c| c.title()),
    }
}

/// The config Connect uses, or what to tell the user when there is none.
pub fn selected_or_err(data: &Data) -> Result<Config, String> {
    match data.selected_cfg() {
        Some(c) => Ok(c.clone()),
        None => Err(if data.all().next().is_none() && data.chains.is_empty() {
            "No config yet: open the Server tab and add one".to_string()
        } else {
            "Pick a config or a chain in the Server tab first".to_string()
        }),
    }
}

// ---------------------------------------------------------------------- subscriptions

pub async fn fetch_sub(url: &str) -> Result<Vec<Config>, String> {
    let body = super::remote::get(url.trim(), super::socks(), Duration::from_secs(25)).await?;
    let (mut v, bad) = parse_many(&body);
    if v.is_empty() {
        return Err(if bad > 0 {
            "None of the links in this subscription is supported".to_string()
        } else {
            "The subscription is empty".to_string()
        });
    }
    v.truncate(MAX_SUB_CONFIGS);
    Ok(v)
}

// ---------------------------------------------------------------------- ping

fn gate() -> &'static tokio::sync::Semaphore {
    static G: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    G.get_or_init(|| tokio::sync::Semaphore::new(8))
}

/// TCP connect time to the server in ms (the usual "TCPing"). UDP based configs answer `Err("udp")`.
/// At most 8 run at once, so "Ping all" on a big subscription doesn't flood the network.
pub async fn ping(c: &Config) -> Result<u64, String> {
    if c.is_udp() {
        return Err("udp".to_string());
    }
    let port: u16 = c.port.trim().parse().map_err(|_| "bad port")?;
    let _permit = gate().acquire().await.map_err(|e| e.to_string())?;
    let addr = c.addr.trim().to_string();
    let target = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((addr.as_str(), port)))
        .await
        .map_err(|_| "DNS timeout".to_string())?
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    let t = Instant::now();
    match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(target)).await {
        Ok(Ok(_)) => Ok(t.elapsed().as_millis() as u64),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timeout".to_string()),
    }
}

// ---------------------------------------------------------------------- the running engine

/// The config with `addr` replaced by its IP. The name moves to SNI (TLS / Hysteria2) and the Host header
/// (ws / httpupgrade / xhttp) when those are empty, so the server still sees the same request.
#[cfg(target_os = "android")]
async fn pin_ip(c: &Config) -> Config {
    let mut x = c.clone();
    let host = c.addr.trim().trim_matches(|ch| ch == '[' || ch == ']').to_string();
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return x;
    }
    let port: u16 = c.port.trim().parse().unwrap_or(443);
    let ip = match tokio::time::timeout(Duration::from_secs(6), tokio::net::lookup_host((host.as_str(), port))).await {
        Ok(Ok(mut it)) => {
            let all: Vec<std::net::SocketAddr> = it.by_ref().collect();
            all.iter().find(|a| a.is_ipv4()).or(all.first()).map(|a| a.ip())
        }
        _ => None,
    };
    let Some(ip) = ip else { return x };
    let tls_like = (c.has_stream() && c.sec == "tls") || c.proto == "hysteria2";
    if tls_like && c.sni.trim().is_empty() {
        x.sni = host.clone();
    }
    if c.has_stream() && matches!(c.net.as_str(), "ws" | "httpupgrade" | "xhttp") && c.host.trim().is_empty() {
        x.host = host.clone();
    }
    x.addr = ip.to_string();
    x
}

fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("No free port ({e})"))?;
    l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())
}

fn pump<R: AsyncRead + Unpin + Send + 'static>(r: R, tail: Arc<Mutex<VecDeque<String>>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            crate::applog::line("xray", &l);
            if let Ok(mut g) = tail.lock() {
                if g.len() >= 8 {
                    g.pop_front();
                }
                g.push_back(l);
            }
        }
    })
}

pub struct Instance {
    pub socks_port: u16,
    child: Child,
    name: String,
    cfg_path: PathBuf,
    tail: Arc<Mutex<VecDeque<String>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Instance {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        let _ = std::fs::remove_file(&self.cfg_path);
    }
}

impl Instance {
    /// Starts Xray with the selected config and waits until its SOCKS5 port answers.
    pub async fn start_with(store: &Store, cfg: &Config, say: Say<'_>) -> Result<Instance, String> {
        cfg.validate().map_err(|e| format!("{e} (Server tab → edit the config)"))?;
        say(format!("Starting Xray · {}", cfg.title()));

        let bin = bin::find(store.root()).await?;
        // Android has no /etc/resolv.conf, so a Go binary built for plain Linux (the only Xray build for 32-bit ARM)
        // can't resolve the server name. Resolve it here with the system resolver and keep the name for SNI / Host.
        #[cfg(target_os = "android")]
        let pinned = pin_ip(cfg).await;
        #[cfg(target_os = "android")]
        let cfg = &pinned;
        let port = free_port()?;
        let json = cfg.xray_config(port, super::relay::port())?;
        let cfg_path = store.root().join("custom-run.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&json).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Can't write the Xray config ({e})"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
        }

        let mut cmd = Command::new(&bin);
        cmd.arg("run").arg("-c").arg(&cfg_path);
        if let Some(dir) = bin.parent() {
            cmd.current_dir(dir).env("XRAY_LOCATION_ASSET", dir);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd.spawn().map_err(|e| {
            let _ = std::fs::remove_file(&cfg_path);
            format!("Can't start xray ({e})")
        })?;

        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let mut tasks = Vec::new();
        if let Some(o) = child.stdout.take() {
            tasks.push(pump(o, tail.clone()));
        }
        if let Some(o) = child.stderr.take() {
            tasks.push(pump(o, tail.clone()));
        }
        // From here on `Drop` cleans up (kills the child, removes the config file) if we bail out.
        let mut inst = Instance { socks_port: port, child, name: cfg.title(), cfg_path, tail, tasks };

        let t = Instant::now();
        loop {
            if let Ok(Some(st)) = inst.child.try_wait() {
                tokio::time::sleep(Duration::from_millis(150)).await; // let the pumps read the last lines
                return Err(format!("Xray stopped ({st}). {}", inst.last_lines()));
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            if t.elapsed() > Duration::from_secs(10) {
                return Err(format!("Xray didn't start in time. {}", inst.last_lines()));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(inst)
    }

    fn last_lines(&self) -> String {
        match self.tail.lock() {
            Ok(g) => g.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | "),
            Err(_) => String::new(),
        }
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn label(&self) -> String {
        format!("Xray · {}", self.name)
    }

    pub async fn stop(mut self) {
        let _ = self.child.kill().await;
    }
}
