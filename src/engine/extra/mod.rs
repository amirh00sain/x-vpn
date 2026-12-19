//! The two types that run outside the core engine: MHR (MasterHttpRelay) and Proton.
//!
//! Each type keeps its own settings (saved in `extra.json` under the app's data folder) and, where it needs one, a
//! helper program: `mhrv-rs`, `proton-bridge` and `sing-box` (Xray comes from the Custom engine).
//! The three are packed INSIDE the app (build with `--features embed-extra`; `sidecar/extra-bundle.tar.gz` holds them
//! side by side, CI builds `proton-bridge` from `core-go/proton-bridge` and downloads the other two) and unpacked on
//! first use. Lookup order: `X_VPN_<NAME>_BIN` (env), the unpacked bundle, the data folder's `bin/`, next to the
//! executable, `PATH`. Scanners here do the work the Scan tab shows: they run by themselves and save the best result.

pub mod mhr;
pub mod proton;

use super::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

/// Every setting the two types have. Missing fields take their defaults, so old files keep working.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub mhr: MhrCfg,
    pub proton: ProtonCfg,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MhrCfg {
    /// Apps Script deployment ids (or the full /macros/s/<id>/exec URLs), one per line or comma separated.
    pub script_ids: String,
    /// Must match AUTH_KEY in the Code.gs you deployed.
    pub auth_key: String,
    /// The Google IP to connect to (the scan fills it in).
    pub google_ip: String,
    /// SNI the TLS handshake uses (the scan fills it in).
    pub front_domain: String,
    pub block_quic: bool,
    pub block_stun: bool,
    pub tunnel_doh: bool,
    pub block_doh: bool,
    pub verify_ssl: bool,
}

impl Default for MhrCfg {
    fn default() -> Self {
        Self {
            script_ids: String::new(),
            auth_key: String::new(),
            google_ip: "216.239.38.120".into(),
            front_domain: "www.google.com".into(),
            block_quic: true,
            block_stun: true,
            tunnel_doh: true,
            block_doh: true,
            verify_ssl: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProtonCfg {
    /// Proton account e-mail. The password is never saved: it is asked again on every login.
    pub username: String,
    /// ISO-2 country code, or empty / AUTO.
    pub country: String,
    /// A server name such as NL#1, from the scan. Empty lets the bridge choose.
    pub server: String,
}

impl Default for ProtonCfg {
    fn default() -> Self {
        Self { username: String::new(), country: String::new(), server: String::new() }
    }
}

fn file() -> PathBuf {
    Store::open().root().join("extra.json")
}

pub fn load() -> Settings {
    std::fs::read(file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save(s: &Settings) {
    if let Ok(b) = serde_json::to_vec_pretty(s) {
        let _ = std::fs::write(file(), b);
    }
}

/// Folder the bridges keep their state in (sessions, cached servers, the anonymous device key).
pub fn state_dir(name: &str) -> PathBuf {
    let d = Store::open().root().join(name);
    let _ = std::fs::create_dir_all(&d);
    d
}

#[cfg(all(feature = "embed-extra", not(target_os = "android")))]
static EXTRA_BUNDLE: &[u8] = include_bytes!("../../../sidecar/extra-bundle.tar.gz");

/// Unpacks the helper programs baked into the executable (once per bundle size) and returns their folder.
#[cfg(all(feature = "embed-extra", not(target_os = "android")))]
fn unpack_extra() -> Option<PathBuf> {
    let base = Store::open().root().to_path_buf();
    let dest = base.join(format!("extra-bundle-{}", EXTRA_BUNDLE.len()));
    if dest.join(".ok").exists() {
        return Some(dest);
    }
    // drop the bundles of older builds
    if let Ok(rd) = std::fs::read_dir(&base) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("extra-bundle-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    let r = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(&dest)?;
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(EXTRA_BUNDLE));
        ar.set_preserve_permissions(true);
        ar.unpack(&dest)?;
        std::fs::write(dest.join(".ok"), "1")
    })();
    match r {
        Ok(()) => Some(dest),
        Err(e) => {
            crate::applog::warn("extra", format!("Can't unpack the bundled helper programs ({e})"));
            None
        }
    }
}

/// The folder the bundled helper programs were unpacked to (`None`: this build carries none).
fn embedded_dir() -> Option<PathBuf> {
    #[cfg(all(feature = "embed-extra", not(target_os = "android")))]
    {
        static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
        return DIR.get_or_init(unpack_extra).clone();
    }
    #[cfg(not(all(feature = "embed-extra", not(target_os = "android"))))]
    None
}

#[cfg(unix)]
fn make_exec(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
}
#[cfg(not(unix))]
fn make_exec(_: &Path) {}

/// Finds a helper program. Order: `X_VPN_<NAME>_BIN`, the bundle packed into the app, the data folder's `bin/`,
/// next to the executable, `PATH`.
pub fn find_bin(name: &str) -> Option<PathBuf> {
    let file = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let env_key = format!("X_VPN_{}_BIN", name.to_uppercase().replace('-', "_"));
    if let Some(p) = std::env::var_os(env_key).map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    if let Some(p) = embedded_dir().map(|d| d.join(&file)).filter(|p| p.is_file()) {
        make_exec(&p);
        return Some(p);
    }
    let mut dirs = vec![Store::open().root().join("bin")];
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        dirs.push(d.join("bin"));
        dirs.push(d);
    }
    for d in dirs {
        let p = d.join(&file);
        if p.is_file() {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(&file)).find(|p| p.is_file())
}

pub fn missing(name: &str, hint: &str) -> String {
    format!("{name} isn't installed. {hint}")
}

/// Ports handed out recently. The listener is closed again before the helper binds the port, so two types starting
/// at the same moment (Auto does that) or the two ports of one type (MHR) could be given the same number.
static HANDED_OUT: Mutex<Vec<u16>> = Mutex::new(Vec::new());

pub fn free_port() -> Result<u16, String> {
    for _ in 0..32 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("Can't reserve a local port ({e})"))?;
        let port = l.local_addr().map_err(|e| e.to_string())?.port();
        let mut g = HANDED_OUT.lock().unwrap_or_else(|e| e.into_inner());
        if g.contains(&port) {
            continue;
        }
        g.push(port);
        if g.len() > 64 {
            g.remove(0);
        }
        return Ok(port);
    }
    Err("Can't reserve a free local port".to_string())
}

/// Whether Auto may race this type: it is set up (account / deployment saved) and its programs are installed.
/// A type that is not set up is skipped quietly, so Auto doesn't list a failure for something nobody configured.
/// Only Proton and MHR can race.
pub async fn ready(kind: super::Kind) -> bool {
    use super::Kind;
    match kind {
        Kind::Mhr => {
            let c = load().mhr;
            !mhr::deployment_ids(&c.script_ids).is_empty() && !c.auth_key.trim().is_empty() && find_bin("mhrv-rs").is_some()
        }
        Kind::Proton => {
            find_bin("proton-bridge").is_some()
                && find_bin("sing-box").is_some()
                && tokio::time::timeout(Duration::from_secs(6), proton::logged_in()).await.unwrap_or(false)
        }
        _ => false,
    }
}

/// Reads a string field of a JSON object ("" when missing).
pub fn jstr(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

/// Runs a short command that prints one JSON object (the bridges do) and returns it. A `"status":"error"` answer or a
/// non-zero exit becomes an error with the bridge's own message.
pub async fn run_json(bin: &Path, args: &[String], envs: &[(String, String)], limit: Duration) -> Result<Value, String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).envs(envs.iter().map(|(k, v)| (k.as_str(), v.as_str()))).stdin(Stdio::null()).kill_on_drop(true);
    if let Some(d) = bin.parent() {
        cmd.current_dir(d);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let out = tokio::time::timeout(limit, cmd.output())
        .await
        .map_err(|_| "The helper program took too long and was stopped".to_string())?
        .map_err(|e| format!("Can't start {} ({e})", bin.display()))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let json: Option<Value> = text.lines().rev().find_map(|l| serde_json::from_str(l.trim()).ok());
    let failed = !out.status.success() || json.as_ref().is_some_and(|v| jstr(v, "status") == "error");
    if failed {
        let msg = json
            .as_ref()
            .map(|v| jstr(v, "error"))
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| {
                let err = String::from_utf8_lossy(&out.stderr);
                let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
                if last.is_empty() { format!("exit {}", out.status) } else { last }
            });
        return Err(msg);
    }
    json.ok_or_else(|| "The helper program printed nothing readable".to_string())
}

/// A long-running helper process. Its output is kept (last lines) for error messages; dropping it stops it.
pub struct Proc {
    child: Child,
    tail: Arc<Mutex<VecDeque<String>>>,
    tasks: Vec<JoinHandle<()>>,
    cleanup: Vec<PathBuf>,
}

impl Proc {
    pub fn spawn(bin: &Path, args: &[String], envs: &[(String, String)], cwd: &Path, cleanup: Vec<PathBuf>) -> Result<Proc, String> {
        let mut cmd = Command::new(bin);
        cmd.args(args).envs(envs.iter().map(|(k, v)| (k.as_str(), v.as_str()))).current_dir(cwd);
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd.spawn().map_err(|e| {
            for p in &cleanup {
                let _ = std::fs::remove_file(p);
            }
            format!("Can't start {} ({e})", bin.display())
        })?;
        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let mut tasks = Vec::new();
        if let Some(o) = child.stdout.take() {
            tasks.push(pump(o, tail.clone()));
        }
        if let Some(o) = child.stderr.take() {
            tasks.push(pump(o, tail.clone()));
        }
        Ok(Proc { child, tail, tasks, cleanup })
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn last_lines(&self) -> String {
        match self.tail.lock() {
            Ok(g) => g.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | "),
            Err(_) => String::new(),
        }
    }

    /// Waits until `127.0.0.1:port` accepts connections (the helper is ready), or fails with its last output.
    pub async fn wait_port(&mut self, port: u16, what: &str) -> Result<(), String> {
        let t = Instant::now();
        loop {
            if let Ok(Some(st)) = self.child.try_wait() {
                tokio::time::sleep(Duration::from_millis(150)).await;
                return Err(format!("{what} stopped ({st}). {}", self.last_lines()));
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return Ok(());
            }
            if t.elapsed() > Duration::from_secs(15) {
                return Err(format!("{what} didn't start in time. {}", self.last_lines()));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn stop(mut self) {
        let _ = self.child.kill().await;
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        for p in &self.cleanup {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn pump<R: AsyncRead + Unpin + Send + 'static>(r: R, tail: Arc<Mutex<VecDeque<String>>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(mut t) = tail.lock() {
                t.push_back(line);
                while t.len() > 40 {
                    t.pop_front();
                }
            }
        }
    })
}

/// A type running as a helper process that carries traffic on a local SOCKS port.
pub struct Running {
    pub name: &'static str,
    pub label: String,
    pub port: u16,
    pub proc: Proc,
}

impl Running {
    pub fn alive(&mut self) -> bool {
        self.proc.alive()
    }

    pub async fn stop(self) {
        self.proc.stop().await;
    }
}
