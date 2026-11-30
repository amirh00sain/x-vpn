//! Firefox engine: Mozilla's free built-in VPN (a Firefox Account's 50 GB/month), carried over Fastly's
//! CONNECT proxies, the same way Firefox itself does it — minus Fastly's anti-bot challenge (see fxa.rs).
//!
//! `Instance::start` does everything on its own, like the Opera/VeePN engines:
//!   1. loads an account (the user's own, if they signed in here, else the app's built-in default),
//!   2. fetches the server list (Mozilla's Remote Settings, no account needed) and an OAuth-backed
//!      ProxyPass (Guardian),
//!   3. tests the servers in parallel and keeps the working ones, fastest first,
//!   4. listens on a random 127.0.0.1 SOCKS5 port; the pass is renewed in the background.

#[cfg(all(target_os = "linux", feature = "desktop"))]
pub(crate) mod browser;
mod fxa;
mod guardian;
mod serverlist;

use super::Say;
use serde_json::Value;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::client::TlsStream;

const REFRESH_LEAD: Duration = Duration::from_secs(2 * 60); // renew the pass 2 minutes before it expires
const OAUTH_LEAD: Duration = Duration::from_secs(2 * 60);

// ------------------------------------------------------------------------------------------- account storage

/// One signed-in Firefox Account's OAuth credentials. `obtained` + `expires_in` decide when the access
/// token itself needs an OAuth refresh (the ProxyPass, much shorter-lived, is renewed separately).
#[derive(Clone)]
struct Account {
    email: String,
    access_token: String,
    refresh_token: String,
    obtained: SystemTime,
    expires_in: Duration,
}

impl Account {
    fn to_json(&self) -> Value {
        serde_json::json!({
            "email": self.email,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "obtained": self.obtained.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
            "expires_in": self.expires_in.as_secs(),
        })
    }

    fn from_json(v: &Value) -> Option<Account> {
        Some(Account {
            email: v.get("email")?.as_str()?.to_string(),
            access_token: v.get("access_token")?.as_str()?.to_string(),
            refresh_token: v.get("refresh_token")?.as_str()?.to_string(),
            obtained: std::time::UNIX_EPOCH + Duration::from_secs(v.get("obtained")?.as_u64()?),
            expires_in: Duration::from_secs(v.get("expires_in")?.as_u64()?),
        })
    }

    fn access_token_valid(&self) -> bool {
        self.obtained + self.expires_in.saturating_sub(OAUTH_LEAD) > SystemTime::now()
    }
}

/// The account bundled with the app (embedded at build time from `assets/firefox_default.json`), used
/// until the person signs in with their own. Email is cosmetic: Guardian only looks at the access token.
const DEFAULT_ACCOUNT_JSON: &str = include_str!("../../../assets/firefox_default.json");

fn own_account_path(store_root: &Path) -> PathBuf {
    store_root.join("firefox_account.json")
}

fn default_cache_path(store_root: &Path) -> PathBuf {
    store_root.join("firefox_default_cache.json")
}

/// The account's own sign-in, if the person has signed in here; `None` means the default account is used.
pub fn signed_in_email(store_root: &Path) -> Option<String> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(own_account_path(store_root)).ok()?).ok()?;
    v.get("email")?.as_str().map(str::to_string)
}

pub fn sign_out(store_root: &Path) {
    let _ = std::fs::remove_file(own_account_path(store_root));
}

/// The account's own sign-in if there is one, else the cached (possibly refreshed) default, else the
/// built-in default straight from the binary. `is_own` says which file a refreshed token should be
/// written back to.
fn load_account(store_root: &Path) -> (Account, bool) {
    if let Some(v) = std::fs::read_to_string(own_account_path(store_root)).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        if let Some(a) = Account::from_json(&v) {
            return (a, true);
        }
    }
    if let Some(v) = std::fs::read_to_string(default_cache_path(store_root)).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        if let Some(a) = Account::from_json(&v) {
            return (a, false);
        }
    }
    let v: Value = serde_json::from_str(DEFAULT_ACCOUNT_JSON).expect("assets/firefox_default.json is valid JSON");
    let a = Account {
        email: v["email"].as_str().unwrap_or("default").to_string(),
        access_token: v["access_token"].as_str().unwrap_or_default().to_string(),
        refresh_token: v["refresh_token"].as_str().unwrap_or_default().to_string(),
        obtained: std::time::UNIX_EPOCH + Duration::from_secs(v["obtained"].as_u64().unwrap_or(0)),
        expires_in: Duration::from_secs(v["expires_in"].as_u64().unwrap_or(0)),
    };
    (a, false)
}

fn save_account(store_root: &Path, a: &Account, is_own: bool) {
    let path = if is_own { own_account_path(store_root) } else { default_cache_path(store_root) };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, a.to_json().to_string()).is_ok() {
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::rename(tmp, path);
    }
}

// ------------------------------------------------------------------------------------------- sign-in flow

/// A sign-in waiting for the emailed code (`login` -> `verify_code`), kept in memory only.
struct Pending {
    email: String,
    session_token: String,
}
static PENDING: std::sync::Mutex<Option<Pending>> = std::sync::Mutex::new(None);

pub enum LoginStep {
    /// FxA emailed a confirmation code; call `verify_code` with it.
    NeedCode,
    /// The account was already verified (rare for a fresh password sign-in); signed in immediately.
    Done,
}

/// Starts a sign-in with a Firefox Account's email + password. Does not go through Tor: this is an
/// explicit, interactive action, so a network that blocks it should fail visibly rather than silently
/// trying Tor underneath.
pub async fn start_login(store_root: &Path, email: &str, password: &str) -> Result<LoginStep, String> {
    let email = email.trim().to_string();
    let r = fxa::login(&email, password, None).await?;
    if r.verified {
        finish_signed_in(store_root, &email, &r.session_token).await?;
        return Ok(LoginStep::Done);
    }
    *PENDING.lock().map_err(|_| "internal error")? = Some(Pending { email, session_token: r.session_token });
    Ok(LoginStep::NeedCode)
}

/// The code FxA emailed for `start_login`.
pub async fn verify_code(store_root: &Path, code: &str) -> Result<(), String> {
    let Pending { email, session_token } = PENDING.lock().map_err(|_| "internal error")?.take().ok_or("No sign-in is in progress")?;
    fxa::verify_session_code(&session_token, code, None).await?;
    finish_signed_in(store_root, &email, &session_token).await
}

pub async fn finish_browser_login(store_root: &Path, email: &str, session_token: &str) -> Result<(), String> {
    if !email.contains('@') || session_token.len() != 64 || !session_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Mozilla returned an invalid sign-in session".into());
    }
    finish_signed_in(store_root, email, session_token).await
}

async fn finish_signed_in(store_root: &Path, email: &str, session_token: &str) -> Result<(), String> {
    let tok = fxa::oauth_token(session_token, None).await?;
    let a = Account {
        email: email.to_string(),
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        obtained: SystemTime::now(),
        expires_in: Duration::from_secs(tok.expires_in.max(0) as u64),
    };
    save_account(store_root, &a, true);
    Ok(())
}

// ------------------------------------------------------------------------------------------- proxy pool

#[derive(Clone)]
struct Endpoint {
    label: String,
    host: String,
    port: u16,
}

fn basic_bearer(pass: &str) -> String {
    format!("Bearer {pass}")
}

async fn open_tls(ep: &Endpoint, upstream: Option<u16>) -> Result<TlsStream<TcpStream>, String> {
    let addr = tokio::net::lookup_host((ep.host.as_str(), ep.port))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("{}: no address", ep.host))?;
    let name = rustls::pki_types::ServerName::try_from(ep.host.clone()).map_err(|e| e.to_string())?;
    super::opera::tls::connect_via(upstream, addr, super::opera::tls::std_config(), name, 10).await
}

enum DialErr {
    Server(String),
    Auth(String),
    Target(String),
}

async fn connect_on(mut s: TlsStream<TcpStream>, auth: &str, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), DialErr> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n");
    let ioe = |e: std::io::Error| DialErr::Server(e.to_string());
    s.write_all(req.as_bytes()).await.map_err(ioe)?;
    s.flush().await.map_err(ioe)?;

    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 8192 {
            return Err(DialErr::Server("oversized proxy answer".into()));
        }
        let n = timeout(Duration::from_secs(12), s.read(&mut chunk)).await.map_err(|_| DialErr::Target("proxy didn't answer the CONNECT".into()))?.map_err(ioe)?;
        if n == 0 {
            return Err(DialErr::Server("proxy closed the connection".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    match code {
        200 => Ok((s, buf[end..].to_vec())),
        401 | 403 => Err(DialErr::Auth(format!("the proxy refused the pass ({code})"))),
        c => Err(DialErr::Target(format!("proxy answered {c} for {target}"))),
    }
}

async fn probe(ep: &Endpoint, pass: &str) -> Result<Duration, String> {
    let t = Instant::now();
    let s = open_tls(ep, None).await?;
    let (mut s, _) = connect_on(s, &basic_bearer(pass), "cp.cloudflare.com", 80).await.map_err(|e| match e {
        DialErr::Server(m) | DialErr::Auth(m) | DialErr::Target(m) => m,
    })?;
    s.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n").await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 64];
    let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
    let head = String::from_utf8_lossy(&b[..n]);
    if head.starts_with("HTTP/1.1 204") || head.starts_with("HTTP/1.0 204") || head.contains(" 204") {
        Ok(t.elapsed())
    } else {
        Err(format!("{} didn't carry traffic", ep.host))
    }
}

/// All endpoints tested in parallel (capped at 40 at once: a few hundred servers would otherwise open a few
/// hundred TLS handshakes simultaneously); returns the working ones, fastest first.
async fn rank(eps: Vec<Endpoint>, pass: &str) -> Vec<(Endpoint, Duration)> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Endpoint, Result<Duration, String>)>();
    let n = eps.len();
    let mut set = tokio::task::JoinSet::new();
    for ep in eps {
        let (tx, pass) = (tx.clone(), pass.to_string());
        set.spawn(async move {
            let r = timeout(Duration::from_secs(14), probe(&ep, &pass)).await.unwrap_or_else(|_| Err("timed out".into()));
            let _ = tx.send((ep, r));
        });
        if set.len() >= 40 {
            set.join_next().await;
        }
    }
    drop(tx);
    let mut ok: Vec<(Endpoint, Duration)> = Vec::new();
    let hard = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut cut = hard;
    let mut seen = 0usize;
    while seen < n {
        match tokio::time::timeout_at(cut, rx.recv()).await {
            Ok(Some((ep, r))) => {
                seen += 1;
                if let Ok(d) = r {
                    ok.push((ep, d));
                    if cut == hard {
                        cut = (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard);
                    }
                }
            }
            _ => break,
        }
    }
    ok.sort_by_key(|(_, d)| *d);
    ok
}

struct Pool {
    eps: Vec<Endpoint>,
    cur: std::sync::atomic::AtomicUsize,
    pass: RwLock<String>,
    /// Fired when a server refuses the pass: the renew task fetches a fresh one.
    pass_failed: tokio::sync::Notify,
}

impl Pool {
    fn new(eps: Vec<Endpoint>, pass: String) -> Self {
        Self { eps, cur: std::sync::atomic::AtomicUsize::new(0), pass: RwLock::new(pass), pass_failed: tokio::sync::Notify::new() }
    }

    fn set_pass(&self, pass: String) {
        if let Ok(mut g) = self.pass.write() {
            *g = pass;
        }
    }

    fn current(&self) -> &Endpoint {
        &self.eps[self.cur.load(Ordering::Relaxed) % self.eps.len()]
    }

    /// One entry per city (`nl/ams`), fastest first.
    fn labels(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in &self.eps {
            if !out.contains(&e.label) {
                out.push(e.label.clone());
            }
        }
        out
    }

    fn select_label(&self, label: &str) {
        if let Some(i) = self.eps.iter().position(|e| e.label == label) {
            self.cur.store(i, Ordering::Relaxed);
        }
    }

    fn ips_hint(&self) -> Vec<String> {
        // Hostnames, not IPs: Fastly serves many names off shared anycast addresses, so the TUN bypass list
        // for this engine is built from DNS lookups done at connect time (see `Instance::launch`).
        self.eps.iter().map(|e| e.host.clone()).collect()
    }

    async fn dial(&self, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
        let pass = self.pass.read().map(|g| g.clone()).unwrap_or_default();
        let auth = basic_bearer(&pass);
        let start = self.cur.load(Ordering::Relaxed);
        let mut last = String::from("no servers");
        for k in 0..self.eps.len().min(6) {
            let i = (start + k) % self.eps.len();
            let s = match open_tls(&self.eps[i], None).await {
                Ok(s) => s,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match connect_on(s, &auth, host, port).await {
                Ok(r) => {
                    self.cur.store(i, Ordering::Relaxed);
                    return Ok(r);
                }
                Err(DialErr::Target(m)) => return Err(m),
                Err(DialErr::Auth(m)) => {
                    self.pass_failed.notify_one();
                    last = m;
                }
                Err(DialErr::Server(m)) => last = m,
            }
        }
        Err(last)
    }
}

fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

async fn handle(mut c: TcpStream, pool: Arc<Pool>, bypass_ir: bool) -> std::io::Result<()> {
    let _ = c.set_nodelay(true);
    let hs = Duration::from_secs(10);
    let to = |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks handshake timed out");

    let mut h = [0u8; 2];
    timeout(hs, c.read_exact(&mut h)).await.map_err(to)??;
    if h[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; h[1] as usize];
    timeout(hs, c.read_exact(&mut methods)).await.map_err(to)??;
    if !methods.contains(&0) {
        c.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    c.write_all(&[5, 0]).await?;

    let mut r = [0u8; 4];
    timeout(hs, c.read_exact(&mut r)).await.map_err(to)??;
    if r[0] != 5 || r[1] != 1 {
        c.write_all(&reply(0x07)).await?;
        return Ok(());
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            timeout(hs, c.read_exact(&mut a)).await.map_err(to)??;
            IpAddr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            timeout(hs, c.read_exact(&mut a)).await.map_err(to)??;
            IpAddr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            timeout(hs, c.read_exact(&mut l)).await.map_err(to)??;
            let mut d = vec![0u8; l[0] as usize];
            timeout(hs, c.read_exact(&mut d)).await.map_err(to)??;
            String::from_utf8_lossy(&d).to_string()
        }
        _ => {
            c.write_all(&reply(0x08)).await?;
            return Ok(());
        }
    };
    let mut p = [0u8; 2];
    timeout(hs, c.read_exact(&mut p)).await.map_err(to)??;
    let port = u16::from_be_bytes(p);

    if bypass_ir && host.to_ascii_lowercase().ends_with(".ir") {
        return match timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port))).await {
            Ok(Ok(mut up)) => {
                let _ = up.set_nodelay(true);
                c.write_all(&reply(0)).await?;
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
                Ok(())
            }
            _ => c.write_all(&reply(0x04)).await,
        };
    }

    match pool.dial(&host, port).await {
        Ok((mut up, left)) => {
            c.write_all(&reply(0)).await?;
            if !left.is_empty() {
                c.write_all(&left).await?;
            }
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
            Ok(())
        }
        Err(_) => c.write_all(&reply(0x05)).await,
    }
}

async fn serve(l: TcpListener, pool: Arc<Pool>, bypass_ir: bool, mut stop: watch::Receiver<bool>, alive: Arc<AtomicBool>) {
    loop {
        tokio::select! {
            a = l.accept() => match a {
                Ok((c, _)) => {
                    let pool = pool.clone();
                    let mut st = stop.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = handle(c, pool, bypass_ir) => {}
                            _ = st.changed() => {}
                        }
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            _ = stop.changed() => break,
        }
    }
    alive.store(false, Ordering::Relaxed);
}

/// Renews the account's OAuth access token (if near expiry) and fetches a fresh ProxyPass, before the
/// current one expires or right away if a server just refused it.
async fn renew_loop(store_root: PathBuf, mut acc: Account, is_own: bool, pool: Arc<Pool>, mut expires_at: SystemTime, mut stop: watch::Receiver<bool>) {
    loop {
        let wait_for_expiry = expires_at.duration_since(SystemTime::now()).unwrap_or_default().saturating_sub(REFRESH_LEAD);
        tokio::select! {
            _ = sleep(wait_for_expiry) => {}
            _ = pool.pass_failed.notified() => {}
            _ = stop.changed() => return,
        }
        loop {
            if !acc.access_token_valid() {
                match fxa::refresh_token(&acc.refresh_token, None).await {
                    Ok(tok) => {
                        acc.access_token = tok.access_token;
                        acc.refresh_token = tok.refresh_token;
                        acc.obtained = SystemTime::now();
                        acc.expires_in = Duration::from_secs(tok.expires_in.max(0) as u64);
                        save_account(&store_root, &acc, is_own);
                    }
                    Err(e) => {
                        eprintln!("[xvpn] Firefox: OAuth refresh failed: {e}");
                        tokio::select! { _ = sleep(Duration::from_secs(30)) => {} _ = stop.changed() => return }
                        continue;
                    }
                }
            }
            match guardian::fetch_pass(&acc.access_token, None).await {
                Ok(p) => {
                    pool.set_pass(p.token);
                    expires_at = p.expires_at;
                    break;
                }
                Err(e) if e == "guardian_401" => {
                    acc.expires_in = Duration::ZERO; // force an OAuth refresh on the next loop
                    continue;
                }
                Err(e) if e == "guardian_403" => {
                    let _ = guardian::activate(&acc.access_token, None).await;
                    continue;
                }
                Err(e) => {
                    eprintln!("[xvpn] Firefox: renewing the proxy pass failed: {e}");
                    tokio::select! { _ = sleep(Duration::from_secs(30)) => {} _ = stop.changed() => return }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------- instance

pub struct Instance {
    pub socks_port: u16,
    pool: Arc<Pool>,
    bypass_cidrs: Vec<String>,
    alive: Arc<AtomicBool>,
    best: Duration,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Resolves every server hostname (Fastly serves many names off shared addresses, so this is done once
/// here rather than per-connection) plus the two control-plane hosts, as `ip/32` / `ip/128`.
async fn resolve_bypass_cidrs(server_hosts: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = server_hosts.to_vec();
    hosts.push(fxa::FXA_HOST.to_string());
    hosts.push(fxa::OAUTH_HOST.to_string());
    hosts.push("vpn.mozilla.org".to_string());
    hosts.push("firefox.settings.services.mozilla.com".to_string());
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        if let Ok(addrs) = tokio::net::lookup_host((h.as_str(), 443)).await {
            for a in addrs {
                let c = match a.ip() {
                    IpAddr::V4(v) => format!("{v}/32"),
                    IpAddr::V6(v) => format!("{v}/128"),
                };
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub struct Prepared {
    account: Account,
    is_own: bool,
    pass: guardian::Pass,
    eps: Vec<Endpoint>,
}

/// Step 1: load the account, fetch the server list and a ProxyPass. `upstream`: a Tor SOCKS port to do
/// all of this through, when a direct attempt (`upstream: None`) fails — see `engine::start_firefox`.
pub async fn prepare(store_root: &Path, upstream: Option<u16>, say: Say<'_>) -> Result<Prepared, String> {
    let (mut account, is_own) = load_account(store_root);
    if !account.access_token_valid() {
        say("Refreshing the Firefox account…".into());
        let tok = fxa::refresh_token(&account.refresh_token, upstream).await.map_err(|e| format!("Can't refresh the Firefox account ({e})"))?;
        account.access_token = tok.access_token;
        account.refresh_token = tok.refresh_token;
        account.obtained = SystemTime::now();
        account.expires_in = Duration::from_secs(tok.expires_in.max(0) as u64);
        save_account(store_root, &account, is_own);
    }

    say("Finding Mozilla's servers…".into());
    let list = serverlist::fetch(upstream).await?;

    say("Getting a proxy pass…".into());
    let pass = match guardian::fetch_pass(&account.access_token, upstream).await {
        Ok(p) => p,
        Err(e) if e == "guardian_403" => {
            guardian::activate(&account.access_token, upstream).await?;
            guardian::fetch_pass(&account.access_token, upstream).await?
        }
        Err(e) => return Err(format!("Guardian didn't hand out a proxy pass ({e})")),
    };

    let eps: Vec<Endpoint> = list.into_iter().map(|e| Endpoint { label: e.label, host: e.host, port: e.port }).collect();
    Ok(Prepared { account, is_own, pass, eps })
}

impl Instance {
    /// Step 2: test every server (directly), keep the working ones fastest first, open the local SOCKS5 port.
    pub async fn launch(store_root: PathBuf, p: Prepared, bypass_ir: bool, say: Say<'_>) -> Result<Instance, String> {
        let Prepared { account, is_own, pass, eps } = p;
        say(format!("Testing {} servers…", eps.len()));
        let ranked = rank(eps, &pass.token).await;
        let Some((first, best)) = ranked.first().cloned() else {
            return Err("None of Mozilla's servers carried traffic".into());
        };
        say(format!("Fastest: {} ({} ms)", first.label, best.as_millis()));
        let expires_at = pass.expires_at;
        let pool = Arc::new(Pool::new(ranked.into_iter().map(|(e, _)| e).collect(), pass.token));

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("Can't open the local proxy port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));
        let bypass_cidrs = resolve_bypass_cidrs(&pool.ips_hint()).await;

        let serve_task = tokio::spawn(serve(listener, pool.clone(), bypass_ir, stop_rx.clone(), alive.clone()));
        let renew_task = tokio::spawn(renew_loop(store_root, account, is_own, pool.clone(), expires_at, stop_rx));

        Ok(Instance { socks_port, pool, bypass_cidrs, alive, best, stop: stop_tx, tasks: vec![serve_task, renew_task] })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && self.tasks.iter().all(|t| !t.is_finished())
    }

    pub fn label(&self) -> String {
        format!("Firefox · {} · {} ms", self.pool.current().label, self.best.as_millis())
    }

    pub fn locations(&self) -> Vec<super::Loc> {
        self.pool.labels().into_iter().map(|l| super::Loc { name: super::place_name(&l), id: l }).collect()
    }

    pub fn current_location(&self) -> String {
        self.pool.current().label.clone()
    }

    pub fn select_location(&self, id: &str) {
        self.pool.select_label(id);
    }

    /// Everything the app must reach outside a TUN tunnel, resolved once at launch.
    pub fn bypass_cidrs(&self) -> Vec<String> {
        self.bypass_cidrs.clone()
    }

    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for t in &self.tasks {
            t.abort();
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// End-to-end check through our own SOCKS port, reusing the Opera engine's: a plain HTTP 204 page by name.
pub async fn verify(port: u16) -> Result<Duration, String> {
    super::opera::verify(port).await
}
