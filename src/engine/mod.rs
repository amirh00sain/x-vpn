//! Tor engine. The UI only talks to `connect()` / `disconnect()` / `recover()`.
//!
//! Desktop connect: find a route to Tor (session.rs), verify it, then either
//!   * system-proxy mode: set the system SOCKS5 proxy (sysproxy.rs), or
//!   * TUN mode: start the elevated helper that routes the whole system into Tor's SOCKS port (tun.rs).
//! Android: the same Tor start-up, then the VpnService's TUN fd goes to tun2proxy (tun_android.rs).
//! The proxy itself only listens on 127.0.0.1; Android never sets a system proxy.

#![allow(dead_code)]

mod bridges;
mod bundle;
mod ptprobe;
mod remote;
mod session;
mod socks;
mod store;
mod tor;
mod update;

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
mod helper;
#[cfg(not(target_os = "android"))]
mod sysproxy;
#[cfg(not(target_os = "android"))]
mod tun;
#[cfg(target_os = "android")]
mod tun_android;

pub use update::Release;

/// Tor's SOCKS5 port while connected (0 = not connected): the updater goes through it when it is up.
pub(crate) static SOCKS: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

pub(crate) fn socks() -> Option<u16> {
    match SOCKS.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

/// Progress callback. `Sync` because the engine runs on its own runtime (see `rt()`).
pub(crate) type Say<'a> = &'a (dyn Fn(String) + Sync);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Off,
    Connecting,
    On,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefs {
    pub tun: bool,
    pub bypass_ir: bool,
    pub auto_connect: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            tun: cfg!(target_os = "android"), // Android can only do TUN (VpnService)
            bypass_ir: true,
            auto_connect: false,
        }
    }
}

impl Prefs {
    pub fn encode(&self) -> String {
        format!("{},{},{}", self.tun as u8, self.bypass_ir as u8, self.auto_connect as u8)
    }
    pub fn decode(s: &str) -> Option<Self> {
        let v: Vec<&str> = s.trim().split(',').collect();
        if v.len() != 3 {
            return None;
        }
        let b = |x: &str| x == "1";
        let mut p = Self { tun: b(v[0]), bypass_ir: b(v[1]), auto_connect: b(v[2]) };
        if cfg!(target_os = "android") {
            p.tun = true;
        }
        Some(p)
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
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        imp::connect(prefs, &move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    if let Ok(mut g) = JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => say(m),
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = JOB.lock() {
                    g.take();
                }
                return match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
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
        })
        .await;
    CANCELLING.store(false, Ordering::SeqCst);
}

pub async fn disconnect() {
    let _ = rt().spawn(imp::disconnect()).await;
}

pub fn recover() {
    update::cleanup();
    imp::recover()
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
                Some(m) => say(m),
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

// ---------------------------------------------------------------- demo (UI preview)
#[cfg(feature = "demo")]
mod imp {
    use super::{Prefs, Say};
    use std::time::Duration;

    pub async fn connect(_: Prefs, say: Say<'_>) -> Result<String, String> {
        for s in ["Testing bridges…", "Racing transports…", "Bootstrapping… 70%"] {
            say(s.into());
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        Ok("Demo mode — nothing is routed".into())
    }
    pub async fn disconnect() {}
    pub fn recover() {}
}

// ---------------------------------------------------------------- Android
#[cfg(all(not(feature = "demo"), target_os = "android"))]
mod imp {
    use super::{
        session::{self, label},
        store::Store,
        tor::{self, Instance},
        tun_android, Prefs, Say,
    };
    use crate::platform::android as jni_bridge;
    use std::{sync::Mutex, time::Duration};
    use tokio::time::sleep;

    static ACTIVE: Mutex<Option<Instance>> = Mutex::new(None);
    static TUN: Mutex<Option<tun_android::Handle>> = Mutex::new(None);

    pub async fn connect(_: Prefs, say: Say<'_>) -> Result<String, String> {
        disconnect().await;

        // Ask for the VPN consent first: nothing else works without it, and the dialog needs the user.
        say("Waiting for VPN permission…".into());
        vpn_permission().await?;

        let store = Store::open();
        say("Preparing Tor…".into());
        let paths = tor::find_paths(None)?;
        let (inst, bridge) = session::bootstrap(&paths, &store, None, false, say).await?;
        let route = label(&bridge);
        let port = inst.socks_port;
        let note = match session::verify(&inst, &route, say).await {
            Ok(n) => n,
            Err(e) => {
                inst.stop().await;
                return Err(e);
            }
        };

        // Tor is up and listening; only now create the TUN. The whole app is excluded from the VPN
        // (addDisallowedApplication), so Tor and its transports keep their own network path.
        say("Starting the VPN…".into());
        let fd = match start_vpn().await {
            Ok(fd) => fd,
            Err(e) => {
                let _ = jni_bridge::vpn_stop();
                inst.stop().await;
                return Err(e);
            }
        };
        match tun_android::start(fd, port) {
            Ok(h) => {
                *TUN.lock().unwrap() = Some(h);
                *ACTIVE.lock().unwrap() = Some(inst);
                super::remote::spawn_refresh(port);
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                Ok(format!("{note} · VPN is on"))
            }
            Err(e) => {
                let _ = jni_bridge::vpn_stop();
                inst.stop().await;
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
        super::SOCKS.store(0, std::sync::atomic::Ordering::Relaxed);
        let t = TUN.lock().unwrap().take();
        if let Some(t) = t {
            t.stop().await; // stop forwarding before the interface goes away
        }
        let _ = jni_bridge::vpn_stop();
        let inst = ACTIVE.lock().unwrap().take();
        if let Some(i) = inst {
            i.stop_graceful().await;
        }
    }

    pub fn recover() {}
}

// ---------------------------------------------------------------- Linux / Windows
#[cfg(all(not(feature = "demo"), not(target_os = "android")))]
mod imp {
    use super::{
        bundle,
        session::{self, label},
        moat, sysproxy,
        store::Store,
        tor::{self, Instance},
        tun, Prefs, Say,
    };
    use std::sync::Mutex;

    static ACTIVE: Mutex<Option<Instance>> = Mutex::new(None);
    static TUN: Mutex<Option<tun::Session>> = Mutex::new(None);

    pub async fn connect(prefs: Prefs, say: Say<'_>) -> Result<String, String> {
        disconnect().await;
        let store = Store::open();
        say("Preparing Tor…".into());
        let bundle_dir = bundle::prepare(store.root()).await;
        let paths = tor::find_paths(bundle_dir.as_deref())?;

        // TUN mode can only keep Tor's own traffic out of the tunnel by destination IP (no Snowflake).
        let (inst, bridge) = session::bootstrap(&paths, &store, bundle_dir.as_deref(), prefs.tun, say).await?;
        let route = label(&bridge);
        let port = inst.socks_port;
        let note = match session::verify(&inst, &route, say).await {
            Ok(n) => n,
            Err(e) => {
                inst.stop().await;
                return Err(e);
            }
        };

        if prefs.tun {
            say("Preparing the tunnel…".into());
            let bypass = match tun::bypass_list(&bridge, &inst).await {
                Ok(b) => b,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            match tun::start(port, &bypass, &store, say).await {
                Ok(s) => {
                    *TUN.lock().unwrap() = Some(s);
                    *ACTIVE.lock().unwrap() = Some(inst);
                    moat::spawn_refresh(port, store.moat_cache());
                    super::remote::spawn_refresh(port);
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                    let ir = if prefs.bypass_ir { " · .ir bypass works in system-proxy mode only" } else { "" };
                    Ok(format!("{note} · TUN is on{ir}"))
                }
                Err(e) => {
                    inst.stop().await;
                    Err(e)
                }
            }
        } else {
            match sysproxy::enable(port, prefs.bypass_ir, &store) {
                Ok(r) => {
                    *ACTIVE.lock().unwrap() = Some(inst);
                    moat::spawn_refresh(port, store.moat_cache());
                    super::remote::spawn_refresh(port);
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                    Ok(format!("{note} · {r}"))
                }
                Err(e) => {
                    inst.stop().await;
                    Err(e)
                }
            }
        }
    }

    pub async fn disconnect() {
        super::SOCKS.store(0, std::sync::atomic::Ordering::Relaxed);
        sysproxy::disable(&Store::open());
        // routes/DNS first, then Tor (otherwise traffic would be sent into a dead proxy)
        let t = TUN.lock().unwrap().take();
        if let Some(t) = t {
            tun::stop(t).await;
        }
        let inst = ACTIVE.lock().unwrap().take();
        if let Some(i) = inst {
            i.stop_graceful().await;
        }
    }

    /// Call once at startup: if a previous run died with the system proxy still set, undo it.
    pub fn recover() {
        sysproxy::disable(&Store::open());
    }
}
