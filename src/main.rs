#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use dioxus::prelude::*;
use dioxus::html::InteractionLocation;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

mod applog;
mod appearance;
mod appsel;
mod checker;
mod checkhost;
mod dnsset;
mod extra_ui;
mod flags;
mod trace;
mod engine;
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
mod ipc;
mod logo;
mod platform;
mod server;

use engine::{AScan, AetherProto, AutoRow, AutoState, Kind, Prefs, Reg, Release, ScanBest, Status};

// The stylesheet is compiled into the executable. `asset!()` would put it in an `assets/` folder next to the
// exe, and the portable exe / AppImage copy only the binary, which left the app completely unstyled.
const MAIN_CSS: &str = include_str!("../assets/main.css");

/// Wheel-to-horizontal (eased) and mouse drag for the `#locs` row, plus `xvLocCenter()` to glide to the active chip.
const LOCS_JS: &str = r#"(function(){
if(window.__xvLocs)return;window.__xvLocs=1;
var tgt=null,raf=0,drag=null,moved=false;
function row(){return document.getElementById('locs')}
function clamp(e,v){return Math.max(0,Math.min(e.scrollWidth-e.clientWidth,v))}
function step(){var e=row();if(!e||tgt===null){raf=0;return}
 var d=tgt-e.scrollLeft;if(Math.abs(d)<.4){e.scrollLeft=tgt;tgt=null;raf=0;return}
 e.scrollLeft+=d*.16;raf=requestAnimationFrame(step)}
function go(e,v){tgt=clamp(e,v);if(!raf)raf=requestAnimationFrame(step)}
document.addEventListener('wheel',function(ev){var e=ev.target.closest&&ev.target.closest('#locs');if(!e||ev.ctrlKey)return;
 if(e.scrollWidth<=e.clientWidth)return;ev.preventDefault();
 var k=ev.deltaMode===1?34:ev.deltaMode===2?e.clientWidth:1;
 var d=(Math.abs(ev.deltaX)>Math.abs(ev.deltaY)?ev.deltaX:ev.deltaY)*k;
 go(e,(tgt===null?e.scrollLeft:tgt)+d)},{passive:false});
document.addEventListener('pointerdown',function(ev){if(ev.pointerType!=='mouse'||ev.button!==0)return;
 var e=ev.target.closest&&ev.target.closest('#locs');if(!e)return;
 drag={e:e,x:ev.clientX,l:e.scrollLeft};moved=false;tgt=null});
document.addEventListener('pointermove',function(ev){if(!drag)return;var d=ev.clientX-drag.x;
 if(Math.abs(d)>5){moved=true;drag.e.classList.add('drag')}
 if(moved)drag.e.scrollLeft=clamp(drag.e,drag.l-d)});
function end(){if(!drag)return;drag.e.classList.remove('drag');drag=null}
document.addEventListener('pointerup',end);document.addEventListener('pointercancel',end);
document.addEventListener('click',function(ev){if(moved){ev.stopPropagation();ev.preventDefault();moved=false}},true);
window.xvLocCenter=function(){var e=row();if(!e)return;var a=e.querySelector('.loc.on');if(!a)return;
 go(e,a.offsetLeft-(e.clientWidth-a.offsetWidth)/2)};
setTimeout(function(){window.xvLocCenter&&window.xvLocCenter()},60);
})()"#;

/// Light / dark theme. `xvThemeToggle()` flips it and remembers the choice.
/// No View Transitions on purpose: `document.startViewTransition` snapshots the whole window into big textures
/// and crashes WebKitGTK / some WebView2 builds (and lags badly full screen). Instead only the colour tokens
/// cross-fade for a very short time (class `tt`, see main.css), which is cheap and crash-free.
const THEME_JS: &str = r#"(function(){
if(window.xvThemeToggle)return;
var root=document.documentElement,busy=false;
// Tells Rust the theme ('light' / 'dark'): on Android it recolours the status and navigation bars (see the eval loop
// in App). The eval channel is kept open there, so dioxus.send works for the whole session.
function notifyTheme(t){try{dioxus.send(t)}catch(e){}}
function set(t){root.setAttribute('data-theme',t);try{localStorage.setItem('xvtheme',t)}catch(e){}notifyTheme(t)}
window.xvThemeSync=function(){notifyTheme(root.getAttribute('data-theme'))};
try{var s=localStorage.getItem('xvtheme');if(s==='light'||s==='dark')root.setAttribute('data-theme',s);else root.setAttribute('data-theme','dark')}catch(e){root.setAttribute('data-theme','dark')}
window.xvThemeSync();
function fade(f){var calm=false;try{calm=matchMedia('(prefers-reduced-motion:reduce)').matches}catch(e){}
 if(!calm)root.classList.add('tt');requestAnimationFrame(function(){f();setTimeout(function(){root.classList.remove('tt')},calm?0:380)})}
// Tab bar position: always at the bottom.
root.setAttribute('data-tabs','bottom');
// Hidden window (tray): pause CSS animations so nothing keeps the GPU awake.
document.addEventListener('visibilitychange',function(){root.classList.toggle('xvp',document.hidden)});
window.xvThemeToggle=function(){
 if(busy)return;busy=true;
 var t=root.getAttribute('data-theme')==='light'?'dark':'light';
 var calm=false;try{calm=matchMedia('(prefers-reduced-motion:reduce)').matches}catch(e){}
 if(!calm)root.classList.add('tt');
 requestAnimationFrame(function(){
  set(t);
  setTimeout(function(){root.classList.remove('tt');busy=false},calm?0:380);
 });
};
})()"#;

/// Injected into <head> before anything else runs.
///
/// Why: dioxus-desktop sends every batch of UI edits to the webview and does NOT run the VirtualDom again until the
/// webview reports the batch as drawn, and that report is sent from a `requestAnimationFrame` callback. A hidden
/// window (closed to the tray) gets no animation frames, so the first render after hiding was never acknowledged:
/// the VirtualDom froze, and with it the tray command loop and the single-instance socket. "Open X VPN" did nothing
/// and the tray and the app looked disconnected. Here the callbacks still run when the page is hidden (a
/// MessageChannel message is not throttled in background pages), and a timer covers a window that is occluded
/// without being reported as hidden.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
const RAF_SHIM_JS: &str = r#"(function(){
if(window.__xvRaf)return;window.__xvRaf=1;
var raf=window.requestAnimationFrame.bind(window),pend=[],mc=new MessageChannel();
function flush(){var p=pend;pend=[];for(var i=0;i<p.length;i++){try{p[i]()}catch(e){}}}
mc.port1.onmessage=flush;
document.addEventListener('visibilitychange',function(){if(document.hidden&&pend.length)mc.port2.postMessage(0)});
window.requestAnimationFrame=function(cb){
 var done=false;
 var run=function(t){if(done)return;done=true;var i=pend.indexOf(run);if(i>=0)pend.splice(i,1);cb(typeof t==='number'?t:performance.now())};
 pend.push(run);
 if(document.hidden){mc.port2.postMessage(0);return 0}
 raf(run);
 setTimeout(run,1000);
 return 0;
};
})();"#;

/// The tray icon (32x32 RGBA, from icons/32x32.png).
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
const TRAY_RGBA: &[u8] = include_bytes!("../icons/tray32.rgba");

// Icons: the dock uses an outline set (24 grid, stroke 1.9) modelled on the reference video; the rest are Material / Simple Icons.
const I_WARN: &str = "M10.3 4.3L2.6 17.6A2 2 0 0 0 4.3 20.6h15.4a2 2 0 0 0 1.7-3L13.7 4.3a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01";
const I_APPS: &str = "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z";
const I_CHECK: &str = "M3 12h4l2.5-6 4 12 2.5-6H21";
const I_HOME: &str = "M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-4.5v-3.5a2.5 2.5 0 0 0-5 0V21H4a1 1 0 0 1-1-1z";
const I_BELL: &str = "M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.94 1.94 0 0 0 3.4 0";
const I_COMPASS: &str = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z";
const I_NEEDLE: &str = "M15.1 8.9 14 14 8.9 15.1 10 10z";
const I_PERSON: &str = "M12 4a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM4 20a8 6.5 0 0 1 16 0z";
// Material "dns": the Server tab (Custom type)
const I_SERVER: &str = "M4 3.5h16a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 9V5A1.5 1.5 0 0 1 4 3.5zM4 13.5h16a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5H4a1.5 1.5 0 0 1-1.5-1.5v-4A1.5 1.5 0 0 1 4 13.5z";
const I_SERVER_DOTS: &str = "M6.5 7h.01M6.5 17h.01";
const I_MOON: &str = "M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a.6.6 0 0 0-.8-.7A9.5 9.5 0 1 0 21.2 15a.6.6 0 0 0-.7-.8z";
// Accordion headers: same outline style as the dock.
const I_GLOBE: &str = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3.5 12h17M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z";
const I_SHIELD: &str = "M12 3l7.5 3v5.5c0 4.6-3.1 8.3-7.5 9.5-4.4-1.2-7.5-4.9-7.5-9.5V6z";
const I_ROUTE: &str = "M8 19a2 2 0 1 1-4 0 2 2 0 0 1 4 0zM20 5a2 2 0 1 1-4 0 2 2 0 0 1 4 0zM8 19h8.5a3.5 3.5 0 0 0 0-7h-7a3.5 3.5 0 0 1 0-7H16";
const I_SLIDERS: &str = "M4 7h4M12 7h8M4 17h8M16 17h4M12 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0zM16 17a2 2 0 1 1-4 0 2 2 0 0 1 4 0z";
/// Windows and Linux get a sidebar in place of the bottom dock. Other platforms keep the dock.
const SIDEBAR: bool = cfg!(all(feature = "desktop", any(windows, target_os = "linux")));
/// TUN mode (Settings -> Advanced) exists on Windows and Linux only.
const TUN_OK: bool = cfg!(all(feature = "desktop", any(windows, target_os = "linux")));
const I_LOG: &str = "M20 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zm0 14H4V8h16v10zm-2-1h-6v-2h6v2zM7.5 17l-1.41-1.41L8.67 13l-2.58-2.59L7.5 9l4 4-4 4z";
const I_MORE: &str = "M12 5.5v.01M12 12v.01M12 18.5v.01";
const I_PEN: &str = "M4 20h4L18.5 9.5a2.1 2.1 0 0 0-3-3L5 17zM14 7.5l3 3";
const I_SCAN: &str = "M15.5 14h-.79l-.28-.27A6.47 6.47 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z";
const I_SUPPORT: &str = "M12 1c-4.97 0-9 4.03-9 9v7c0 1.66 1.34 3 3 3h3v-8H5v-2c0-3.87 3.13-7 7-7s7 3.13 7 7v2h-4v8h4v1h-7v2h6c1.66 0 3-1.34 3-3V10c0-4.97-4.03-9-9-9z";
const I_TG: &str = "M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z";
const I_GH: &str = "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12";

const TG_URL: &str = "https://t.me/amirh00sain";
const GH_URL: &str = "https://github.com/amirh00sain";
const SUPPORT_URL: &str = "https://t.me/spider_vpn1";

#[derive(Clone, PartialEq)]
enum Msg {
    None,
    Info(String),
    Err(String),
}

/// In-app update: `None` = latest version (no button), `Ready` = a newer release exists (button shown),
/// `Busy` = downloading / installing.
#[derive(Clone, PartialEq)]
enum Upd {
    None,
    Ready(Release),
    Busy,
}

/// Scan tab state.
#[derive(Clone, PartialEq)]
enum ScanUi {
    Idle,
    Busy(String),
    Done(String),
    Err(String),
}

/// Public IP shown under the connect button.
#[derive(Clone, PartialEq)]
enum IpUi {
    None,
    Loading,
    Ok(String),
    Fail,
}

/// Bumped for every IP lookup, so a lookup of an earlier connection can't overwrite a newer one.
static IP_GEN: AtomicU64 = AtomicU64::new(0);

/// The Ping button on Home (fresh ping of the live connection).
#[derive(Clone, PartialEq)]
enum PingUi {
    None,
    Busy,
    Ms(u64),
    Fail(String),
}

/// Bumped on every connect / disconnect / reconnect, so a ping or label refresh that belongs to an earlier connection
/// never overwrites what Home shows for the current one.
static CONN_GEN: AtomicU64 = AtomicU64::new(0);

/// Bumped by the Server tab whenever the saved configs change (rename, edit, import, subscription update). Home
/// subscribes to it, so the selected config's name (and the live note while connected) never stays stale.
pub(crate) static CFG_VER: GlobalSignal<u64> = Signal::global(|| 0);

/// Refreshes what Home shows for the live connection: the label as it is now (current location / config name /
/// bridge) plus a freshly measured ping. Used by the Ping button, after a location change and after a config edit.
fn refresh_note(ctx: Ctx) {
    let Ctx { status, mut msg, mut ping, .. } = ctx;
    if *status.peek() != Status::On {
        return;
    }
    let gen = CONN_GEN.load(Ordering::SeqCst);
    ping.set(PingUi::Busy);
    spawn(async move {
        let res = engine::live_ping().await;
        if CONN_GEN.load(Ordering::SeqCst) != gen || *status.peek() != Status::On {
            return;
        }
        let label = engine::live_label().unwrap_or_default();
        match res {
            Ok(ms) => {
                ping.set(PingUi::Ms(ms));
                if !label.is_empty() {
                    msg.set(Msg::Info(format!("{label} · {ms} ms")));
                }
                applog::info("ping", format!("{label} · {ms} ms"));
            }
            Err(e) => {
                ping.set(PingUi::Fail(e.clone()));
                if !label.is_empty() {
                    msg.set(Msg::Info(format!("{label} · ping failed")));
                }
                applog::warn("ping", format!("{label} · {e}"));
            }
        }
    });
}

/// "1.2 MB/s" from bytes per second.
fn rate(bps: u64) -> String {
    let b = bps as f64;
    if b < 1024.0 {
        format!("{bps} B/s")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", b / 1024.0)
    } else {
        format!("{:.2} MB/s", b / 1024.0 / 1024.0)
    }
}

/// Reads the public IP through the engine (a few tries: the first circuit can be slow).
fn fetch_ip(ctx: Ctx) {
    let Ctx { status, mut ip, .. } = ctx;
    let gen = IP_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    ip.set(IpUi::Loading);
    spawn(async move {
        for _ in 0..3 {
            let res = engine::public_ip().await;
            if IP_GEN.load(Ordering::SeqCst) != gen || *status.peek() != Status::On {
                return;
            }
            if let Ok(s) = res {
                ip.set(IpUi::Ok(s));
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        if IP_GEN.load(Ordering::SeqCst) == gen {
            ip.set(IpUi::Fail);
        }
    });
}

/// Bumped when a scan is cancelled, so the cancelled task stays silent.
static SCAN_GEN: AtomicU64 = AtomicU64::new(0);

/// Shared UI state (all `Signal`s are `Copy`).
#[derive(Clone, Copy)]
struct Ctx {
    status: Signal<Status>,
    msg: Signal<Msg>,
    progress: Signal<String>,
    prefs: Signal<Prefs>,
    upd: Signal<Upd>,
    upd_note: Signal<String>,
    scan: Signal<ScanUi>,
    scan_best: Signal<Option<ScanBest>>,
    /// Scan sub-tabs: 0 WireGuard, 1 MASQUE, 2 Tor (`scan` / `scan_best` above are the Tor ones).
    scan_wg: Signal<ScanUi>,
    scan_mq: Signal<ScanUi>,
    best_wg: Signal<Option<ScanBest>>,
    best_mq: Signal<Option<ScanBest>>,
    stab: Signal<usize>,
    /// Aether registration state (Settings pills).
    reg: Signal<Reg>,
    /// Auto type: the methods that are being tested / are ready.
    auto: Signal<Vec<AutoRow>>,
    ip: Signal<IpUi>,
    /// (upload, download) in bytes per second
    speed: Signal<(u64, u64)>,
    /// Saved settings are loaded (commands from the tray / command line wait for it).
    ready: Signal<bool>,
    /// The Log tab's entries (copied from `applog` while the Log setting is on).
    logs: Signal<Vec<applog::Entry>>,
    /// Home's Ping button.
    ping: Signal<PingUi>,
}

/// AppImage only: the CI step "Make the AppImage distro-independent" rewrites the absolute `/usr`
/// paths inside the bundled libwebkit2gtk to relative ones (`././`), so WebKit finds its helper
/// processes (WebKitNetworkProcess, ...) inside the AppImage no matter where the host distro keeps
/// them. Relative paths resolve against the cwd, so start in `<AppDir>/usr`.
#[cfg(all(feature = "desktop", target_os = "linux"))]
fn enter_appdir() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(bin) = exe.parent() else { return };
    let Some(usr) = bin.parent() else { return };
    // Debian/Ubuntu multiarch folder of this build (the CI patches the bundled WebKit for it).
    let multiarch = if cfg!(target_arch = "aarch64") { "aarch64-linux-gnu" } else { "x86_64-linux-gnu" };
    if bin.file_name().is_some_and(|n| n == "bin")
        && usr.join("lib").join(multiarch).join("webkit2gtk-4.1/WebKitNetworkProcess").exists()
    {
        let _ = std::env::set_current_dir(usr);
    }
}

/// Windows: the window needs the WebView2 runtime. Windows 11 and most updated Windows 10 PCs have it; when it is
/// missing (the installer couldn't fetch it, offline setup, ...) the app installs it itself before opening: the
/// Evergreen bootstrapper from Microsoft, then winget as a second way. If both fail it says what to do and stops,
/// instead of silently showing nothing.
#[cfg(all(feature = "desktop", windows))]
fn ensure_webview2() {
    use std::{os::windows::process::CommandExt, process::Command};
    const NO_WINDOW: u32 = 0x0800_0000;
    const GUID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    let present = || {
        [
            format!(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{GUID}"),
            format!(r"HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{GUID}"),
            format!(r"HKCU\Software\Microsoft\EdgeUpdate\Clients\{GUID}"),
        ]
        .iter()
        .any(|k| {
            Command::new("reg")
                .args(["query", k, "/v", "pv"])
                .creation_flags(NO_WINDOW)
                .output()
                .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).contains("0.0.0.0"))
                .unwrap_or(false)
        })
    };
    if present() {
        return;
    }
    let ps = |script: &str| {
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", script])
            .creation_flags(NO_WINDOW)
            .status();
    };
    // 1. Microsoft's bootstrapper (asks for administrator rights once)
    ps(concat!(
        "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;",
        "$f=Join-Path $env:TEMP 'MicrosoftEdgeWebview2Setup.exe';",
        "try{Invoke-WebRequest -UseBasicParsing -Uri 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' -OutFile $f;",
        "Start-Process -FilePath $f -ArgumentList '/silent','/install' -Verb RunAs -Wait}catch{}"
    ));
    if present() {
        return;
    }
    // 2. winget (Windows 10 1809+ / 11)
    ps("try{Start-Process -FilePath winget -ArgumentList 'install','--id','Microsoft.EdgeWebView2Runtime','-e','--silent','--accept-source-agreements','--accept-package-agreements' -Verb RunAs -Wait}catch{}");
    if present() {
        return;
    }
    ps(concat!(
        "Add-Type -AssemblyName System.Windows.Forms;",
        "[System.Windows.Forms.MessageBox]::Show(",
        "'X VPN needs the Microsoft WebView2 Runtime and could not install it by itself (no internet, or the download is blocked).`n`n",
        "Install it once from:`nhttps://developer.microsoft.com/microsoft-edge/webview2/`n(Evergreen Standalone Installer), then open X VPN again.',",
        "'X VPN')|Out-Null"
    ));
    std::process::exit(1);
}

fn main() {
    // Android: take the Application context while the activity is alive (the engine keeps using it after the UI was
    // swiped away; see platform::android::with_env).
    #[cfg(target_os = "android")]
    platform::android::init();
    #[cfg(all(feature = "desktop", windows))]
    ensure_webview2();
    #[cfg(all(feature = "desktop", target_os = "linux"))]
    enter_appdir();
    #[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
    {
        // A copy is already running (tray / launcher action / second click): hand it the command and leave.
        let cmd = ipc::command_from_args();
        if ipc::forward(&cmd) {
            return;
        }
        // A copy that is still registered but no longer answers (its UI thread hung, or it is half-way out after a
        // crash) keeps a dead tray icon in the panel: give it a moment, then end it before starting fresh.
        if ipc::stale_owner().is_some() {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            if ipc::forward(&cmd) {
                return;
            }
            ipc::reap_stale();
        }
        // Nothing is running, so there is nothing to disconnect or quit.
        if cmd == "disconnect" || cmd == "quit" {
            return;
        }
        ipc::push_list(&cmd);
    }
    #[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
    {
        use dioxus::desktop::{Config, LogicalSize, WindowBuilder, WindowCloseBehaviour};
        dioxus::LaunchBuilder::desktop()
            .with_cfg(
                // Closing the window hides it; the app keeps running in the tray (VPN on or off). Only without a
                // usable tray does a hidden window with the VPN off end the app, see `use_desktop`.
                desktop_cfg(Config::new()).with_menu(None).with_close_behaviour(WindowCloseBehaviour::WindowHides).with_window(
                    WindowBuilder::new()
                        .with_title("X VPN")
                        // Linux draws its own title bar (the white strip). The app has its own sidebar header that
                        // drags the window, so the native bar is turned off there. Windows keeps its native frame.
                        .with_decorations(!cfg!(target_os = "linux"))
                        .with_inner_size(LogicalSize::new(440.0, 780.0))
                        .with_min_inner_size(LogicalSize::new(360.0, 600.0)),
                ),
            )
            .launch(App);
    }
    #[cfg(any(not(feature = "desktop"), target_os = "android", target_os = "ios"))]
    {
        // A phone always takes the mobile launcher: `dioxus::launch` alone would pick the desktop platform whenever
        // the desktop feature happens to be on as well, and that never runs on Android / iOS.
        // Android: when the activity is swiped out of Recents the event loop ends and tao exits the process; the
        // keep-alive exit hook (platform::android::keep_process_while_vpn_on) keeps it while the VPN is on.
        #[cfg(feature = "mobile")]
        dioxus::LaunchBuilder::mobile().launch(App);
        #[cfg(not(feature = "mobile"))]
        dioxus::launch(App);
    }
}

/// WebView2 keeps its profile next to the exe by default. Installed under Program Files that folder is read-only for
/// a normal user, so the window stayed blank or the app quit right after install. Keep it in %LOCALAPPDATA% instead.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn desktop_cfg(c: dioxus::desktop::Config) -> dioxus::desktop::Config {
    // GPU: WebView2 rasterizes pages on the GPU (also on drivers that are on Chromium's blocklist) and hands the frames
    // over without a copy. Custom args replace wry's defaults, so its `--disable-features` is repeated here.
    #[allow(unused_mut)]
    let mut c = c.with_custom_head(format!("<script>{RAF_SHIM_JS}</script>"));
    #[cfg(windows)]
    {
        // The three `--disable-*` flags keep a window that sits in the tray from being throttled: without them
        // WebView2 slows timers and drawing of a hidden page down to almost nothing.
        c = c.with_windows_browser_args(
            "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --ignore-gpu-blocklist --enable-gpu-rasterization --enable-zero-copy --disable-background-timer-throttling --disable-renderer-backgrounding --disable-backgrounding-occluded-windows",
        );
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("APPDATA")).map(std::path::PathBuf::from);
        if let Some(dir) = base.map(|b| b.join("x-vpn").join("webview")) {
            let _ = std::fs::create_dir_all(&dir);
            return c.with_data_directory(dir);
        }
    }
    c
}

/// Bumped every time a running connect is cancelled, so the cancelled task knows to stay silent.
static CANCEL_GEN: AtomicU64 = AtomicU64::new(0);

/// Connect / disconnect. While connecting, a tap cancels the attempt.
fn toggle(ctx: Ctx) {
    let Ctx { mut status, mut msg, mut progress, prefs, scan, scan_wg, scan_mq, .. } = ctx;
    let busy = |s: &ScanUi| matches!(s, ScanUi::Busy(_));
    if status() == Status::Off && (busy(&scan.peek()) || busy(&scan_wg.peek()) || busy(&scan_mq.peek())) {
        msg.set(Msg::Err("A scan is running. Wait for it, or tap Cancel in the Scan tab.".into()));
        return;
    }
    CONN_GEN.fetch_add(1, Ordering::SeqCst);
    let mut ping = ctx.ping;
    ping.set(PingUi::None);
    match status() {
        Status::Connecting => {
            CANCEL_GEN.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                progress.set("Stopping…".to_string());
                engine::cancel().await;
                msg.set(Msg::None);
                status.set(Status::Off);
            });
        }
        Status::On => {
            spawn(async move {
                engine::disconnect().await;
                msg.set(Msg::None);
                status.set(Status::Off);
            });
        }
        Status::Off => {
            status.set(Status::Connecting);
            msg.set(Msg::None);
            let p = prefs();
            let gen = CANCEL_GEN.load(Ordering::SeqCst);
            spawn(async move {
                let say = move |s: String| {
                    let mut pr = progress;
                    pr.set(s);
                };
                let res = engine::connect(p, &say).await;
                // Cancelled meanwhile: cancel() already reset the UI, don't touch it.
                if CANCEL_GEN.load(Ordering::SeqCst) != gen {
                    return;
                }
                match res {
                    Ok(note) => {
                        msg.set(Msg::Info(note));
                        status.set(Status::On);
                        check_update(ctx);
                    }
                    Err(e) if e == engine::CANCELLED => {}
                    Err(e) => {
                        msg.set(Msg::Err(e));
                        status.set(Status::Off);
                    }
                }
            });
        }
    }
}

/// The Aether selector on Home. Picking another transport saves it; while connected, the tunnel is restarted with it.
fn set_aether_mode(ctx: Ctx, m: AetherProto) {
    let Ctx { mut prefs, mut status, mut msg, .. } = ctx;
    if status() == Status::Connecting {
        return;
    }
    let mut n = prefs();
    if n.aether_proto == m {
        return;
    }
    n.aether_proto = m;
    prefs.set(n);
    save(n);
    if status() == Status::On {
        spawn(async move {
            engine::disconnect().await;
            msg.set(Msg::None);
            status.set(Status::Off);
            toggle(ctx);
        });
    }
}

/// Changes the engine type (Settings drop-down and the tray's Type menu): saves it and drops the old error, so Home
/// never keeps showing a failure that belongs to the previous type.
fn set_kind(ctx: Ctx, k: Kind) {
    let (mut prefs, mut msg) = (ctx.prefs, ctx.msg);
    let mut n = *prefs.peek();
    n.kind = k;
    prefs.set(n);
    save(n);
    if *ctx.status.peek() == Status::Off {
        msg.set(Msg::None);
    }
}

/// One command from the tray menu, the command line or a second launch (see ipc.rs).
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn run_cmd(ctx: Ctx, cmd: &str) {
    let status = *ctx.status.peek();
    match cmd {
        "show" => {
            let w = dioxus::desktop::window();
            w.set_visible(true);
            w.set_minimized(false);
            w.set_focus();
        }
        "connect" => {
            if status == Status::Off {
                toggle(ctx);
            }
        }
        "disconnect" => {
            if status != Status::Off {
                toggle(ctx);
            }
        }
        "toggle" => toggle(ctx),
        "quit" => quit_app(status),
        c => {
            if let Some(k) = c.strip_prefix("type:").and_then(Kind::parse) {
                applog::info("app", format!("Type set to {} (tray / command)", k.name()));
                set_kind(ctx, k);
            }
        }
    }
}

// The tray icon, kept where Quit (and the signal handler) can take it down explicitly. The icon used to live only
// inside the component tree, so when Quit / the exit hung (a disconnect that never returned, an atexit handler of
// GTK / WebKit) the icon stayed in the panel with nothing behind it any more.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
thread_local! {
    static TRAY: std::cell::RefCell<Option<dioxus::desktop::trayicon::DioxusTray>> = const { std::cell::RefCell::new(None) };
}

/// Hides and drops the tray icon (main thread only; GTK is not thread-safe).
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn remove_tray() {
    TRAY.with(|t| {
        if let Some(tr) = t.borrow_mut().take() {
            let _ = tr.set_visible(false);
            drop(tr);
        }
    });
}

/// Set once Quit started (tray, `x-vpn --quit`, SIGTERM / SIGINT / SIGHUP).
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
static QUITTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ends the process right away. On Unix `_exit` skips the C atexit handlers: some GTK / WebKitGTK builds deadlock
/// in them when `exit()` runs while their threads are still busy, which left a living process (and its tray icon)
/// behind after Quit.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn hard_exit(code: i32) -> ! {
    #[cfg(unix)]
    unsafe {
        libc::_exit(code)
    }
    #[cfg(not(unix))]
    std::process::exit(code)
}

/// Whatever happens, the process is gone `after` from now: the system proxy is undone and the control file removed
/// first. Runs on its own thread, so a stuck UI thread can't stop it.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn exit_watchdog(after: std::time::Duration) {
    let _ = std::thread::Builder::new().name("x-vpn-exit".into()).spawn(move || {
        std::thread::sleep(after);
        engine::emergency_cleanup();
        ipc::cleanup();
        hard_exit(0);
    });
}

/// Quit: the tray icon and the window go at once, the VPN is stopped (at most 6 s), then the process exits; a
/// watchdog makes sure it does even if the stop hangs.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn quit_app(status: Status) {
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    applog::info("app", "Quit");
    remove_tray();
    let w = dioxus::desktop::window();
    w.set_visible(false);
    exit_watchdog(std::time::Duration::from_secs(9));
    spawn(async move {
        let stop = async {
            match status {
                Status::Connecting => engine::cancel().await,
                Status::On => engine::disconnect().await,
                Status::Off => {}
            }
        };
        if tokio::time::timeout(std::time::Duration::from_secs(6), stop).await.is_err() {
            engine::emergency_cleanup();
        }
        ipc::cleanup();
        hard_exit(0);
    });
}

/// Linux: is a StatusNotifier host running (Waybar's `tray` module, KDE, GNOME's AppIndicator extension, ...)?
/// `None` = can't tell (no gdbus / dbus-send / busctl). Hyprland has no tray of its own, so without a bar that
/// provides one the icon has nowhere to go; the window then hides with nothing to bring it back (see `use_desktop`).
#[cfg(all(feature = "desktop", target_os = "linux"))]
fn tray_host() -> Option<bool> {
    use std::process::{Command, Stdio};
    const NAME: &str = "org.kde.StatusNotifierWatcher";
    let run = |prog: &str, args: &[&str]| -> Option<String> {
        let o = Command::new(prog).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    if let Some(o) = run(
        "gdbus",
        &["call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.NameHasOwner", NAME],
    ) {
        return Some(o.contains("true"));
    }
    let arg = format!("string:{NAME}");
    if let Some(o) = run(
        "dbus-send",
        &["--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", &arg],
    ) {
        return Some(o.contains("true"));
    }
    run("busctl", &["--user", "--no-legend", "list"]).map(|o| o.contains(NAME))
}

/// Assume a tray exists until `tray_host` says otherwise.
#[cfg(all(feature = "desktop", target_os = "linux"))]
static TRAY_HOST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The window was hidden while connected but no tray can bring it back: say how to get it back (best effort).
#[cfg(all(feature = "desktop", target_os = "linux"))]
fn hint_no_tray() {
    let _ = std::process::Command::new("notify-send")
        .args([
            "-a",
            "X VPN",
            "X VPN is still running",
            "No system tray found. Run `x-vpn` to show the window, `x-vpn --toggle` to connect / disconnect, `x-vpn --quit` to quit.",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// A tray menu item was clicked (called from any thread). The same click can arrive by two routes: the second is dropped.
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn tray_click(id: &str) {
    use std::{sync::Mutex, time::{Duration, Instant}};
    static LAST: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    if let Ok(mut g) = LAST.lock() {
        if g.as_ref().is_some_and(|(i, t)| i == id && t.elapsed() < Duration::from_millis(400)) {
            return;
        }
        *g = Some((id.to_string(), Instant::now()));
    }
    applog::info("tray", format!("Menu: {id}"));
    ipc::push(id.to_string());
}

/// Desktop only: tray icon (Show / Connect / Disconnect / Type / Quit), the single-instance command socket, and the
/// background rule: closing the window only hides it; the app runs until "Quit" (tray, `x-vpn --quit`).
#[cfg(all(feature = "desktop", not(any(target_os = "android", target_os = "ios"))))]
fn use_desktop(ctx: Ctx) {
    use dioxus::desktop::{
        muda::{Menu, MenuItem, PredefinedMenuItem, Submenu},
        trayicon::{init_tray_icon, DioxusTrayIcon},
    };

    // The tray menu. If the system has no tray support (missing appindicator library) this stays `None` and the app
    // simply works without it; starting the app again still brings the window back.
    let _tray = use_hook(|| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let item = |id: &str, text: &str| MenuItem::with_id(id, text, true, None);
            let menu = Menu::new();
            let types = Submenu::new("Type", true);
            for k in Kind::ALL.into_iter().filter(|k| *k != Kind::Direct) {
                let _ = types.append(&item(&format!("type:{}", k.name().to_ascii_lowercase()), k.name()));
            }
            let _ = menu.append(&item("show", "Open X VPN"));
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item("connect", "Connect"));
            let _ = menu.append(&item("disconnect", "Disconnect"));
            let _ = menu.append(&types);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item("quit", "Quit"));
            let icon = DioxusTrayIcon::from_rgba(TRAY_RGBA.to_vec(), 32, 32).ok();
            let tray = init_tray_icon(menu, icon);
            TRAY.with(|t| *t.borrow_mut() = Some(tray.clone()));
            std::rc::Rc::new(tray)
        }))
        .map_err(|_| eprintln!("x-vpn: no tray icon (libayatana-appindicator3 / libappindicator3 can't be loaded)"))
        .ok()
    });
    // Tray clicks go straight into the command queue. muda and tray-icon share ONE global menu-event handler (a
    // set-once cell), and Dioxus fills it for whichever it registers first, so a tray click can arrive as a
    // "muda" event or as a "tray menu" event. Listen to both; `tray_click` drops the duplicate if both fire.
    dioxus::desktop::use_tray_menu_event_handler(move |ev| tray_click(&ev.id.0));
    dioxus::desktop::use_muda_event_handler(move |ev| tray_click(&ev.id.0));
    // The tray icon was created (on Linux it also needs a StatusNotifier host, see `TRAY_HOST`).
    let tray_created = _tray.is_some();

    // "Open X VPN" and "Quit" must work even if the VirtualDom is busy or stuck, so they never wait for it: the
    // window is shown straight from the event that carried the click, and a Quit that the UI doesn't pick up within
    // 5 s is carried out by force (system proxy undone, process ended). Everything else goes through the queue.
    use_hook(|| {
        struct Win(std::sync::Arc<dioxus::desktop::tao::window::Window>);
        // tao's window calls are posted to the event-loop thread (Windows: thread executor, Linux: request channel),
        // so show / minimize / focus are safe from any thread.
        unsafe impl Send for Win {}
        unsafe impl Sync for Win {}
        let win = Win(dioxus::desktop::window().window.clone());
        ipc::set_direct(move |cmd| match cmd {
            "show" => {
                win.0.set_visible(true);
                win.0.set_minimized(false);
                win.0.set_focus();
                true
            }
            "quit" => {
                let _ = std::thread::Builder::new().name("x-vpn-quit".into()).spawn(|| {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    if !QUITTING.load(Ordering::SeqCst) {
                        applog::warn("app", "Quit was not picked up by the UI; forcing it");
                        engine::emergency_cleanup();
                        ipc::cleanup();
                        hard_exit(0);
                    }
                });
                false
            }
            _ => false,
        });
    });

    // The single-instance socket lives on the Tokio runtime itself, not inside the VirtualDom: a second launch
    // ("Open X VPN" from the Start menu, a shortcut) is answered even while the UI is not being polled.
    use_hook(|| match tokio::runtime::Handle::try_current() {
        Ok(h) => {
            h.spawn(ipc::serve());
        }
        Err(_) => {
            spawn(async move { ipc::serve().await });
        }
    });

    // SIGTERM / SIGINT / SIGHUP (logout, `kill`, closing the terminal it was started from): quit cleanly instead of
    // dying with the system proxy set. The handler lives on the engine's own threads, so it works even when the UI
    // thread is stuck; the watchdog then ends the process anyway.
    use_hook(|| {
        engine::on_exit_signal(|| {
            ipc::push("quit");
            exit_watchdog(std::time::Duration::from_secs(10));
        })
    });

    // Commands (wait until the saved settings are in, so "type:" and "connect" act on the real preferences).
    use_future(move || async move {
        let mut waited = 0u32;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            // Settings are normally loaded within a second; after 6 s commands run anyway, never stuck forever.
            waited = waited.saturating_add(1);
            if !*ctx.ready.peek() && waited < 24 {
                continue;
            }
            while let Some(c) = ipc::pop() {
                run_cmd(ctx, &c);
            }
        }
    });

    // Closing the window only hides it and the app stays in the tray. Without a usable tray, VPN off + hidden: nothing left to do.
    // Without a tray host (Hyprland without a bar's tray module) nothing could bring a hidden window back, so a
    // notification says how; the tray host is re-checked every few seconds (a bar started later is picked up, the
    // appindicator library attaches to it by itself).
    use_future(move || async move {
        let mut tick = 0u32;
        let mut was_visible = true;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            tick += 1;
            #[cfg(target_os = "linux")]
            // gdbus is forked for this check: every 5 s while no tray host is known, every 30 s once one is there.
            if tick % (if TRAY_HOST.load(std::sync::atomic::Ordering::Relaxed) { 30 } else { 5 }) == 1 {
                if let Ok(Some(h)) = tokio::task::spawn_blocking(tray_host).await {
                    TRAY_HOST.store(h, std::sync::atomic::Ordering::Relaxed);
                }
            }
            if !*ctx.ready.peek() {
                continue;
            }
            let visible = dioxus::desktop::window().is_visible();
            let status = *ctx.status.peek();
            #[cfg(target_os = "linux")]
            let tray_ok = tray_created && TRAY_HOST.load(std::sync::atomic::Ordering::Relaxed);
            #[cfg(not(target_os = "linux"))]
            let tray_ok = tray_created;
            #[cfg(not(target_os = "linux"))]
            let _ = (tray_ok, visible);
            // The app never quits just because its window was closed: it keeps running in the background (VPN on
            // or off) until "Quit". Without a tray to bring it back, say how (`x-vpn` shows the window again).
            let _ = status;
            #[cfg(target_os = "linux")]
            if was_visible && !visible && !tray_ok {
                hint_no_tray();
            }
            was_visible = visible;
        }
    });
}

#[cfg(any(not(feature = "desktop"), target_os = "android", target_os = "ios"))]
fn use_desktop(_: Ctx) {}

fn slot(ctx: Ctx, i: usize) -> (Signal<ScanUi>, Signal<Option<ScanBest>>) {
    match i {
        0 => (ctx.scan_wg, ctx.best_wg),
        1 => (ctx.scan_mq, ctx.best_mq),
        _ => (ctx.scan, ctx.scan_best),
    }
}

/// Scan tab button of sub-tab `i` (0 WireGuard, 1 MASQUE, 2 Tor): one tap scans and saves the fastest endpoint /
/// bridge; a tap while it runs cancels. Only one scan runs at a time.
fn start_scan(ctx: Ctx, i: usize) {
    let status = ctx.status;
    let (mut scan, mut best) = slot(ctx, i);
    if matches!(*scan.peek(), ScanUi::Busy(_)) {
        SCAN_GEN.fetch_add(1, Ordering::SeqCst);
        spawn(async move {
            engine::scan_cancel().await;
            scan.set(ScanUi::Idle);
        });
        return;
    }
    if (0..3).any(|k| matches!(*slot(ctx, k).0.peek(), ScanUi::Busy(_))) {
        scan.set(ScanUi::Err("Another scan is running. Wait for it or cancel it first.".into()));
        return;
    }
    if *status.peek() != Status::Off {
        scan.set(ScanUi::Err("Disconnect first: the scan has to use your normal connection.".into()));
        return;
    }
    let gen = SCAN_GEN.load(Ordering::SeqCst);
    scan.set(ScanUi::Busy("Preparing…".into()));
    spawn(async move {
        let say = move |s: String| {
            if SCAN_GEN.load(Ordering::SeqCst) == gen {
                let mut sc = scan;
                sc.set(ScanUi::Busy(s));
            }
        };
        let res = match i {
            2 => engine::scan(&say)
                .await
                .map(|s| (s.best, format!("{} tested · {} answered · {} fully connected through Tor · Connect uses the first", s.tested, s.alive, s.confirmed))),
            0 => engine::scan_aether(AScan::Wg, &say).await,
            _ => engine::scan_aether(AScan::Masque, &say).await,
        };
        if SCAN_GEN.load(Ordering::SeqCst) != gen {
            return;
        }
        match res {
            Ok((b, note)) => {
                best.set(Some(b));
                scan.set(ScanUi::Done(note));
            }
            Err(e) if e == engine::CANCELLED => scan.set(ScanUi::Idle),
            Err(e) => scan.set(ScanUi::Err(e)),
        }
    });
}

/// Scan tab -> "⋯" -> Manual -> Save. `a` is the Tor bridge line(s), the WireGuard endpoint or the MASQUE endpoint;
/// `sni` and `h2` are only used by MASQUE (`h2` = scan and save over HTTP/2 rather than HTTP/3, picked under the SNI
/// field). Tor and WireGuard are just saved (nothing to test); MASQUE scans for whichever of SNI / endpoint is missing,
/// so that one needs the normal connection like any scan.
fn start_manual(ctx: Ctx, i: usize, a: String, sni: String, h2: bool) {
    let status = ctx.status;
    let (mut scan, mut best) = slot(ctx, i);
    if matches!(*scan.peek(), ScanUi::Busy(_)) {
        scan.set(ScanUi::Err("A scan is running. Cancel it first.".into()));
        return;
    }
    if i != 1 {
        let res = if i == 0 { engine::manual_wg(&a) } else { engine::manual_tor(&a) };
        match res {
            Ok(b) => {
                best.set(Some(b));
                scan.set(ScanUi::Done("Manual · saved, Connect will use it".into()));
            }
            Err(e) => scan.set(ScanUi::Err(e)),
        }
        return;
    }
    // h3 needs no SNI: only a missing endpoint means a scan
    let sni = if h2 { sni } else { String::new() };
    let need_scan = a.trim().is_empty() || (h2 && sni.trim().is_empty());
    if need_scan {
        if (0..3).any(|k| matches!(*slot(ctx, k).0.peek(), ScanUi::Busy(_))) {
            scan.set(ScanUi::Err("Another scan is running. Wait for it or cancel it first.".into()));
            return;
        }
        if *status.peek() != Status::Off {
            scan.set(ScanUi::Err("Disconnect first: the scan has to use your normal connection.".into()));
            return;
        }
    }
    let gen = SCAN_GEN.load(Ordering::SeqCst);
    scan.set(ScanUi::Busy("Preparing…".into()));
    spawn(async move {
        let say = move |s: String| {
            if SCAN_GEN.load(Ordering::SeqCst) == gen {
                let mut sc = scan;
                sc.set(ScanUi::Busy(s));
            }
        };
        let res = engine::manual_masque(sni, a, h2, &say).await;
        if SCAN_GEN.load(Ordering::SeqCst) != gen {
            return;
        }
        match res {
            Ok((b, note)) => {
                best.set(Some(b));
                scan.set(ScanUi::Done(format!("Manual · {note}")));
            }
            Err(e) if e == engine::CANCELLED => scan.set(ScanUi::Idle),
            Err(e) => scan.set(ScanUi::Err(e)),
        }
    });
}

/// Asks GitHub for the newest release. Shows the update button only if it is newer than this build.
/// Runs at launch and again after a successful connect (GitHub may be unreachable until Tor is up).
fn check_update(ctx: Ctx) {
    let Ctx { mut upd, .. } = ctx;
    spawn(async move {
        if matches!(*upd.peek(), Upd::Busy) {
            return;
        }
        match engine::update_check().await {
            Ok(Some(rel)) => {
                if !matches!(*upd.peek(), Upd::Busy) {
                    upd.set(Upd::Ready(rel));
                }
            }
            Ok(None) => {
                if !matches!(*upd.peek(), Upd::Busy) {
                    upd.set(Upd::None);
                }
            }
            Err(_) => {}
        }
    });
}

/// The download button was tapped: download + install. On desktop the app restarts itself when it is done.
fn start_update(ctx: Ctx) {
    let Ctx { mut upd, mut msg, mut upd_note, .. } = ctx;
    let Upd::Ready(rel) = (*upd.peek()).clone() else { return };
    upd.set(Upd::Busy);
    msg.set(Msg::None);
    upd_note.set("Starting the update…".to_string());
    spawn(async move {
        let say = move |s: String| {
            let mut n = upd_note;
            n.set(s);
        };
        match engine::update_install(rel.clone(), &say).await {
            Ok(note) => upd_note.set(note),
            Err(e) => {
                upd_note.set(String::new());
                msg.set(Msg::Err(format!("Update failed: {e}")));
            }
        }
        upd.set(Upd::Ready(rel));
    });
}

fn save(p: Prefs) {
    let _ = document::eval(&format!("localStorage.setItem('ovpn','{}')", p.encode()));
}

#[component]
fn App() -> Element {
    let mut tab = use_signal(|| 0usize);
    let collapsed = use_signal(|| false);
    let ctx = use_context_provider(|| Ctx {
        status: Signal::new(Status::Off),
        msg: Signal::new(Msg::None),
        progress: Signal::new(String::new()),
        prefs: Signal::new(Prefs::default()),
        upd: Signal::new(Upd::None),
        upd_note: Signal::new(String::new()),
        scan: Signal::new(ScanUi::Idle),
        scan_best: Signal::new(None),
        scan_wg: Signal::new(ScanUi::Idle),
        scan_mq: Signal::new(ScanUi::Idle),
        best_wg: Signal::new(None),
        best_mq: Signal::new(None),
        stab: Signal::new(2),
        reg: Signal::new(Reg::default()),
        auto: Signal::new(Vec::new()),
        ip: Signal::new(IpUi::None),
        speed: Signal::new((0, 0)),
        ready: Signal::new(false),
        logs: Signal::new(Vec::new()),
        ping: Signal::new(PingUi::None),
    });

    // Load saved prefs, then honour "connect on launch".
    use_future(move || async move {
        engine::recover(); // undo a system proxy left behind by a crashed run
        // the webview knows the time zone: the Log tab shows local time
        let mut tz = document::eval("dioxus.send(String(new Date().getTimezoneOffset()))");
        if let Ok(m) = tz.recv::<String>().await {
            if let Ok(m) = m.parse::<i64>() {
                applog::set_utc_offset_minutes(-m);
            }
        }
        applog::info("app", format!("X VPN {} started", env!("CARGO_PKG_VERSION")));
        let mut ev = document::eval("dioxus.send(localStorage.getItem('ovpn')||'')");
        if let Ok(s) = ev.recv::<String>().await {
            if let Some(p) = Prefs::decode(&s) {
                let mut prefs = ctx.prefs;
                prefs.set(p);
            }
        }
        let mut best = ctx.scan_best;
        best.set(engine::scan_saved());
        let (mut bw, mut bm, mut reg) = (ctx.best_wg, ctx.best_mq, ctx.reg);
        bw.set(engine::scan_saved_aether(AScan::Wg));
        bm.set(engine::scan_saved_aether(AScan::Masque));
        // first launch: register Aether (MASQUE, WireGuard) and Psiphon in the background
        engine::aether_prepare(None);
        reg.set(engine::aether_status());
        check_update(ctx);
        if engine::engine_port().is_some() {
            // Android: the app was reopened (after being swiped out of Recents) while the VPN kept running in
            // the background. Show it as on instead of "off", and don't start a second connect over it.
            let (mut status, mut msg) = (ctx.status, ctx.msg);
            msg.set(Msg::Info("VPN is on".into()));
            status.set(Status::On);
        } else if ctx.prefs.peek().auto_connect {
            toggle(ctx);
        }
        let mut ready = ctx.ready;
        ready.set(true);
    });

    // Appearance (heavy effects) from the last run.
    use_future(move || async move {
        crate::appearance::load().await;
    });

    // Light / dark theme: apply the saved one, and define the toggle.
    // The eval stays alive so the web side can report every theme change (dioxus.send, see THEME_JS).
    use_future(move || async move {
        let mut theme = document::eval(THEME_JS);
        while let Ok(t) = theme.recv::<String>().await {
            #[cfg(target_os = "android")]
            platform::android::set_system_bars(t == "dark");
            let _ = t;
        }
    });

    use_desktop(ctx);

    // Leaving the Custom type closes its Server tab.
    use_effect(move || {
        if (ctx.prefs)().kind != Kind::Custom && tab() == 4 {
            tab.set(0);
        }
    });

    // A config was renamed / edited / re-imported while connected through it: Home's note must show the new name
    // and a fresh ping, not what was true at connect time.
    use_effect(move || {
        let v = CFG_VER();
        if v > 0 && *ctx.status.peek() == Status::On && engine::live_kind() == Some(Kind::Custom) {
            refresh_note(ctx);
        }
    });

    // The location row: mouse wheel scrolls it sideways (eased), a mouse can drag it, touch is native.
    use_future(move || async move {
        let _ = document::eval(LOCS_JS);
    });

    // While connected, notice an engine that died on its own (the kill switch keeps traffic blocked).
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            if *ctx.status.peek() == Status::On {
                if let Some(m) = engine::health(*ctx.prefs.peek()) {
                    CONN_GEN.fetch_add(1, Ordering::SeqCst);
                    let (mut status, mut msg) = (ctx.status, ctx.msg);
                    msg.set(Msg::Err(m));
                    status.set(Status::Off);
                }
            }
        }
    });

    // Once a second while connected: speed from the traffic meter's byte counters; the IP lookup starts when the
    // connection comes up.
    use_future(move || async move {
        let mut last = (0u64, 0u64);
        let mut was_on = false;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let on = *ctx.status.peek() == Status::On;
            let (mut speed, mut ip) = (ctx.speed, ctx.ip);
            if on {
                let cur = engine::traffic();
                if !was_on {
                    was_on = true;
                    last = cur;
                    speed.set((0, 0));
                    fetch_ip(ctx);
                } else {
                    speed.set((cur.0.saturating_sub(last.0), cur.1.saturating_sub(last.1)));
                    last = cur;
                }
            } else if was_on {
                was_on = false;
                IP_GEN.fetch_add(1, Ordering::SeqCst);
                speed.set((0, 0));
                ip.set(IpUi::None);
                let mut ping = ctx.ping;
                ping.set(PingUi::None);
            }
        }
    });

    // The Log tab: copy the log buffer into the UI whenever it changed (only while the Log setting is on).
    use_future(move || async move {
        let mut seen = u64::MAX;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let mut logs = ctx.logs;
            if !ctx.prefs.peek().log {
                if seen != u64::MAX {
                    seen = u64::MAX;
                    logs.set(Vec::new());
                }
                continue;
            }
            let v = applog::version();
            if v != seen {
                seen = v;
                logs.set(applog::snapshot());
            }
        }
    });

    // Registration pills (Settings) and the Auto list (Home, while an Auto connect is running).
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            let (mut reg, mut auto) = (ctx.reg, ctx.auto);
            let r = engine::aether_status();
            if *reg.peek() != r {
                reg.set(r);
            }
            let rows = if *ctx.status.peek() == Status::Connecting { engine::auto_rows() } else { Vec::new() };
            if *auto.peek() != rows {
                auto.set(rows);
            }
        }
    });

    // Windows / Linux: `sbmode` switches the layout to the sidebar, `sbc` collapses it to the icon rail.
    let sb_class = if !SIDEBAR { "" } else if collapsed() { " sbmode sbc" } else { " sbmode" };
    let app_class = format!(
        "app{}{}{}{}",
        if (ctx.status)() == Status::On { " on" } else { "" },
        if tab() == 0 { " t0" } else { "" },
        sb_class,
        if crate::appearance::APPEARANCE().heavy { "" } else { " lite" }
    );
    // Update badge on the Settings row (the same state as the top-right update button).
    let upd_tag: &'static str = if matches!((ctx.upd)(), Upd::None) { "" } else { "New" };
    let scanner = (ctx.prefs)().scanner;
    let log_on = (ctx.prefs)().log;
    // Tab ids: 0 Home, 1 Scan, 2 Settings, 3 Log. On screen the order is Log · Home · Scan · Settings, and Log and
    // Scan only exist while their Settings toggles are on; the highlight follows the position in that order.
    // The Server tab (id 4) sits right of Home and only exists while the type is Custom.
    let custom = (ctx.prefs)().kind == Kind::Custom;
    let order: Vec<usize> = [log_on.then_some(3), Some(0), Some(5), custom.then_some(4), scanner.then_some(1), Some(2)].into_iter().flatten().collect();
    let pos = order.iter().position(|t| *t == tab()).unwrap_or(0);
    let tabs_class = match order.len() {
        2 => "tabs",
        3 => "tabs t3",
        4 => "tabs t4",
        5 => "tabs t5",
        _ => "tabs t6",
    };

    rsx! {
        style { dangerous_inner_html: MAIN_CSS }
        div { class: "{app_class}",
            div { class: "glow r" }
            div { class: "glow g" }
            // Update button (top right): only there while a newer release exists.
            match (ctx.upd)() {
                Upd::None => rsx! {},
                Upd::Ready(r) => rsx! {
                    button { class: "upd", aria_label: "Update to version {r.version}", title: "Update to {r.version}",
                        onclick: move |_| start_update(ctx),
                        svg { class: "dl", view_box: "0 0 24 24",
                            path { d: "M12 4v11" }
                            path { d: "M7.5 11 12 15.5 16.5 11" }
                            path { d: "M5 19.5h14" }
                        }
                    }
                },
                Upd::Busy => rsx! {
                    button { class: "upd busy", aria_label: "Updating", disabled: true,
                        svg { class: "dl", view_box: "0 0 24 24",
                            path { d: "M12 4v11" }
                            path { d: "M7.5 11 12 15.5 16.5 11" }
                            path { d: "M5 19.5h14" }
                        }
                    }
                },
            }
            // Theme (top right of Home): light = blue and white, dark = black. Animated, see THEME_JS.
            button { class: if tab() == 0 { "themeb" } else { "themeb hide" }, aria_label: "Change theme", title: "Light / dark",
                onclick: move |e: MouseEvent| {
                    let _ = e;
                    let _ = document::eval("window.xvThemeToggle&&window.xvThemeToggle()");
                },
                svg { class: "ic mn", view_box: "0 0 24 24", path { d: "M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a.6.6 0 0 0-.8-.7A9.5 9.5 0 1 0 21.2 15a.6.6 0 0 0-.7-.8z" } }
                svg { class: "ic sn", view_box: "0 0 24 24",
                    circle { cx: "12", cy: "12", r: "4.2" }
                    path { d: "M12 2.5v2.4M12 19.1v2.4M2.5 12h2.4M19.1 12h2.4M5.3 5.3 7 7M17 17l1.7 1.7M18.7 5.3 17 7M7 17l-1.7 1.7" }
                }
            }
            // Proxy ports + "Share on LAN": top left of Home, only while connected.
            if (ctx.status)() == Status::On && tab() == 0 {
                NetButton {}
            }
            // Both screens stay mounted and are only faded (opacity/transform, composited): switching tabs
            // no longer rebuilds the DOM or replays entrance animations, which is what made it stutter.
            div { class: if tab() == 0 { "screen on" } else { "screen" }, HomeTab {} }
            // Checker: connection, IP, speed, latency, services, leak and this computer.
            div { class: if tab() == 5 { "screen on" } else { "screen" }, checker::CheckerTab { active: tab() == 5 } }
            // The Server screen and its tab only exist while the type is Custom.
            if custom {
                div { class: if tab() == 4 { "screen on" } else { "screen" }, server::ServerTab {} }
            }
            // The Scan screen and its tab only exist while "Turn on scanner" is on (Settings).
            if scanner {
                div { class: if tab() == 1 { "screen on" } else { "screen" }, ScanTab {} }
            }
            div { class: if tab() == 2 { "screen on" } else { "screen" }, SettingsTab {} }
            // The Log screen and its tab only exist while "Log" is on (Settings).
            if log_on {
                div { class: if tab() == 3 { "screen on" } else { "screen" }, LogTab {} }
            }

            // Edge blur (halo style): a soft frosted band at the top and bottom of the screen. Static, pointer-free.
            div { class: "eb eb-top", aria_hidden: "true" }
            div { class: "eb eb-bot", aria_hidden: "true" }
            RelayAlert {}
            if SIDEBAR {
                {sidebar(tab, collapsed, log_on, custom, scanner, upd_tag, (ctx.status)())}
            }
            if !SIDEBAR {
                div { class: "dock",
                    div { class: "{tabs_class}", style: "--i:{pos}",
                        div { class: "hl" }
                        if log_on {
                            {dock_btn(tab, 3, "Log", "var(--fg)", I_BELL, "")}
                        }
                        {dock_btn(tab, 0, "Home", "var(--fg)", I_HOME, "")}
                        {dock_btn(tab, 5, "Checker", "var(--fg)", I_CHECK, "")}
                        if custom {
                            {dock_btn(tab, 4, "Server", "var(--fg)", I_SERVER, I_SERVER_DOTS)}
                        }
                        if scanner {
                            {dock_btn(tab, 1, "Scan", "var(--fg)", I_COMPASS, I_NEEDLE)}
                        }
                        {dock_btn(tab, 2, "Settings", "var(--fg)", I_PERSON, "")}
                    }
                }
            }
        }
    }
}

/// One row of the sidebar. While the sidebar is a rail the label fades out and the title keeps it readable.
fn side_item(mut tab: Signal<usize>, id: usize, label: &'static str, main: &'static str, extra: &'static str, badge: &'static str) -> Element {
    rsx! {
        button {
            class: if tab() == id { "sbi on" } else { "sbi" },
            title: "{label}",
            aria_label: "{label}",
            onclick: move |_| tab.set(id),
            svg { class: "sbic", view_box: "0 0 24 24",
                path { d: main }
                path { d: extra }
            }
            span { class: "sbl", "{label}" }
            if !badge.is_empty() { span { class: "sbb", "{badge}" } }
        }
    }
}

/// Windows and Linux: the sidebar takes the dock's place with the same tabs. It collapses to an icon rail, and its
/// rows are small so the list stays calm even with all five tabs on.
fn sidebar(tab: Signal<usize>, mut collapsed: Signal<bool>, log_on: bool, custom: bool, scanner: bool, upd: &'static str, status: Status) -> Element {
    let (st_txt, st_cls) = match status {
        Status::On => ("Connected", "on"),
        Status::Connecting => ("Connecting…", "wait"),
        Status::Off => ("Not connected", ""),
    };
    let toggle_label = if collapsed() { "Expand sidebar" } else { "Collapse sidebar" };
    rsx! {
        aside { class: "side", aria_label: "Sidebar",
            // Without the native title bar (Linux) this header is what the user grabs to move the window.
            div { class: "sbh",
                onmousedown: move |_| {
                    #[cfg(all(feature = "desktop", target_os = "linux"))]
                    dioxus::desktop::window().drag();
                },
                img { class: "sbmark", src: logo::LOGO_SRC, alt: "X VPN" }
                div { class: "sbt",
                    b { "X VPN" }
                    small { class: "sbs {st_cls}", "{st_txt}" }
                }
                // The toggle sits in the header, beside the logo. Its mousedown stops here so a click on it does not drag the window.
                button { class: "sbtog", r#type: "button", title: "{toggle_label}", aria_label: "{toggle_label}",
                    onmousedown: move |e| e.stop_propagation(),
                    onclick: move |_| { let c = collapsed(); collapsed.set(!c); },
                    svg { class: "sbchev", view_box: "0 0 24 24", rect { x: "3", y: "3", width: "18", height: "18", rx: "4" } line { x1: "9", y1: "3", x2: "9", y2: "21" } }
                }
            }
            nav { class: "sbn",
                div { class: "sbg",
                    {side_item(tab, 0, "Home", I_HOME, "", "")}
                    {side_item(tab, 5, "Checker", I_CHECK, "", "")}
                    if custom { {side_item(tab, 4, "Server", I_SERVER, I_SERVER_DOTS, "")} }
                    if scanner { {side_item(tab, 1, "Scan", I_COMPASS, I_NEEDLE, "")} }
                }
                if log_on {
                    div { class: "sbg", {side_item(tab, 3, "Log", I_BELL, "", "")} }
                }
                div { class: "sbsp" }
                div { class: "sbg",
                    button { class: "sbi", r#type: "button", title: "Dark mode", aria_label: "Dark mode",
                        onclick: move |_| { let _ = document::eval("window.xvThemeToggle&&window.xvThemeToggle()"); },
                        svg { class: "sbic", view_box: "0 0 24 24", path { d: I_MOON } }
                        span { class: "sbl", "Dark mode" }
                        span { class: "sbsw", i {} }
                    }
                    {side_item(tab, 2, "Settings", I_PERSON, "", upd)}
                }
            }
        }
    }
}

/// Icon in an accordion header (outline, same style as the dock).
/// `anim` picks the loop drawn on top of the icon: "route" runs a dash along the
/// route, "sl" slides the knobs. The loops only run while the accordion is open (see main.css).
fn acc_ico(main: &'static str, anim: &'static str) -> Element {
    rsx! {
        span { class: "acc-ico",
            svg { view_box: "0 0 24 24",
                path { d: main }
                if anim == "route" {
                    path { class: "flow", d: "M8 19h8.5a3.5 3.5 0 0 0 0-7h-7a3.5 3.5 0 0 1 0-7H16" }
                }
                if anim == "sl" {
                    circle { class: "kn", cx: "8", cy: "7", r: "2" }
                    circle { class: "kn k2", cx: "16", cy: "17", r: "2" }
                }
            }
        }
    }
}

/// One dock button. `main` is the tab's outline icon, which fills with the tab's own colour when selected; `extra` is an
/// optional second part drawn on top (the compass needle, the server's dots). The label stays in the DOM for screen
/// readers and is only shown by the Teal look (see main.css).
fn dock_btn(mut tab: Signal<usize>, id: usize, label: &'static str, color: &'static str, main: &'static str, extra: &'static str) -> Element {
    rsx! {
        button {
            class: if tab() == id { "on" } else { "" },
            style: "--dc:{color}",
            onclick: move |_| tab.set(id),
            span { class: "dk-halo" }
            span { class: "dk-drop" }
            svg { class: "ic", view_box: "0 0 24 24",
                path { class: "dk-pm", d: main }
                path { class: "dk-px", d: extra }
            }
            span { class: "dk-lbl", "{label}" }
        }
    }
}

/// Switches the connected engine to location `i` of `locs`. The chip turns green at once; the IP under the
/// button is read again once the engine has moved.
fn pick_loc(ctx: Ctx, mut sel: Signal<String>, locs: Signal<Vec<engine::Loc>>, i: usize) {
    let Some(l) = locs.peek().get(i).cloned() else { return };
    if *sel.peek() == l.id {
        return;
    }
    sel.set(l.id.clone());
    applog::info("app", format!("Location → {}", l.name));
    spawn(async move {
        engine::select_location(l.id).await;
        fetch_ip(ctx);
        // the note under the button named the old location with the old ping: show the new one
        refresh_note(ctx);
    });
}

/// Above the connect button while connected: the locations of the engine in use (VeePN, Opera, Firefox), one chip
/// each with a pin icon. Scrolls sideways (finger, mouse wheel, drag); the active chip is kept centred.
#[component]
fn LocRow() -> Element {
    let ctx: Ctx = use_context();
    let mut locs = use_signal(|| engine::locations().0);
    let mut sel = use_signal(|| engine::locations().1);
    // Keep the chips in step with the engine (its fail-over can move to another location by itself).
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let (l, c) = engine::locations();
            if *locs.peek() != l {
                locs.set(l);
            }
            if !c.is_empty() && *sel.peek() != c && locs.peek().iter().any(|x| x.id == c) {
                sel.set(c);
            }
        }
    });
    use_effect(move || {
        let _ = sel();
        let _ = document::eval("window.xvLocCenter&&window.xvLocCenter()");
    });
    let list = locs();
    if list.len() < 2 {
        return rsx! {};
    }
    rsx! {
        div { class: "locs rise", id: "locs", style: "--d:1", role: "listbox", aria_label: "Locations",
            for (i, l) in list.iter().enumerate() {
                button { key: "{l.id}", class: if sel() == l.id { "loc on" } else { "loc" }, role: "option",
                    onclick: move |_| pick_loc(ctx, sel, locs, i),
                    svg { view_box: "0 0 24 24",
                        path { d: "M12 21s-7-6.1-7-11.2a7 7 0 0 1 14 0C19 14.9 12 21 12 21z" }
                        circle { cx: "12", cy: "9.8", r: "2.5" }
                    }
                    span { "{l.name}" }
                }
            }
        }
    }
}

#[component]
fn HomeTab() -> Element {
    let ctx: Ctx = use_context();
    let status = (ctx.status)();
    let msg = (ctx.msg)();
    let progress = (ctx.progress)();
    let custom_name = engine::custom::selected_name();
    let upd_note = (ctx.upd_note)();
    let ip = (ctx.ip)();
    let (up_bps, down_bps) = (ctx.speed)();
    let (dl, ul) = (rate(down_bps), rate(up_bps));
    let auto_rows = (ctx.auto)();
    // The exit IP is hidden until the eye next to it is tapped.
    let mut ip_hidden = use_signal(|| true);
    let mut ip_copied = use_signal(|| false);
    // Read prefs with `()` (not `peek()`) so this component subscribes to it and re-renders when the mode changes.
    let cur_prefs = (ctx.prefs)();
    let aether_mode = if cur_prefs.kind == Kind::Aether { Some(cur_prefs.aether_proto) } else { None };
    // re-render when the Server tab changed the configs (the selected config's name below must follow a rename)
    let _cfg_ver = CFG_VER();
    let ping = (ctx.ping)();

    let orb = match status {
        Status::Off => "orb",
        Status::Connecting => "orb busy",
        Status::On => "orb on",
    };
    let (title, sub): (&str, String) = match status {
        Status::Off => ("Not connected", String::new()),
        Status::Connecting => (
            "Connecting…",
            if progress.is_empty() { "Finding a route".into() } else { progress },
        ),
        Status::On => ("Connected", String::new()),
    };

    rsx! {
        div { class: "home",
            if status == Status::On { LocRow {} }
            button { class: "{orb} rise", aria_label: "Connect", onclick: move |_| toggle(ctx),
                svg { class: "pw", view_box: "0 0 24 24",
                    path { d: "M12 3v9" }
                    path { d: "M6.3 6.8a8 8 0 1 0 11.4 0" }
                }
            }
            div { class: "st rise", style: "--d:1",
                b {
                    if status == Status::On { span { class: "ldot" } }
                    "{title}"
                }
                match (&msg, status) {
                    (Msg::Err(e), _) => rsx! { ErrBadge { text: e.clone() } },
                    (_, Status::Connecting) => rsx! { HaloBar {} },
                    (Msg::Info(i), Status::On) => rsx! { small { "{i}" } },
                    _ => rsx! { small { "{sub}" } },
                }
                if let Some(cur) = aether_mode {
                    div { class: if status == Status::Connecting { "amode dis" } else { "amode" }, role: "radiogroup",
                        for m in AetherProto::ALL {
                            button { key: "{m.name()}", class: if cur == m { "on" } else { "" }, role: "radio",
                                onclick: move |_| set_aether_mode(ctx, m), "{m.name()}" }
                        }
                    }
                }
                if cur_prefs.kind == Kind::Custom && status == Status::Off {
                    if let Some(n) = custom_name.clone() {
                        small { class: "hint", "Server: {n}" }
                    }
                }
                if !upd_note.is_empty() { small { class: "hint upn", "{upd_note}" } }
            }
            // Auto type: every method that is up (or still being tested), with ping and speed. Tap one to use it.
            if status == Status::Connecting && !auto_rows.is_empty() {
                div { class: "alist rise", style: "--d:2",
                    for r in auto_rows {
                        match r.state.clone() {
                            AutoState::Ready { ping_ms, bps, detail } => rsx! {
                                button { key: "{r.kind.name()}", class: "arow ok", onclick: move |_| engine::auto_choose(r.kind),
                                    div { class: "t", b { "{r.kind.name()}" } small { "{detail}" } }
                                    div { class: "m",
                                        span { if ping_ms > 0 { "{ping_ms} ms" } else { "— ms" } }
                                        span { if bps > 0 { "{rate(bps)}" } else { "— /s" } }
                                    }
                                }
                            },
                            AutoState::Testing(t) => rsx! {
                                div { key: "{r.kind.name()}", class: "arow wait",
                                    div { class: "t", b { "{r.kind.name()}" } small { "{t}" } }
                                    span { class: "spin" }
                                }
                            },
                            AutoState::Failed(e) => rsx! {
                                div { key: "{r.kind.name()}", class: "arow bad",
                                    div { class: "t", b { "{r.kind.name()}" } small { "{e}" } }
                                }
                            },
                        }
                    }
                }
            }
            // Under the button while connected: public IP, then download / upload speed.
            if status == Status::On {
                div { class: "stats rise", style: "--d:2",
                    // Public IP card: the address (hidden until tapped), with a copy button.
                    div { class: "ipcard",
                        div { class: "ipc-top",
                            span { class: "ipc-lbl", "Public IP" }
                            if let IpUi::Ok(s) = &ip {
                                div { class: "ipc-acts",
                                    button { class: "ipc-btn", r#type: "button", aria_label: if ip_hidden() { "Show IP" } else { "Hide IP" },
                                        title: if ip_hidden() { "Show IP" } else { "Hide IP" },
                                        onclick: move |_| { let v = ip_hidden(); ip_hidden.set(!v); },
                                        svg { view_box: "0 0 24 24",
                                            path { d: "M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z" }
                                            circle { cx: "12", cy: "12", r: "3" }
                                            if ip_hidden() { path { d: "M4 4l16 16" } }
                                        }
                                    }
                                    button { class: "ipc-btn", r#type: "button", aria_label: "Copy IP", title: "Copy IP",
                                        onclick: {
                                            let v = s.clone();
                                            move |_| {
                                                let _ = document::eval(&format!("navigator.clipboard&&navigator.clipboard.writeText('{v}')"));
                                                ip_copied.set(true);
                                                spawn(async move {
                                                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                                                    ip_copied.set(false);
                                                });
                                            }
                                        },
                                        svg { view_box: "0 0 24 24",
                                            if ip_copied() { path { d: "M20 6L9 17l-5-5" } } else {
                                                path { d: "M9 9h11v11H9z" }
                                                path { d: "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        match &ip {
                            IpUi::Ok(s) => rsx! {
                                span { class: if ip_hidden() { "ipc-val hid" } else { "ipc-val" }, if ip_hidden() { "••• ••• ••• •••" } else { "{s}" } }
                            },
                            IpUi::Fail => rsx! { span { class: "ipc-mut", "Unavailable" } },
                            _ => rsx! { div { class: "ipc-skel" } },
                        }
                    }
                    // One compact row: connection time, download, upload and ping, all the same small pill.
                    div { class: "mrow",
                        ConnTime {}
                        div { class: "mp dn",
                            svg { view_box: "0 0 24 24",
                                path { d: "M12 4v11" }
                                path { d: "M7.5 11 12 15.5 16.5 11" }
                                path { d: "M5 19.5h14" }
                            }
                            span { "{dl}" }
                        }
                        div { class: "mp up",
                            svg { view_box: "0 0 24 24",
                                path { d: "M12 20V9" }
                                path { d: "M7.5 13 12 8.5 16.5 13" }
                                path { d: "M5 4.5h14" }
                            }
                            span { "{ul}" }
                        }
                        // Ping: a fresh measurement through the live connection (one real HTTP request, best of two)
                        button {
                            class: match &ping { PingUi::Busy => "mp pingb busy", PingUi::Fail(_) => "mp pingb bad", _ => "mp pingb" },
                            r#type: "button",
                            aria_label: "Ping the connection",
                            title: match &ping { PingUi::Fail(e) => e.clone(), _ => "Ping the connection".to_string() },
                            disabled: ping == PingUi::Busy,
                            onclick: move |_| refresh_note(ctx),
                            svg { view_box: "0 0 24 24", path { d: "M13 3 5 13.5h6L10 21l8-10.5h-6z" } }
                            span {
                                match &ping {
                                    PingUi::None => "— ms".to_string(),
                                    PingUi::Busy => "…".to_string(),
                                    PingUi::Ms(ms) => format!("{ms} ms"),
                                    PingUi::Fail(_) => "—".to_string(),
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Time since the connection came up, shown as a pill (MM:SS, or H:MM:SS after an hour). "—" when not connected.
#[component]
fn ConnTime() -> Element {
    let ctx: Ctx = use_context();
    let mut since = use_signal(|| None::<Instant>);
    let mut now = use_signal(Instant::now);
    // Start counting when the status becomes On, stop when it leaves On.
    use_effect(move || {
        let on = (ctx.status)() == Status::On;
        since.set(if on { Some(Instant::now()) } else { None });
    });
    // Tick once a second, but only while connected.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if since.peek().is_some() {
                now.set(Instant::now());
            }
        }
    });
    let txt = match since() {
        Some(t) => {
            let s = now().saturating_duration_since(t).as_secs();
            if s >= 3600 {
                format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
            } else {
                format!("{:02}:{:02}", s / 60, s % 60)
            }
        }
        None => "—".to_string(),
    };
    rsx! {
        div { class: "mp tm",
            svg { view_box: "0 0 24 24",
                circle { cx: "12", cy: "12", r: "9" }
                path { d: "M12 7v5l3 2" }
            }
            span { "{txt}" }
        }
    }
}

/// Log tab: the in-app log (see applog.rs) with level chips, search, pause, copy and clear.
#[component]
fn LogTab() -> Element {
    let ctx: Ctx = use_context();
    let logs = (ctx.logs)();
    // 0 = everything, 1 = warnings and errors, 2 = errors only
    let mut min = use_signal(|| 0u8);
    let mut query = use_signal(String::new);
    let mut paused = use_signal(|| false);
    let mut frozen = use_signal(Vec::<applog::Entry>::new);
    let mut copied = use_signal(|| false);

    let base: Vec<applog::Entry> = if paused() { frozen() } else { logs };
    let warns = base.iter().filter(|e| matches!(e.level, applog::Level::Warn | applog::Level::Error)).count();
    let errs = base.iter().filter(|e| e.level == applog::Level::Error).count();
    let q = query().to_lowercase();
    let shown: Vec<applog::Entry> = base
        .iter()
        .filter(|e| match min() {
            1 => matches!(e.level, applog::Level::Warn | applog::Level::Error),
            2 => e.level == applog::Level::Error,
            _ => true,
        })
        .filter(|e| q.is_empty() || e.msg.to_lowercase().contains(&q) || e.src.contains(q.as_str()))
        .cloned()
        .collect();
    let total = base.len();
    // only the newest rows are drawn; Copy still takes everything that matches
    let skip = shown.len().saturating_sub(500);
    let rows: Vec<applog::Entry> = shown.iter().skip(skip).cloned().collect();

    // follow the newest line, unless the reader scrolled up (or paused)
    use_effect(move || {
        let _ = (ctx.logs)();
        if !*paused.peek() {
            let _ = document::eval(
                "var e=document.getElementById('logl');if(e){if(!e.dataset.i||e.scrollHeight-e.scrollTop-e.clientHeight<90){e.scrollTop=e.scrollHeight;e.dataset.i='1'}}",
            );
        }
    });

    let copy_all = {
        let shown = shown.clone();
        move |_| {
            let t = serde_json::to_string(&applog::text(&shown)).unwrap_or_default();
            let _ = document::eval(&format!(
                "(function(t){{try{{navigator.clipboard.writeText(t)}}catch(e){{var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove()}}}})({t})"
            ));
            copied.set(true);
            spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1400)).await;
                copied.set(false);
            });
        }
    };

    rsx! {
        div { class: "logv",
            div { class: "loghd rise",
                h1 { "Log" }
                small { class: "logn", if paused() { "Paused · {total} lines" } else { "{total} lines" } }
            }
            div { class: "logbar rise", style: "--d:1",
                div { class: "logsearch",
                    svg { class: "ic", view_box: "0 0 24 24", path { d: I_SCAN } }
                    input { r#type: "text", placeholder: "Search", value: "{query()}", spellcheck: false,
                        oninput: move |e| query.set(e.value()) }
                }
                button { class: if paused() { "logbtn on" } else { "logbtn" }, aria_label: "Pause", title: "Pause / follow",
                    onclick: move |_| {
                        if paused() {
                            paused.set(false);
                        } else {
                            frozen.set((ctx.logs)());
                            paused.set(true);
                        }
                    },
                    svg { class: "ic", view_box: "0 0 24 24",
                        if paused() { path { d: "M8 5v14l11-7z" } } else { path { d: "M6 5h4v14H6zm8 0h4v14h-4z" } }
                    }
                }
                button { class: if copied() { "logbtn on" } else { "logbtn" }, aria_label: "Copy", title: "Copy what is shown", onclick: copy_all,
                    svg { class: "ic", view_box: "0 0 24 24",
                        if copied() { path { d: "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z" } }
                        else { path { d: "M16 1H4a2 2 0 0 0-2 2v14h2V3h12V1zm3 4H8a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2zm0 16H8V7h11v14z" } }
                    }
                }
                button { class: "logbtn", aria_label: "Clear", title: "Clear the log",
                    onclick: move |_| {
                        applog::clear();
                        frozen.set(Vec::new());
                        let mut l = ctx.logs;
                        l.set(Vec::new());
                    },
                    svg { class: "ic", view_box: "0 0 24 24", path { d: "M6 19a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z" } }
                }
            }
            div { class: "logchips rise", style: "--d:2",
                button { class: if min() == 0 { "on" } else { "" }, onclick: move |_| min.set(0), "All " b { "{total}" } }
                button { class: if min() == 1 { "on w" } else { "w" }, onclick: move |_| min.set(1), "Warnings " b { "{warns}" } }
                button { class: if min() == 2 { "on e" } else { "e" }, onclick: move |_| min.set(2), "Errors " b { "{errs}" } }
            }
            div { class: "logl", id: "logl",
                if rows.is_empty() {
                    div { class: "logempty",
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_LOG } }
                        if total == 0 {
                            b { "No log yet" }
                            small { "Connect or run a scan: every step shows up here." }
                        } else {
                            b { "Nothing matches" }
                            small { "Change the search or the filter." }
                        }
                    }
                }
                for e in rows {
                    div { key: "{e.id}", class: "lr {e.level.css()}",
                        span { class: "lt", "{applog::clock(e.ts)}" }
                        i { class: "ld" }
                        div { class: "lm", span { class: "ls", "{e.src}" } "{e.msg}" }
                    }
                }
            }
        }
    }
}

/// Scan tab: three sub-tabs (WireGuard, MASQUE, Tor), each with one button that scans by itself and saves the fastest.
#[component]
fn ScanTab() -> Element {
    let ctx: Ctx = use_context();
    let mut stab = ctx.stab;
    // Only the three scans are left (WireGuard, MASQUE, Tor): any other index falls back to Tor.
    let i = stab().min(2);
    let (scan_sig, best_sig) = slot(ctx, i);
    let (scan, best) = (scan_sig(), best_sig());
    let mut menu = use_signal(|| false);
    let mut dlg = use_signal(|| false);
    let name = match i {
        0 => "WireGuard scanner",
        1 => "MASQUE scanner",
        _ => "Bridge scanner",
    };

    let tabs = [(0usize, "WireGuard"), (1, "MASQUE"), (2, "Tor")];
    let (pos, cnt) = (i, tabs.len());

    let orb = match &scan {
        ScanUi::Busy(_) => "orb busy",
        ScanUi::Done(_) => "orb on",
        _ => "orb",
    };
    let saved = best.as_ref().map(|b| format!("{} · {} · {}", b.transport, b.addr, if b.ms > 0 { format!("{} ms", b.ms) } else { "—".into() })).unwrap_or_default();
    let (title, sub, hint, is_err): (&str, String, String, bool) = match &scan {
        ScanUi::Idle => (
            name,
            if saved.is_empty() { String::new() } else { format!("Saved: {saved}") },
            String::new(),
            false,
        ),
        ScanUi::Busy(s) => ("Scanning…", s.clone(), String::new(), false),
        ScanUi::Done(stats) => (if stats.starts_with("Manual") { "Saved" } else { "Fastest saved" }, saved.clone(), stats.clone(), false),
        ScanUi::Err(e) => ("Scan failed", e.clone(), String::new(), true),
    };

    rsx! {
        // Underline tabs (halo style): text tabs, and a gradient glow line under the active one that slides across.
        div { class: "htabs", style: "--p:{pos};--n:{cnt}", role: "tablist", aria_label: "Scanner",
            for (n, label) in tabs {
                button { key: "{label}", r#type: "button", role: "tab", aria_selected: if i == n { "true" } else { "false" },
                    class: if i == n { "htab on" } else { "htab" },
                    onclick: move |_| { stab.set(n); menu.set(false); dlg.set(false); },
                    "{label}"
                }
            }
            span { class: "hind", aria_hidden: "true" }
        }
        // "⋯": a menu with one entry for now, Manual (type your own endpoint / SNI / bridge instead of scanning)
        button { class: if menu() { "srvb r open" } else { "srvb r" }, aria_label: "More", title: "More",
            onclick: move |_| { let v = menu(); menu.set(!v); },
            svg { class: "si", view_box: "0 0 24 24", path { d: I_MORE } }
        }
        if menu() {
            div { class: "scrim", onclick: move |_| menu.set(false) }
            div { class: "smenu rtop",
                button { class: "smi", onclick: move |_| { menu.set(false); dlg.set(true); },
                    svg { class: "si", view_box: "0 0 24 24", path { d: I_PEN } }
                    "Manual"
                }
            }
        }
        if dlg() {
            ManualDlg {
                i,
                onsave: move |(a, b, h2): (String, String, bool)| { dlg.set(false); start_manual(ctx, i, a, b, h2); },
                onclose: move |_| dlg.set(false),
            }
        }
        div { class: "home",
            button { class: "{orb} rise", aria_label: "Scan", onclick: move |_| start_scan(ctx, i),
                svg { class: "pw", view_box: "0 0 24 24",
                    circle { cx: "11", cy: "11", r: "6.5" }
                    path { d: "M20 20l-4.4-4.4" }
                }
            }
            div { class: "st rise", style: "--d:1",
                b { "{title}" }
                if matches!(scan, ScanUi::Busy(_)) { HaloBar {} }
                else if is_err { ErrBadge { text: sub.clone() } }
                else { small { "{sub}" } }
                if !hint.is_empty() { small { class: "hint", "{hint}" } }
            }
        }
    }
}

/// Scan tab -> "⋯" -> Manual. `i`: 0 WireGuard (endpoint), 1 MASQUE (SNI + endpoint, both optional, plus the
/// HTTP version), 2 Tor (bridge lines). `onsave` gets (endpoint or bridge lines, SNI, h2).
#[component]
fn ManualDlg(i: usize, onsave: EventHandler<(String, String, bool)>, onclose: EventHandler<()>) -> Element {
    let mut a = use_signal(String::new);
    let mut sni = use_signal(String::new);
    // MASQUE only: scan over h3 (QUIC) or h2 (TCP 443). h2 is what this screen always used, so it stays the default.
    let mut h2 = use_signal(|| true);
    let (title, help) = match i {
        0 => ("WireGuard · Manual", "Enter a WireGuard endpoint. It is saved as the working one and Connect uses it."),
        1 => (
            "MASQUE · Manual",
            "h2: SNI and endpoint are both optional. Give one and the other is scanned for; give both and they are saved as they are. h3 (QUIC) needs no SNI: give an endpoint to save it, or leave it empty to scan h3 gateways.",
        ),
        _ => ("Tor · Manual", "Paste one or more bridge lines. The first one is used, the others are its fail-over."),
    };
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg",
            b { "{title}" }
            small { "{help}" }
            if i == 2 {
                textarea { class: "pta", placeholder: "obfs4 1.2.3.4:443 FINGERPRINT cert=… iat-mode=0", value: "{a}", spellcheck: false,
                    oninput: move |e| a.set(e.value()) }
            } else {
                if i == 1 && h2() {
                    // h3 (QUIC) needs no SNI, so the field only exists for h2
                    div { class: "addrow",
                        input { r#type: "text", placeholder: "SNI (optional), e.g. www.cloudflare.com", value: "{sni}", spellcheck: false,
                            oninput: move |e| sni.set(e.value()) }
                    }
                }
                if i == 1 {
                    // Which HTTP version MASQUE is scanned with: h3 rides QUIC (UDP 443), h2 rides TCP 443, and which
                    // one a network lets through is exactly what differs. The scan and the saved setup both use it.
                    div { class: "amode", role: "radiogroup", aria_label: "MASQUE HTTP version",
                        button { class: if h2() { "" } else { "on" }, role: "radio",
                            onclick: move |_| h2.set(false), "h3" }
                        button { class: if h2() { "on" } else { "" }, role: "radio",
                            onclick: move |_| h2.set(true), "h2" }
                    }
                }
                div { class: "addrow",
                    input { r#type: "text", spellcheck: false, value: "{a}",
                        placeholder: if i == 0 { "Endpoint, e.g. 162.159.192.1:2408" } else { "Endpoint (optional), e.g. 162.159.198.1:443" },
                        oninput: move |e| a.set(e.value()) }
                }
            }
            div { class: "addrow",
                button { class: "fxb tint", style: "flex:1", onclick: move |_| onclose.call(()), "Cancel" }
                button { class: "fxb pri", style: "flex:1",
                    // h3: the SNI is not used, even if something was typed before switching from h2
                    onclick: move |_| onsave.call((a(), if h2() { sni() } else { String::new() }, h2())), "Save" }
            }
        }
    }
}

#[component]
fn Row(
    title: &'static str,
    sub: &'static str,
    on: bool,
    #[props(default = false)] disabled: bool,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    rsx! {
        button { class: if disabled { "li dis" } else { "li" }, onclick: move |e| onclick.call(e),
            div { class: "t", b { "{title}" } small { "{sub}" } }
            div { class: if on { "sw on" } else { "sw" }, i {} }
        }
    }
}

/// An error shown as a warning icon. Tapping it opens the details under the icon; tapping again closes them.
#[component]
fn ErrBadge(text: String) -> Element {
    let mut open = use_signal(|| false);
    rsx! {
        div { class: "errb",
            button { class: if open() { "errb-btn open" } else { "errb-btn" }, r#type: "button", aria_label: "Error", aria_expanded: if open() { "true" } else { "false" },
                onclick: move |_| { let v = open(); open.set(!v); },
                svg { class: "errb-ic", view_box: "0 0 24 24", path { d: I_WARN } }
            }
            if open() { div { class: "errb-det", "{text}" } }
        }
    }
}

/// Progress bar (halo style). `value: Some(0..=100)` is determinate and shows the percent; `None` loops until the task ends.
#[component]
fn HaloBar(#[props(default)] value: Option<f64>, #[props(default)] label: String) -> Element {
    let pct = value.map(|v| v.clamp(0.0, 100.0));
    let w = pct.unwrap_or(0.0);
    rsx! {
        div { class: if pct.is_some() { "hbar" } else { "hbar ind" },
            if !label.is_empty() || pct.is_some() {
                div { class: "hbar-top",
                    small { "{label}" }
                    if pct.is_some() { small { class: "hbar-v", "{w:.0}%" } }
                }
            }
            div { class: "hbar-track",
                div { class: "hbar-fill", style: "width:{w}%" }
            }
        }
    }
}

#[component]
fn SettingsTab() -> Element {
    let ctx: Ctx = use_context();
    let prefs = ctx.prefs;
    let p = prefs();

    let p_reg = (ctx.reg)();
    // MASQUE / WARP pills: tap = register now (re-register when it already is). One at a time.
    let mut reg_note = use_signal(String::new);
    let mut reg_busy = use_signal(|| false);
    let mut reg_tap = move |which: AScan| {
        if *reg_busy.peek() || ctx.reg.peek().busy {
            reg_note.set("A registration is already running…".into());
            return;
        }
        let r = *ctx.reg.peek();
        let (name, was) = match which {
            AScan::Masque => ("MASQUE", r.masque),
            AScan::Wg => ("WARP", r.wg),
        };
        reg_busy.set(true);
        reg_note.set(format!("{} {name}…", if was { "Re-registering" } else { "Registering" }));
        spawn(async move {
            let res = engine::aether_register(which).await;
            let mut reg = ctx.reg;
            reg.set(engine::aether_status());
            reg_note.set(match res {
                Ok(m) => m,
                Err(e) => e,
            });
            reg_busy.set(false);
        });
    };
    rsx! {
        // While the Type picker is open the page behind it must not scroll: on Android a scroll that started under
        // the open menu used to leave the screen stuck behind the scrim.
        div { class: "scroll",
            div { class: "col",
                // Registration state, top centre: green = ready, red = not registered yet (pulses while it runs).
                div { class: "regs rise",
                    button { class: "{pill(p_reg.masque, p_reg.busy || reg_busy())} tap", r#type: "button",
                        disabled: reg_busy(),
                        onclick: move |_| reg_tap(AScan::Masque),
                        i {} "MASQUE"
                    }
                    button { class: "{pill(p_reg.wg, p_reg.busy || reg_busy())} tap", r#type: "button",
                        disabled: reg_busy(),
                        onclick: move |_| reg_tap(AScan::Wg),
                        i {} "WARP"
                    }
                }
                if !reg_note().is_empty() { small { class: "regnote", "{reg_note}" } }
                h1 { class: "rise", "Settings" }
                KindPicker {}
                if p.kind == Kind::Psiphon { PsiphonBox {} }
                if p.kind == Kind::Firefox { FirefoxBox {} }
                if p.kind == Kind::Mitm { CaBox {} }
                extra_ui::ExtraSettings {}
                div { class: "acc-tiles",
                    crate::appsel::AppsAcc {}
                    RelayBox {}
                    AdvancedBox {}
                }
                div { class: "slinks rise", style: "--d:3",
                    a { class: "tg", href: TG_URL, aria_label: "Telegram",
                        onclick: move |e| { e.prevent_default(); platform::open_url(TG_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_TG } }
                    }
                    a { class: "gh", href: GH_URL, aria_label: "GitHub",
                        onclick: move |e| { e.prevent_default(); platform::open_url(GH_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_GH } }
                    }
                    // Support: a full-width row under Telegram and GitHub (as wide as the two together)
                    a { class: "sup", href: SUPPORT_URL, aria_label: "Support",
                        onclick: move |e| { e.prevent_default(); platform::open_url(SUPPORT_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_SUPPORT } }
                        span { "Support" }
                    }
                }
                div { class: "ver rise", style: "--d:4", "X VPN v{engine::current_version()}" }
                ResetButton {}
                DeviceId {}
            }
        }
    }
}

/// Top-left button (only while connected): opens a glass panel with the "Share on LAN" toggle and the
/// local proxy ports (HTTP and SOCKS5). Tap a port to copy it.
#[component]
fn NetButton() -> Element {
    let ctx: Ctx = use_context();
    let mut open = use_signal(|| false);
    let mut ver = use_signal(|| 0u32);
    let copied = use_signal(String::new);
    let mut prefs = ctx.prefs;
    let mut msg = ctx.msg;
    let _ = ver(); // re-read the ports after switching LAN sharing
    let info = engine::proxies();
    let lan = prefs().share_lan;
    let host = info.as_ref().filter(|i| i.lan).and_then(|i| i.lan_ip.clone()).unwrap_or_else(|| "127.0.0.1".to_string());
    // The engine that is connected right now (not the saved setting) and its own SOCKS5 port.
    let kind = engine::live_kind().unwrap_or(prefs().kind);
    let engine_port = engine::engine_port();

    rsx! {
        button { class: if open() { "netb open" } else { "netb" }, aria_label: "Proxy ports and sharing", title: "Proxy ports",
            onclick: move |_| { let v = open(); open.set(!v); },
            svg { class: "ic", view_box: "0 0 24 24",
                circle { cx: "6", cy: "12", r: "2.6" }
                circle { cx: "18", cy: "6", r: "2.6" }
                circle { cx: "18", cy: "18", r: "2.6" }
                path { d: "M8.3 10.8l7.4-3.6M8.3 13.2l7.4 3.6" }
            }
        }
        if open() {
            // transparent scrim: a tap outside closes the panel, nothing behind it is dimmed
            div { class: "scrim clear", onclick: move |_| open.set(false) }
            div { class: "npanel",
                div { class: "np-head", span { class: "np-lbl", "Network" } }
                div { class: "np-share",
                    span { "Share on LAN" }
                    button { class: if lan { "tgl on" } else { "tgl" }, r#type: "button", role: "switch",
                        aria_checked: if lan { "true" } else { "false" }, aria_label: "Share on LAN",
                        onclick: move |_| {
                            let mut n = prefs();
                            n.share_lan = !n.share_lan;
                            prefs.set(n);
                            save(n);
                            spawn(async move {
                                if let Err(e) = engine::set_share_lan(n.share_lan).await {
                                    msg.set(Msg::Err(e));
                                }
                                let v = ver();
                                ver.set(v + 1);
                            });
                        },
                        i {}
                    }
                }
                match info {
                    Some(i) => rsx! {
                        div { class: "np-list",
                            PortRow { label: "HTTP", addr: format!("{host}:{}", i.http), copied }
                            PortRow { label: "SOCKS5", addr: format!("{host}:{}", i.socks), copied }
                            if let Some(p) = engine_port {
                                PortRow { label: kind.name(), addr: format!("127.0.0.1:{p}"), copied }
                            }
                        }
                    },
                    None => rsx! { span { class: "np-mut", "Not connected" } },
                }
            }
        }
    }
}

#[component]
fn PortRow(label: &'static str, addr: String, mut copied: Signal<String>) -> Element {
    let a = addr.clone();
    let done = copied() == addr;
    rsx! {
        button { class: "np-row", r#type: "button", aria_label: "Copy {label}", title: "Copy",
            onclick: move |_| {
                let _ = document::eval(&format!("navigator.clipboard&&navigator.clipboard.writeText('{a}')"));
                copied.set(a.clone());
                // the check mark goes back to the copy icon after a moment
                spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                    copied.set(String::new());
                });
            },
            span { class: "np-k", "{label}" }
            span { class: "np-v", "{addr}" }
            svg { class: if done { "np-ic ok" } else { "np-ic" }, view_box: "0 0 24 24",
                if done {
                    path { d: "M20 6L9 17l-5-5" }
                } else {
                    path { d: "M9 9h11v11H9z" }
                    path { d: "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1" }
                }
            }
        }
    }
}

fn pill(ok: bool, busy: bool) -> &'static str {
    match (ok, busy) {
        (true, _) => "pill ok",
        (false, true) => "pill bad busy",
        (false, false) => "pill bad",
    }
}

/// Settings -> MITM CA (Android): a small button. Android 10 and older: the system "Install certificate" screen.
/// Android 11+: the .crt is saved to Downloads and Security settings open (the system refuses installs from an
/// app). The user, not the app, decides to trust the certificate.
#[component]
fn CaBox() -> Element {
    let mut note = use_signal(String::new);
    rsx! {
        div { class: "cabox rise", style: "--d:2",
            button { class: "cabtn", r#type: "button",
                onclick: move |_| {
                    note.set(match engine::mitm_install_ca() {
                        Ok(()) => String::new(),
                        Err(e) => e,
                    });
                },
                svg { class: "cab-ic", view_box: "0 0 24 24",
                    path { d: "M12 3l7.5 3v5.5c0 4.6-3.1 8.2-7.5 9.5-4.4-1.3-7.5-4.9-7.5-9.5V6z" }
                    path { d: "M8.8 12.2l2.3 2.3 4.2-4.6" }
                }
                span { "Install MITM CA" }
            }
            if !note().is_empty() { small { class: "nwarn cab-note", "{note()}" } }
        }
    }
}

/// Settings -> Firefox accordion (closed by default). The sign-in is the same state machine Arman VPN uses:
/// email + password, then whatever FxA asks for — an emailed code, an authenticator code, an unblock code, a
/// confirmation link, or an image CAPTCHA shown right here. Leaving it signed out keeps the built-in account.
#[component]
fn FirefoxBox() -> Element {
    let mut open = use_signal(|| false);
    let mut signed_in = use_signal(engine::firefox_signed_in_email);
    let mut view = use_signal(engine::firefox_signin_state);
    let mut email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut answer = use_signal(String::new);
    let mut err = use_signal(String::new);

    // FxA can ask for a code / CAPTCHA at any moment; keep the dialog in sync with the background sign-in.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let v = engine::firefox_signin_state();
            if let Some(ref s) = v {
                if s.step == engine::SignInStep::Done {
                    signed_in.set(engine::firefox_signed_in_email());
                }
            }
            if *view.peek() != v {
                view.set(v);
            }
        }
    });

    let sub = match signed_in() {
        Some(e) => format!("Signed in as {e}"),
        None => "Using the app's default account — sign in to use your own".to_string(),
    };

    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let v = open(); open.set(!v); },
                {acc_ico(I_GLOBE, "")}
                div { class: "t", b { "Firefox" } small { "{sub}" } }
                div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb fx",
                    match view() {
                        None => rsx! {
                            match signed_in() {
                                Some(e) => rsx! {
                                    small { "Connecting with Firefox uses {e}'s account instead of the default one." }
                                    button { class: "fxb danger", onclick: move |_| {
                                        engine::firefox_sign_out();
                                        engine::firefox_signin_clear();
                                        signed_in.set(None);
                                        view.set(None);
                                    }, "Sign out, use the default account" }
                                },
                                None => rsx! {
                                    div { class: "addrow",
                                        input { r#type: "text", placeholder: "Firefox Account email", value: "{email}",
                                            oninput: move |e| email.set(e.value()) }
                                    }
                                    div { class: "addrow",
                                        input { r#type: "password", placeholder: "Password", value: "{password}",
                                            oninput: move |e| password.set(e.value()) }
                                        button { class: "fxb pri", onclick: move |_| {
                                            let (em, pw) = (email(), password());
                                            if em.trim().is_empty() || pw.is_empty() { err.set("Enter an email and password".into()); return; }
                                            match engine::firefox_signin_start(em, pw) {
                                                Ok(_) => err.set(String::new()),
                                                Err(e) => err.set(e),
                                            }
                                        }, "Sign in" }
                                    }
                                    button { class: "fxb tint", onclick: move |_| {
                                        match engine::firefox_signin_browser() {
                                            Ok(_) => err.set(String::new()),
                                            Err(e) => err.set(e),
                                        }
                                    }, "Sign in with browser" }
                                    small { class: "fxhint", "Codes and CAPTCHA are handled on the page." }
                                    a { href: "https://accounts.firefox.com/signup",
                                        onclick: move |e| { e.prevent_default(); platform::open_url("https://accounts.firefox.com/signup"); },
                                        small { "Don't have a Firefox Account? Create one" }
                                    }
                                },
                            }
                        },
                        Some(v) => rsx! {
                            match v.step {
                                engine::SignInStep::Working => rsx! {
                                    small { "{v.message}" }
                                    button { class: "fxb tint", onclick: move |_| { engine::firefox_signin_cancel(); }, "Cancel" }
                                },
                                engine::SignInStep::NeedEmailCode
                                | engine::SignInStep::NeedTotp
                                | engine::SignInStep::NeedUnblockCode
                                | engine::SignInStep::NeedCaptcha
                                | engine::SignInStep::NeedEmailLink => rsx! {
                                    small { "{v.message}" }
                                    if !v.error.is_empty() { ErrBadge { text: v.error.clone().to_string() } }
                                    if v.captcha.starts_with("data:image/") {
                                        img {
                                            class: "captcha",
                                            src: "{v.captcha}",
                                            alt: "CAPTCHA",
                                            style: "display:block;max-width:100%;border-radius:8px;margin:6px 0",
                                        }
                                    }
                                    if v.step != engine::SignInStep::NeedEmailLink {
                                        div { class: "addrow",
                                            input {
                                                r#type: "text",
                                                placeholder: match v.step {
                                                    engine::SignInStep::NeedCaptcha => "Characters in the image",
                                                    engine::SignInStep::NeedTotp => "Authenticator code",
                                                    engine::SignInStep::NeedUnblockCode => "Unblock code",
                                                    _ => "Confirmation code",
                                                },
                                                value: "{answer}",
                                                oninput: move |e| answer.set(e.value()),
                                            }
                                        }
                                    }
                                    div { class: "addrow",
                                        button { class: "fxb pri", onclick: move |_| {
                                            let value = if v.step == engine::SignInStep::NeedEmailLink { "ok".to_string() } else { answer() };
                                            if value.trim().is_empty() { err.set("Enter the answer".into()); return; }
                                            match engine::firefox_signin_answer(value) {
                                                Ok(()) => { answer.set(String::new()); err.set(String::new()); }
                                                Err(e) => err.set(e),
                                            }
                                        },
                                        if v.step == engine::SignInStep::NeedEmailLink { "I opened the link" } else { "Continue" }
                                        }
                                        button { class: "fxb tint", onclick: move |_| { engine::firefox_signin_cancel(); }, "Cancel" }
                                    }
                                },
                                engine::SignInStep::Done => rsx! {
                                    small { "Account added — connecting with {v.email} from now on." }
                                    button { class: "fxb danger", onclick: move |_| {
                                        engine::firefox_sign_out();
                                        engine::firefox_signin_clear();
                                        signed_in.set(None);
                                        view.set(None);
                                    }, "Sign out, use the default account" }
                                },
                                engine::SignInStep::Failed => rsx! {
                                    ErrBadge { text: v.error.clone().to_string() }
                                    div { class: "addrow",
                                        button { class: "fxb pri", onclick: move |_| { engine::firefox_signin_clear(); view.set(None); }, "Try again" }
                                        button { class: "fxb tint", onclick: move |_| {
                                            match engine::firefox_signin_browser() {
                                                Ok(_) => err.set(String::new()),
                                                Err(e) => err.set(e),
                                            }
                                        }, "Sign in with browser" }
                                    }
                                },
                                engine::SignInStep::Cancelled => rsx! {
                                    small { "Sign-in cancelled." }
                                    div { class: "addrow",
                                        button { class: "fxb pri", onclick: move |_| { engine::firefox_signin_clear(); view.set(None); }, "Sign in again" }
                                    }
                                },
                            }
                        },
                    }
                    if !err().is_empty() { ErrBadge { text: err().to_string() } }
                }
            } }
        }
    }
}

/// Settings -> Psiphon accordion (closed by default): SNI names and edge IPs for domain fronting. They are saved
/// and handed only to Psiphon's CDN fronting scan.
#[component]
fn PsiphonBox() -> Element {
    let mut open = use_signal(|| false);
    let mut front = use_signal(engine::psiphon_front);
    let mut sni_in = use_signal(String::new);
    let mut ip_in = use_signal(String::new);
    let mut err = use_signal(String::new);
    let f = front();

    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let v = open(); open.set(!v); },
                {acc_ico(I_SHIELD, "")}
                div { class: "t", b { "Psiphon" } small { "Domain fronting: SNI names and IPs" } }
                div { class: "val",
                    svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb",
                    div { class: "addrow",
                        input { r#type: "text", placeholder: "SNI, e.g. cdn.example.com", value: "{sni_in}",
                            oninput: move |e| sni_in.set(e.value()) }
                        button { class: "add", onclick: move |_| {
                            let v = sni_in().trim().to_string();
                            if !engine::valid_front_sni(&v) { err.set("Not a valid domain name".into()); return; }
                            let mut n = front();
                            if !n.snis.contains(&v) { n.snis.push(v); engine::set_psiphon_front(&n); front.set(n); }
                            sni_in.set(String::new()); err.set(String::new());
                        }, "Add" }
                    }
                    div { class: "chips",
                        for (k, v) in f.snis.iter().cloned().enumerate() {
                            button { key: "s{k}", class: "chip2", title: "Remove",
                                onclick: move |_| { let mut n = front(); if k < n.snis.len() { n.snis.remove(k); } engine::set_psiphon_front(&n); front.set(n); },
                                "{v}  ×" }
                        }
                    }
                    div { class: "addrow",
                        input { r#type: "text", placeholder: "IP, e.g. 104.16.0.1", value: "{ip_in}",
                            oninput: move |e| ip_in.set(e.value()) }
                        button { class: "add", onclick: move |_| {
                            let v = ip_in().trim().to_string();
                            if !engine::valid_front_ip(&v) { err.set("Not a valid IP address".into()); return; }
                            let mut n = front();
                            if !n.ips.contains(&v) { n.ips.push(v); engine::set_psiphon_front(&n); front.set(n); }
                            ip_in.set(String::new()); err.set(String::new());
                        }, "Add" }
                    }
                    div { class: "chips",
                        for (k, v) in f.ips.iter().cloned().enumerate() {
                            button { key: "i{k}", class: "chip2", title: "Remove",
                                onclick: move |_| { let mut n = front(); if k < n.ips.len() { n.ips.remove(k); } engine::set_psiphon_front(&n); front.set(n); },
                                "{v}  ×" }
                        }
                    }
                    if !err().is_empty() { ErrBadge { text: err().to_string() } }
                }
            } }
        }
    }
}


/// Settings -> "Relay" accordion (closed by default). Holds the relay picker - pick where the
/// app's traffic leaves from: My network (normal) or a relay of your own on Railway / Vercel / Cloudflare
/// Workers. A token is all it takes: the app starts Tor, deploys the relay through it, and from then on every
/// engine runs through it (the update check excepted). See engine/relay/. Below that sit the network toggles
/// (bypass .ir, Tor fallback, scanner, log, connect on launch) - those live in the separate Advanced accordion.
#[component]
fn RelayBox() -> Element {
    use engine::relay::{self, deploy, Mode};
    let ctx: Ctx = use_context();
    let prefs = ctx.prefs;
    let mut open = use_signal(|| false);
    let mut menu = use_signal(|| false);
    let mut token = use_signal(String::new);
    let mut err = use_signal(String::new);
    let mut dep = use_signal(deploy::view);
    let mut ver = use_signal(|| 0u32);
    let mut host_in = use_signal(String::new);
    let mut port_in = use_signal(String::new);
    let mut cbusy = use_signal(|| false);
    let mut cinfo = use_signal(relay::custom_info);
    let mut trash = use_signal(|| false);
    let mut after_del = use_signal(|| false);
    let mut addr_edit = use_signal(|| false);
    let mut addr_in = use_signal(String::new);

    // The deploy runs in the background; keep the steps in sync with it.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let v = deploy::view();
            // after the bin: when the platform's copy is deleted, go back to My network
            if *after_del.peek() && !v.running {
                after_del.set(false);
                if v.error.is_empty() {
                    relay_pick(prefs, menu, err, relay::Mode::Mine);
                }
            }
            if *dep.peek() != v {
                dep.set(v);
            }
        }
    });

    let _ = ver();
    let p = prefs();
    let mode = p.relay;
    let info = relay::info(mode);
    let v = dep();
    let mine = mode == Mode::Mine;
    let sub = if mine {
        "Relay: My network".to_string()
    } else if info.domain.is_empty() {
        format!("Relay: {} · not deployed", mode.name())
    } else {
        format!("Relay: {} · {}", mode.name(), info.domain)
    };
    let shown = v.mode == Some(mode) && !v.steps.is_empty();
    let can_remove = !mine && !info.domain.is_empty() && !v.running;
    let sub_short = if mine { "Where the app's traffic leaves from".to_string() } else if info.domain.is_empty() { "Not deployed yet".to_string() } else { info.domain.clone() };

    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let o = open(); open.set(!o); },
                {acc_ico(I_ROUTE, "route")}
                div { class: "t", b { "Relay" } small { "{sub}" } }
                div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb",
                    // the Relay option; tapping it opens a compact list right under it (in the flow, so it can't be
                    // clipped or run off a small phone screen), and the bin on the right deletes the relay
                    div { class: "grp rsel", style: "margin-top:10px",
                        div { class: "rrow",
                            button { class: "li", onclick: move |_| { let o = menu(); menu.set(!o); },
                                div { class: "t", b { "Relay" } small { "{sub_short}" } }
                                div { class: if menu() { "val up" } else { "val" }, "{mode.name()}"
                                    svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                                }
                            }
                            if can_remove {
                                button { class: if trash() { "trash armed" } else { "trash" }, aria_label: "Delete relay",
                                    onclick: move |_| {
                                        if !trash() {
                                            trash.set(true);
                                            spawn(async move {
                                                tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
                                                trash.set(false);
                                            });
                                            return;
                                        }
                                        trash.set(false);
                                        if mode == Mode::Custom {
                                            relay::custom_forget();
                                            cinfo.set(None);
                                            relay_pick(prefs, menu, err, Mode::Mine);
                                        } else {
                                            match deploy::remove_job(mode) {
                                                // back to My network once the platform's copy is gone
                                                Ok(()) => { err.set(String::new()); after_del.set(true); }
                                                Err(e) => err.set(e),
                                            }
                                        }
                                    },
                                    svg { view_box: "0 0 24 24",
                                        path { d: "M4 7h16" }
                                        path { d: "M9 7V4.5h6V7" }
                                        path { d: "M6.5 7l.9 12.5h9.2L17.5 7" }
                                        path { d: "M10 11v5M14 11v5" }
                                    }
                                }
                            }
                        }
                        if menu() {
                            div { class: "rmenu", role: "listbox",
                                for m in Mode::ALL {
                                    button { key: "{m.name()}", class: if mode == m { "ropt on" } else { "ropt" }, role: "option",
                                        onclick: move |_| relay_pick(prefs, menu, err, m),
                                        div { class: "t", b { "{m.name()}" } small { "{m.short()}" } }
                                        svg { class: "tick", view_box: "0 0 24 24", path { d: "M5 12.5l4.5 4.5L19 7.5" } }
                                    }
                                }
                            }
                        }
                    }
                    if mode == Mode::Custom {
                        match cinfo() {
                            Some(_) => rsx! {
                            },
                            None => rsx! {
                            },
                        }
                        div { class: "addrow",
                            input { r#type: "text", placeholder: "Address, e.g. 203.0.113.5", value: "{host_in}", spellcheck: false,
                                oninput: move |e| host_in.set(e.value()) }
                            input { r#type: "text", placeholder: "Port", value: "{port_in}", style: "max-width:84px", spellcheck: false,
                                oninput: move |e| port_in.set(e.value()) }
                        }
                        div { class: "addrow",
                            button { class: "add wide", disabled: cbusy(), onclick: move |_| {
                                let h = host_in();
                                let pt = port_in().trim().parse::<u16>().unwrap_or(0);
                                if h.trim().is_empty() || pt == 0 { err.set("Enter the address and a port (1-65535)".into()); return; }
                                cbusy.set(true);
                                err.set(String::new());
                                spawn(async move {
                                    match relay::custom_add(h, pt).await {
                                        Ok(_) => { cinfo.set(relay::custom_info()); err.set(String::new()); }
                                        Err(e) => err.set(e),
                                    }
                                    cbusy.set(false);
                                });
                            }, if cbusy() { "Trying protocols…" } else { "Test and add" } }
                            if cinfo().is_some() {
                                button { class: "add wide alt", onclick: move |_| { relay::custom_forget(); cinfo.set(None); }, "Remove" }
                            }
                        }
                        if !err().is_empty() { ErrBadge { text: err().to_string() } }
                    }
                    if !mine && mode != Mode::Custom {
                        if info.domain.is_empty() && !v.running {
                        }
                        if !v.running {
                            // A distinct, clearly-clickable row (not the muted .nwarn style used for hints and
                            // errors around it) so it reads as an action, not more status text - and it sits
                            // above the input/Deploy row, in the order the user needs them: get the token,
                            // then paste it. Stays visible even once a domain is deployed, so a new token can
                            // still be fetched to replace one that stopped working.
                            a { class: "tlink", href: "{mode.token_url()}",
                                onclick: move |e| { e.prevent_default(); platform::open_url(mode.token_url()); },
                                "Get a {mode.name()} token"
                                svg { class: "chev", view_box: "0 0 24 24", path { d: "M9 18l6-6-6-6" } }
                            }
                            div { class: "addrow",
                                input { r#type: "password", placeholder: "Token",
                                    value: "{token}", spellcheck: false, oninput: move |e| token.set(e.value()) }
                                button { class: "add", onclick: move |_| {
                                    let t = token();
                                    if t.trim().is_empty() { err.set("Paste a token first".into()); return; }
                                    relay::set_token(mode, &t);
                                    token.set(String::new());
                                    // the token is in: Tor starts and the deploy begins
                                    match deploy::start_job(mode) {
                                        Ok(()) => err.set(String::new()),
                                        Err(e) => err.set(e),
                                    }
                                    let n = ver();
                                    ver.set(n + 1);
                                }, "Deploy" }
                            }
                        }
                        if shown {
                            div { class: "rsteps",
                                for (i, st) in v.steps.iter().enumerate() {
                                    div { key: "{i}", class: step_class(st.state),
                                        i {}
                                        b { "{st.label}" }
                                        small { "{st.msg}" }
                                    }
                                }
                            }
                            if !v.error.is_empty() { ErrBadge { text: v.error.clone().to_string() } }
                        }
                        if v.running {
                            HaloBar {}
                            button { class: "add wide", onclick: move |_| { deploy::cancel(); dep.set(deploy::view()); }, "Cancel" }
                        } else if info.has_token {
                            div { class: "addrow",
                                if !info.domain.is_empty() {
                                    button { class: "add wide", onclick: move |_| {
                                        match deploy::start_job(mode) { Ok(()) => err.set(String::new()), Err(e) => err.set(e) }
                                    }, "Deploy again" }
                                }
                                button { class: "add wide alt", onclick: move |_| { relay::clear_token(mode); deploy::clear_view(); dep.set(deploy::view()); let n = ver(); ver.set(n + 1); }, "Forget token" }
                            }
                        }
                        // Lets you point the app at a custom domain you attached to this relay on the platform's
                        // own dashboard (or a rename), without redeploying - `relay::set_domain` just overwrites
                        // the stored address.
                        if !info.domain.is_empty() && !v.running {
                            if addr_edit() {
                                div { class: "addrow",
                                    input { r#type: "text", placeholder: "New address, e.g. my-relay.example.com", value: "{addr_in}", spellcheck: false,
                                        oninput: move |e| addr_in.set(e.value()) }
                                }
                                div { class: "addrow",
                                    button { class: "add wide", onclick: move |_| {
                                        let a = addr_in();
                                        if a.trim().is_empty() { err.set("Enter the new address".into()); return; }
                                        relay::set_domain(mode, &a);
                                        addr_in.set(String::new());
                                        addr_edit.set(false);
                                        err.set(String::new());
                                        let n = ver();
                                        ver.set(n + 1);
                                    }, "Save" }
                                    button { class: "add wide alt", onclick: move |_| { addr_edit.set(false); addr_in.set(String::new()); }, "Cancel" }
                                }
                            } else {
                                button { class: "tlink", style: "justify-content:center;width:100%",
                                    onclick: move |_| { addr_in.set(info.domain.clone()); addr_edit.set(true); },
                                    svg { class: "pen", view_box: "0 0 24 24",
                                        path { d: "M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" }
                                        path { d: "M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4Z" }
                                    }
                                    "Edit address"
                                }
                            }
                        }
                        if !err().is_empty() { ErrBadge { text: err().to_string() } }
                    }
                }
            } }
        }
    }
}

//// Settings -> Type: a wheel picker instead of a menu. Scroll the mouse wheel over it to step through the engines,
/// or drag up / down with a finger (Android). The engine in the middle is the one in use; tap a neighbour to pick it.
#[component]
fn KindPicker() -> Element {
    let ctx: Ctx = use_context();
    let p = (ctx.prefs)();
    let kinds: Vec<Kind> = Kind::ALL.into_iter().filter(|k| *k != Kind::Direct || p.relay != engine::relay::Mode::Mine).collect();
    let n = kinds.len();
    let cur = kinds.iter().position(|k| *k == p.kind).unwrap_or(0);
    let rows: Vec<(i64, Kind)> = (-2i64..=2)
        .filter_map(|o| {
            let j = cur as i64 + o;
            (j >= 0 && j < n as i64).then(|| (o, kinds[j as usize]))
        })
        .collect();
    // Wheel notches and finger steps add up here, so one notch (or one finger step) moves exactly one engine.
    let mut acc = use_signal(|| 0.0f64);
    let mut drag_y = use_signal(|| None::<f64>);
    let kinds_w = kinds.clone();
    let kinds_m = kinds.clone();
    rsx! {
        div { class: "kpick rise", style: "--d:1", role: "listbox", aria_label: "Type",
            onwheel: move |e| {
                let v = acc() + e.delta().strip_units().y;
                if v.abs() >= 40.0 {
                    acc.set(0.0);
                    kp_step(ctx, &kinds_w, cur, if v > 0.0 { 1 } else { -1 });
                } else {
                    acc.set(v);
                }
            },
            onpointerdown: move |e| { drag_y.set(Some(e.client_coordinates().y)); acc.set(0.0); },
            onpointermove: move |e| {
                if let Some(y0) = drag_y() {
                    let y = e.client_coordinates().y;
                    let dy = y0 - y;
                    if dy.abs() >= 28.0 {
                        drag_y.set(Some(y));
                        kp_step(ctx, &kinds_m, cur, if dy > 0.0 { 1 } else { -1 });
                    }
                }
            },
            onpointerup: move |_| drag_y.set(None),
            onpointerleave: move |_| drag_y.set(None),
            onpointercancel: move |_| drag_y.set(None),
            for (o, k) in rows {
                button { key: "{k.name()}", r#type: "button", role: "option",
                    class: if o == 0 { "kp-row c" } else { "kp-row" },
                    style: "--o: {o}",
                    aria_selected: if o == 0 { "true" } else { "false" },
                    onclick: move |_| { if o != 0 { set_kind(ctx, k); } },
                    "{k.name()}"
                }
            }
        }
    }
}

/// Moves the Type picker by `d` engines (clamped to the list) and saves the choice.
fn kp_step(ctx: Ctx, kinds: &[Kind], cur: usize, d: i64) {
    let i = (cur as i64 + d).clamp(0, kinds.len() as i64 - 1) as usize;
    if i != cur {
        set_kind(ctx, kinds[i]);
    }
}

// Settings -> "Advanced" accordion (closed by default): the network toggles and the Scan / Log tabs.
#[component]
fn AdvancedBox() -> Element {
    use engine::relay::Mode;
    let ctx: Ctx = use_context();
    let mut prefs = ctx.prefs;
    let mut open = use_signal(|| false);
    let p = prefs();
    let mine = p.relay == Mode::Mine;
    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let o = open(); open.set(!o); },
                {acc_ico(I_SLIDERS, "sl")}
                div { class: "t", b { "Advanced" } }
                div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb",
                    PortBox {}
                    div { class: "grp", style: "margin-top:10px",
                        if TUN_OK {
                            Row { title: "TUN mode", sub: "Sends the traffic of the whole computer through the chosen engine (Tor, Opera, VeePN, Aether, Psiphon, Firefox, Custom...), not only apps that use the proxy. Asks for administrator rights. Applies on the next connect", on: p.tun,
                                onclick: move |_| { let mut n = prefs(); n.tun = !n.tun; prefs.set(n); save(n); } }
                        }
                        Row { title: "Bypass .ir sites", sub: "Iranian websites connect directly, not through the VPN. Same switch as Checker → Rules; applies at once", on: p.bypass_ir,
                            onclick: move |_| { let mut n = prefs(); n.bypass_ir = !n.bypass_ir; prefs.set(n); save(n); engine::apply_ir(n.bypass_ir); } }
                        Row { title: "Connect via Tor", sub: "If Opera, VeePN, Firefox or Psiphon can't connect directly, start Tor to reach them (Psiphon then runs through Tor)", on: p.tor_fallback,
                            onclick: move |_| { let mut n = prefs(); n.tor_fallback = !n.tor_fallback; prefs.set(n); save(n); } }
                        if !mine {
                        }
                        Row { title: "Turn on scanner", sub: "Adds a Scan tab (WireGuard, MASQUE, Tor) that finds and saves the fastest endpoint. Connect (Tor, Aether) then uses it", on: p.scanner,
                            onclick: move |_| { let mut n = prefs(); n.scanner = !n.scanner; prefs.set(n); save(n); } }
                        Row { title: "Log", sub: "Adds a Log tab (left of Home) that shows what the app is doing: connect steps, scans, errors", on: p.log,
                            onclick: move |_| { let mut n = prefs(); n.log = !n.log; prefs.set(n); save(n); } }
                        Row { title: "Connect on launch", sub: "Start the VPN when the app opens", on: p.auto_connect,
                            onclick: move |_| { let mut n = prefs(); n.auto_connect = !n.auto_connect; prefs.set(n); save(n); } }
                    }
                }
            } }
        }
    }
}

/// Settings -> Advanced -> Local proxy ports: preferred SOCKS5 and HTTP ports on 127.0.0.1.
/// Applies on the next connect; occupied ports fall back to a free one.
#[component]
fn PortBox() -> Element {
    let ctx: Ctx = use_context();
    let prefs = ctx.prefs;
    let mut socks = use_signal(|| prefs().socks_port.to_string());
    let mut http = use_signal(|| prefs().http_port.to_string());
    let mut err = use_signal(String::new);

    // Keep the drafts in sync when the saved prefs change elsewhere (for example "Reset all settings").
    use_effect(move || {
        let p = prefs();
        socks.set(p.socks_port.to_string());
        http.set(p.http_port.to_string());
    });

    rsx! {
        div { class: "grp ports rise", style: "--d:1",
            div { class: "ports-head",
                b { "Local proxy ports" }
                small { "Applies on the next connect" }
            }
            div { class: "ports-row",
                label { class: "port-f",
                    span { "SOCKS5" }
                    input { r#type: "number", min: "1", max: "65535", inputmode: "numeric", value: "{socks}",
                        aria_label: "SOCKS5 port",
                        oninput: move |e| {
                            let v = e.value();
                            socks.set(v.clone());
                            commit_ports(prefs, err, v, http());
                        },
                        onblur: move |_| {
                            if err().is_empty() { return; }
                            let p = prefs();
                            socks.set(p.socks_port.to_string());
                            http.set(p.http_port.to_string());
                            err.set(String::new());
                        }
                    }
                }
                label { class: "port-f",
                    span { "HTTP" }
                    input { r#type: "number", min: "1", max: "65535", inputmode: "numeric", value: "{http}",
                        aria_label: "HTTP port",
                        oninput: move |e| {
                            let v = e.value();
                            http.set(v.clone());
                            commit_ports(prefs, err, socks(), v);
                        },
                        onblur: move |_| {
                            if err().is_empty() { return; }
                            let p = prefs();
                            socks.set(p.socks_port.to_string());
                            http.set(p.http_port.to_string());
                            err.set(String::new());
                        }
                    }
                }
            }
            if err().is_empty() {
                small { class: "ports-hint", "127.0.0.1 · used by the local HTTP/SOCKS gateway and the system proxy. Pick two different free ports, e.g. 20808 and 20809." }
            } else {
                small { class: "ports-hint bad", "{err()}" }
            }
        }
    }
}

fn commit_ports(mut prefs: Signal<Prefs>, mut err: Signal<String>, socks_raw: String, http_raw: String) {
    let sp = socks_raw.trim().parse::<u16>().ok().filter(|v| *v > 0);
    let hp = http_raw.trim().parse::<u16>().ok().filter(|v| *v > 0);
    match (sp, hp) {
        (Some(sp), Some(hp)) if sp == hp => err.set("SOCKS5 and HTTP ports must be different".into()),
        (Some(sp), Some(hp)) => {
            err.set(String::new());
            if prefs().socks_port != sp || prefs().http_port != hp {
                let mut n = prefs();
                n.socks_port = sp;
                n.http_port = hp;
                prefs.set(n);
                save(n);
            }
        }
        _ => err.set("Ports must be between 1 and 65535".into()),
    }
}

fn step_class(s: engine::relay::StepState) -> &'static str {
    use engine::relay::StepState;
    match s {
        StepState::Wait => "rs",
        StepState::Run => "rs run",
        StepState::Ok => "rs ok",
        StepState::Fail => "rs bad",
    }
}

/// Picks a relay platform in the Advanced menu and saves it. A platform that already has a token but nothing
/// deployed yet starts its deploy right away.
fn relay_pick(mut prefs: Signal<Prefs>, mut menu: Signal<bool>, mut err: Signal<String>, m: engine::relay::Mode) {
    use engine::relay::{self, deploy, Mode};
    let mut n = prefs();
    n.relay = m;
    if m != Mode::Mine {
        n.tor_fallback = false; // not needed behind a relay (it can be turned back on in Settings)
    } else if n.kind == Kind::Direct {
        n.kind = Kind::Tor; // Direct only exists with a relay
    }
    prefs.set(n);
    save(n);
    menu.set(false);
    err.set(String::new());
    if m != Mode::Mine {
        let i = relay::info(m);
        if i.has_token && i.domain.is_empty() {
            if let Err(e) = deploy::start_job(m) {
                err.set(e);
            }
        }
    }
}

/// Bottom of Settings: this device's id. The relays you deploy answer only this id. Tap to copy.
#[component]
fn DeviceId() -> Element {
    let id = use_hook(engine::relay::device_id);
    let mut copied = use_signal(|| false);
    let c = id.clone();
    rsx! {
        button { class: "devid rise", style: "--d:5", title: "Copy",
            onclick: move |_| {
                let _ = document::eval(&format!("navigator.clipboard&&navigator.clipboard.writeText('{c}')"));
                copied.set(true);
                spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(1400)).await;
                    copied.set(false);
                });
            },
            span { class: "k", "id" }
            span { class: "v", "{id}" }
            span { class: "cp", if copied() { "Copied" } else { "Copy" } }
        }
    }
}

/// "The relay isn't answering - switch to My network?" The app never switches by itself: it asks. Switching sets
/// the relay to My network (and puts "Connect via Tor" back on) and connects again.
#[component]
fn RelayAlert() -> Element {
    let ctx: Ctx = use_context();
    let mut text = use_signal(|| Option::<String>::None);
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            let a = engine::relay::alert();
            if *text.peek() != a {
                text.set(a);
            }
        }
    });
    let Some(t) = text() else { return rsx! {} };
    rsx! {
        div { class: "scrim", onclick: move |_| { engine::relay::clear_alert(); text.set(None); } }
        div { class: "dlg", role: "alertdialog",
            b { "Relay isn't answering" }
            small { "{t}" }
            small { "Switch to My network and connect without the relay?" }
            div { class: "addrow",
                button { class: "add wide", onclick: move |_| {
                    engine::relay::clear_alert();
                    text.set(None);
                    let (mut prefs, mut status, mut msg) = (ctx.prefs, ctx.status, ctx.msg);
                    let mut n = prefs();
                    n.relay = engine::relay::Mode::Mine;
                    n.tor_fallback = true;
                    if n.kind == Kind::Direct { n.kind = Kind::Tor; }
                    prefs.set(n);
                    save(n);
                    spawn(async move {
                        match status() {
                            Status::Connecting => engine::cancel().await,
                            Status::On => engine::disconnect().await,
                            Status::Off => {}
                        }
                        msg.set(Msg::None);
                        status.set(Status::Off);
                        toggle(ctx);
                    });
                }, "Switch" }
                button { class: "add wide alt", onclick: move |_| { engine::relay::clear_alert(); text.set(None); }, "Keep waiting" }
            }
        }
    }
}

/// Bottom of Settings: puts every setting back to how a fresh install starts. Two taps (the first one arms it).
#[component]
fn ResetButton() -> Element {
    let ctx: Ctx = use_context();
    let mut armed = use_signal(|| false);
    let mut busy = use_signal(|| false);
    rsx! {
        button { class: if armed() { "resetb armed" } else { "resetb" }, disabled: busy(),
            onclick: move |_| {
                if !armed() {
                    armed.set(true);
                    spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(4000)).await;
                        armed.set(false);
                    });
                    return;
                }
                armed.set(false);
                busy.set(true);
                let (mut prefs, mut status, mut msg) = (ctx.prefs, ctx.status, ctx.msg);
                spawn(async move {
                    if status() == Status::Connecting { engine::cancel().await; }
                    engine::reset_all().await;
                    status.set(Status::Off);
                    msg.set(Msg::None);
                    let p = Prefs::default();
                    prefs.set(p);
                    let _ = document::eval("localStorage.removeItem('ovpn');localStorage.removeItem('xvtheme');document.documentElement.setAttribute('data-theme','dark');document.documentElement.setAttribute('data-tabs','bottom');window.xvThemeSync&&window.xvThemeSync()");
                    busy.set(false);
                });
            },
            if busy() { "Resetting…" } else if armed() { "Confirm reset" } else { "Reset all settings" }
        }
    }
}
