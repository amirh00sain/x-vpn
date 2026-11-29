use dioxus::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

mod engine;
mod platform;

use engine::{Prefs, Release, Status};

// The stylesheet is compiled into the executable. `asset!()` would put it in an `assets/` folder next to the
// exe, and the portable exe / AppImage copy only the binary, which left the app completely unstyled.
const MAIN_CSS: &str = include_str!("../assets/main.css");

// Icons (Material "settings", Simple Icons Telegram / GitHub, musicxs "home")
const I_HOME: &str = "M3 11.5 12 4l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z";
const I_GEAR: &str = "M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58a.49.49 0 0 0 .12-.61l-1.92-3.32a.488.488 0 0 0-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54a.484.484 0 0 0-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58a.49.49 0 0 0-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z";
const I_TG: &str = "M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z";
const I_GH: &str = "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12";

const TG_URL: &str = "https://t.me/amirh00sain";
const GH_URL: &str = "https://github.com/amirh00sain";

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

/// Shared UI state (all `Signal`s are `Copy`).
#[derive(Clone, Copy)]
struct Ctx {
    status: Signal<Status>,
    msg: Signal<Msg>,
    progress: Signal<String>,
    prefs: Signal<Prefs>,
    upd: Signal<Upd>,
    upd_note: Signal<String>,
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
    if bin.file_name().is_some_and(|n| n == "bin")
        && usr.join("lib/x86_64-linux-gnu/webkit2gtk-4.1/WebKitNetworkProcess").exists()
    {
        let _ = std::env::set_current_dir(usr);
    }
}

fn main() {
    #[cfg(all(feature = "desktop", target_os = "linux"))]
    enter_appdir();
    #[cfg(feature = "desktop")]
    {
        use dioxus::desktop::{Config, LogicalSize, WindowBuilder};
        dioxus::LaunchBuilder::desktop()
            .with_cfg(
                Config::new().with_menu(None).with_window(
                    WindowBuilder::new()
                        .with_title("X VPN")
                        .with_inner_size(LogicalSize::new(440.0, 780.0))
                        .with_min_inner_size(LogicalSize::new(360.0, 600.0)),
                ),
            )
            .launch(App);
    }
    #[cfg(not(feature = "desktop"))]
    dioxus::launch(App);
}

/// Bumped every time a running connect is cancelled, so the cancelled task knows to stay silent.
static CANCEL_GEN: AtomicU64 = AtomicU64::new(0);

/// Connect / disconnect. While connecting, a tap cancels the attempt.
fn toggle(ctx: Ctx) {
    let Ctx { mut status, mut msg, mut progress, prefs, .. } = ctx;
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
    let ctx = use_context_provider(|| Ctx {
        status: Signal::new(Status::Off),
        msg: Signal::new(Msg::None),
        progress: Signal::new(String::new()),
        prefs: Signal::new(Prefs::default()),
        upd: Signal::new(Upd::None),
        upd_note: Signal::new(String::new()),
    });

    // Load saved prefs, then honour "connect on launch".
    use_future(move || async move {
        engine::recover(); // undo a system proxy left behind by a crashed run
        let mut ev = document::eval("dioxus.send(localStorage.getItem('ovpn')||'')");
        if let Ok(s) = ev.recv::<String>().await {
            if let Some(p) = Prefs::decode(&s) {
                let mut prefs = ctx.prefs;
                prefs.set(p);
            }
        }
        check_update(ctx);
        if ctx.prefs.peek().auto_connect {
            toggle(ctx);
        }
    });

    let app_class = if (ctx.status)() == Status::On { "app on" } else { "app" };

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
            // Both screens stay mounted and are only faded (opacity/transform, composited): switching tabs
            // no longer rebuilds the DOM or replays entrance animations, which is what made it stutter.
            div { class: if tab() == 0 { "screen on" } else { "screen" }, HomeTab {} }
            div { class: if tab() == 1 { "screen on" } else { "screen" }, SettingsTab {} }

            div { class: "dock",
                div { class: "tabs", style: "--i:{tab}",
                    div { class: "hl" }
                    button { class: if tab() == 0 { "on" } else { "" }, onclick: move |_| tab.set(0),
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_HOME } }
                        "Home"
                    }
                    button { class: if tab() == 1 { "on" } else { "" }, onclick: move |_| tab.set(1),
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_GEAR } }
                        "Settings"
                    }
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
    let upd_note = (ctx.upd_note)();

    let orb = match status {
        Status::Off => "orb",
        Status::Connecting => "orb busy",
        Status::On => "orb on",
    };
    let (title, sub): (&str, String) = match status {
        Status::Off => ("Not connected", "Tap to connect".into()),
        Status::Connecting => (
            "Connecting…",
            if progress.is_empty() { "Finding a route".into() } else { progress },
        ),
        Status::On => ("Connected", String::new()),
    };

    rsx! {
        div { class: "home",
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
                    (Msg::Err(e), _) => rsx! { small { class: "err", "{e}" } },
                    (Msg::Info(i), Status::On) => rsx! { small { "{i}" } },
                    _ => rsx! { small { "{sub}" } },
                }
                if status == Status::Connecting { small { class: "hint", "Tap the button to cancel" } }
                if !upd_note.is_empty() { small { class: "hint upn", "{upd_note}" } }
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

#[component]
fn SettingsTab() -> Element {
    let ctx: Ctx = use_context();
    let mut prefs = ctx.prefs;
    let p = prefs();

    let android = cfg!(target_os = "android");
    let tun_sub = if android {
        "Always on for Android (VpnService)"
    } else {
        "Route the whole system, not only apps that use a proxy. Asks for administrator rights"
    };

    rsx! {
        div { class: "scroll",
            div { class: "col",
                h1 { class: "rise", "Settings" }
                div { class: "grp rise", style: "--d:1",
                    Row { title: "TUN mode", sub: tun_sub, on: p.tun, disabled: android,
                        onclick: move |_| { let mut n = prefs(); n.tun = !n.tun; prefs.set(n); save(n); } }
                    Row { title: "Bypass .ir sites", sub: "Iranian websites connect directly (system proxy mode only)", on: p.bypass_ir,
                        onclick: move |_| { let mut n = prefs(); n.bypass_ir = !n.bypass_ir; prefs.set(n); save(n); } }
                    Row { title: "Connect on launch", sub: "Start the VPN when the app opens", on: p.auto_connect,
                        onclick: move |_| { let mut n = prefs(); n.auto_connect = !n.auto_connect; prefs.set(n); save(n); } }
                }
                div { class: "slinks rise", style: "--d:2",
                    a { class: "tg", href: TG_URL, aria_label: "Telegram",
                        onclick: move |e| { e.prevent_default(); platform::open_url(TG_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_TG } }
                    }
                    a { class: "gh", href: GH_URL, aria_label: "GitHub",
                        onclick: move |e| { e.prevent_default(); platform::open_url(GH_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_GH } }
                    }
                }
                div { class: "ver rise", style: "--d:3", "X VPN v{engine::current_version()}" }
            }
        }
    }
}
