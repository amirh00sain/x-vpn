//! Settings accordions and scanner panels of the two types that have their own inputs: MHR, Proton.
//! Each accordion sits under the Type picker when its type is chosen, with a help button beside it. Choosing one of
//! the two also turns the scanner on and runs its scan, so the Scan tab has the result when the user looks.

use crate::{acc_ico, Ctx, Row, ScanUi, I_SLIDERS};
use crate::engine::extra::{self, mhr, proton, Settings};
use crate::engine::{Kind, Status};
use dioxus::prelude::*;

/// Question mark in a circle, the help button beside each accordion.
const I_HELP: &str = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7M12 17h.01";
/// Scan tab indexes of the two types (0 WireGuard, 1 MASQUE, 2 Tor come first).
pub const SCAN_MHR: usize = 3;
pub const SCAN_PROTON: usize = 6;

pub fn scan_index(k: Kind) -> Option<usize> {
    match k {
        Kind::Mhr => Some(SCAN_MHR),
        Kind::Proton => Some(SCAN_PROTON),
        _ => None,
    }
}

/// The Scan tabs to show: the three base tabs, plus the one of the chosen type.
pub fn scan_tabs(k: Kind) -> Vec<(usize, &'static str)> {
    let mut v = vec![(0usize, "WireGuard"), (1, "MASQUE"), (2, "Tor")];
    let extra = match k {
        Kind::Mhr => Some((SCAN_MHR, "MHR")),
        Kind::Proton => Some((SCAN_PROTON, "Proton")),
        _ => None,
    };
    v.extend(extra);
    v
}

fn update(mut cfg: Signal<Settings>, f: impl FnOnce(&mut Settings)) {
    let mut s = cfg();
    f(&mut s);
    extra::save(&s);
    cfg.set(s);
}

/// Runs the scan of one of the two types in the background. Results are saved in the settings, or kept in the
/// Ctx signals for the lists the Scan tab shows. Refused while connected: the scan has to use the normal connection.
pub fn start_extra_scan(ctx: Ctx, i: usize) {
    let mut scan = ctx.xscan;
    if matches!(*scan.peek(), ScanUi::Busy(_)) {
        scan.set(ScanUi::Err("A scan is already running.".into()));
        return;
    }
    if *ctx.status.peek() != Status::Off {
        scan.set(ScanUi::Err("Disconnect first: the scan has to use your normal connection.".into()));
        return;
    }
    let mut servers = ctx.xservers;
    scan.set(ScanUi::Busy("Preparing…".into()));
    spawn(async move {
        let res: Result<String, String> = match i {
            SCAN_MHR => match mhr::scan().await {
                Ok(b) => {
                    let mut s = extra::load();
                    s.mhr.google_ip = b.ip.to_string();
                    s.mhr.front_domain = b.sni.clone();
                    extra::save(&s);
                    Ok(format!("Saved {} · {} · {} ms", b.ip, b.sni, b.ms))
                }
                Err(e) => Err(e),
            },
            _ => {
                let cc = extra::load().proton.country;
                match proton::servers(&cc).await {
                    Ok(list) => {
                        let note = format!("{} servers from the last login", list.len());
                        servers.set(list);
                        Ok(note)
                    }
                    Err(e) => Err(e),
                }
            }
        };
        match res {
            Ok(note) => scan.set(ScanUi::Done(note)),
            Err(e) => scan.set(ScanUi::Err(e)),
        }
    });
}

/// Settings: the accordion of the chosen type (nothing for the other types).
#[component]
pub fn ExtraSettings() -> Element {
    let ctx: Ctx = use_context();
    match (ctx.prefs)().kind {
        Kind::Mhr => rsx! { MhrBox {} },
        Kind::Proton => rsx! { ProtonBox {} },
        _ => rsx! {},
    }
}

/// One accordion with its help button beside it. The help opens a dialog with the usage guide.
#[component]
fn Acc(title: &'static str, sub: &'static str, help_title: &'static str, help: Vec<&'static str>, children: Element) -> Element {
    let mut open = use_signal(|| true);
    let mut help_open = use_signal(|| false);
    rsx! {
        div { style: "display:flex;align-items:stretch;gap:8px",
            div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2;flex:1;min-width:0",
                button { class: "li", onclick: move |_| { let v = open(); open.set(!v); },
                    {acc_ico(I_SLIDERS, "")}
                    div { class: "t", b { "{title}" } small { "{sub}" } }
                    div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
                }
                div { class: "accw", div { class: "accn", div { class: "accb", {children} } } }
            }
            button { class: "srvb r", r#type: "button", aria_label: "How to use", title: "How to use",
                onclick: move |_| help_open.set(true),
                svg { class: "si", view_box: "0 0 24 24", path { d: I_HELP } }
            }
        }
        if help_open() {
            HelpDlg { title: help_title, body: help.clone(), onclose: move |_| help_open.set(false) }
        }
    }
}

#[component]
fn HelpDlg(title: &'static str, body: Vec<&'static str>, onclose: EventHandler<()>) -> Element {
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg",
            b { "{title}" }
            for (k, para) in body.into_iter().enumerate() {
                small { key: "{k}", "{para}" }
            }
            div { class: "addrow",
                button { class: "fxb pri", style: "flex:1", onclick: move |_| onclose.call(()), "Got it" }
            }
        }
    }
}

#[component]
fn MhrBox() -> Element {
    let cfg = use_signal(extra::load);
    let mut code_open = use_signal(|| false);
    let note = use_signal(String::new);
    let s = cfg();
    let script = crate::engine::extra::mhr::script_with_key(include_str!("../assets/mhr/Code.gs"), &s.mhr.auth_key);
    rsx! {
        Acc {
            title: "MHR", sub: "MasterHttpRelay through your own Google Apps Script",
            help_title: "MHR · how to use",
            help: vec![
                "1. Open script.google.com, create a new project and paste the Code.gs from 'Show Code.gs' here (the AUTH_KEY is already filled in from the box below).",
                "2. Deploy it as a Web app (Execute as: Me, Who has access: Anyone). Copy the Deployment ID (the part between /s/ and /exec in the URL) into the box.",
                "3. Set the same AUTH_KEY in the box and in the script. Save, then Connect.",
                "4. The scan (Scan tab → MHR) finds the Google IP and the name the TLS handshake answers fastest. It fills in the two boxes by itself.",
                "Install CA only if the connection says the certificate is missing: MHR's Apps Script mode needs it once.",
            ],
            label { class: "fl", "Deployment ID(s)" }
            textarea { class: "pta", spellcheck: false, placeholder: "AKfycb…  (one per line, or a full /macros/s/…/exec URL)", value: "{s.mhr.script_ids}",
                oninput: move |e| update(cfg, |n| n.mhr.script_ids = e.value()) }
            div { class: "addrow",
                input { r#type: "text", spellcheck: false, placeholder: "AUTH_KEY (same as in Code.gs)", value: "{s.mhr.auth_key}",
                    oninput: move |e| update(cfg, |n| n.mhr.auth_key = e.value()) }
            }
            div { class: "addrow",
                input { r#type: "text", spellcheck: false, placeholder: "Google IP", value: "{s.mhr.google_ip}",
                    oninput: move |e| update(cfg, |n| n.mhr.google_ip = e.value()) }
                input { r#type: "text", spellcheck: false, placeholder: "SNI (front domain)", value: "{s.mhr.front_domain}",
                    oninput: move |e| update(cfg, |n| n.mhr.front_domain = e.value()) }
            }
            Row { title: "Block QUIC", sub: "Stops UDP 443 so browsers fall back to TCP", on: s.mhr.block_quic,
                onclick: move |_| update(cfg, |n| n.mhr.block_quic = !n.mhr.block_quic) }
            Row { title: "Block STUN", sub: "Stops WebRTC calls from leaking UDP", on: s.mhr.block_stun,
                onclick: move |_| update(cfg, |n| n.mhr.block_stun = !n.mhr.block_stun) }
            Row { title: "Tunnel DoH", sub: "Sends DNS-over-HTTPS through the relay", on: s.mhr.tunnel_doh,
                onclick: move |_| update(cfg, |n| n.mhr.tunnel_doh = !n.mhr.tunnel_doh) }
            Row { title: "Verify certificates", sub: "Strict TLS checks (turn on only if the front works)", on: s.mhr.verify_ssl,
                onclick: move |_| update(cfg, |n| n.mhr.verify_ssl = !n.mhr.verify_ssl) }
            div { class: "addrow",
                button { class: "fxb tint", r#type: "button", style: "flex:1", onclick: move |_| code_open.set(true), "Show Code.gs" }
                button { class: "fxb pri", r#type: "button", style: "flex:1",
                    onclick: move |_| {
                        let ctx_note = note;
                        spawn(async move {
                            let mut n = ctx_note;
                            n.set("Installing the CA…".into());
                            match mhr::install_ca().await {
                                Ok(m) => n.set(if m.is_empty() { "CA installed".into() } else { m }),
                                Err(e) => n.set(e),
                            }
                        });
                    },
                    "Install CA" }
            }
            if !note().is_empty() { small { "{note}" } }
            if code_open() {
                div { class: "scrim", style: "z-index:55", onclick: move |_| code_open.set(false) }
                div { class: "dlg",
                    b { "Code.gs" }
                    small { "Copy this into a new Apps Script project. AUTH_KEY is filled in from the box above." }
                    textarea { class: "pta", readonly: true, spellcheck: false, value: "{script}" }
                    div { class: "addrow",
                        button { class: "fxb pri", style: "flex:1", onclick: move |_| code_open.set(false), "Done" }
                    }
                }
            }
        }
    }
}

#[component]
fn ProtonBox() -> Element {
    let ctx: Ctx = use_context();
    let cfg = use_signal(extra::load);
    let mut user = use_signal(|| cfg().proton.username);
    let mut pass = use_signal(String::new);
    let mut totp = use_signal(String::new);
    let mut logged = use_signal(|| false);
    let mut note = use_signal(String::new);
    let mut busy = use_signal(|| false);
    // whether a session is cached (no network call)
    use_effect(move || {
        spawn(async move {
            let ok = proton::logged_in().await;
            logged.set(ok);
        });
    });
    let s = cfg();
    let servers = (ctx.xservers)();
    rsx! {
        Acc {
            title: "Proton VPN", sub: "Your Proton account, WireGuard through sing-box",
            help_title: "Proton VPN · how to use",
            help: vec![
                "Log in with your Proton account once. The password is used for the login and is never saved; the bridge keeps the session.",
                "Two-factor code: fill it in only if your account asks for one. Use a fresh code.",
                "Country or a server from the list (Scan tab → Proton). Empty lets Proton pick the best one.",
                "Connect starts proton-bridge (it writes the WireGuard config) and sing-box, then carries the traffic. Log out forgets the session.",
            ],
            div { class: "addrow",
                input { r#type: "text", spellcheck: false, placeholder: "Proton e-mail", value: "{user}",
                    oninput: move |e| { user.set(e.value()); update(cfg, |n| n.proton.username = e.value()); } }
            }
            div { class: "addrow",
                input { r#type: "password", placeholder: "Password (not saved)", value: "{pass}", oninput: move |e| pass.set(e.value()) }
                input { r#type: "text", spellcheck: false, placeholder: "2FA code", value: "{totp}", oninput: move |e| totp.set(e.value()) }
            }
            div { class: "addrow",
                button { class: "fxb pri", r#type: "button", style: "flex:1", disabled: busy(),
                    onclick: move |_| {
                        let (u, p, t) = (user(), pass(), totp());
                        busy.set(true);
                        note.set("Logging in…".into());
                        spawn(async move {
                            match proton::login(&u, &p, &t).await {
                                Ok(m) => { note.set(m); logged.set(true); pass.set(String::new()); totp.set(String::new()); start_extra_scan(ctx, SCAN_PROTON); }
                                Err(e) => note.set(e),
                            }
                            busy.set(false);
                        });
                    },
                    if logged() { "Log in again" } else { "Log in" } }
                if logged() {
                    button { class: "fxb tint", r#type: "button", style: "flex:1",
                        onclick: move |_| {
                            spawn(async move {
                                match proton::logout().await {
                                    Ok(()) => { logged.set(false); note.set("Logged out".into()); }
                                    Err(e) => note.set(e),
                                }
                            });
                        }, "Log out" }
                }
            }
            small { "{note}" }
            input { r#type: "text", spellcheck: false, placeholder: "Country code, e.g. NL (empty = any)", value: "{s.proton.country}",
                oninput: move |e| update(cfg, |n| n.proton.country = e.value().trim().to_uppercase()) }
            div { class: "chips",
                for sv in servers.iter().take(12).cloned() {
                    button { key: "{sv.name}", class: if s.proton.server == sv.name { "chip2 on" } else { "chip2" }, r#type: "button",
                        onclick: move |_| update(cfg, |n| { n.proton.server = sv.name.clone(); n.proton.country = sv.country.clone(); }),
                        "{sv.name} · {sv.city}" }
                }
            }
        }
    }
}

/// The scanner body of the two types: one button that scans by itself, and the list the scan found (tap to use).
#[component]
pub fn ExtraScanBody(i: usize) -> Element {
    let ctx: Ctx = use_context();
    let cfg = use_signal(extra::load);
    let scan = (ctx.xscan)();
    let (title, what) = match i {
        SCAN_MHR => ("MHR scanner", "Finds the Google IP and name that answer a TLS handshake fastest"),
        _ => ("Proton servers", "Lists the servers of your last login (log in first)"),
    };
    let orb = match &scan {
        ScanUi::Busy(_) => "orb busy",
        ScanUi::Done(_) => "orb on",
        _ => "orb",
    };
    let (head, sub, is_err): (String, String, bool) = match &scan {
        ScanUi::Idle => (title.to_string(), what.to_string(), false),
        ScanUi::Busy(s) => ("Scanning…".into(), s.clone(), false),
        ScanUi::Done(n) => ("Scan done".into(), n.clone(), false),
        ScanUi::Err(e) => ("Scan failed".into(), e.clone(), true),
    };
    rsx! {
        div { class: "home",
            button { class: "{orb} rise", aria_label: "Scan", onclick: move |_| start_extra_scan(ctx, i),
                svg { class: "pw", view_box: "0 0 24 24", circle { cx: "11", cy: "11", r: "6.5" } path { d: "M20 20l-4.4-4.4" } }
            }
            div { class: "st rise", style: "--d:1",
                b { "{head}" }
                if is_err { small { style: "color:var(--bad, #d33)", "{sub}" } } else { small { "{sub}" } }
            }
        }
        match i {
            SCAN_PROTON => rsx! {
                for sv in (ctx.xservers)().iter().take(30).cloned() {
                    button { key: "{sv.name}", class: "li", r#type: "button",
                        onclick: move |_| update(cfg, |n| { n.proton.server = sv.name.clone(); n.proton.country = sv.country.clone(); }),
                        div { class: "t", b { "{sv.name}" } small { "{sv.city} · load {sv.load}%" } }
                    }
                }
            },
            _ => rsx! {},
        }
    }
}
