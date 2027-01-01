//! Settings accordion of Proton VPN: the account login. Its locations are not here: Connect takes the fastest server,
//! and the location chips under the Connect button (as for Opera and Firefox) switch the country while connected.

use crate::engine::extra::{self, proton, Settings};
use crate::engine::Kind;
use crate::{acc_ico, Ctx, I_SLIDERS};
use dioxus::prelude::*;

/// Question mark in a circle, the help button beside the accordion.
const I_HELP: &str = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7M12 17h.01";

fn update(mut cfg: Signal<Settings>, f: impl FnOnce(&mut Settings)) {
    let mut s = cfg();
    f(&mut s);
    extra::save(&s);
    cfg.set(s);
}

/// Settings: the accordion of the chosen type (nothing for the other types).
#[component]
pub fn ExtraSettings() -> Element {
    let ctx: Ctx = use_context();
    match (ctx.prefs)().kind {
        Kind::Proton => rsx! { ProtonBox {} },
        Kind::Windscribe => rsx! { crate::wind_ui::WindscribeBox {} },
        _ => rsx! {},
    }
}

/// One accordion with its help button beside it. The help opens a dialog with the usage guide.
#[component]
pub(crate) fn Acc(title: &'static str, sub: &'static str, help_title: &'static str, help: Vec<&'static str>, children: Element) -> Element {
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
fn ProtonBox() -> Element {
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
    rsx! {
        Acc {
            title: "Proton VPN", sub: "Your Proton account: WireGuard, Stealth, OpenVPN",
            help_title: "Proton VPN · how to use",
            help: vec![
                "Log in with your Proton account once. The password is used for the login and is never saved; the bridge keeps the session.",
                "Two-factor code: fill it in only if your account asks for one. Use a fresh code.",
                "Automatic tries WireGuard, Stealth (WireGuard over TLS) and WireGuard TCP on several servers until one carries traffic. Once connected, the location chips switch the country.",
                "As the outbound of a chain, or behind a relay, only Stealth and TCP are used (UDP can't pass).",
                "OpenVPN: add the profile, then pick it in the Config tab and connect. It is a system-wide tunnel (administrator rights, desktop only), so it can't be a chain end.",
                "Log out forgets the session.",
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
                for (id, name) in [("", "Automatic"), ("udp", "WireGuard"), ("tls", "Stealth"), ("tcp", "TCP")] {
                    button { key: "{id}", r#type: "button", style: "flex:1",
                        class: if cfg().proton.protocol == id { "fxb pri" } else { "fxb tint" },
                        onclick: move |_| update(cfg, |n| n.proton.protocol = id.to_string()),
                        "{name}" }
                }
            }
            div { class: "addrow",
                button { class: "fxb pri", r#type: "button", style: "flex:1", disabled: busy(),
                    onclick: move |_| {
                        let (u, p, t) = (user(), pass(), totp());
                        busy.set(true);
                        note.set("Logging in…".into());
                        spawn(async move {
                            match proton::login(&u, &p, &t).await {
                                Ok(m) => { note.set(m); logged.set(true); pass.set(String::new()); totp.set(String::new()); }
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
            if logged() && cfg!(not(target_os = "android")) {
                div { class: "addrow",
                    for (tcp, name) in [(false, "Add OpenVPN (UDP)"), (true, "Add OpenVPN (TCP)")] {
                        button { key: "{name}", class: "fxb tint", r#type: "button", style: "flex:1", disabled: busy(),
                            onclick: move |_| {
                                busy.set(true);
                                note.set("Preparing the OpenVPN profile…".into());
                                spawn(async move {
                                    match proton::add_openvpn("", tcp).await {
                                        Ok(m) => { note.set(m); *crate::CFG_VER.write() += 1; }
                                        Err(e) => note.set(e),
                                    }
                                    busy.set(false);
                                });
                            }, "{name}" }
                    }
                }
            }
            small { "{note}" }
        }
    }
}
