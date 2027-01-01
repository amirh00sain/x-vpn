//! Settings accordion of Windscribe: login, the slider puzzle (moved by the user, never solved by the app), logout.

use crate::engine::windscribe::{self, Login};
use crate::extra_ui::Acc;
use base64::Engine as _;
use dioxus::prelude::*;

/// The width the browser extension draws the puzzle at, so the pointer trail has the units Windscribe expects.
const WIDTH: f64 = 221.0;

#[derive(Clone, PartialEq)]
struct Puzzle {
    token: String,
    bg: String,
    piece: String,
    height: f64,
    piece_w: f64,
    piece_h: f64,
    top: f64,
    scale: f64,
}

fn png_size(b64: &str) -> Option<(f64, f64)> {
    let b = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if !b.starts_with(b"\x89PNG") {
        return None;
    }
    let n = |at: usize| b.get(at..at + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as f64);
    Some((n(16)?, n(20)?))
}

fn puzzle(token: String, c: windscribe::Captcha) -> Option<Puzzle> {
    let (w, h) = png_size(&c.background)?;
    let (pw, ph) = png_size(&c.slider)?;
    let scale = WIDTH / w;
    Some(Puzzle {
        token,
        height: h * scale,
        piece_w: pw * scale,
        piece_h: ph * scale,
        top: c.top as f64 * scale,
        scale,
        bg: format!("data:image/png;base64,{}", c.background),
        piece: format!("data:image/png;base64,{}", c.slider),
    })
}

#[component]
pub fn WindscribeBox() -> Element {
    let mut user = use_signal(String::new);
    let mut pass = use_signal(String::new);
    let mut code = use_signal(String::new);
    let mut account = use_signal(windscribe::account);
    let mut note = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut pz = use_signal(|| None::<Puzzle>);
    let mut x = use_signal(|| 0.0f64);
    let mut grab = use_signal(|| None::<f64>);
    let mut trail = use_signal(|| (Vec::<i32>::new(), Vec::<i32>::new()));

    let mut done = move |r: Result<(), String>| {
        match r {
            Ok(()) => {
                account.set(windscribe::account());
                pass.set(String::new());
                code.set(String::new());
                note.set("Logged in".into());
            }
            Err(e) => note.set(e),
        }
        busy.set(false);
    };

    rsx! {
        Acc {
            title: "Windscribe", sub: "Your Windscribe account: HTTPS proxies on port 443",
            help_title: "Windscribe · how to use",
            help: vec![
                "Log in once with your Windscribe user name and password. The password is never saved; only the session is.",
                "Two-factor code: only if your account asks for one.",
                "If a puzzle appears, drag the piece into the gap yourself.",
                "Connect tests the locations and takes the fastest. The chips under the button switch the country.",
                "Carries TCP only: games and calls that need UDP won't work.",
                "Unofficial client: it can break when Windscribe changes its API, and their terms may restrict it.",
            ],
            if let Some((name, plan)) = account() {
                small { "{name} · {plan}" }
                div { class: "addrow",
                    button { class: "fxb tint", r#type: "button", style: "flex:1",
                        onclick: move |_| {
                            spawn(async move {
                                match windscribe::logout().await {
                                    Ok(()) => { account.set(None); note.set("Logged out".into()); }
                                    Err(e) => note.set(e),
                                }
                            });
                        }, "Log out" }
                }
            } else {
                div { class: "addrow",
                    input { r#type: "text", spellcheck: false, placeholder: "Windscribe user name", value: "{user}",
                        oninput: move |e| user.set(e.value()) }
                }
                div { class: "addrow",
                    input { r#type: "password", placeholder: "Password (not saved)", value: "{pass}", oninput: move |e| pass.set(e.value()) }
                    input { r#type: "text", spellcheck: false, placeholder: "2FA code", value: "{code}", oninput: move |e| code.set(e.value()) }
                }
                if let Some(p) = pz() {
                    small { "Drag the piece into the gap, then let go" }
                    div { style: "position:relative;width:{WIDTH}px;height:{p.height + 40.0}px;margin:0 auto;touch-action:none;user-select:none;cursor:grab",
                        onpointerdown: move |e| {
                            grab.set(Some(e.element_coordinates().x - x()));
                            trail.set(Default::default());
                        },
                        onpointermove: move |e| {
                            let Some(g) = grab() else { return };
                            let at = e.element_coordinates();
                            let nx = (at.x - g).clamp(0.0, WIDTH - p.piece_w);
                            x.set(nx);
                            let mut t = trail.write();
                            t.0.push(nx.round() as i32);
                            t.1.push(at.y.round() as i32);
                            if t.0.len() > 50 { t.0.remove(0); t.1.remove(0); }
                        },
                        onpointerup: move |_| {
                            if grab.take().is_none() || trail.read().0.is_empty() { return; }
                            let Some(p) = pz.take() else { return };
                            let (u, pw, c) = (user().trim().to_string(), pass(), code().trim().to_string());
                            let (xs, ys) = trail();
                            let solution = (x() / p.scale).round() as i32;
                            note.set("Logging in…".into());
                            spawn(async move { done(windscribe::solve(u, pw, c, p.token, solution, xs, ys).await) });
                        },
                        img { src: "{p.bg}", draggable: false, style: "position:absolute;left:0;top:0;width:{WIDTH}px;height:{p.height}px;pointer-events:none" }
                        img { src: "{p.piece}", draggable: false, style: "position:absolute;left:{x}px;top:{p.top}px;width:{p.piece_w}px;height:{p.piece_h}px;pointer-events:none" }
                        div { style: "position:absolute;left:0;top:{p.height + 12.0}px;width:{WIDTH}px;height:24px;border-radius:12px;background:rgba(128,128,128,.25);pointer-events:none" }
                        div { style: "position:absolute;left:{x}px;top:{p.height + 8.0}px;width:32px;height:32px;border-radius:16px;background:#3b82f6;pointer-events:none" }
                    }
                }
                div { class: "addrow",
                    button { class: "fxb pri", r#type: "button", style: "flex:1", disabled: busy() && pz().is_none(),
                        onclick: move |_| {
                            let (u, pw, c) = (user().trim().to_string(), pass(), code().trim().to_string());
                            if u.is_empty() || pw.is_empty() {
                                note.set("Enter your user name and password".into());
                                return;
                            }
                            busy.set(true);
                            pz.set(None);
                            x.set(0.0);
                            note.set("Logging in…".into());
                            spawn(async move {
                                match windscribe::login(u, pw, c).await {
                                    Ok(Login::Done) => done(Ok(())),
                                    Ok(Login::Puzzle { token, captcha }) => match puzzle(token, captcha) {
                                        Some(p) => { pz.set(Some(p)); note.set(String::new()); }
                                        None => done(Err("Windscribe sent a puzzle this app can't draw".into())),
                                    },
                                    Err(e) => done(Err(e)),
                                }
                            });
                        },
                        if pz().is_some() { "New puzzle" } else { "Log in" } }
                }
            }
            small { "{note}" }
        }
    }
}
