//! The Server tab (only there while Settings → Type is "Custom"): the user's own Xray configs.
//!
//! Top left: a round "+" (make a config by hand: VLESS, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2, SOCKS, HTTP,
//! OpenVPN, or add a subscription) and a paste button (menu: paste from clipboard / scan a QR code / open a file —
//! a WireGuard .conf or an OpenVPN .ovpn). Below: the
//! "Configs" accordion (count, ⋮ menu: Ping all / Delete all configs) and one accordion per subscription (count,
//! refresh, edit link, ⋮ menu). Every config has ping, share (copy URL / QR code) and edit buttons; tapping it
//! selects it, and Connect on Home uses the selected one. The data itself lives in engine/custom.

use crate::engine::{self, custom, custom::{Chain, Config, Data, Hop, Sub}, Kind, Status};
use crate::{toggle, Ctx, Msg};
use dioxus::prelude::*;
use std::{collections::HashMap, time::Duration};

// ---------------------------------------------------------------------- icons (24x24, stroke)
const I_PLUS: &str = "M12 5v14M5 12h14";
const I_CLIP: &str = "M9 4h6a1 1 0 0 1 1 1v1H8V5a1 1 0 0 1 1-1zM8 6H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-2M9 13h6M9 17h4";
const I_DOTS: &str = "M12 5.5v.01M12 12v.01M12 18.5v.01";
const I_BOLT: &str = "M13 3 5 13.5h6L10 21l8-10.5h-6z";
const I_SHARE: &str = "M12 15V4M8 8l4-4 4 4M5 13v6a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-6";
const I_EDIT: &str = "M4 20h4L18.5 9.5a2.1 2.1 0 0 0-3-3L5 17zM14 7.5l3 3";
const I_REFRESH: &str = "M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16M20 20v-4h-4";
const I_CLOSE: &str = "M6 6l12 12M18 6 6 18";
const I_QR: &str = "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 14h2M14 18h2v2M20 18v2";
const I_COPY: &str = "M9 9h10v10H9zM5 15V5h10";
const I_TRASH: &str = "M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12";
const I_FILE: &str = "M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM14 3v5h5M9 13h6M9 17h6";

// ---------------------------------------------------------------------- choices for the editor
type Opts = &'static [(&'static str, &'static str)];
const NETS: Opts = &[("tcp", "TCP"), ("ws", "WebSocket"), ("grpc", "gRPC"), ("xhttp", "XHTTP"), ("httpupgrade", "HTTPUpgrade"), ("kcp", "mKCP")];
const SEC_VLESS: Opts = &[("none", "None"), ("tls", "TLS"), ("reality", "REALITY")];
const SEC_VMESS: Opts = &[("none", "None"), ("tls", "TLS")];
const SEC_TROJAN: Opts = &[("tls", "TLS"), ("reality", "REALITY"), ("none", "None")];
const FLOWS: Opts = &[("", "None"), ("xtls-rprx-vision", "xtls-rprx-vision"), ("xtls-rprx-vision-udp443", "xtls-rprx-vision-udp443")];
const VMESS_CIPHERS: Opts = &[("auto", "auto"), ("aes-128-gcm", "aes-128-gcm"), ("chacha20-poly1305", "chacha20-poly1305"), ("none", "none"), ("zero", "zero")];
const SS_METHODS: Opts = &[
    ("2022-blake3-aes-128-gcm", "2022-blake3-aes-128-gcm"),
    ("2022-blake3-aes-256-gcm", "2022-blake3-aes-256-gcm"),
    ("2022-blake3-chacha20-poly1305", "2022-blake3-chacha20-poly1305"),
    ("aes-128-gcm", "aes-128-gcm"),
    ("aes-256-gcm", "aes-256-gcm"),
    ("chacha20-ietf-poly1305", "chacha20-ietf-poly1305"),
    ("xchacha20-ietf-poly1305", "xchacha20-ietf-poly1305"),
    ("none", "none"),
];
const FPS: Opts = &[
    ("", "Default"),
    ("chrome", "chrome"),
    ("firefox", "firefox"),
    ("safari", "safari"),
    ("ios", "ios"),
    ("android", "android"),
    ("edge", "edge"),
    ("360", "360"),
    ("qq", "qq"),
    ("random", "random"),
    ("randomized", "randomized"),
];
const ALPNS: Opts = &[("", "Default"), ("h2,http/1.1", "h2, http/1.1"), ("h2", "h2"), ("http/1.1", "http/1.1"), ("h3", "h3"), ("h3,h2,http/1.1", "h3, h2, http/1.1")];
const XHTTP_MODES: Opts = &[("auto", "auto"), ("packet-up", "packet-up"), ("stream-up", "stream-up"), ("stream-one", "stream-one")];
const GRPC_MODES: Opts = &[("gun", "gun"), ("multi", "multi")];
const FRAG_PACKETS: Opts = &[("tlshello", "TLS hello"), ("1-3", "First 3 packets")];
const TCP_HEADERS: Opts = &[("", "None"), ("http", "HTTP (obfuscation)")];
const KCP_HEADERS: Opts = &[
    ("none", "None"),
    ("srtp", "SRTP (video call)"),
    ("utp", "uTP (BitTorrent)"),
    ("wechat-video", "WeChat video"),
    ("dtls", "DTLS 1.2"),
    ("wireguard", "WireGuard"),
];
const VLESS_ENC: Opts = &[("none", "none")];
const MTUS: Opts = &[("1280", "1280 (safe)"), ("1380", "1380"), ("1420", "1420 (WireGuard default)"), ("1500", "1500")];

// ---------------------------------------------------------------------- state

#[derive(Clone, PartialEq)]
enum Confirm {
    AllConfigs,
    AllChains,
    Sub(String),
}

/// What is open on top of the list.
#[derive(Clone, PartialEq)]
enum Ov {
    None,
    Add,
    /// (draft, is a new config)
    Edit(Config, bool),
    /// (draft, is a new chain)
    ChainEdit(Chain, bool),
    Share(String),
    /// (name, url)
    Qr(String, String),
    Paste,
    Scan,
    SubNew,
    SubEdit(String),
    Confirm(Confirm),
}

#[derive(Clone, Copy, PartialEq)]
enum Ping {
    Busy,
    Ms(u64),
    Udp,
    Fail,
}

type Pings = Signal<HashMap<String, Ping>>;

/// Changes the saved data and keeps the signal in step.
///
/// `f` runs on the same thread that drives the UI, and at least one of its call sites (applying a freshly
/// downloaded subscription, Free list included) is shaping data this app doesn't fully control — so an
/// unexpected panic in there is wrapped instead of being left to take the whole app down with it. On a
/// panic nothing is saved or changed (the data stays exactly as it was) and it's logged to the in-app Log
/// tab so it's possible to tell this happened and see roughly where.
fn commit(mut data: Signal<Data>, f: impl FnOnce(&mut Data)) {
    let mut d = (*data.peek()).clone();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut d))) {
        Ok(()) => {
            custom::save(&d);
            data.set(d);
            // Home shows the selected config's name (and, while connected, a note with its ping): tell it.
            *crate::CFG_VER.write() += 1;
        }
        Err(_) => {
            crate::applog::error("server", "Unexpected error applying a Server-tab update; change discarded");
        }
    }
}

/// A short message at the bottom, gone after a moment.
fn flash(mut note: Signal<String>, s: String) {
    note.set(s.clone());
    spawn(async move {
        tokio::time::sleep(Duration::from_millis(2800)).await;
        if *note.peek() == s {
            note.set(String::new());
        }
    });
}

fn copy_text(s: &str) {
    let t = serde_json::to_string(s).unwrap_or_default();
    let _ = document::eval(&format!(
        "(function(t){{function fb(){{var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();try{{document.execCommand('copy')}}catch(e){{}}a.remove()}}\
         try{{navigator.clipboard.writeText(t).catch(fb)}}catch(e){{fb()}}}})({t})"
    ));
}

/// Pings several configs (at most 8 at a time, see engine/custom) and shows the results in batches.
fn ping_many(mut pings: Pings, list: Vec<Config>) {
    if list.is_empty() {
        return;
    }
    let mut m = (*pings.peek()).clone();
    for c in &list {
        m.insert(c.id.clone(), Ping::Busy);
    }
    pings.set(m);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, Ping)>();
    for c in list {
        let tx = tx.clone();
        spawn(async move {
            let id = c.id.clone();
            let p = match engine::custom_ping(c).await {
                Ok(ms) => Ping::Ms(ms),
                Err(e) if e == "udp" => Ping::Udp,
                Err(_) => Ping::Fail,
            };
            let _ = tx.send((id, p));
        });
    }
    drop(tx);
    spawn(async move {
        let mut buf: Vec<(String, Ping)> = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                m = rx.recv() => match m {
                    Some(x) => buf.push(x),
                    None => break,
                },
                _ = tick.tick() => {
                    if !buf.is_empty() {
                        let mut m = (*pings.peek()).clone();
                        for (k, v) in buf.drain(..) {
                            m.insert(k, v);
                        }
                        pings.set(m);
                    }
                }
            }
        }
        if !buf.is_empty() {
            let mut m = (*pings.peek()).clone();
            for (k, v) in buf.drain(..) {
                m.insert(k, v);
            }
            pings.set(m);
        }
    });
}

/// Tap on a config: it becomes the one Connect uses. While connected through Custom, the tunnel restarts with it.
fn select(ctx: Ctx, data: Signal<Data>, id: String) {
    if data.peek().selected == id {
        return;
    }
    commit(data, |d| d.selected = id);
    if *ctx.status.peek() == Status::On && ctx.prefs.peek().kind == Kind::Custom {
        let (mut status, mut msg) = (ctx.status, ctx.msg);
        spawn(async move {
            engine::disconnect().await;
            msg.set(Msg::None);
            status.set(Status::Off);
            toggle(ctx);
        });
    }
}

async fn add_sub(data: Signal<Data>, name: String, url: String) -> Result<usize, String> {
    let url = url.trim().to_string();
    let list = engine::custom_fetch_sub(url.clone()).await?;
    let n = list.len();
    let nm = if name.trim().is_empty() { custom::host_of(&url) } else { name.trim().to_string() };
    commit(data, |d| {
        d.subs.push(Sub { id: custom::new_id(), name: nm, url, configs: list, updated: custom::now() });
        d.fix_selected();
    });
    Ok(n)
}

/// Pasted / scanned text: a subscription link, or one or more share links.
async fn import_text(text: String, data: Signal<Data>) -> Result<String, String> {
    let t = text.trim().to_string();
    if t.is_empty() {
        return Err("Nothing to import".into());
    }
    if custom::is_sub_url(&t) {
        let n = add_sub(data, String::new(), t).await?;
        return Ok(format!("Subscription added · {n} configs"));
    }
    let (list, bad) = custom::parse_many(&t);
    if list.is_empty() {
        let first = t.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
        return Err(match custom::parse_link(first) {
            Err(e) => e,
            Ok(_) => "No supported link found".into(),
        });
    }
    let total = list.len();
    let mut n = 0usize;
    commit(data, |d| {
        for c in list {
            if d.configs.iter().any(|x| x.key() == c.key()) {
                continue;
            }
            n += 1;
            if d.selected.is_empty() {
                d.selected = c.id.clone();
            }
            d.configs.push(c);
        }
    });
    let dup = total - n;
    let mut m = format!("Added {n} config{}", if n == 1 { "" } else { "s" });
    if dup > 0 {
        m.push_str(&format!(" · {dup} already there"));
    }
    if bad > 0 {
        m.push_str(&format!(" · {bad} skipped"));
    }
    Ok(m)
}

fn do_import(text: String, data: Signal<Data>, note: Signal<String>) {
    spawn(async move {
        match import_text(text, data).await {
            Ok(m) => flash(note, m),
            Err(e) => flash(note, e),
        }
    });
}

fn refresh_sub(data: Signal<Data>, note: Signal<String>, mut busy: Signal<bool>, sid: String) {
    if *busy.peek() {
        return;
    }
    let Some(url) = data.peek().subs.iter().find(|s| s.id == sid).map(|s| s.url.clone()) else { return };
    busy.set(true);
    spawn(async move {
        match engine::custom_fetch_sub(url).await {
            Ok(list) => {
                let n = list.len();
                commit(data, |d| d.replace_sub(&sid, list));
                flash(note, format!("Updated · {n} configs"));
            }
            Err(e) => flash(note, format!("Update failed: {e}")),
        }
        busy.set(false);
    });
}

/// Downloads the Free list from its fixed link (never from whatever is stored) and swaps it in.
fn refresh_free(data: Signal<Data>, note: Option<Signal<String>>, mut busy: Signal<bool>) {
    if *busy.peek() {
        return;
    }
    busy.set(true);
    spawn(async move {
        match engine::custom_fetch_sub(custom::FREE_URL.to_string()).await {
            Ok(list) => {
                let n = list.len();
                commit(data, |d| { d.ensure_free(); d.replace_sub(custom::FREE_ID, list); });
                if let Some(nt) = note { flash(nt, format!("Free updated · {n} configs")); }
            }
            Err(e) => { if let Some(nt) = note { flash(nt, format!("Free update failed: {e}")); } }
        }
        busy.set(false);
    });
}

// ---------------------------------------------------------------------- the tab

#[component]
pub fn ServerTab() -> Element {
    let data = use_signal(|| {
        let mut d = custom::load();
        if d.ensure_free() { custom::save(&d); }
        d
    });
    let free_busy = use_signal(|| false);
    // Free list: filled on first open, then kept fresh in the background
    use_hook(move || {
        let stale = data.peek().subs.iter().find(|s| s.id == custom::FREE_ID)
            .map_or(true, |s| s.configs.is_empty() || custom::now().saturating_sub(s.updated) > custom::FREE_MAX_AGE);
        if stale { refresh_free(data, None, free_busy); }
    });
    let mut ov = use_signal(|| Ov::None);
    let pings: Pings = use_signal(HashMap::new);
    let note = use_signal(String::new);
    let mut pmenu = use_signal(|| false);
    let mut sub_busy = use_signal(|| false);
    let mut sub_err = use_signal(String::new);

    let d = data();
    let selected = d.selected.clone();
    let total: usize = d.configs.len() + d.chains.len() + d.subs.iter().map(|s| s.configs.len()).sum::<usize>();

    let paste_clip = move |_| {
        pmenu.set(false);
        spawn(async move {
            // Windows (WebView2) can leave the clipboard-read permission promise pending forever instead
            // of rejecting it (no host handler for the permission request), which used to hang this
            // forever with nothing visible happening. A JS-side timeout guarantees we hear back either
            // way, so a denied/stuck prompt falls through to the manual paste box just like a rejection.
            let mut ev = document::eval(
                "(function(){var done=false;function send(v){if(done)return;done=true;dioxus.send(v);}\
                 var t=setTimeout(function(){send(null)},1500);\
                 try{navigator.clipboard.readText().then(function(x){clearTimeout(t);send(x)})\
                 .catch(function(){clearTimeout(t);send(null)})}catch(e){clearTimeout(t);send(null)}})()",
            );
            match tokio::time::timeout(std::time::Duration::from_millis(2500), ev.recv::<Option<String>>()).await {
                Ok(Ok(Some(t))) if !t.trim().is_empty() => do_import(t, data, note),
                Ok(Ok(Some(_))) => flash(note, "The clipboard is empty".into()),
                // the webview won't let us read it (or never answered in time): ask for a manual paste instead
                _ => ov.set(Ov::Paste),
            }
        });
    };

    rsx! {
        button { class: "srvb plus", aria_label: "Add a config", title: "Add",
            onclick: move |_| { pmenu.set(false); ov.set(Ov::Add); },
            Ico { d: I_PLUS }
        }
        button { class: if pmenu() { "srvb p open" } else { "srvb p" }, aria_label: "Import", title: "Import",
            onclick: move |_| { let v = pmenu(); pmenu.set(!v); },
            Ico { d: I_CLIP }
        }
        if pmenu() {
            div { class: "scrim", onclick: move |_| pmenu.set(false) }
            div { class: "smenu top",
                button { class: "smi", onclick: paste_clip, Ico { d: I_CLIP } "Paste from clipboard" }
                button { class: "smi", onclick: move |_| { pmenu.set(false); ov.set(Ov::Scan); }, Ico { d: I_QR } "Scan QR code" }
                button { class: "smi",
                    onclick: move |_| { pmenu.set(false); let _ = document::eval("var f=document.getElementById('xvff');if(f)f.click()"); },
                    Ico { d: I_FILE } "Open file…" }
            }
        }
        // Hidden picker for "Open file…": a share link, a WireGuard .conf or an OpenVPN .ovpn — whatever format,
        // `import_text` (via `custom::parse_many`) sniffs it the same way a paste is sniffed.
        input { id: "xvff", r#type: "file", accept: ".conf,.ovpn,.txt,text/plain", style: "display:none",
            onchange: move |e: Event<FormData>| {
                // Dioxus 0.7: `files()` returns `Vec<FileData>` directly, and each file reads itself.
                let Some(file) = e.files().into_iter().next() else { return };
                spawn(async move {
                    match file.read_string().await {
                        Ok(text) => do_import(text, data, note),
                        Err(_) => flash(note, "Couldn't read that file".to_string()),
                    }
                });
            }
        }

        div { class: "scroll",
            div { class: "col",
                h1 { class: "rise", "Server" }
                if total == 0 && d.subs.is_empty() {
                    div { class: "srvempty rise", style: "--d:1",
                        b { "No configs yet" }
                        small { "Tap + to make one, or use the paste button to import a link, a QR code, a subscription or a file." }
                    }
                }
                for s in d.subs.iter().filter(|s| s.id == custom::FREE_ID).cloned() {
                    Group {
                        key: "{s.id}",
                        title: "Free".to_string(),
                        sub_id: Some(s.id.clone()),
                        sub_line: if s.configs.is_empty() && free_busy() { "Loading…".to_string() } else { "Read-only · updates automatically".to_string() },
                        configs: s.configs.clone(),
                        selected: selected.clone(),
                        locked: true,
                        free_busy: Some(free_busy),
                        data, ov, pings, note,
                    }
                }
                Group {
                    title: "Configs".to_string(),
                    sub_id: None,
                    sub_line: if selected.is_empty() { "Tap a config to use it".to_string() } else { "Tap a config to switch".to_string() },
                    configs: d.configs.clone(),
                    selected: selected.clone(),
                    data, ov, pings, note,
                }
                ChainGroup { chains: d.chains.clone(), selected: selected.clone(), data, ov }
                for s in d.subs.iter().filter(|s| s.id != custom::FREE_ID).cloned() {
                    Group {
                        key: "{s.id}",
                        title: s.name.clone(),
                        sub_id: Some(s.id.clone()),
                        sub_line: custom::host_of(&s.url),
                        configs: s.configs.clone(),
                        selected: selected.clone(),
                        data, ov, pings, note,
                    }
                }
            }
        }

        if !note().is_empty() { div { class: "srvnote", "{note}" } }

        match ov() {
            Ov::None => rsx! {},
            Ov::Add => rsx! {
                AddDlg {
                    onpick: move |p: String| {
                        sub_err.set(String::new());
                        if p == "sub" {
                            ov.set(Ov::SubNew)
                        } else if p == "chain" {
                            ov.set(Ov::ChainEdit(Chain { id: custom::new_id(), ..Default::default() }, true))
                        } else {
                            ov.set(Ov::Edit(Config::new(&p), true))
                        }
                    },
                    onclose: move |_| ov.set(Ov::None),
                }
            },
            Ov::Edit(cfg, _) if data.peek().is_locked_cfg(&cfg.id) => rsx! {},
            Ov::Edit(cfg, is_new) => {
                let id = cfg.id.clone();
                let can_delete = !is_new && data.peek().configs.iter().any(|c| c.id == id);
                rsx! {
                    Editor {
                        key: "{cfg.id}",
                        init: cfg.clone(),
                        is_new,
                        can_delete,
                        onsave: move |c: Config| {
                            // an edited config may point at another server: its old ping no longer applies
                            let mut pg = pings;
                            pg.write().remove(&c.id);
                            commit(data, |d| {
                                let id = c.id.clone();
                                d.upsert(c);
                                if d.selected.is_empty() { d.selected = id; }
                            });
                            ov.set(Ov::None);
                            flash(note, "Saved".into());
                        },
                        ondelete: move |_| {
                            let id = id.clone();
                            commit(data, |d| { d.configs.retain(|c| c.id != id); d.fix_selected(); });
                            ov.set(Ov::None);
                        },
                        onclose: move |_| ov.set(Ov::None),
                    }
                }
            }
            Ov::ChainEdit(ch, is_new) => {
                let id = ch.id.clone();
                rsx! {
                    ChainDlg {
                        key: "{ch.id}",
                        init: ch.clone(),
                        is_new,
                        data,
                        onsave: move |c: Chain| {
                            commit(data, |d| {
                                let id = c.id.clone();
                                d.upsert_chain(c);
                                if d.selected.is_empty() { d.selected = id; }
                            });
                            ov.set(Ov::None);
                            flash(note, "Saved".into());
                        },
                        ondelete: move |_| {
                            let id = id.clone();
                            commit(data, |d| { d.chains.retain(|c| c.id != id); d.fix_selected(); });
                            ov.set(Ov::None);
                        },
                        onclose: move |_| ov.set(Ov::None),
                    }
                }
            }
            Ov::Share(id) => match data.peek().find(&id).cloned() {
                Some(c) => {
                    let (name, url) = (c.title(), c.to_url());
                    let (n2, u2, u3) = (name.clone(), url.clone(), url.clone());
                    rsx! {
                        ShareDlg {
                            name,
                            oncopy: move |_| { copy_text(&u2); ov.set(Ov::None); flash(note, "Link copied".into()); },
                            onqr: move |_| ov.set(Ov::Qr(n2.clone(), u3.clone())),
                            onclose: move |_| ov.set(Ov::None),
                        }
                    }
                }
                None => rsx! {},
            },
            Ov::Qr(name, url) => {
                let u = url.clone();
                rsx! {
                    QrDlg {
                        name,
                        url,
                        oncopy: move |_| { copy_text(&u); flash(note, "Link copied".into()); },
                        onclose: move |_| ov.set(Ov::None),
                    }
                }
            }
            Ov::Paste => rsx! {
                PasteDlg {
                    onimport: move |t: String| { ov.set(Ov::None); do_import(t, data, note); },
                    onclose: move |_| ov.set(Ov::None),
                }
            },
            Ov::Scan => rsx! {
                ScanDlg {
                    onresult: move |t: String| { ov.set(Ov::None); do_import(t, data, note); },
                    onclose: move |_| ov.set(Ov::None),
                }
            },
            Ov::SubNew => rsx! {
                SubDlg {
                    init_name: String::new(),
                    init_url: String::new(),
                    is_new: true,
                    busy: sub_busy(),
                    err: sub_err(),
                    onsave: move |(name, url): (String, String)| {
                        if url.trim().is_empty() { sub_err.set("Enter the subscription link".into()); return; }
                        sub_busy.set(true);
                        sub_err.set(String::new());
                        spawn(async move {
                            match add_sub(data, name, url).await {
                                Ok(n) => { ov.set(Ov::None); flash(note, format!("Subscription added · {n} configs")); }
                                Err(e) => sub_err.set(e),
                            }
                            sub_busy.set(false);
                        });
                    },
                    ondelete: move |_| {},
                    onclose: move |_| ov.set(Ov::None),
                }
            },
            Ov::SubEdit(sid) => match data.peek().subs.iter().find(|s| s.id == sid && s.id != custom::FREE_ID).cloned() {
                Some(s) => {
                    let (sid_save, sid_del, old_url) = (sid.clone(), sid.clone(), s.url.clone());
                    rsx! {
                        SubDlg {
                            key: "{s.id}",
                            init_name: s.name.clone(),
                            init_url: s.url.clone(),
                            is_new: false,
                            busy: sub_busy(),
                            err: sub_err(),
                            onsave: move |(name, url): (String, String)| {
                                let url = url.trim().to_string();
                                if url.is_empty() { sub_err.set("Enter the subscription link".into()); return; }
                                let sid = sid_save.clone();
                                let nm = if name.trim().is_empty() { custom::host_of(&url) } else { name.trim().to_string() };
                                if url == old_url {
                                    commit(data, |d| if let Some(x) = d.subs.iter_mut().find(|x| x.id == sid) { x.name = nm; });
                                    ov.set(Ov::None);
                                    return;
                                }
                                sub_busy.set(true);
                                sub_err.set(String::new());
                                spawn(async move {
                                    match engine::custom_fetch_sub(url.clone()).await {
                                        Ok(list) => {
                                            commit(data, |d| {
                                                if let Some(x) = d.subs.iter_mut().find(|x| x.id == sid) { x.name = nm; x.url = url; }
                                                d.replace_sub(&sid, list);
                                            });
                                            ov.set(Ov::None);
                                            flash(note, "Subscription updated".into());
                                        }
                                        Err(e) => sub_err.set(e),
                                    }
                                    sub_busy.set(false);
                                });
                            },
                            ondelete: move |_| ov.set(Ov::Confirm(Confirm::Sub(sid_del.clone()))),
                            onclose: move |_| ov.set(Ov::None),
                        }
                    }
                }
                None => rsx! {},
            },
            Ov::Confirm(what) => {
                let (text, label) = match &what {
                    Confirm::AllConfigs => (format!("Delete all {} configs in \"Configs\"?", data.peek().configs.len()), "Delete all"),
                    Confirm::AllChains => (format!("Delete all {} chains?", data.peek().chains.len()), "Delete all"),
                    Confirm::Sub(sid) => {
                        let n = data.peek().subs.iter().find(|s| &s.id == sid).map(|s| s.name.clone()).unwrap_or_default();
                        (format!("Delete the subscription \"{n}\" and its configs?"), "Delete")
                    }
                };
                rsx! {
                    div { class: "scrim", style: "z-index:55", onclick: move |_| ov.set(Ov::None) }
                    div { class: "dlg",
                        b { "Are you sure?" }
                        small { "{text}" }
                        div { class: "addrow",
                            button { class: "fxb tint", style: "flex:1", onclick: move |_| ov.set(Ov::None), "Cancel" }
                            button { class: "fxb danger", style: "flex:1",
                                onclick: move |_| {
                                    let what = what.clone();
                                    commit(data, |d| {
                                        match what {
                                            Confirm::AllConfigs => d.configs.clear(),
                                            Confirm::AllChains => d.chains.clear(),
                                            Confirm::Sub(sid) => d.subs.retain(|s| s.id != sid || s.id == custom::FREE_ID),
                                        }
                                        d.fix_selected();
                                    });
                                    ov.set(Ov::None);
                                },
                                "{label}"
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------- accordion + cards

#[component]
fn Ico(d: &'static str) -> Element {
    rsx! { svg { class: "si", view_box: "0 0 24 24", path { d: "{d}" } } }
}

/// One accordion: the "Configs" one (`sub_id` None) or a subscription's.
#[component]
fn Group(
    title: String,
    sub_id: Option<String>,
    sub_line: String,
    configs: Vec<Config>,
    selected: String,
    data: Signal<Data>,
    mut ov: Signal<Ov>,
    pings: Pings,
    note: Signal<String>,
    #[props(default = false)] locked: bool,
    #[props(default = None)] free_busy: Option<Signal<bool>>,
) -> Element {
    let mut open = use_signal(|| false);
    let mut seen = use_signal(|| false);
    let mut menu = use_signal(|| false);
    let own_busy = use_signal(|| false);
    let busy = free_busy.unwrap_or(own_busy);
    let n = configs.len();
    let is_sub = sub_id.is_some();
    let cls = format!("grp acc srv{}{}", if open() { " open" } else { "" }, if menu() { " mopen" } else { "" });

    let cf = configs.clone();
    let ping_all = move |_| {
        menu.set(false);
        ping_many(pings, cf.clone());
    };
    let sid_r = sub_id.clone();
    let refresh = move |_| {
        if locked {
            refresh_free(data, Some(note), busy);
        } else if let Some(s) = sid_r.clone() {
            refresh_sub(data, note, busy, s);
        }
    };
    let sid_e = sub_id.clone();
    let edit = move |_| {
        if let Some(s) = sid_e.clone() {
            ov.set(Ov::SubEdit(s));
        }
    };
    let sid_d = sub_id.clone();
    let delete = move |_| {
        menu.set(false);
        ov.set(Ov::Confirm(match sid_d.clone() {
            Some(s) => Confirm::Sub(s),
            None => Confirm::AllConfigs,
        }));
    };

    rsx! {
        div { class: "{cls}",
            div { class: "sah",
                button { class: "sat",
                    onclick: move |_| { let v = open(); open.set(!v); seen.set(true); },
                    div { class: "t", b { "{title}" } small { "{sub_line}" } }
                    span { class: "cnt", "{n}" }
                    svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                }
                if is_sub {
                    button { class: if busy() { "sib spin" } else { "sib" }, aria_label: "Update the subscription", title: "Update", onclick: refresh,
                        Ico { d: I_REFRESH }
                    }
                    if !locked {
                        button { class: "sib", aria_label: "Edit the subscription link", title: "Edit link", onclick: edit,
                            Ico { d: I_EDIT }
                        }
                    }
                }
                button { class: "sib", aria_label: "More", title: "More", onclick: move |_| { let v = menu(); menu.set(!v); },
                    Ico { d: I_DOTS }
                }
                if menu() {
                    div { class: "scrim", onclick: move |_| menu.set(false) }
                    div { class: "smenu rt",
                        button { class: "smi", onclick: ping_all, Ico { d: I_BOLT } "Ping all" }
                        if !locked {
                            button { class: "smi danger", onclick: delete, Ico { d: I_TRASH }
                                if is_sub { "Delete subscription" } else { "Delete all configs" }
                            }
                        }
                    }
                }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb cfgs",
                    if seen() {
                        if configs.is_empty() {
                            small { class: "nwarn", if is_sub { "No configs yet. Tap refresh to load them." } else { "Nothing here yet. Tap + to add one." } }
                        }
                        for c in configs.iter().cloned() {
                            Card { key: "{c.id}", on: c.id == selected, cfg: c, locked, data, ov, pings }
                        }
                    }
                }
            } }
        }
    }
}

#[component]
fn Card(cfg: Config, on: bool, data: Signal<Data>, mut ov: Signal<Ov>, pings: Pings, #[props(default = false)] locked: bool) -> Element {
    let ctx: Ctx = use_context();
    let ping = pings.read().get(&cfg.id).copied();
    let (pcls, ptxt) = match ping {
        None => ("", String::new()),
        Some(Ping::Busy) => ("pg", "…".to_string()),
        Some(Ping::Udp) => ("pg", "UDP".to_string()),
        Some(Ping::Fail) => ("pg bad", "timeout".to_string()),
        Some(Ping::Ms(ms)) => (if ms < 300 { "pg ok" } else if ms < 800 { "pg mid" } else { "pg slow" }, format!("{ms} ms")),
    };
    let id = cfg.id.clone();
    let pick = move |_| select(ctx, data, id.clone());
    let c1 = cfg.clone();
    let do_ping = move |_| ping_many(pings, vec![c1.clone()]);
    let id2 = cfg.id.clone();
    let share = move |_| ov.set(Ov::Share(id2.clone()));
    let c2 = cfg.clone();
    let edit = move |_| ov.set(Ov::Edit(c2.clone(), false));
    let title = cfg.title();
    let sum = cfg.summary();

    rsx! {
        div { class: if on { "cfg on" } else { "cfg" },
            button { class: "cfgm", onclick: pick,
                i { class: "rad" }
                div { class: "t",
                    div { class: "nm", b { "{title}" } if !ptxt.is_empty() { span { class: "{pcls}", "{ptxt}" } } }
                    small { "{sum}" }
                }
            }
            div { class: "cfga",
                button { class: if ping == Some(Ping::Busy) { "ib busy" } else { "ib" }, aria_label: "Ping", title: "Ping", onclick: do_ping, Ico { d: I_BOLT } }
                button { class: "ib", aria_label: "Share", title: "Share", onclick: share, Ico { d: I_SHARE } }
                if !locked {
                    button { class: "ib", aria_label: "Edit", title: "Edit", onclick: edit, Ico { d: I_EDIT } }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------- dialogs

#[component]
fn AddDlg(onpick: EventHandler<String>, onclose: EventHandler<()>) -> Element {
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg addsheet",
            b { "Add" }
            div { class: "pgrid",
                button { class: "pbtn wide", onclick: move |_| onpick.call("sub".to_string()),
                    b { "Subscription" } small { "A link that gives a list of configs" }
                }
                button { class: "pbtn wide", onclick: move |_| onpick.call("chain".to_string()),
                    b { "Chain" } small { "Connect to an inbound first, then reach the outbound through it" }
                }
                for (k, n) in custom::PROTOS.into_iter().filter(|(k, _)| !cfg!(target_os = "android") || *k != "openvpn") {
                    button { key: "{k}", class: "pbtn", onclick: move |_| onpick.call(k.to_string()), b { "{n}" } }
                }
            }
        }
    }
}

#[component]
fn ShareDlg(name: String, oncopy: EventHandler<()>, onqr: EventHandler<()>, onclose: EventHandler<()>) -> Element {
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg",
            b { "Share" }
            small { "{name}" }
            button { class: "smi", onclick: move |_| oncopy.call(()), Ico { d: I_COPY } "Copy URL" }
            button { class: "smi", onclick: move |_| onqr.call(()), Ico { d: I_QR } "QR code" }
        }
    }
}

#[component]
fn QrDlg(name: String, url: String, oncopy: EventHandler<()>, onclose: EventHandler<()>) -> Element {
    let svg = custom::qr_svg(&url);
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg qr",
            b { "{name}" }
            match svg {
                Ok(s) => rsx! { div { class: "qrbox", dangerous_inner_html: "{s}" } },
                Err(e) => rsx! { small { class: "nwarn", style: "color:var(--red)", "{e}" } },
            }
            div { class: "addrow",
                button { class: "fxb tint", style: "flex:1", onclick: move |_| oncopy.call(()), "Copy URL" }
                button { class: "fxb pri", style: "flex:1", onclick: move |_| onclose.call(()), "Done" }
            }
        }
    }
}

#[component]
fn PasteDlg(onimport: EventHandler<String>, onclose: EventHandler<()>) -> Element {
    let mut text = use_signal(String::new);
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg",
            b { "Paste" }
            small { "Paste a share link, several links, a subscription link, a WireGuard .conf or an OpenVPN .ovpn." }
            textarea { class: "pta", placeholder: "vless://…  vmess://…  https://…", value: "{text}", spellcheck: false,
                oninput: move |e| text.set(e.value()) }
            div { class: "addrow",
                button { class: "fxb tint", style: "flex:1", onclick: move |_| onclose.call(()), "Cancel" }
                button { class: "fxb pri", style: "flex:1", onclick: move |_| onimport.call(text()), "Import" }
            }
        }
    }
}

/// Camera frames (or a picked image) are turned into grey pixels here and sent to Rust, which reads the QR code.
const SCAN_JS: &str = r#"(function(){
if(window.xvQrStop)window.xvQrStop();
var stream=null,timer=0,dead=false,cv=document.createElement('canvas'),cx=cv.getContext('2d',{willReadFrequently:true});
function gray(src,sw,sh,max){
 var k=Math.min(1,max/Math.max(sw,sh)),w=Math.max(1,Math.round(sw*k)),h=Math.max(1,Math.round(sh*k));
 cv.width=w;cv.height=h;cx.drawImage(src,0,0,w,h);
 var d=cx.getImageData(0,0,w,h).data,g=new Uint8Array(w*h),i,j;
 for(i=0,j=0;i<g.length;i++,j+=4){g[i]=(d[j]*77+d[j+1]*150+d[j+2]*29)>>8}
 var s='',o,CH=0x8000;for(o=0;o<g.length;o+=CH){s+=String.fromCharCode.apply(null,g.subarray(o,o+CH))}
 return w+','+h+','+btoa(s);
}
function send(m){if(!dead){try{dioxus.send(m)}catch(e){}}}
window.xvQrStop=function(){var was=dead;dead=true;clearInterval(timer);
 if(stream){stream.getTracks().forEach(function(t){t.stop()});stream=null}
 if(!was){try{dioxus.send('STOP')}catch(e){}}};
function init(){
 var v=document.getElementById('xvqv'),f=document.getElementById('xvqf');
 if(!v||!f){if(!dead)setTimeout(init,80);return}
 f.onchange=function(){var file=f.files&&f.files[0];if(!file)return;
  var img=new Image();
  img.onload=function(){send(gray(img,img.naturalWidth,img.naturalHeight,1000));send('I');URL.revokeObjectURL(img.src)};
  img.onerror=function(){send('E:Could not read that image')};
  img.src=URL.createObjectURL(file);f.value=''};
 var no='E:Camera is not available here. Choose an image of the QR code instead.';
 if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){send(no);return}
 navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false}).then(function(s){
  if(dead){s.getTracks().forEach(function(t){t.stop()});return}
  stream=s;v.muted=true;v.setAttribute('playsinline','');v.srcObject=s;var p=v.play&&v.play();if(p&&p.catch)p.catch(function(){});
  timer=setInterval(function(){if(v.videoWidth>0)send(gray(v,v.videoWidth,v.videoHeight,520))},350);
 }).catch(function(){send(no)});
}
init();
})()"#;

#[component]
fn ScanDlg(onresult: EventHandler<String>, onclose: EventHandler<()>) -> Element {
    let mut err = use_signal(String::new);
    use_future(move || async move {
        let mut ev = document::eval(SCAN_JS);
        loop {
            let Ok(m) = ev.recv::<String>().await else { break };
            if m == "STOP" {
                break;
            }
            if let Some(e) = m.strip_prefix("E:") {
                err.set(e.to_string());
            } else if m == "I" {
                err.set("No QR code found in that image".to_string());
            } else if let Some(text) = engine::custom_scan_frame(m).await {
                err.set(String::new());
                onresult.call(text);
                break;
            }
        }
    });
    use_drop(|| {
        let _ = document::eval("window.xvQrStop&&window.xvQrStop()");
    });
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg scan",
            b { "Scan QR code" }
            video { id: "xvqv", class: "qrv" }
            input { id: "xvqf", r#type: "file", accept: "image/*", style: "display:none" }
            if err().is_empty() { small { "Point the camera at a config's QR code." } } else { small { class: "nwarn", style: "color:var(--red);padding:0", "{err}" } }
            div { class: "addrow",
                button { class: "fxb tint", style: "flex:1",
                    onclick: move |_| { let _ = document::eval("var f=document.getElementById('xvqf');if(f)f.click()"); },
                    "Choose image"
                }
                button { class: "fxb pri", style: "flex:1", onclick: move |_| onclose.call(()), "Close" }
            }
        }
    }
}

#[component]
fn SubDlg(
    init_name: String,
    init_url: String,
    is_new: bool,
    busy: bool,
    err: String,
    onsave: EventHandler<(String, String)>,
    ondelete: EventHandler<()>,
    onclose: EventHandler<()>,
) -> Element {
    let mut name = use_signal(|| init_name.clone());
    let mut url = use_signal(|| init_url.clone());
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg",
            b { if is_new { "Add a subscription" } else { "Edit the subscription" } }
            div { class: "fgrp",
                Fld { label: "Name (optional)", value: name(), placeholder: "My provider", oninput: move |v: String| name.set(v) }
                Fld { label: "Subscription link", value: url(), placeholder: "https://…", oninput: move |v: String| url.set(v) }
            }
            if !err.is_empty() { small { class: "nwarn", style: "color:var(--red);padding:0", "{err}" } }
            div { class: "addrow",
                button { class: "fxb tint", style: "flex:1", onclick: move |_| onclose.call(()), "Cancel" }
                button { class: "fxb pri", style: "flex:1", disabled: busy, onclick: move |_| onsave.call((name(), url())),
                    if busy { "Loading…" } else if is_new { "Add" } else { "Save" }
                }
            }
            if !is_new { button { class: "fxb danger", onclick: move |_| ondelete.call(()), "Delete subscription" } }
        }
    }
}

// ---------------------------------------------------------------------- editor

#[component]
fn Fld(label: &'static str, value: String, #[props(default = "")] placeholder: &'static str, oninput: EventHandler<String>) -> Element {
    rsx! {
        div { class: "fld",
            label { "{label}" }
            input { r#type: "text", value: "{value}", placeholder: "{placeholder}", spellcheck: false, autocomplete: "off",
                oninput: move |e| oninput.call(e.value()) }
        }
    }
}

#[component]
fn Sel(label: &'static str, value: String, opts: Opts, onchange: EventHandler<String>) -> Element {
    // A styled picker instead of the native <select>: the native popup ignores the theme (plain white list).
    let mut open = use_signal(|| false);
    let cur = opts.iter().find(|(v, _)| *v == value).map(|(_, l)| l.to_string()).unwrap_or_else(|| value.clone());
    let known = opts.iter().any(|(v, _)| *v == value);
    let custom = value.clone();
    let cls = if open() { "fld pick open" } else { "fld pick" };
    rsx! {
        div { class: "{cls}",
            label { "{label}" }
            button { class: "pickb", r#type: "button", onclick: move |_| open.set(!open()),
                span { class: "pv", "{cur}" }
                svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
            }
        }
        if open() {
            div { class: "pscrim", onclick: move |_| open.set(false) }
            div { class: "psheet",
                div { class: "ph",
                    b { "{label}" }
                    button { class: "px", r#type: "button", onclick: move |_| open.set(false),
                        svg { view_box: "0 0 24 24", path { d: "M6 6l12 12M18 6L6 18" } }
                    }
                }
                div { class: "pl",
                    if !known {
                        button { class: "gopt on", r#type: "button", onclick: move |_| open.set(false),
                            div { class: "t", b { "{custom}" } small { "From the imported config" } }
                            svg { class: "tick", view_box: "0 0 24 24", path { d: "M5 12.5l4.5 4.5L19 7.5" } }
                        }
                    }
                    for (v, l) in opts.iter() {
                        button { key: "{v}", r#type: "button", class: if *v == value { "gopt on" } else { "gopt" },
                            onclick: move |_| { onchange.call(v.to_string()); open.set(false); },
                            div { class: "t", b { "{l}" } }
                            svg { class: "tick", view_box: "0 0 24 24", path { d: "M5 12.5l4.5 4.5L19 7.5" } }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn Tog(label: &'static str, sub: &'static str, on: bool, onclick: EventHandler<MouseEvent>) -> Element {
    rsx! {
        button { class: "fld tg", onclick: move |e| onclick.call(e),
            div { class: "t", b { "{label}" } small { "{sub}" } }
            div { class: if on { "sw on" } else { "sw" }, i {} }
        }
    }
}

#[component]
fn Editor(
    init: Config,
    is_new: bool,
    can_delete: bool,
    onsave: EventHandler<Config>,
    ondelete: EventHandler<()>,
    onclose: EventHandler<()>,
) -> Element {
    let mut d = use_signal(|| init.clone());
    let mut err = use_signal(String::new);
    let c = d();
    let p = c.proto.clone();
    let stream = c.has_stream();

    macro_rules! sv {
        ($f:ident) => {
            move |v: String| {
                let mut x = d();
                x.$f = v;
                d.set(x);
            }
        };
    }
    macro_rules! tg {
        ($f:ident) => {
            move |_| {
                let mut x = d();
                x.$f = !x.$f;
                d.set(x);
            }
        };
    }

    let sec_opts: Opts = match p.as_str() {
        "vless" => SEC_VLESS,
        "vmess" => SEC_VMESS,
        _ => SEC_TROJAN,
    };
    let can_opts = stream && c.sec != "none" && c.net != "kcp";
    let ttl = format!("{} {}", if is_new { "New" } else { "Edit" }, custom::proto_name(&p));

    let save = move |_| {
        let mut x = d();
        if x.proto == "openvpn" {
            match custom::parse_ovpn_conf(&x.ovpn_raw) {
                Ok(o) => {
                    x.addr = o.addr;
                    x.port = o.port;
                    x.net = o.net;
                    x.ovpn_raw = o.ovpn_raw;
                }
                Err(e) => {
                    err.set(e);
                    return;
                }
            }
        }
        x.addr = x.addr.trim().to_string();
        if x.name.trim().is_empty() {
            x.name = x.endpoint();
        }
        match x.validate() {
            Ok(()) => onsave.call(x),
            Err(e) => err.set(e),
        }
    };

    rsx! {
        div { class: "sheet",
            div { class: "shd",
                button { class: "shb", aria_label: "Close", onclick: move |_| onclose.call(()), Ico { d: I_CLOSE } }
                b { "{ttl}" }
                button { class: "shb pri", onclick: save, "Save" }
            }
            div { class: "sbd", div { class: "col",
                if !err().is_empty() { small { class: "nwarn", style: "color:var(--red)", "{err}" } }

                h3 { class: "sech", "Server" }
                div { class: "fgrp",
                    Fld { label: "Name", value: c.name.clone(), placeholder: "Optional", oninput: sv!(name) }
                    if p != "openvpn" {
                        Fld { label: "Address", value: c.addr.clone(), placeholder: "example.com or IP", oninput: sv!(addr) }
                        Fld { label: "Port", value: c.port.clone(), placeholder: "443", oninput: sv!(port) }
                    }
                }

                h3 { class: "sech", "Account" }
                div { class: "fgrp",
                    if p == "vless" {
                        Fld { label: "UUID", value: c.user.clone(), placeholder: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", oninput: sv!(user) }
                        Sel { label: "Flow", value: c.flow.clone(), opts: FLOWS, onchange: sv!(flow) }
                        Sel { label: "Encryption", value: c.method.clone(), opts: VLESS_ENC, onchange: sv!(method) }
                    }
                    if p == "vmess" {
                        Fld { label: "UUID", value: c.user.clone(), placeholder: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", oninput: sv!(user) }
                        Sel { label: "Cipher", value: c.method.clone(), opts: VMESS_CIPHERS, onchange: sv!(method) }
                    }
                    if p == "trojan" {
                        Fld { label: "Password", value: c.pass.clone(), oninput: sv!(pass) }
                    }
                    if p == "shadowsocks" {
                        Sel { label: "Method", value: c.method.clone(), opts: SS_METHODS, onchange: sv!(method) }
                        Fld { label: "Password", value: c.pass.clone(), oninput: sv!(pass) }
                    }
                    if p == "socks" || p == "http" {
                        Fld { label: "Username (optional)", value: c.user.clone(), oninput: sv!(user) }
                        Fld { label: "Password (optional)", value: c.pass.clone(), oninput: sv!(pass) }
                    }
                    if p == "wireguard" {
                        Fld { label: "Secret key", value: c.pass.clone(), placeholder: "Your private key", oninput: sv!(pass) }
                        Fld { label: "Peer public key", value: c.pbk.clone(), oninput: sv!(pbk) }
                        Fld { label: "Pre-shared key (optional)", value: c.psk.clone(), oninput: sv!(psk) }
                        Fld { label: "Local address", value: c.local.clone(), placeholder: "172.16.0.2/32", oninput: sv!(local) }
                        Sel { label: "MTU", value: c.mtu.clone(), opts: MTUS, onchange: sv!(mtu) }
                        Fld { label: "Keepalive, seconds (optional)", value: c.keepalive.clone(), placeholder: "25", oninput: sv!(keepalive) }
                        Fld { label: "Reserved (optional)", value: c.reserved.clone(), placeholder: "0,0,0", oninput: sv!(reserved) }
                    }
                    if p == "hysteria2" {
                        Fld { label: "Password", value: c.pass.clone(), oninput: sv!(pass) }
                        Fld { label: "SNI", value: c.sni.clone(), placeholder: "example.com", oninput: sv!(sni) }
                        Fld { label: "Obfs password (optional)", value: c.obfs.clone(), placeholder: "Salamander", oninput: sv!(obfs) }
                        Tog { label: "Allow insecure", sub: "Skip certificate checks", on: c.insecure, onclick: tg!(insecure) }
                    }
                    if p == "openvpn" {
                        small { class: "nwarn",
                            "OpenVPN runs system-wide through its own TUN device (the only type that uses TUN). Connecting asks for administrator rights. Windows: install OpenVPN (openvpn.net/community-downloads) so its driver is present." }
                        small { "Paste or open the whole .ovpn file (ca/cert/key/tls-auth blocks included). The server address and port are read from its 'remote' line when you save." }
                        Fld { label: "Username (if the server asks)", value: c.user.clone(), oninput: sv!(user) }
                        Fld { label: "Password (if the server asks)", value: c.pass.clone(), oninput: sv!(pass) }
                        textarea { class: "pta", style: "min-height:220px", placeholder: "client\ndev tun\nproto udp\nremote your.server.com 1194\n…", value: "{c.ovpn_raw}", spellcheck: false,
                            // a native element gets a FormEvent, not the String the `sv!` helpers take (E0277 / E0308)
                            oninput: move |e: FormEvent| {
                                let mut x = d();
                                x.ovpn_raw = e.value();
                                d.set(x);
                            } }
                    }
                }

                if stream {
                    h3 { class: "sech", "Transport" }
                    div { class: "fgrp",
                        Sel { label: "Network", value: c.net.clone(), opts: NETS,
                            onchange: move |v: String| {
                                let mut x = d();
                                x.mode = match v.as_str() { "grpc" => "gun", "xhttp" => "auto", _ => "" }.to_string();
                                x.header = if v == "kcp" { "none".to_string() } else { String::new() };
                                x.seed.clear();
                                x.net = v;
                                d.set(x);
                            } }
                        if c.net == "tcp" || c.net.is_empty() {
                            Sel { label: "Header", value: c.header.clone(), opts: TCP_HEADERS, onchange: sv!(header) }
                            if c.header == "http" {
                                Fld { label: "Path", value: c.path.clone(), placeholder: "/", oninput: sv!(path) }
                                Fld { label: "Host", value: c.host.clone(), placeholder: "Optional, e.g. www.bing.com", oninput: sv!(host) }
                            }
                        }
                        if c.net == "kcp" {
                            Sel { label: "Header", value: c.header.clone(), opts: KCP_HEADERS, onchange: sv!(header) }
                            Fld { label: "Seed", value: c.seed.clone(), placeholder: "Optional", oninput: sv!(seed) }
                        }
                        if c.net == "ws" || c.net == "httpupgrade" {
                            Fld { label: "Path", value: c.path.clone(), placeholder: "/", oninput: sv!(path) }
                            Fld { label: "Host", value: c.host.clone(), placeholder: "Optional", oninput: sv!(host) }
                        }
                        if c.net == "xhttp" {
                            Fld { label: "Path", value: c.path.clone(), placeholder: "/", oninput: sv!(path) }
                            Fld { label: "Host", value: c.host.clone(), placeholder: "Optional", oninput: sv!(host) }
                            Sel { label: "Mode", value: c.mode.clone(), opts: XHTTP_MODES, onchange: sv!(mode) }
                        }
                        if c.net == "grpc" {
                            Fld { label: "Service name", value: c.path.clone(), oninput: sv!(path) }
                            Sel { label: "Mode", value: c.mode.clone(), opts: GRPC_MODES, onchange: sv!(mode) }
                        }
                    }

                    h3 { class: "sech", "Security" }
                    div { class: "fgrp",
                        Sel { label: "Security", value: c.sec.clone(), opts: sec_opts, onchange: sv!(sec) }
                        if c.sec == "tls" {
                            Fld { label: "SNI", value: c.sni.clone(), placeholder: "Same as address if empty", oninput: sv!(sni) }
                            Sel { label: "Fingerprint", value: c.fp.clone(), opts: FPS, onchange: sv!(fp) }
                            Sel { label: "ALPN", value: c.alpn.clone(), opts: ALPNS, onchange: sv!(alpn) }
                            Tog { label: "Allow insecure", sub: "Skip certificate checks", on: c.insecure, onclick: tg!(insecure) }
                        }
                        if c.sec == "reality" {
                            Fld { label: "SNI", value: c.sni.clone(), placeholder: "www.example.com", oninput: sv!(sni) }
                            Sel { label: "Fingerprint", value: c.fp.clone(), opts: FPS, onchange: sv!(fp) }
                            Fld { label: "Public key", value: c.pbk.clone(), oninput: sv!(pbk) }
                            Fld { label: "Short ID", value: c.sid.clone(), placeholder: "Optional", oninput: sv!(sid) }
                            Fld { label: "SpiderX", value: c.spx.clone(), placeholder: "/", oninput: sv!(spx) }
                        }
                    }
                }

                if can_opts {
                    h3 { class: "sech", "Options" }
                    div { class: "fgrp",
                        Tog { label: "Fragment", sub: "Split the TLS hello into small pieces", on: c.frag, onclick: tg!(frag) }
                        if c.frag {
                            Sel { label: "Packets", value: c.frag_packets.clone(), opts: FRAG_PACKETS, onchange: sv!(frag_packets) }
                            Fld { label: "Length", value: c.frag_len.clone(), placeholder: "100-200", oninput: sv!(frag_len) }
                            Fld { label: "Interval (ms)", value: c.frag_int.clone(), placeholder: "10-20", oninput: sv!(frag_int) }
                        }
                        if c.sec == "tls" {
                            Tog { label: "ECH", sub: "Encrypted ClientHello", on: c.ech_on, onclick: tg!(ech_on) }
                            if c.ech_on {
                                Fld { label: "ECH config", value: c.ech.clone(), placeholder: "domain+https://1.1.1.1/dns-query", oninput: sv!(ech) }
                            }
                        }
                    }
                }

                if can_delete {
                    button { class: "fxb danger", style: "margin:22px 16px 0;width:calc(100% - 32px)", onclick: move |_| ondelete.call(()), "Delete this config" }
                }
            } }
        }
    }
}

// ---------------------------------------------------------------------- chains

fn hop_label(h: &Hop, d: &Data) -> String {
    if h.kind.is_empty() {
        "Choose…".to_string()
    } else if h.kind == "config" {
        d.find(&h.config).map(|c| c.title()).unwrap_or_else(|| "Deleted config".to_string())
    } else {
        h.kind.clone()
    }
}

/// The "Chains" accordion: every chain, tap to use it, pencil to edit.
#[component]
fn ChainGroup(chains: Vec<Chain>, selected: String, data: Signal<Data>, mut ov: Signal<Ov>) -> Element {
    let mut open = use_signal(|| false);
    let mut menu = use_signal(|| false);
    let n = chains.len();
    let cls = format!("grp acc srv{}{}", if open() { " open" } else { "" }, if menu() { " mopen" } else { "" });
    let d = data();
    rsx! {
        div { class: "{cls}",
            div { class: "sah",
                button { class: "sat", onclick: move |_| { let v = open(); open.set(!v); },
                    div { class: "t", b { "Chains" } small { "Inbound first, then the outbound through it" } }
                    span { class: "cnt", "{n}" }
                    svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                }
                button { class: "sib", aria_label: "More", title: "More", onclick: move |_| { let v = menu(); menu.set(!v); },
                    Ico { d: I_DOTS }
                }
                if menu() {
                    div { class: "scrim", onclick: move |_| menu.set(false) }
                    div { class: "smenu rt",
                        button { class: "smi danger", onclick: move |_| { menu.set(false); ov.set(Ov::Confirm(Confirm::AllChains)); },
                            Ico { d: I_TRASH } "Delete all chains"
                        }
                    }
                }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb cfgs",
                    if chains.is_empty() { small { class: "nwarn", "No chains yet. Tap + and choose Chain." } }
                    for c in chains.iter().cloned() {
                        ChainCard {
                            key: "{c.id}",
                            on: c.id == selected,
                            line: format!("{} → {}", hop_label(&c.inbound, &d), hop_label(&c.outbound, &d)),
                            chain: c,
                            data, ov,
                        }
                    }
                }
            } }
        }
    }
}

#[component]
fn ChainCard(chain: Chain, on: bool, line: String, data: Signal<Data>, mut ov: Signal<Ov>) -> Element {
    let ctx: Ctx = use_context();
    let id = chain.id.clone();
    let pick = move |_| select(ctx, data, id.clone());
    let c = chain.clone();
    let edit = move |_| ov.set(Ov::ChainEdit(c.clone(), false));
    let title = chain.name.clone();
    rsx! {
        div { class: if on { "cfg on" } else { "cfg" },
            button { class: "cfgm", onclick: pick,
                i { class: "rad" }
                div { class: "t", div { class: "nm", b { "{title}" } } small { "{line}" } }
            }
            div { class: "cfga",
                button { class: "ib", aria_label: "Edit", title: "Edit", onclick: edit, Ico { d: I_EDIT } }
            }
        }
    }
}

#[component]
fn ChainDlg(init: Chain, is_new: bool, data: Signal<Data>, onsave: EventHandler<Chain>, ondelete: EventHandler<()>, onclose: EventHandler<()>) -> Element {
    let ctx: Ctx = use_context();
    let mut d = use_signal(|| init.clone());
    let mut pick = use_signal(|| 0u8);
    // When the picker last closed: the tap that chose an item must not also hit the field that appears under it.
    let mut closed_at = use_signal(|| None::<std::time::Instant>);
    let mut err = use_signal(String::new);
    let c = d();
    let direct = ctx.prefs.peek().relay != engine::relay::Mode::Mine;
    let dd = data();
    let (lin, lout) = (hop_label(&c.inbound, &dd), hop_label(&c.outbound, &dd));
    let save = move |_| {
        let mut x = d();
        if x.inbound.kind.is_empty() || x.outbound.kind.is_empty() {
            err.set("Choose both the inbound and the outbound".into());
            return;
        }
        if x.name.trim().is_empty() {
            let dd = data();
            x.name = format!("{} → {}", hop_label(&x.inbound, &dd), hop_label(&x.outbound, &dd));
        }
        onsave.call(x);
    };
    rsx! {
        div { class: "scrim", style: "z-index:55", onclick: move |_| onclose.call(()) }
        div { class: "dlg",
            b { if is_new { "New chain" } else { "Edit chain" } }
            div { class: "fgrp",
                Fld { label: "Name", value: c.name.clone(), placeholder: "Optional",
                    oninput: move |v: String| { let mut x = d(); x.name = v; d.set(x); } }
                button { class: "fld tg", onclick: move |_| { if closed_at().map_or(true, |t| t.elapsed().as_millis() > 450) { pick.set(1) } },
                    div { class: "t", small { "Inbound (connects first)" } b { "{lin}" } }
                    svg { class: "chev", style: "transform:rotate(-90deg)", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                }
                button { class: "fld tg", onclick: move |_| { if closed_at().map_or(true, |t| t.elapsed().as_millis() > 450) { pick.set(2) } },
                    div { class: "t", small { "Outbound (goes through the inbound)" } b { "{lout}" } }
                    svg { class: "chev", style: "transform:rotate(-90deg)", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                }
            }
            small { "The inbound stays connected; the outbound reaches the internet through it. Connect via Tor and the relay apply to both." }
            if !err().is_empty() { small { class: "nwarn", style: "color:var(--red);padding:0", "{err}" } }
            div { class: "addrow",
                button { class: "fxb tint", style: "flex:1", onclick: move |_| onclose.call(()), "Cancel" }
                button { class: "fxb pri", style: "flex:1", onclick: save, "Save" }
            }
            if !is_new { button { class: "fxb danger", onclick: move |_| ondelete.call(()), "Delete chain" } }
        }
        if pick() != 0 {
            HopPicker {
                title: (if pick() == 1 { "Inbound" } else { "Outbound" }).to_string(),
                outbound: pick() == 2,
                data,
                direct,
                onpick: move |h: Hop| {
                    let which = pick();
                    d.with_mut(|x| if which == 1 { x.inbound = h } else { x.outbound = h });
                    err.set(String::new());
                    closed_at.set(Some(std::time::Instant::now()));
                    pick.set(0);
                },
                onclose: move |_| { closed_at.set(Some(std::time::Instant::now())); pick.set(0) },
            }
        }
    }
}

/// Pick one end of a chain: an engine type (not Custom), or "Configs" and then any config of any subscription.
#[component]
fn HopPicker(title: String, outbound: bool, data: Signal<Data>, direct: bool, onpick: EventHandler<Hop>, onclose: EventHandler<()>) -> Element {
    let mut step = use_signal(|| 0u8);
    let d = data();
    let kinds: Vec<Kind> = Kind::ALL
        .into_iter()
        .filter(|k| !matches!(k, Kind::Custom | Kind::Auto) && (*k != Kind::Direct || direct))
        // Proton can't go through an inbound (see `chain_refuses`).
        .filter(|k| !(outbound && matches!(k, Kind::Proton)))
        .collect();
    let n = d.all().count();
    let mut groups: Vec<(String, Vec<Config>)> = Vec::new();
    if !d.configs.is_empty() {
        groups.push(("Configs".to_string(), d.configs.clone()));
    }
    for s in d.subs.iter() {
        if !s.configs.is_empty() {
            groups.push((s.name.clone(), s.configs.clone()));
        }
    }
    rsx! {
        div { class: "scrim", style: "z-index:70", onclick: move |_| onclose.call(()) }
        div { class: "dlg add hp", style: "z-index:75",
            b { "{title}" }
            if step() == 0 {
                div { class: "hplist",
                    for k in kinds {
                        button { key: "{k.name()}", class: "pbtn",
                            onclick: move |_| onpick.call(Hop { kind: k.name().to_string(), config: String::new() }),
                            b { "{k.name()}" } small { "{k.blurb()}" }
                        }
                    }
                    button { class: "pbtn", onclick: move |_| step.set(1),
                        b { "Configs" } small { "{n} configs from Configs and your subscriptions" }
                    }
                }
            } else {
                button { class: "smi", onclick: move |_| step.set(0), "‹ Back" }
                div { class: "hplist",
                    if groups.is_empty() { small { class: "nwarn", "No configs yet." } }
                    for (g, list) in groups {
                        small { key: "{g}", class: "hph", "{g}" }
                        for c in list {
                            button { key: "{c.id}", class: "pbtn",
                                onclick: { let id = c.id.clone(); move |_| onpick.call(Hop { kind: "config".to_string(), config: id.clone() }) },
                                b { "{c.title()}" } small { "{c.summary()}" }
                            }
                        }
                    }
                }
            }
        }
    }
}
