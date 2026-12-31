//! Android: which apps go through the VPN. Settings -> App.
//!
//! Modes: all apps (the default), only the selected apps, or all apps except the selected ones. The choice is saved
//! in the app folder and applied when the VPN starts (platform::android::vpn_start), so a change takes effect on the
//! next connection. The Android side is XVpn.setAppFilter / applyAppRules in android/XVpn.kt.

use dioxus::prelude::*;

pub const MODES: [&str; 3] = ["All apps", "Only selected apps", "All apps except selected"];

fn file() -> std::path::PathBuf {
    crate::engine::app_dir().join("vpn-apps.txt")
}

/// (mode 0, 1 or 2, selected packages). A missing file means all apps.
pub fn load_saved() -> (i32, Vec<String>) {
    let text = std::fs::read_to_string(file()).unwrap_or_default();
    let mut lines = text.lines();
    let mode = lines
        .next()
        .and_then(|l| l.trim().parse::<i32>().ok())
        .filter(|m| (0..=2).contains(m))
        .unwrap_or(0);
    // Only package-name characters: the list goes to Android as is.
    let pkgs = lines
        .map(|l| l.trim().to_string())
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_'))
        .collect();
    (mode, pkgs)
}

fn save(mode: i32, pkgs: &[String]) -> Result<(), String> {
    let mut text = format!("{mode}\n");
    for p in pkgs {
        text.push_str(p);
        text.push('\n');
    }
    if let Some(dir) = file().parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(file(), text).map_err(|e| e.to_string())
}

/// Settings -> App (Android only). On other systems this renders nothing.
#[cfg(target_os = "android")]
#[component]
pub fn AppsAcc() -> Element {
    let mut open = use_signal(|| false);
    let mut loaded = use_signal(|| false);
    let mut apps = use_signal(Vec::<(String, String)>::new);
    let mut mode = use_signal(|| 0i32);
    let mut picked = use_signal(Vec::<String>::new);
    let mut note = use_signal(String::new);
    let mut busy = use_signal(|| false);

    // The app list is read the first time the section opens (it can be long).
    let mut toggle_open = move || {
        let v = open();
        open.set(!v);
        if !v && !*loaded.peek() {
            loaded.set(true);
            let (m, p) = load_saved();
            mode.set(m);
            picked.set(p);
            busy.set(true);
            spawn(async move {
                let r = tokio::task::spawn_blocking(crate::platform::android::list_apps).await;
                busy.set(false);
                match r {
                    Ok(Ok(list)) => apps.set(list),
                    Ok(Err(e)) => note.set(e),
                    Err(e) => note.set(e.to_string()),
                }
            });
        }
    };

    let mut persist = move |m: i32, p: Vec<String>| {
        match save(m, &p) {
            Ok(()) => note.set("Saved. It applies the next time the VPN connects.".into()),
            Err(e) => note.set(format!("Can't save: {e}")),
        }
    };

    let mut toggle_app = move |pkg: String| {
        let mut p = picked.write();
        if let Some(i) = p.iter().position(|x| *x == pkg) {
            p.remove(i);
        } else {
            p.push(pkg);
        }
        let now = p.clone();
        drop(p);
        persist(mode(), now);
    };

    let m_now = mode();
    let chips: Vec<(usize, &'static str, &'static str)> = MODES
        .iter()
        .enumerate()
        .map(|(i, n)| (i, *n, if i as i32 == m_now { "ckchip on" } else { "ckchip" }))
        .collect();
    let picked_now = picked();
    let rows: Vec<(String, String, &'static str)> = apps
        .read()
        .iter()
        .map(|(pkg, label)| {
            let on = picked_now.contains(pkg);
            (pkg.clone(), label.clone(), if on { "ckapp on" } else { "ckapp" })
        })
        .collect();
    let note_txt = note();
    let busy_now = busy();
    let open_now = open();
    let show_list = m_now != 0;

    rsx! {
        div { class: if open_now { "grp acc open rise" } else { "grp acc rise" }, style: "--d:1",
            button { class: "li", r#type: "button", onclick: move |_| toggle_open(),
                {crate::acc_ico(crate::I_APPS, "")}
                div { class: "t", b { "App" } small { "Which apps go through the VPN" } }
                div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
            }
            div { class: "accw", div { class: "accn",
                div { class: "accb",
                    div { class: "ckchips ckapp-modes",
                        for (i, name, cls) in chips.into_iter() {
                            button { class: "{cls}", r#type: "button",
                                onclick: move |_| { mode.set(i as i32); let p = picked(); persist(i as i32, p); },
                                "{name}"
                            }
                        }
                    }
                    if show_list {
                        if busy_now {
                            div { class: "sub", "Loading apps…" }
                        }
                        div { class: "ckapps",
                            for (pkg, label, cls) in rows.into_iter() {
                                button { class: "{cls}", r#type: "button", onclick: { let p = pkg.clone(); move |_| toggle_app(p.clone()) },
                                    span { class: "ckapp-name", "{label}" }
                                    span { class: "ckapp-pkg", "{pkg}" }
                                    span { class: "ckapp-mark", i {} }
                                }
                            }
                        }
                    }
                    if !note_txt.is_empty() {
                        div { class: "sub ck-note", "{note_txt}" }
                    }
                }
            } }
        }
    }
}

#[cfg(not(target_os = "android"))]
#[component]
pub fn AppsAcc() -> Element {
    rsx! {}
}
