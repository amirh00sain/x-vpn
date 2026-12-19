//! Proton VPN through proton-bridge: log in with a Proton account (the bridge caches the session and the WireGuard
//! certificate), then connect: the bridge writes a sing-box WireGuard config with a local SOCKS inbound, and sing-box
//! runs it. Connect always takes the fastest server. The Home chips switch the country while connected: the tunnel
//! is then restarted in that country on the same local port, so the system proxy and the traffic meter keep working.

use super::{find_bin, free_port, jstr, missing, run_json, state_dir, Proc, ProtonCfg, Running};
use crate::engine::store::Store;
use crate::engine::{country_name, Loc, Say};
use serde_json::Value;
use std::time::Duration;

const BRIDGE_HINT: &str = "It is packed into release builds. When building yourself, use --features embed-extra (CI builds core-go/proton-bridge) or set X_VPN_PROTON_BRIDGE_BIN.";
const SINGBOX_HINT: &str = "It is packed into release builds. When building yourself, use --features embed-extra or set X_VPN_SING_BOX_BIN.";

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub name: String,
    pub country: String,
    pub city: String,
    pub load: i64,
    pub score: f64,
}

fn dir() -> std::path::PathBuf {
    state_dir("proton")
}

fn bridge() -> Result<std::path::PathBuf, String> {
    find_bin("proton-bridge").ok_or_else(|| missing("proton-bridge", BRIDGE_HINT))
}

/// Logs in. The password is passed through the environment, never on the command line.
pub async fn login(user: &str, password: &str, totp: &str) -> Result<String, String> {
    if user.trim().is_empty() || password.is_empty() {
        return Err("Enter the Proton e-mail and password.".into());
    }
    let bin = bridge()?;
    let mut args: Vec<String> = vec!["login".into(), "--username".into(), user.trim().into(), "--password-env".into(), "PROTON_PASS".into()];
    args.extend(["--state-dir".into(), dir().display().to_string()]);
    if !totp.trim().is_empty() {
        args.push("--totp".into());
        args.push(totp.trim().into());
    }
    let envs = vec![("PROTON_PASS".to_string(), password.to_string())];
    let v = run_json(&bin, &args, &envs, Duration::from_secs(90)).await?;
    let plan = jstr(&v, "plan_name");
    Ok(if plan.is_empty() { "Logged in".into() } else { format!("Logged in · {plan}") })
}

/// Whether a session is cached (no network call).
pub async fn logged_in() -> bool {
    let Ok(bin) = bridge() else { return false };
    let args = vec!["status".to_string(), "--state-dir".to_string(), dir().display().to_string()];
    run_json(&bin, &args, &[], Duration::from_secs(15))
        .await
        .ok()
        .and_then(|v| v.get("logged_in").and_then(Value::as_bool))
        .unwrap_or(false)
}

/// The cached server list of the last login, best score first.
pub async fn servers() -> Result<Vec<Server>, String> {
    let bin = bridge()?;
    let args = vec!["servers".to_string(), "--state-dir".to_string(), dir().display().to_string()];
    let v = run_json(&bin, &args, &[], Duration::from_secs(30)).await?;
    let mut out: Vec<Server> = v
        .get("servers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|s| Server {
                    name: jstr(s, "name"),
                    country: jstr(s, "country"),
                    city: jstr(s, "city"),
                    load: s.get("load").and_then(Value::as_i64).unwrap_or(0),
                    score: s.get("score").and_then(Value::as_f64).unwrap_or(0.0),
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal));
    Ok(out)
}

pub async fn logout() -> Result<(), String> {
    let bin = bridge()?;
    let args = vec!["logout".to_string(), "--state-dir".to_string(), dir().display().to_string()];
    run_json(&bin, &args, &[], Duration::from_secs(20)).await.map(|_| ())
}

/// What one bring-up produced: the helper carrying the traffic, its label and the country it exits in.
struct Up {
    proc: Proc,
    label: String,
    country: String,
}

/// Asks the bridge for a WireGuard config and starts sing-box on `port`. An empty `country` takes the fastest server.
async fn bring_up(store: &Store, country: &str, port: u16, say: Say<'_>) -> Result<Up, String> {
    let bin = bridge()?;
    let sing = find_bin("sing-box").ok_or_else(|| missing("sing-box", SINGBOX_HINT))?;
    let cfg = store.root().join("proton-singbox.json");
    let mut args: Vec<String> = vec!["connect".into(), "--state-dir".into(), dir().display().to_string()];
    args.extend(["--mode".into(), "wireguard".into(), "--singbox-config".into(), cfg.display().to_string()]);
    args.extend(["--socks-port".into(), port.to_string(), "--singbox-schema".into(), "v14".into()]);
    if !country.is_empty() {
        args.push("--country".into());
        args.push(country.to_string());
    }
    say("Preparing the Proton tunnel…".into());
    let v = run_json(&bin, &args, &[], Duration::from_secs(90)).await?;
    if jstr(&v, "status") != "ready" || !cfg.is_file() {
        return Err("proton-bridge didn't prepare the tunnel".into());
    }
    let server = jstr(&v, "server");
    let cc = jstr(&v, "country").trim().to_uppercase();
    let label = match (server.is_empty(), cc.is_empty()) {
        (false, _) => format!("Proton · {server}"),
        (true, false) => format!("Proton · {}", country_name(&cc)),
        _ => "Proton".into(),
    };
    say("Starting sing-box…".into());
    let sdir = sing.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let run = vec!["run".to_string(), "-c".to_string(), cfg.display().to_string()];
    let mut proc = Proc::spawn(&sing, &run, &[], &sdir, vec![cfg])?;
    proc.wait_port(port, "sing-box").await?;
    Ok(Up { proc, label, country: cc })
}

/// The countries the server list offers, fastest first: each country once.
async fn country_list() -> Vec<Loc> {
    let mut ccs: Vec<String> = Vec::new();
    for s in servers().await.unwrap_or_default() {
        let cc = s.country.trim().to_uppercase();
        if !cc.is_empty() && !ccs.contains(&cc) {
            ccs.push(cc);
        }
    }
    ccs.into_iter().map(|cc| Loc { name: country_name(&cc), id: cc }).collect()
}

/// Connects through the fastest server. The settings only hold the account now: no country or server is picked here.
pub async fn start(store: &Store, _c: &ProtonCfg, say: Say<'_>) -> Result<Running, String> {
    if !logged_in().await {
        return Err("Log in to Proton first (Settings → Proton VPN → Log in).".into());
    }
    let port = free_port()?;
    let up = bring_up(store, "", port, say).await?;
    let locs = country_list().await;
    Ok(Running { name: "Proton", label: up.label, port, proc: Some(up.proc), locs, loc: up.country })
}

/// Moves the tunnel to another country. The running sing-box is stopped and a new one starts on the same local port.
/// Returns the tunnel that is up afterwards: the new country's, or the old one again when the new country doesn't come
/// up. Only when both fail is the tunnel left down (its `proc` is `None`, so the Home screen reports it as stopped).
pub async fn switch(store: &Store, old: Running, country: &str) -> (Running, Result<(), String>) {
    let Running { name, port, proc, locs, loc, .. } = old;
    if let Some(p) = proc {
        p.stop().await;
    }
    let quiet = |_: String| {};
    let want = country.trim().to_uppercase();
    match bring_up(store, &want, port, &quiet).await {
        Ok(up) => (Running { name, label: up.label, port, proc: Some(up.proc), locs, loc: up.country }, Ok(())),
        Err(e) => match bring_up(store, &loc, port, &quiet).await {
            Ok(up) => {
                let back = Running { name, label: up.label, port, proc: Some(up.proc), locs, loc: up.country };
                (back, Err(format!("{e} · stayed on the previous location")))
            }
            Err(e2) => (
                Running { name, label: "Proton".into(), port, proc: None, locs, loc },
                Err(format!("{e}; the previous location didn't come back either ({e2})")),
            ),
        },
    }
}
