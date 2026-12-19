//! Proton VPN through proton-bridge: log in with a Proton account (the bridge caches the session and the WireGuard
//! certificate), list the servers, then connect: the bridge writes a sing-box WireGuard config with a local SOCKS
//! inbound, and sing-box runs it.

use super::{find_bin, free_port, jstr, missing, run_json, state_dir, Proc, ProtonCfg, Running};
use crate::engine::store::Store;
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

/// The cached server list, optionally for one country, best score first.
pub async fn servers(country: &str) -> Result<Vec<Server>, String> {
    let bin = bridge()?;
    let mut args = vec!["servers".to_string(), "--state-dir".to_string(), dir().display().to_string()];
    if let Some(cc) = country_arg(country) {
        args.push("--country".into());
        args.push(cc);
    }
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

/// Connects through the chosen server (or the best one for the country).
pub async fn start(store: &Store, c: &ProtonCfg, say: crate::engine::Say<'_>) -> Result<Running, String> {
    if !logged_in().await {
        return Err("Log in to Proton first (Proton tab → Log in).".into());
    }
    let bin = bridge()?;
    let sing = find_bin("sing-box").ok_or_else(|| missing("sing-box", SINGBOX_HINT))?;
    let port = free_port()?;
    let cfg = store.root().join("proton-singbox.json");
    let mut args: Vec<String> = vec!["connect".into(), "--state-dir".into(), dir().display().to_string()];
    args.extend(["--mode".into(), "wireguard".into(), "--singbox-config".into(), cfg.display().to_string()]);
    args.extend(["--socks-port".into(), port.to_string(), "--singbox-schema".into(), "v14".into()]);
    if !c.server.trim().is_empty() {
        args.push("--server".into());
        args.push(c.server.trim().into());
    } else if let Some(cc) = country_arg(&c.country) {
        args.push("--country".into());
        args.push(cc);
    }
    say("Preparing the Proton tunnel…".into());
    let v = run_json(&bin, &args, &[], Duration::from_secs(90)).await?;
    if jstr(&v, "status") != "ready" || !cfg.is_file() {
        return Err("proton-bridge didn't prepare the tunnel".into());
    }
    let label = {
        let s = jstr(&v, "server");
        let c = jstr(&v, "country");
        match (s.is_empty(), c.is_empty()) {
            (false, _) => format!("Proton · {s}"),
            (true, false) => format!("Proton · {c}"),
            _ => "Proton".into(),
        }
    };
    say("Starting sing-box…".into());
    let sdir = sing.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let run = vec!["run".to_string(), "-c".to_string(), cfg.display().to_string()];
    let mut proc = Proc::spawn(&sing, &run, &[], &sdir, vec![cfg])?;
    proc.wait_port(port, "sing-box").await?;
    Ok(Running { name: "Proton", label, port, proc })
}

/// `None` for any country (empty, AUTO), else the ISO-2 code in upper case.
fn country_arg(c: &str) -> Option<String> {
    let t = c.trim().to_uppercase();
    (!t.is_empty() && t != "AUTO").then_some(t)
}
