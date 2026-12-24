//! Lantern's two API calls, as its own client (getlantern/radiance) makes them: an anonymous account
//! (`/user-create`), then the server list for this device (`/config-new`, a sing-box style JSON).
//!
//! The request says which protocols this client speaks, so Lantern only hands out servers we can actually use.
//! Not ported: Lantern's domain fronting. Where the API is blocked, a relay or "Connect via Tor" carries the calls,
//! and the last list is kept on disk.

use crate::engine::relay;
use serde_json::{json, Value};
use std::{collections::HashMap, path::Path, time::Duration};
use tokio::time::timeout;

const ACCOUNT_HOST: &str = "api.getiantem.org";
const CONFIG_HOST: &str = "df.iantem.io";
const CONFIG_PATH: &str = "/api/v1/config-new";
const CACHE: &str = "lantern.json";

/// The protocols `proto.rs` implements.
const PROTOCOLS: [&str; 3] = ["shadowsocks", "trojan", "vless"];

fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    let _ = getrandom::getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Default)]
struct Saved {
    device_id: String,
    user_id: String,
    token: String,
    config: Value,
}

fn load(root: &Path) -> Saved {
    let v: Value = std::fs::read(root.join(CACHE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let mut out = Saved { device_id: s("device_id"), user_id: s("user_id"), token: s("token"), config: v["config"].clone() };
    if out.device_id.is_empty() {
        out.device_id = random_hex(16);
    }
    out
}

fn save(root: &Path, s: &Saved) {
    let v = json!({ "device_id": s.device_id, "user_id": s.user_id, "token": s.token, "config": s.config });
    if let Err(e) = std::fs::write(root.join(CACHE), v.to_string()) {
        crate::applog::warn("lantern", format!("Can't save the server list ({e})"));
    }
}

fn headers(s: &Saved) -> Vec<(&'static str, String)> {
    let mut h = vec![
        ("X-Lantern-App", "lantern".to_string()),
        ("X-Lantern-App-Version", "dev".to_string()),
        ("X-Lantern-Version", "dev".to_string()),
        ("X-Lantern-Platform", platform().to_string()),
        ("X-Lantern-Device-Id", s.device_id.clone()),
        ("Content-Type", "application/json".to_string()),
        ("Accept", "application/json".to_string()),
    ];
    if !s.user_id.is_empty() {
        h.push(("X-Lantern-User-Id", s.user_id.clone()));
        h.push(("X-Lantern-Pro-Token", s.token.clone()));
    }
    h
}

async fn post(upstream: Option<u16>, host: &str, path: &str, saved: &Saved, body: &[u8]) -> Result<Vec<u8>, String> {
    let h = headers(saved);
    let r = timeout(Duration::from_secs(30), relay::net::https(upstream, host, "POST", path, &h, body))
        .await
        .map_err(|_| format!("{host}: no answer"))??;
    if r.status != 200 && r.status != 206 {
        return Err(format!("{host} answered {}", r.status));
    }
    Ok(r.body)
}

async fn fetch_fresh(saved: &mut Saved, upstream: Option<u16>) -> Result<Value, String> {
    if saved.user_id.is_empty() || saved.token.is_empty() {
        let body = post(upstream, ACCOUNT_HOST, "/user-create", saved, b"").await?;
        let v: Value = serde_json::from_slice(&body).map_err(|e| format!("Unreadable account answer ({e})"))?;
        let id = v["userId"].as_i64().filter(|n| *n != 0);
        let token = v["token"].as_str().filter(|t| !t.is_empty());
        let (Some(id), Some(token)) = (id, token) else {
            return Err(format!("Lantern didn't create an account ({})", v["error"].as_str().unwrap_or("no user data")));
        };
        saved.user_id = id.to_string();
        saved.token = token.to_string();
    }
    let request = json!({
        "device_id": saved.device_id,
        "user_id": saved.user_id,
        "pro_token": saved.token,
        "platform": platform(),
        "app_name": "lantern",
        "backend": "sing-box",
        "singbox_version": "v1.14.2",
        "locale": "en-US",
        "protocols": PROTOCOLS,
        "capabilities": ["non_selectable_outbounds"],
    });
    let body = post(upstream, CONFIG_HOST, CONFIG_PATH, saved, request.to_string().as_bytes()).await?;
    serde_json::from_slice(&body).map_err(|e| format!("Unreadable server list ({e})"))
}

/// The server list: fresh when the API answers, else the one saved last time. `upstream`: a local SOCKS5 port to
/// reach the API through (Tor); without it the relay / chain inbound is used when one is on.
pub async fn config(root: &Path, upstream: Option<u16>) -> Result<Value, String> {
    let mut saved = load(root);
    match fetch_fresh(&mut saved, upstream.or_else(relay::port)).await {
        Ok(c) => {
            saved.config = c.clone();
            save(root, &saved);
            Ok(c)
        }
        Err(e) => {
            save(root, &saved); // keep a new account even when the list failed
            if saved.config.is_null() {
                Err(format!("Can't get Lantern's server list ({e})"))
            } else {
                crate::applog::warn("lantern", format!("Using the saved server list: {e}"));
                Ok(saved.config)
            }
        }
    }
}

/// Country code of every server tag.
pub fn countries(config: &Value) -> HashMap<String, String> {
    config["outbound_locations"]
        .as_object()
        .map(|m| m.iter().filter_map(|(k, v)| Some((k.clone(), v["country_code"].as_str()?.to_ascii_uppercase()))).collect())
        .unwrap_or_default()
}
