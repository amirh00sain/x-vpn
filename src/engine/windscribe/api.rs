// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from WindBro, which ports acylicide/access.
//! Windscribe's private client API (what its browser extension does), with the user's own account.

use crate::engine::{opera::tls, relay};
use base64::Engine as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CLIENT_AUTH_SALT: &str = "952b4412f002315aa50751032fcaab03";
const SECURE_TOKEN_SALT: &str = "if_you_copy_this_you_might_die_a_painful_death";
const DOMAINS: [&str; 2] = ["windscribe.com", "totallyacdn.com"];
const DYNAMIC_RECORD: &str = "dynamic-api-host.windscribe.com";
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub enum Error {
    /// The API answered and said no.
    Api(String),
    /// Nothing answered: says nothing about the account.
    Network(String),
}

impl From<Error> for String {
    fn from(e: Error) -> String {
        match e {
            Error::Api(m) => m,
            Error::Network(m) => format!("Can't reach the Windscribe API ({m})"),
        }
    }
}

#[derive(Clone, Default)]
pub struct Session {
    pub hash: String,
    pub username: String,
    pub premium: bool,
    pub loc_hash: String,
    pub traffic_used: f64,
    /// Negative = unlimited.
    pub traffic_max: f64,
    pub alc: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataCenter {
    pub cc: String,
    pub city: String,
    /// Highest weight first, at most four.
    pub hosts: Vec<String>,
}

pub struct Captcha {
    pub top: u32,
    pub background: String,
    pub slider: String,
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_bool().map(|b| b as u8 as f64)).or_else(|| v.as_str()?.parse().ok())
}

fn text(v: &Value) -> String {
    v.as_str().map(str::to_string).unwrap_or_else(|| if v.is_number() { v.to_string() } else { String::new() })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn signed_path(path: &str, authenticated: bool) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut s = format!("/{path}?platform=chrome&time={t}");
    if !authenticated {
        let hash = md5::Md5::digest(format!("{CLIENT_AUTH_SALT}{t}").as_bytes());
        s.push_str(&format!("&client_auth_hash={}", hex(&hash)));
    }
    s
}

/// One HTTPS request (through the relay when one is on).
async fn request(host: &str, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> Result<tls::Resp, String> {
    let work = async {
        let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let mut last = format!("{host}: no address");
        for addr in tokio::net::lookup_host((host, 443)).await.map_err(|e| format!("{host}: {e}"))?.take(3) {
            match tls::connect_via(relay::port(), addr, tls::std_config(), name.clone(), 8).await {
                Ok(mut s) => return tls::http(&mut s, host, method, path, headers, body).await,
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    tokio::time::timeout(Duration::from_secs(15), work).await.map_err(|_| format!("{host}: timed out"))?
}

/// The fallback domain, published as a TXT record (read over DoH).
async fn dynamic_domain() -> Option<String> {
    let r = request(
        "cloudflare-dns.com",
        "GET",
        &format!("/dns-query?name={DYNAMIC_RECORD}&type=TXT"),
        &[("Accept", "application/dns-json".into())],
        &[],
    )
    .await
    .ok()?;
    let v: Value = serde_json::from_slice(&r.body).ok()?;
    let d = v["Answer"][0]["data"].as_str()?.trim().trim_matches('"').to_string();
    (!d.is_empty()).then_some(d)
}

async fn call(method: &str, path: &str, body: Option<Value>, bearer: Option<&str>, assets: bool) -> Result<Value, Error> {
    let mut headers: Vec<(&str, String)> = vec![("User-Agent", UA.into())];
    if let Some(b) = bearer {
        headers.push(("Authorization", format!("Bearer {b}")));
    }
    if body.is_some() {
        headers.push(("Content-Type", "text/plain;charset=UTF-8".into()));
    }
    let body = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let prefix = if assets { "assets" } else { "api" };
    let mut domains: Vec<String> = DOMAINS.iter().map(|d| d.to_string()).collect();
    let mut last = String::new();
    let mut tried_dynamic = false;
    let mut i = 0;
    loop {
        if i == domains.len() {
            if tried_dynamic {
                return Err(Error::Network(last));
            }
            tried_dynamic = true;
            match dynamic_domain().await {
                Some(d) if !domains.contains(&d) => domains.push(d),
                _ => return Err(Error::Network(last)),
            }
        }
        let host = format!("{prefix}.{}", domains[i]);
        i += 1;
        let r = match request(&host, method, path, &headers, &body).await {
            Ok(r) => r,
            Err(e) => {
                last = e;
                continue;
            }
        };
        let Ok(mut v) = serde_json::from_slice::<Value>(&r.body) else {
            last = format!("{host}: HTTP {}, not an API answer", r.status);
            continue;
        };
        if !v["errorCode"].is_null() {
            return Err(Error::Api(v["errorMessage"].as_str().unwrap_or("Windscribe refused the request").to_string()));
        }
        if v.get("data").is_some() {
            return Ok(v["data"].take());
        }
        if r.status >= 400 {
            return Err(Error::Api(format!("HTTP {} from {host}", r.status)));
        }
        return Ok(v);
    }
}

fn parse_session(d: &Value) -> Session {
    Session {
        hash: text(&d["session_auth_hash"]),
        username: text(&d["username"]),
        premium: num(&d["is_premium"]).unwrap_or(0.0) != 0.0,
        loc_hash: text(&d["loc_hash"]),
        traffic_used: num(&d["traffic_used"]).unwrap_or(0.0),
        traffic_max: num(&d["traffic_max"]).unwrap_or(-1.0),
        alc: d["alc"].as_array().map(|a| a.iter().map(text).filter(|x| !x.is_empty()).collect()).unwrap_or_default(),
    }
}

/// First step of a login: the token, and the slider puzzle when Windscribe wants one.
pub async fn auth_token(user: &str, pass: &str) -> Result<(String, Option<Captcha>), Error> {
    let body = json!({ "username": user, "password": pass });
    let d = call("POST", &signed_path("AuthToken/login", false), Some(body), None, false).await?;
    let c = &d["captcha"];
    let captcha = match (c["background"].as_str(), c["slider"].as_str()) {
        (Some(b), Some(s)) => Some(Captcha { top: num(&c["top"]).unwrap_or(0.0) as u32, background: b.into(), slider: s.into() }),
        _ => None,
    };
    Ok((text(&d["token"]), captcha))
}

/// `solution`: what the user did with the puzzle (position, pointer trail x, trail y).
pub async fn create_session(
    user: &str,
    pass: &str,
    token: &str,
    solution: Option<(i32, Vec<i32>, Vec<i32>)>,
    two_factor: &str,
) -> Result<Session, Error> {
    let mut body = json!({ "username": user, "password": pass, "session_type_id": 2 });
    if !token.is_empty() {
        body["secure_token"] = json!(token);
        body["secure_token_sig"] = json!(hex(&sha2::Sha256::digest(format!("{token}{SECURE_TOKEN_SALT}").as_bytes())));
    }
    if let Some((x, xs, ys)) = solution {
        body["captcha_solution"] = json!(x);
        body["captcha_trail"] = json!({ "x": xs, "y": ys });
    }
    if !two_factor.is_empty() {
        body["2fa_code"] = json!(two_factor);
    }
    let s = parse_session(&call("POST", &signed_path("Session", false), Some(body), None, false).await?);
    if s.hash.is_empty() {
        return Err(Error::Api("Login returned no session".into()));
    }
    Ok(s)
}

pub async fn session(hash: &str) -> Result<Session, Error> {
    let mut s = parse_session(&call("GET", &signed_path("Session", true), None, Some(hash), false).await?);
    if s.hash.is_empty() {
        s.hash = hash.to_string();
    }
    Ok(s)
}

pub async fn delete_session(hash: &str) -> Result<(), Error> {
    call("DELETE", &signed_path("Session", true), Some(json!({ "session_type_id": 2 })), Some(hash), false).await.map(|_| ())
}

/// The proxy's user name and password.
pub async fn credentials(hash: &str) -> Result<(String, String), Error> {
    let d = call("GET", &signed_path("ServerCredentials", true), None, Some(hash), false).await?;
    let dec = |v: &Value| {
        let b = base64::engine::general_purpose::STANDARD.decode(v.as_str()?).ok()?;
        String::from_utf8(b).ok()
    };
    match (dec(&d["username"]), dec(&d["password"])) {
        (Some(u), Some(p)) => Ok((u, p)),
        _ => Err(Error::Api("Windscribe gave no proxy credentials".into())),
    }
}

pub fn parse_servers(data: &Value, premium: bool) -> Vec<DataCenter> {
    let mut out = Vec::new();
    for loc in data.as_array().into_iter().flatten() {
        if !premium && num(&loc["premium_only"]).unwrap_or(0.0) != 0.0 {
            continue;
        }
        for g in loc["groups"].as_array().into_iter().flatten() {
            if !premium && num(&g["pro"]).unwrap_or(0.0) != 0.0 {
                continue;
            }
            let mut hosts: Vec<(f64, String)> = g["hosts"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|h| (num(&h["weight"]).unwrap_or(1.0), text(&h["hostname"]).trim().to_string()))
                .filter(|(_, h)| !h.is_empty())
                .collect();
            hosts.sort_by(|a, b| b.0.total_cmp(&a.0));
            if !hosts.is_empty() {
                out.push(DataCenter {
                    cc: text(&loc["country_code"]).to_ascii_lowercase(),
                    city: text(&g["city"]),
                    hosts: hosts.into_iter().take(4).map(|(_, h)| h).collect(),
                });
            }
        }
    }
    out
}

pub async fn servers(s: &Session) -> Result<Vec<DataCenter>, Error> {
    if s.loc_hash.is_empty() {
        return Err(Error::Api("No server list key in the session; log in again".into()));
    }
    let mut path = format!("/serverlist/chrome/{}/{}", u8::from(s.premium), encode(&s.loc_hash));
    if !s.alc.is_empty() {
        path.push_str(&format!("?alc={}", s.alc.iter().map(|a| encode(a)).collect::<Vec<_>>().join(",")));
    }
    Ok(parse_servers(&call("GET", &path, None, None, true).await?, s.premium))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_accounts_skip_pro_servers_and_hosts_are_ordered() {
        let data = json!([
            { "country_code": "NL", "premium_only": 0, "groups": [
                { "city": "A", "pro": 0, "hosts": [{ "hostname": "low", "weight": 1 }, { "hostname": "high", "weight": 5 }] },
                { "city": "B", "pro": 1, "hosts": [{ "hostname": "pro" }] },
                { "city": "C", "pro": 0, "hosts": [] } ] },
            { "country_code": "US", "premium_only": 1, "groups": [{ "city": "D", "hosts": [{ "hostname": "x" }] }] }
        ]);
        let free = parse_servers(&data, false);
        assert_eq!(free.len(), 1);
        assert_eq!(free[0].hosts, ["high", "low"]);
        assert_eq!(free[0].cc, "nl");
        assert_eq!(parse_servers(&data, true).len(), 3);
    }
}
