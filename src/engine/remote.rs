//! Bridge lists from the internet (the scriptzteam Tor-Bridges-Collector lists: obfs4 / obfs4-ipv6 / obfs4-guards /
//! webtunnel / vanilla, each with a jsDelivr mirror + your own URLs).
//!
//! Every connect starts a short download in the background (it never delays the connect); if that is blocked
//! on your network, a refresh runs through Tor right after a successful connection. The result is cached in
//! `remote_cache.txt` and tested with a real handshake on the next connect (see ptprobe.rs).
//!
//! Add your own sources, one https URL per line, to `<config>/x-vpn/sources.txt`.
//! Scraped lists are full of dead and junk entries (private IPs, 8.8.8.8, ...): `Bridge::sane()` drops those.

use super::{bridges::Bridge, store::Store};
use std::{collections::HashSet, time::Duration};
use tokio::time::timeout;

/// Files of https://github.com/scriptzteam/Tor-Bridges-Collector that we use. (`bridges-snowflake-*` is skipped:
/// those files only hold the public Snowflake broker config, which Tor already ships with.)
const COLLECTOR_FILES: &[&str] = &[
    "bridges-obfs4",
    "bridges-obfs4-guards",
    "bridges-obfs4-ipv6",
    "bridges-webtunnel",
    "bridges-vanilla",
];

/// Per-transport cap on what is kept in the cache, so one huge list can't push the others out.
const CAP_OBFS4: usize = 6000;
const CAP_WEBTUNNEL: usize = 1500;
const CAP_VANILLA: usize = 3000;
const CAP_OTHER: usize = 500;

fn collector_urls() -> Vec<String> {
    let mut v = Vec::new();
    for f in COLLECTOR_FILES {
        v.push(format!("https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector/refs/heads/main/{f}"));
        // CDN mirror of the same repo, for networks where raw.githubusercontent.com is blocked
        v.push(format!("https://cdn.jsdelivr.net/gh/scriptzteam/Tor-Bridges-Collector@main/{f}"));
    }
    v
}

pub fn sources(store: &Store) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string(store.root().join("sources.txt"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("https://"))
        .map(str::to_string)
        .collect();
    v.extend(collector_urls());
    v
}

/// Every download of the app goes through the relay chain when one is on; `socks` (a Tor / engine port) wins.
pub(super) async fn get(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    get_raw(url, socks.or_else(super::relay::port), limit).await
}

#[cfg(not(target_os = "android"))]
pub(super) async fn get_raw(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    let mut b = reqwest::Client::builder().timeout(limit).user_agent("x-vpn");
    if let Some(p) = socks {
        // socks5h: let Tor resolve the name
        b = b.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}")).map_err(|e| e.to_string())?);
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let r = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    r.text().await.map_err(|e| e.to_string())
}

/// Like `get_raw`, but asks for JSON (check-host.net answers in HTML without the header).
#[cfg(not(target_os = "android"))]
pub(super) async fn get_json(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    let mut b = reqwest::Client::builder().timeout(limit).user_agent("x-vpn");
    if let Some(p) = socks {
        b = b.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}")).map_err(|e| e.to_string())?);
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let r = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    r.text().await.map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub(super) async fn get_json(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    get_raw(url, socks, limit).await
}

/// Android has no HTTPS stack in the Rust build; the Kotlin side (XVpn.httpGet) does the request.
#[cfg(target_os = "android")]
pub(super) async fn get_raw(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    let url = url.to_string();
    let ms = limit.as_millis().min(60_000) as i32;
    match tokio::task::spawn_blocking(move || crate::platform::android::http_get(&url, socks, ms)).await {
        Ok(r) => r,
        Err(e) => Err(e.to_string()),
    }
}

/// The same list can come from two hosts (GitHub raw + the jsDelivr mirror). Both are only tried together when the
/// first one is slow: the mirror starts after 1.8 s, or at once if the first failed. The first good answer wins, so
/// a blocked host no longer holds a scan up for the whole time-out and a working one doesn't waste bandwidth twice.
async fn fetch_any(urls: Vec<String>, socks: Option<u16>, limit: Duration) -> Option<String> {
    let mut it = urls.into_iter();
    let mut set = tokio::task::JoinSet::new();
    if let Some(u) = it.next() {
        set.spawn(async move { get(&u, socks, limit).await });
    }
    loop {
        let wait = if it.len() > 0 { Duration::from_millis(1800) } else { limit + Duration::from_secs(1) };
        match timeout(wait, set.join_next()).await {
            Ok(Some(Ok(Ok(text)))) => return Some(text),
            Ok(Some(_)) => {
                // that host failed: next one right away
                if let Some(u) = it.next() {
                    set.spawn(async move { get(&u, socks, limit).await });
                } else if set.is_empty() {
                    return None;
                }
            }
            Ok(None) => return None,
            Err(_) => {
                if let Some(u) = it.next() {
                    set.spawn(async move { get(&u, socks, limit).await });
                }
            }
        }
    }
}

/// Mirror pairs share the file name of the collector repo; everything else (the user's own URLs) stands alone.
fn group_key(u: &str) -> String {
    if u.contains("/scriptzteam/Tor-Bridges-Collector") {
        format!("collector:{}", u.rsplit('/').next().unwrap_or(u))
    } else {
        u.to_string()
    }
}

/// Downloads all `urls` in parallel (mirrors of one list as a fallback, see `fetch_any`), keeps the lines that look
/// like usable bridges, and replaces the cache if anything came back. Returns how many bridges were kept.
pub async fn refresh(urls: Vec<String>, socks: Option<u16>, limit: Duration) -> usize {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for u in urls {
        let k = group_key(&u);
        match groups.iter_mut().find(|(g, _)| *g == k) {
            Some((_, v)) => v.push(u),
            None => groups.push((k, vec![u])),
        }
    }
    let mut set = tokio::task::JoinSet::new();
    for (_, g) in groups {
        set.spawn(async move { fetch_any(g, socks, limit).await.ok_or(()) });
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut found: Vec<Bridge> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(Ok(text)) = r {
            for l in text.lines() {
                if let Some(b) = Bridge::parse(l) {
                    if b.sane() && seen.insert(b.line.clone()) {
                        found.push(b);
                    }
                }
            }
        }
    }
    // IPv4 first (most networks have no IPv6), so the scan limit never drops them for IPv6 entries.
    found.sort_by_key(|b| b.probe_target().map_or(false, |t| t.starts_with('[')));
    let (mut n_obfs4, mut n_web, mut n_van, mut n_other) = (0usize, 0usize, 0usize, 0usize);
    let mut out: Vec<String> = Vec::new();
    for b in found {
        let (n, cap) = match b.transport.as_str() {
            "obfs4" => (&mut n_obfs4, CAP_OBFS4),
            "webtunnel" => (&mut n_web, CAP_WEBTUNNEL),
            "vanilla" => (&mut n_van, CAP_VANILLA),
            _ => (&mut n_other, CAP_OTHER),
        };
        if *n < cap {
            *n += 1;
            out.push(b.line);
        }
    }
    if !out.is_empty() {
        Store::open().save_remote(&out);
    }
    out.len()
}

/// After a successful connection: if the cache is stale (the direct download was blocked), refresh it through Tor.
pub fn spawn_refresh(socks_port: u16) {
    tokio::spawn(async move {
        let st = Store::open();
        if st.remote_age().map_or(false, |a| a < Duration::from_secs(3 * 3600)) {
            return;
        }
        let urls = sources(&st);
        let _ = refresh(urls, Some(socks_port), Duration::from_secs(40)).await;
    });
}
