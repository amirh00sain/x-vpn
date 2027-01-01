//! Candidate pool for MASQUE h2's "other SNI" trick: the tunnel to Cloudflare's edge works the same no
//! matter which hostname sits in the ClientHello, so a benign, heavily-trafficked SNI can stand in for
//! the real one and a filter that blocks the real SNI has to block the decoy too.
//!
//! `candidates()` used to be one hardcoded name (`consumer-masque.cloudflareclient.com`); it now returns
//! several, built from this pool. `plan()` turns each into its own "MASQUE h2 + SNI <name>" variant and
//! races them exactly like every other variant (see `race_queue` in `mod.rs`) — that race *is* the parallel
//! scan. `record()` is called once a race ends, so a name that got through goes first next time and one
//! that failed sinks; nothing is ever dropped outright, so a name the current filter list changed to allow
//! again still gets retried, just later in the queue.
//!
//! Stats live in `aether/sni_pool.txt`, one line per name: `<sni>\t<ok>\t<fail>\t<last_ok_unix>` (same
//! tab-separated shape as `scan.rs`'s `endpoints.txt`, so no new dependency is needed for this).
//!
//! An optional remote list refreshes the pool: set `X_VPN_SNI_LIST_URL` to a plain-text URL (one hostname
//! per line, `#` comments allowed) and `maybe_refresh` pulls it at most once a day and merges new names in.
//! Unset, unreachable or empty — the built-in list below is all that is ever used; a failed fetch is never
//! fatal to connecting.

use super::{dir, valid_sni};
use crate::engine::store::Store;
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(not(target_os = "android"))]
use std::time::Duration;

/// Tried in this order when nothing is known yet. `consumer-masque.cloudflareclient.com` is the genuine
/// WARP consumer-app SNI (what this pool originally hardcoded); the rest are other high-traffic hostnames
/// that are commonly Cloudflare-fronted, so blocking them has collateral cost for a censor. Correctness of
/// any one entry isn't guaranteed (CDN routing shifts over time) — that's exactly what the stats file and
/// the race itself are for: a name that stops working sinks on its own.
const BUILTIN: &[&str] = &[
    "consumer-masque.cloudflareclient.com",
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "www.gstatic.com",
    "ajax.googleapis.com",
    "fonts.googleapis.com",
    "www.bing.com",
    "www.discord.com",
    "discord.com",
    "www.medium.com",
    "www.notion.so",
    "www.canva.com",
    "www.shopify.com",
    "www.udemy.com",
    "www.npmjs.com",
    "raw.githubusercontent.com",
    "www.digicert.com",
    "www.wikipedia.org",
    "www.whatsapp.com",
    "chatgpt.com",
    "hcaptcha.com",
    "security.vercel.com",
];

/// How many candidates `plan()` turns into variants per connect attempt. Every entry races in the same
/// sliding window as WireGuard / h3 / ECH / fragment, so this stays small — the point is a handful of good
/// guesses up front, not the whole pool at once; raise it if the network needs more variety to get through.
pub const PER_PLAN: usize = 6;

#[derive(Clone, Debug, Default)]
struct Stat {
    ok: u32,
    fail: u32,
    last_ok_unix: u64,
}

fn stats_file(store: &Store) -> std::path::PathBuf {
    dir(store).join("sni_pool.txt")
}

fn load_stats(store: &Store) -> Vec<(String, Stat)> {
    let mut out = Vec::new();
    for l in std::fs::read_to_string(stats_file(store)).unwrap_or_default().lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() != 4 || !valid_sni(f[0]) {
            continue;
        }
        let (Ok(ok), Ok(fail), Ok(last)) = (f[1].parse::<u32>(), f[2].parse::<u32>(), f[3].parse::<u64>()) else { continue };
        out.push((f[0].to_string(), Stat { ok, fail, last_ok_unix: last }));
    }
    out
}

fn save_stats(store: &Store, stats: &[(String, Stat)]) {
    let body: Vec<String> = stats.iter().map(|(sni, s)| format!("{sni}\t{}\t{}\t{}", s.ok, s.fail, s.last_ok_unix)).collect();
    let _ = std::fs::write(stats_file(store), body.join("\n"));
}

/// A remote list (if fetched) is cached here, one hostname per line, so a refresh doesn't need the network.
fn remote_cache_file(store: &Store) -> std::path::PathBuf {
    dir(store).join("sni_pool_remote.txt")
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Up to `limit` SNIs to try this connect, best-known first: every name with at least one recorded success
/// (most recent success first), then the rest of the pool (built-in + cached remote) in list order, skipping
/// names already placed. Nothing is excluded for having failed before — it just sorts to the back.
pub fn candidates(store: &Store, limit: usize) -> Vec<String> {
    let stats = load_stats(store);
    let mut pool: Vec<String> = BUILTIN.iter().map(|s| s.to_string()).collect();
    for l in std::fs::read_to_string(remote_cache_file(store)).unwrap_or_default().lines() {
        let l = l.trim();
        if !l.is_empty() && !l.starts_with('#') && valid_sni(l) && !pool.iter().any(|p| p == l) {
            pool.push(l.to_string());
        }
    }

    let mut known: Vec<(&String, &Stat)> = stats.iter().filter(|(_, s)| s.ok > 0).map(|(sni, s)| (sni, s)).collect();
    known.sort_by(|a, b| b.1.last_ok_unix.cmp(&a.1.last_ok_unix));

    let mut out: Vec<String> = Vec::new();
    for (sni, _) in known {
        if pool.iter().any(|p| p == sni) && !out.contains(sni) {
            out.push(sni.clone());
        }
    }
    for sni in pool {
        if out.len() >= limit {
            break;
        }
        if !out.contains(&sni) {
            out.push(sni);
        }
    }
    out.truncate(limit);
    out
}

/// Call once a race involving a "MASQUE h2 + SNI <name>" variant is decided: `ok = true` for the one that
/// carried traffic, `false` for every one of that kind that failed. Unknown names are recorded too (a
/// remote-list addition becomes "known" the first time it's tried), so this never needs a separate add step.
pub fn record(store: &Store, sni: &str, ok: bool) {
    let mut stats = load_stats(store);
    match stats.iter_mut().find(|(s, _)| s == sni) {
        Some((_, st)) => {
            if ok {
                st.ok += 1;
                st.last_ok_unix = now();
            } else {
                st.fail += 1;
            }
        }
        None => {
            let st = if ok { Stat { ok: 1, fail: 0, last_ok_unix: now() } } else { Stat { ok: 0, fail: 1, last_ok_unix: 0 } };
            stats.push((sni.to_string(), st));
        }
    }
    save_stats(store, &stats);
}

/// `"MASQUE h2 + SNI example.com"` -> `Some("example.com")`; anything else -> `None`.
pub fn sni_of_variant(name: &str) -> Option<String> {
    name.strip_prefix("MASQUE h2 + SNI ").map(str::to_string)
}

#[cfg(not(target_os = "android"))]
const REFRESH_EVERY: Duration = Duration::from_secs(24 * 3600);

#[cfg(not(target_os = "android"))]
fn refresh_marker(store: &Store) -> std::path::PathBuf {
    dir(store).join("sni_pool_fetched_at.txt")
}

#[cfg(not(target_os = "android"))]
fn stale(store: &Store) -> bool {
    let Ok(s) = std::fs::read_to_string(refresh_marker(store)) else { return true };
    let Ok(then) = s.trim().parse::<u64>() else { return true };
    now().saturating_sub(then) > REFRESH_EVERY.as_secs()
}

/// Best-effort: if `X_VPN_SNI_LIST_URL` is set and the cache is more than a day old (or missing), fetches
/// it (3 s timeout, through the app's relay chain if one is set, same as everything else Aether dials) and
/// merges valid hostnames into the cache. Any failure — unset var, no network, bad response — is silent and
/// changes nothing; `candidates()` always has the built-in list regardless.
#[cfg(not(target_os = "android"))]
pub async fn maybe_refresh(store: &Store) {
    let Ok(url) = std::env::var("X_VPN_SNI_LIST_URL") else { return };
    if url.trim().is_empty() || !stale(store) {
        return;
    }
    let mut b = reqwest::Client::builder().timeout(Duration::from_secs(3));
    if let Some(p) = super::super::relay::port() {
        if let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}")) {
            b = b.proxy(proxy);
        }
    }
    let Ok(client) = b.build() else { return };
    let Ok(resp) = client.get(url).send().await else { return };
    let Ok(text) = resp.text().await else { return };
    let fresh: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && valid_sni(l)).collect();
    if !fresh.is_empty() {
        let _ = std::fs::write(remote_cache_file(store), fresh.join("\n"));
    }
    let _ = std::fs::write(refresh_marker(store), now().to_string());
}

#[cfg(target_os = "android")]
pub async fn maybe_refresh(_store: &Store) {}
