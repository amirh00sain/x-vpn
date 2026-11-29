//! Connect state machine shared by desktop and Android: find a route to Tor, verify it.
//!
//!   0. retry the last route that worked (cached consensus -> fast)
//!   1. fresh bridges from the circumvention API (6 s, desktop only), then every bridge source
//!   2. probe all bridges in parallel (TCP), fastest first
//!   3. race one Tor per transport; the first to reach 100% wins
//!   4. snowflake / meek as the slower last resort
//!
//! `restrict` is set for desktop TUN mode: there Tor's own traffic can only be kept out of the tunnel by
//! destination IP, which is impossible for Snowflake (random WebRTC peers), so it is never tried.

use super::{
    bridges::{self, Bridge},
    moat, socks,
    store::Store,
    tor::{self, Instance, Paths},
    Say,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use tokio::time::sleep;

pub fn label(b: &Option<Bridge>) -> String {
    b.as_ref().map(|b| b.transport.clone()).unwrap_or_else(|| "direct".into())
}

fn save(store: &Store, b: &Option<Bridge>) {
    store.save_last_route(&b.as_ref().map(|b| b.line.clone()).unwrap_or_else(|| "direct".into()));
}

/// Returns the running Tor and the bridge it uses (`None` = direct).
pub async fn bootstrap(
    paths: &Paths,
    store: &Store,
    bundle_dir: Option<&Path>,
    restrict: bool,
    say: Say<'_>,
) -> Result<(Instance, Option<Bridge>), String> {
    // Stage 0: the route that worked last time.
    if let Some(last) = store.last_route() {
        let bridge = if last == "direct" { None } else { Bridge::parse(&last) };
        let skip = restrict && bridge.as_ref().map_or(false, |b| b.transport == "snowflake");
        if !skip && (last == "direct" || bridge.is_some()) {
            say("Trying the last route that worked…".into());
            if let Some(won) = race(paths, store, vec![bridge], Duration::from_secs(25), say).await {
                return Ok(won);
            }
        }
    }

    // Stage 1: bridges. Ask the Tor Project for fresh ones first (often blocked -> short timeout; the
    // cache that a previous successful run filled through Tor is used either way).
    say("Asking the Tor Project for fresh bridges…".into());
    if let Ok(lines) = moat::fetch(None, Duration::from_secs(6)).await {
        store.save_moat(&lines);
    }
    let all = store.load_bridges(bundle_dir);
    if all.is_empty() {
        say("No bridges configured — trying Tor directly…".into());
        return match race(paths, store, vec![None], Duration::from_secs(30), say).await {
            Some((i, b)) => {
                save(store, &b);
                Ok((i, b))
            }
            None => Err("Tor can't connect directly and no bridges are available. Add some to bridges.txt (see README)".into()),
        };
    }

    // Stage 2: probe in parallel.
    let (probeable, blind): (Vec<Bridge>, Vec<Bridge>) = all.into_iter().partition(|b| b.probe_target().is_some());
    let probeable: Vec<Bridge> = probeable.into_iter().take(80).collect();
    say(format!("Testing {} bridges…", probeable.len()));
    let alive = bridges::probe(probeable, Duration::from_secs(4)).await;

    // Group by transport, fastest first inside each group.
    let mut by: Vec<(String, Vec<Bridge>)> = Vec::new();
    for (b, _) in alive {
        match by.iter_mut().find(|(t, _)| *t == b.transport) {
            Some((_, v)) => v.push(b),
            None => by.push((b.transport.clone(), vec![b])),
        }
    }

    // Stage 3: race one Tor per transport; round n uses each transport's n-th best bridge.
    for round in 0..3 {
        let batch: Vec<Option<Bridge>> = by.iter().filter_map(|(_, v)| v.get(round).cloned()).map(Some).collect();
        if batch.is_empty() {
            break;
        }
        say(format!("Racing {} transport(s), round {}…", batch.len(), round + 1));
        if let Some((i, b)) = race(paths, store, batch, Duration::from_secs(30), say).await {
            save(store, &b);
            return Ok((i, b));
        }
    }

    // Stage 4: snowflake / meek — slower, but harder to block.
    let mut seen: Vec<String> = Vec::new();
    let batch: Vec<Option<Bridge>> = blind
        .into_iter()
        .filter(|b| !(restrict && b.transport == "snowflake"))
        .filter(|b| {
            if seen.contains(&b.transport) {
                false
            } else {
                seen.push(b.transport.clone());
                true
            }
        })
        .map(Some)
        .collect();
    if !batch.is_empty() {
        say("Trying Snowflake / Meek (slower)…".into());
        if let Some((i, b)) = race(paths, store, batch, Duration::from_secs(60), say).await {
            save(store, &b);
            return Ok((i, b));
        }
    }

    let hint = if paths.lyrebird.is_none() { " (lyrebird/obfs4proxy not found)" } else { "" };
    let why = if restrict { " TUN mode can't use Snowflake — add obfs4/webtunnel bridges or use the system proxy." } else { "" };
    Err(format!("No route worked{hint}. Try adding fresh bridges to bridges.txt.{why}"))
}

/// Starts one Tor per candidate (each its own data dir + SOCKS port) and returns the first that reaches
/// 100%. Every loser is killed and awaited before this returns.
/// Candidates in one call must have different transports (they share data dirs by transport).
async fn race(
    paths: &Paths,
    store: &Store,
    cands: Vec<Option<Bridge>>,
    limit: Duration,
    say: Say<'_>,
) -> Option<(Instance, Option<Bridge>)> {
    let mut live: Vec<(Instance, Option<Bridge>)> = Vec::new();
    for c in cands {
        let name = label(&c);
        if let Ok(i) = tor::start(paths, &store.data_dir(&name), c.as_ref()) {
            live.push((i, c));
        }
    }

    let deadline = Instant::now() + limit;
    let mut winner = None;
    while !live.is_empty() && Instant::now() < deadline {
        if let Some(k) = live.iter().position(|(i, _)| i.pct() >= 100) {
            winner = Some(live.swap_remove(k));
            break;
        }
        let mut k = 0;
        while k < live.len() {
            if live[k].0.alive() {
                k += 1;
            } else {
                live.swap_remove(k);
            }
        }
        let best = live.iter().map(|(i, _)| i.pct()).max().unwrap_or(0);
        say(format!("Bootstrapping… {best}%"));
        sleep(Duration::from_millis(300)).await;
    }
    for (i, _) in live {
        i.stop().await;
    }
    winner
}

/// Opens a stream through Tor's SOCKS port; a slow first circuit gets up to two NEWNYMs.
/// `Err` means "Tor is up but the check page says it isn't Tor" — the caller stops the instance.
pub async fn verify(inst: &Instance, route: &str, say: Say<'_>) -> Result<String, String> {
    let port = inst.socks_port;
    say("Checking the connection…".into());
    let mut res = socks::check(port).await;
    for _ in 0..2 {
        let slow = matches!(&res, Ok((l, true)) if *l > Duration::from_secs(6));
        if !slow {
            break;
        }
        say("Slow circuit — asking Tor for a new one…".into());
        if inst.newnym().await.is_err() {
            break;
        }
        sleep(Duration::from_secs(2)).await;
        if let Ok((l2, true)) = socks::check(port).await {
            let better = matches!(&res, Ok((l1, _)) if l2 < *l1);
            if better {
                res = Ok((l2, true));
            }
        }
    }
    match res {
        Ok((lat, true)) => Ok(format!("Tor via {route} · {} ms", lat.as_millis())),
        Ok((_, false)) => Err("Tor started, but the check page says traffic isn't going through Tor".into()),
        // Bootstrapped to 100% but the check page was unreachable: not fatal.
        Err(_) => Ok(format!("Tor via {route}")),
    }
}
