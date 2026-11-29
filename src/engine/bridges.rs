//! Bridge lines: parsing and the parallel "which ones even answer" probe.

use std::time::{Duration, Instant};
use tokio::{net::TcpStream, task::JoinSet, time::timeout};

#[derive(Clone, Debug)]
pub struct Bridge {
    /// "obfs4", "webtunnel", "snowflake", "meek_lite", or "vanilla" (plain `IP:port FINGERPRINT`).
    pub transport: String,
    /// The line exactly as Tor wants it after `Bridge `.
    pub line: String,
}

impl Bridge {
    pub fn parse(raw: &str) -> Option<Self> {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            return None;
        }
        let l = l.strip_prefix("Bridge ").map(str::trim).unwrap_or(l);
        let first = l.split_whitespace().next()?;
        // Transport names never contain ':'; an address (v4 or [v6]) always does.
        let transport = if first.contains(':') { "vanilla".to_string() } else { first.to_ascii_lowercase() };
        Some(Self { transport, line: l.to_string() })
    }

    /// Where a plain TCP probe makes sense. Snowflake / meek have nothing to probe, and webtunnel
    /// lines carry a placeholder IP, so for those we look at the host in `url=`.
    pub fn probe_target(&self) -> Option<String> {
        match self.transport.as_str() {
            "vanilla" => self.line.split_whitespace().next().map(str::to_string),
            "obfs4" | "scramblesuit" => self.line.split_whitespace().nth(1).map(str::to_string),
            "webtunnel" => {
                let url = self.line.split_whitespace().find_map(|t| t.strip_prefix("url="))?;
                let host = url.split("://").nth(1)?.split('/').next()?;
                Some(if host.contains(':') { host.to_string() } else { format!("{host}:443") })
            }
            _ => None,
        }
    }
}

/// TCP-connect to every candidate at once; keep the ones that answered, fastest first.
/// (This does not do the obfs4 handshake — a bridge that answers TCP can still fail later.)
pub async fn probe(cands: Vec<Bridge>, per: Duration) -> Vec<(Bridge, Duration)> {
    let mut set = JoinSet::new();
    for b in cands {
        let Some(target) = b.probe_target() else { continue };
        set.spawn(async move {
            let t = Instant::now();
            let ok = matches!(timeout(per, TcpStream::connect(target)).await, Ok(Ok(_)));
            (b, ok.then(|| t.elapsed()))
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok((b, Some(d))) = r {
            out.push((b, d));
        }
    }
    out.sort_by_key(|(_, d)| *d);
    out
}
