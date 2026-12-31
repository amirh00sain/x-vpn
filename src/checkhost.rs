//! check-host.net: asks monitoring nodes in many countries whether they can reach an address, and reports the share of
//! working checks per country.
//!
//! The requests go out directly from this computer (not through the tunnel): the question is whether the exit address
//! answers from outside. The response shapes follow the public API (check-ping and check-result); if the service
//! changes them, the box shows the error instead of guessing.

use crate::engine;
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

const API: &str = "https://check-host.net";

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    /// Two-letter country code, upper case.
    pub code: String,
    pub name: String,
    /// Checks that got an answer, and all checks, for this country.
    pub ok: usize,
    pub total: usize,
}

impl Row {
    pub fn pct(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.ok as f64 * 100.0 / self.total as f64
        }
    }
}

/// node name -> (country code, country name)
type Nodes = BTreeMap<String, (String, String)>;

/// Asks the nodes about `target` (an address or a name) and waits for the answers, up to about 30 seconds.
pub async fn run(target: &str) -> Result<Vec<Row>, String> {
    if target.is_empty() || !target.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':') {
        return Err("Not a valid address".into());
    }
    let start = engine::probe_json(
        format!("{API}/check-ping?host={target}&max_nodes=40"),
        true,
        Duration::from_secs(20),
    )
    .await?;
    let (id, nodes) = parse_start(&start)?;
    let mut rows = Vec::new();
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let text = engine::probe_json(format!("{API}/check-result/{id}"), true, Duration::from_secs(20)).await?;
        let (r, pending) = parse_result(&text, &nodes)?;
        rows = r;
        if pending == 0 {
            break;
        }
    }
    if rows.is_empty() {
        return Err("No node answered".into());
    }
    Ok(rows)
}

/// The request id, and the nodes that were asked.
fn parse_start(text: &str) -> Result<(String, Nodes), String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "check-host sent no readable answer".to_string())?;
    if v["ok"].as_i64() == Some(0) {
        return Err("check-host refused the request (limit reached?)".into());
    }
    let id = v["request_id"].as_str().ok_or("check-host sent no request id")?.to_string();
    let mut nodes = Nodes::new();
    if let Some(obj) = v["nodes"].as_object() {
        for (name, info) in obj {
            // Each node: [country code, country name, city, ...]. Without it, the code comes from the node name.
            let code = info
                .get(0)
                .and_then(|x| x.as_str())
                .filter(|c| c.len() == 2)
                .map(|c| c.to_ascii_uppercase())
                .unwrap_or_else(|| name.chars().take(2).collect::<String>().to_ascii_uppercase());
            let country = info.get(1).and_then(|x| x.as_str()).unwrap_or(code.as_str()).to_string();
            nodes.insert(name.clone(), (code, country));
        }
    }
    if nodes.is_empty() {
        return Err("check-host has no nodes available".into());
    }
    Ok((id, nodes))
}

/// Per-country rows from one result poll, and how many nodes have not answered yet.
fn parse_result(text: &str, nodes: &Nodes) -> Result<(Vec<Row>, usize), String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "check-host sent no readable result".to_string())?;
    let obj = v.as_object().ok_or("check-host sent no result list")?;
    let mut agg: BTreeMap<String, (String, usize, usize)> = BTreeMap::new();
    let mut pending = 0;
    for (name, (code, country)) in nodes {
        let pings = match obj.get(name) {
            Some(Value::Array(p)) if !p.is_empty() => p,
            _ => {
                pending += 1;
                continue;
            }
        };
        // A check answered "OK" (ping) or 1 (http and the others, see the API docs).
        let ok = pings
            .iter()
            .filter(|p| match p.get(0) {
                Some(Value::String(x)) => x == "OK",
                Some(Value::Number(n)) => n.as_i64() == Some(1),
                _ => false,
            })
            .count();
        let e = agg.entry(code.clone()).or_insert_with(|| (country.clone(), 0, 0));
        e.1 += ok;
        e.2 += pings.len();
    }
    let mut rows: Vec<Row> = agg
        .into_iter()
        .map(|(code, (name, ok, total))| Row { code, name, ok, total })
        .collect();
    rows.sort_by(|a, b| b.pct().partial_cmp(&a.pct()).unwrap_or(std::cmp::Ordering::Equal).then(a.code.cmp(&b.code)));
    Ok((rows, pending))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_ok_checks_per_country() {
        let mut nodes = Nodes::new();
        nodes.insert("ir1.node.check-host.net".into(), ("IR".into(), "Iran".into()));
        nodes.insert("ir2.node.check-host.net".into(), ("IR".into(), "Iran".into()));
        nodes.insert("de1.node.check-host.net".into(), ("DE".into(), "Germany".into()));
        let text = r#"{"ir1.node.check-host.net":[["OK",0.1,"1.2.3.4"],["TIMEOUT"]],"ir2.node.check-host.net":[["OK",0.2,"1.2.3.4"],["OK",0.2,"1.2.3.4"]],"de1.node.check-host.net":null}"#;
        let (rows, pending) = parse_result(text, &nodes).unwrap();
        assert_eq!(pending, 1);
        let ir = rows.iter().find(|r| r.code == "IR").unwrap();
        assert_eq!((ir.ok, ir.total), (3, 4));
        assert!((ir.pct() - 75.0).abs() < 1e-9);
    }
}
