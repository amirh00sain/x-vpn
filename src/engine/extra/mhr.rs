//! MasterHttpRelay (mhrv-rs). Traffic goes to a Google Apps Script you deploy yourself (Code.gs, see the help box);
//! mhrv-rs talks to Google's front IP with a Google SNI. The scanner finds the IP / SNI pair that answers fastest.

use super::{find_bin, free_port, missing, MhrCfg, Proc, Running};
use crate::engine::store::Store;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const HINT: &str = "Build it from the mhrv-rs release (https://github.com/therealaleph/MasterHttpRelayVPN) or set X_VPN_MHRV_RS_BIN.";

/// Google front IPs tried besides whatever www.google.com resolves to.
const KNOWN_IPS: [&str; 4] = ["216.239.38.120", "216.239.38.121", "216.239.38.122", "216.239.38.123"];
/// SNI names that Google serves on the same front.
pub const SNIS: [&str; 5] = ["www.google.com", "drive.google.com", "script.google.com", "mail.google.com", "www.gstatic.com"];

#[derive(Clone, Debug, PartialEq)]
pub struct Best {
    pub ip: IpAddr,
    pub sni: String,
    pub ms: u64,
}

/// Apps Script deployment ids from the text box: full /macros/s/<id>/exec URLs or bare ids, any separator.
pub fn deployment_ids(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(|c: char| c == ',' || c == '\n' || c == ';' || c.is_whitespace()).map(str::trim).filter(|p| !p.is_empty()) {
        let id = match part.find("/macros/s/") {
            Some(i) => {
                let rest = &part[i + "/macros/s/".len()..];
                rest.split('/').next().unwrap_or("").to_string()
            }
            None => part.to_string(),
        };
        if !id.is_empty() && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// The mhrv-rs config (same keys the desktop app writes).
pub fn config(c: &MhrCfg, socks: u16, http: u16) -> Value {
    let ids = deployment_ids(&c.script_ids);
    json!({
        "mode": "apps_script",
        "listen_host": "127.0.0.1",
        "listen_port": http,
        "socks5_port": socks,
        "script_ids": ids,
        "auth_key": c.auth_key.trim(),
        "front_domain": if c.front_domain.trim().is_empty() { "www.google.com" } else { c.front_domain.trim() },
        "google_ip": if c.google_ip.trim().is_empty() { "216.239.38.120" } else { c.google_ip.trim() },
        "verify_ssl": c.verify_ssl,
        "log_level": "info",
        "parallel_relay": 1,
        "block_quic": c.block_quic,
        "block_stun": c.block_stun,
        "tunnel_doh": c.tunnel_doh,
        "block_doh": c.block_doh,
        "fetch_ips_from_api": false,
        "max_ips_to_scan": 20,
    })
}

/// Puts the auth key into the Code.gs script (its `const AUTH_KEY = "...";` line), so the script matches the app.
pub fn script_with_key(script: &str, key: &str) -> String {
    let key: String = key.trim().chars().filter(|c| !matches!(c, '"' | '\'' | '\\' | '\r' | '\n' | '\t')).collect();
    if key.is_empty() {
        return script.to_string();
    }
    script
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("const AUTH_KEY") {
                format!("const AUTH_KEY = \"{key}\";")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn start(store: &Store, c: &MhrCfg, say: crate::engine::Say<'_>) -> Result<Running, String> {
    if deployment_ids(&c.script_ids).is_empty() {
        return Err("Add at least one Apps Script deployment id (MHR tab → Settings).".into());
    }
    if c.auth_key.trim().is_empty() {
        return Err("Enter the AUTH_KEY you set in Code.gs (MHR tab → Settings).".into());
    }
    let bin = find_bin("mhrv-rs").ok_or_else(|| missing("mhrv-rs", HINT))?;
    let socks = free_port()?;
    let http = free_port()?;
    let cfg = store.root().join("mhr-config.json");
    std::fs::write(&cfg, serde_json::to_vec_pretty(&config(c, socks, http)).map_err(|e| e.to_string())?)
        .map_err(|e| format!("Can't write the MHR config ({e})"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600));
    }
    say("Starting MHR…".into());
    let dir = store.root().to_path_buf();
    let args = vec!["-c".to_string(), cfg.display().to_string(), "--no-cert-check".to_string()];
    let envs = vec![("RUST_LOG".to_string(), "info".to_string())];
    let mut proc = Proc::spawn(&bin, &args, &envs, &dir, vec![cfg])?;
    proc.wait_port(socks, "MHR").await?;
    let label = format!("MHR · {}", c.google_ip.trim());
    Ok(Running { name: "MHR", label, port: socks, proc })
}

/// Runs `mhrv-rs --install-cert`: installs the MITM certificate MHR needs for Apps Script mode.
pub async fn install_ca() -> Result<String, String> {
    let bin = find_bin("mhrv-rs").ok_or_else(|| missing("mhrv-rs", HINT))?;
    let out = tokio::process::Command::new(&bin)
        .arg("--install-cert")
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| format!("Can't run mhrv-rs ({e})"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(text.trim().to_string())
    } else {
        Err(text.trim().to_string())
    }
}

/// Finds the fastest Google IP / SNI pair: a real TLS handshake per pair, all of them in parallel.
pub async fn scan() -> Result<Best, String> {
    let mut ips: Vec<IpAddr> = tokio::net::lookup_host("www.google.com:443")
        .await
        .map(|it| it.map(|a| a.ip()).filter(IpAddr::is_ipv4).collect())
        .unwrap_or_default();
    for k in KNOWN_IPS {
        if let Ok(ip) = k.parse::<IpAddr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    let connector = tokio_rustls::TlsConnector::from(crate::engine::opera::tls::std_config());
    let mut set = JoinSet::new();
    for ip in &ips {
        for sni in SNIS {
            let (ip, sni, connector) = (*ip, sni.to_string(), connector.clone());
            set.spawn(async move { (ip, sni.clone(), handshake(ip, &sni, &connector).await) });
        }
    }
    let mut best: Option<Best> = None;
    while let Some(res) = set.join_next().await {
        if let Ok((ip, sni, Some(ms))) = res {
            if best.as_ref().map_or(true, |b| ms < b.ms) {
                best = Some(Best { ip, sni, ms });
            }
        }
    }
    best.ok_or_else(|| "No Google IP answered a TLS handshake. Check the connection and try again.".to_string())
}

async fn handshake(ip: IpAddr, sni: &str, connector: &tokio_rustls::TlsConnector) -> Option<u64> {
    let t = Instant::now();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).ok()?;
    let go = async {
        let tcp = TcpStream::connect((ip, 443)).await?;
        connector.connect(name, tcp).await.map(|_| ())
    };
    match tokio::time::timeout(Duration::from_secs(4), go).await {
        Ok(Ok(())) => Some(t.elapsed().as_millis() as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_ids_take_urls_and_bare_ids() {
        let raw = "https://script.google.com/macros/s/AKfyc111/exec\nAKfyc222, AKfyc111;  AKfyc333";
        assert_eq!(deployment_ids(raw), vec!["AKfyc111", "AKfyc222", "AKfyc333"]);
        assert!(deployment_ids("  \n ,").is_empty());
    }

    #[test]
    fn auth_key_goes_into_code_gs_and_quotes_are_stripped() {
        let src = "x\nconst AUTH_KEY = \"change-me\";\ny";
        let out = script_with_key(src, " my\"key ");
        assert!(out.contains("const AUTH_KEY = \"mykey\";"));
        assert!(!out.contains("change-me"));
        assert_eq!(script_with_key(src, "  "), src);
    }

    #[test]
    fn config_has_the_keys_mhrv_rs_reads() {
        let c = MhrCfg { script_ids: "AKfyc1".into(), auth_key: "k".into(), ..MhrCfg::default() };
        let v = config(&c, 1080, 8085);
        assert_eq!(v["mode"], "apps_script");
        assert_eq!(v["socks5_port"], 1080);
        assert_eq!(v["listen_port"], 8085);
        assert_eq!(v["script_ids"], serde_json::json!(["AKfyc1"]));
        assert_eq!(v["google_ip"], "216.239.38.120");
        assert_eq!(v["front_domain"], "www.google.com");
    }
}
