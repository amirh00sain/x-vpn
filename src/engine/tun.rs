//! TUN mode on desktop. Creating a TUN device and changing routes needs administrator rights, so that part
//! runs in a small elevated helper (`helper/`, tun2proxy inside). This module
//!   * works out which addresses must bypass the tunnel (Tor's own connections to its bridge / guards),
//!   * launches the helper and talks to it over a loopback control socket,
//!   * tests the finished tunnel end to end, and tears it down.
//! Closing the control socket (also when this app crashes) makes the helper restore routes and exit.

use super::{bridges::Bridge, helper, store::Store, tor::Instance, Say};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    process::Child,
    time::{sleep, timeout},
};

pub struct Session {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    _child: Child,
}

fn cidr(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v) => format!("{v}/32"),
        std::net::IpAddr::V6(v) => format!("{v}/128"),
    }
}

/// `host[:port]` of a `key=https://host[:port]/path` token in a bridge line.
fn url_host(line: &str, key: &str) -> Option<String> {
    let v = line.split_whitespace().find_map(|t| t.strip_prefix(key))?;
    let h = v.split("://").nth(1).unwrap_or(v).split('/').next()?;
    Some(h.to_string())
}

async fn resolve(hosts: Vec<String>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        let target = if h.contains(':') { h.clone() } else { format!("{h}:443") };
        let addrs = tokio::net::lookup_host(target.clone())
            .await
            .map_err(|e| format!("Can't resolve {h} ({e})"))?;
        for a in addrs {
            let c = cidr(a.ip());
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    if out.is_empty() {
        Err("no addresses to keep outside the tunnel".into())
    } else {
        Ok(out)
    }
}

/// Addresses Tor itself talks to. They must keep using the normal route, otherwise Tor's traffic would
/// enter the tunnel, reach our SOCKS port and loop. Computed while Tor is up and the tunnel is not.
pub async fn bypass_list(bridge: &Option<Bridge>, inst: &Instance) -> Result<Vec<String>, String> {
    let Some(b) = bridge else {
        return inst
            .guard_ips()
            .await
            .map_err(|e| format!("Can't tell which relays Tor uses, so TUN can't keep them outside the tunnel ({e})"));
    };
    match b.transport.as_str() {
        "vanilla" | "obfs4" | "scramblesuit" => {
            let t = b.probe_target().ok_or("the bridge line has no address")?;
            let sa: std::net::SocketAddr = t.parse().map_err(|_| format!("bad bridge address {t}"))?;
            Ok(vec![cidr(sa.ip())])
        }
        "webtunnel" => resolve(url_host(&b.line, "url=").into_iter().collect()).await,
        "meek_lite" => {
            let hosts: Vec<String> = [url_host(&b.line, "url="), url_host(&b.line, "front=")].into_iter().flatten().collect();
            resolve(hosts).await
        }
        t => Err(format!("{t} can't be kept outside a TUN tunnel on desktop — use the system proxy mode")),
    }
}

fn token() -> String {
    use std::{
        collections::hash_map::RandomState,
        hash::{BuildHasher, Hasher},
    };
    let mut s = String::new();
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i ^ u64::from(std::process::id()));
        s.push_str(&format!("{:016x}", h.finish()));
    }
    s
}

async fn probe() -> Result<bool, String> {
    let e = |x: std::io::Error| x.to_string();
    // Plain system name resolution + connect: DNS goes to the helper's virtual DNS, the stream through
    // the tunnel to Tor's SOCKS port, so this only succeeds when the whole path works.
    let mut s = TcpStream::connect("check.torproject.org:80").await.map_err(e)?;
    s.write_all(b"GET /api/ip HTTP/1.1\r\nHost: check.torproject.org\r\nConnection: close\r\n\r\n")
        .await
        .map_err(e)?;
    let mut body = Vec::new();
    (&mut s).take(16 * 1024).read_to_end(&mut body).await.map_err(e)?;
    Ok(String::from_utf8_lossy(&body).replace(' ', "").contains("\"IsTor\":true"))
}

async fn selftest() -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last = String::from("no answer");
    while Instant::now() < deadline {
        match timeout(Duration::from_secs(20), probe()).await {
            Ok(Ok(true)) => return Ok(()),
            Ok(Ok(false)) => last = "the check page says traffic isn't going through Tor".into(),
            Ok(Err(e)) => last = e,
            Err(_) => last = "timed out".into(),
        }
        sleep(Duration::from_secs(2)).await;
    }
    Err(format!("The tunnel is up but traffic isn't reaching Tor ({last})"))
}

pub async fn start(socks_port: u16, bypass: &[String], store: &Store, say: Say<'_>) -> Result<Session, String> {
    let helper_path = helper::locate(store.root())?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let token = token();

    let mut args: Vec<String> = vec![
        "--control".into(),
        addr.to_string(),
        "--token".into(),
        token.clone(),
        "--socks".into(),
        socks_port.to_string(),
    ];
    for b in bypass {
        args.push("--bypass".into());
        args.push(b.clone());
    }

    say("Waiting for administrator permission…".into());
    let mut child = helper::spawn_elevated(&helper_path, &args)?;

    // Wait for the helper to call back (the user may take a while to answer the prompt).
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut child_done = false;
    let (mut r, w) = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            a = timeout(left, listener.accept()) => {
                let s = match a {
                    Ok(Ok((s, _))) => s,
                    Ok(Err(e)) => return Err(e.to_string()),
                    Err(_) => return Err("Timed out waiting for the administrator prompt".into()),
                };
                let (rd, wr) = s.into_split();
                let mut rd = BufReader::new(rd);
                let mut line = String::new();
                let got = timeout(Duration::from_secs(5), rd.read_line(&mut line)).await;
                if matches!(got, Ok(Ok(n)) if n > 0) && line.trim() == format!("HELLO {token}") {
                    break (rd, wr);
                }
            }
            st = child.wait(), if !child_done => {
                child_done = true;
                let ok = matches!(&st, Ok(s) if s.success());
                // pkexec only exits when the helper does; PowerShell exits right after launching it
                if !ok || cfg!(unix) {
                    return Err("Administrator permission was denied, or the TUN helper couldn't start".into());
                }
            }
        }
    };

    say("Setting up the tunnel…".into());
    let mut line = String::new();
    match timeout(Duration::from_secs(60), r.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => {}
        _ => return Err("The TUN helper didn't answer".into()),
    }
    let line = line.trim().to_string();
    if let Some(m) = line.strip_prefix("ERR ") {
        return Err(format!("TUN setup failed: {m}"));
    }
    if line != "READY" {
        return Err(format!("Unexpected answer from the TUN helper: {line}"));
    }

    let session = Session { r, w, _child: child };
    say("Testing the tunnel…".into());
    if let Err(e) = selftest().await {
        stop(session).await;
        return Err(e);
    }
    Ok(session)
}

/// Asks the helper to restore routes/DNS and waits (bounded) for its goodbye.
pub async fn stop(mut s: Session) {
    let _ = s.w.write_all(b"STOP\n").await;
    let _ = s.w.flush().await;
    let wait = async {
        let mut line = String::new();
        loop {
            line.clear();
            match s.r.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line.trim() == "BYE" {
                        break;
                    }
                }
            }
        }
    };
    let _ = timeout(Duration::from_secs(15), wait).await;
}
