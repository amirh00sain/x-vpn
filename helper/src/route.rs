//! Host routes added while the tunnel runs. tun2proxy only keeps the `--bypass` addresses it was started with
//! outside the tunnel; an engine that turns to a new server later (fail-over, a new Opera endpoint, a new Tor
//! guard) would loop into the tunnel. The app notices such addresses and sends `BYPASS <ip>`: the helper adds a
//! host route over the gateway that was the default one BEFORE the tunnel came up, and removes it again at the end.
//! IPv4 only (IPv6 is blocked while the tunnel runs, see guard.rs).

use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

#[derive(Clone, Debug)]
pub struct Gw {
    /// Next hop (None for a point-to-point link such as ppp).
    via: Option<String>,
    /// Interface name (Linux) or index (Windows).
    dev: String,
}

fn run(bin: &str, args: &[&str]) -> bool {
    let mut c = Command::new(bin);
    c.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.status().map(|s| s.success()).unwrap_or(false)
}

/// `1.2.3.4` or `1.2.3.4/32` -> the address and the prefix length. IPv6 and anything odd give None.
fn parse(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, p) = match cidr.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok()?),
        None => (cidr, 32),
    };
    if p > 32 {
        return None;
    }
    Some((a.parse().ok()?, p))
}

/// The default route as it is now. Call before tun2proxy changes the routes.
#[cfg(target_os = "linux")]
pub fn default_gateway() -> Option<Gw> {
    let out = Command::new("ip").args(["-4", "route", "show", "default"]).output().ok()?;
    for l in String::from_utf8_lossy(&out.stdout).lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let at = |k: &str| f.iter().position(|x| *x == k).and_then(|i| f.get(i + 1)).map(|s| s.to_string());
        if let Some(dev) = at("dev") {
            if dev != "xvpn0" {
                return Some(Gw { via: at("via"), dev });
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn add(gw: &Gw, cidr: &str) -> bool {
    let Some((ip, p)) = parse(cidr) else { return false };
    let dst = format!("{ip}/{p}");
    let mut a = vec!["route", "replace", dst.as_str()];
    if let Some(v) = gw.via.as_deref() {
        a.extend(["via", v]);
    }
    a.extend(["dev", gw.dev.as_str()]);
    run("ip", &a)
}

#[cfg(target_os = "linux")]
pub fn del(gw: &Gw, cidr: &str) {
    let Some((ip, p)) = parse(cidr) else { return };
    let dst = format!("{ip}/{p}");
    let mut a = vec!["route", "del", dst.as_str()];
    if let Some(v) = gw.via.as_deref() {
        a.extend(["via", v]);
    }
    a.extend(["dev", gw.dev.as_str()]);
    let _ = run("ip", &a);
}

#[cfg(windows)]
pub fn default_gateway() -> Option<Gw> {
    use std::os::windows::process::CommandExt;
    let script = "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | \
        Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1 | \
        ForEach-Object { \"$($_.NextHop) $($_.InterfaceIndex)\" }";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    let t = String::from_utf8_lossy(&out.stdout);
    let mut it = t.split_whitespace();
    let (via, idx) = (it.next()?, it.next()?);
    via.parse::<Ipv4Addr>().ok()?;
    idx.parse::<u32>().ok()?;
    Some(Gw { via: Some(via.to_string()), dev: idx.to_string() })
}

#[cfg(windows)]
fn mask(p: u8) -> Ipv4Addr {
    Ipv4Addr::from(if p == 0 { 0 } else { u32::MAX << (32 - p as u32) })
}

#[cfg(windows)]
pub fn add(gw: &Gw, cidr: &str) -> bool {
    let Some((ip, p)) = parse(cidr) else { return false };
    let Some(via) = gw.via.as_deref() else { return false };
    run("route", &["add", &ip.to_string(), "mask", &mask(p).to_string(), via, "metric", "3", "if", &gw.dev])
}

#[cfg(windows)]
pub fn del(_gw: &Gw, cidr: &str) {
    let Some((ip, p)) = parse(cidr) else { return };
    let _ = run("route", &["delete", &ip.to_string(), "mask", &mask(p).to_string()]);
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn default_gateway() -> Option<Gw> {
    None
}
#[cfg(not(any(target_os = "linux", windows)))]
pub fn add(_: &Gw, _: &str) -> bool {
    false
}
#[cfg(not(any(target_os = "linux", windows)))]
pub fn del(_: &Gw, _: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_and_prefixes() {
        assert_eq!(parse("1.2.3.4"), Some(("1.2.3.4".parse().unwrap(), 32)));
        assert_eq!(parse("10.0.0.0/8"), Some(("10.0.0.0".parse().unwrap(), 8)));
        assert_eq!(parse("2001:db8::1/128"), None);
        assert_eq!(parse("1.2.3.4/33"), None);
        assert_eq!(parse("1.2.3.4; rm -rf"), None);
    }
}
