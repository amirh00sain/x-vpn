//! Changes the system DNS of the default network interface.
//!
//! * Windows: `netsh interface ip set dns` run in an elevated PowerShell (the UAC prompt asks for permission).
//! * Linux: `resolvectl` (systemd-resolved) run through `pkexec` (asks for the password).
//! * Android and other systems: not done here. On Android the VPN sets its own DNS, so the box only shows it.
//!
//! The servers are checked as IP addresses before anything runs, so nothing from the text box reaches a command.

use std::net::IpAddr;

/// Quick choices. An empty list means "automatic": the DNS the network gives.
pub const PRESETS: [(&str, &[&str]); 4] = [
    ("Cloudflare", &["1.1.1.1", "1.0.0.1"]),
    ("Google", &["8.8.8.8", "8.8.4.4"]),
    ("Quad9", &["9.9.9.9", "149.112.112.112"]),
    ("Automatic", &[]),
];

/// Reads the servers from a text box: comma or space separated IP addresses.
pub fn parse_servers(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()) {
        match part.parse::<IpAddr>() {
            Ok(ip) => out.push(ip.to_string()),
            Err(_) => return Err(format!("\"{part}\" is not an IP address")),
        }
    }
    if out.len() > 4 {
        return Err("At most four servers".into());
    }
    Ok(out)
}

/// Applies `servers` to the default interface; an empty list hands DNS back to the network.
pub fn apply(servers: &[String]) -> Result<String, String> {
    for s in servers {
        if s.parse::<IpAddr>().is_err() {
            return Err(format!("\"{s}\" is not an IP address"));
        }
    }
    platform_apply(servers)
}

#[cfg(windows)]
fn platform_apply(servers: &[String]) -> Result<String, String> {
    // The adapter of the default route, then netsh for it.
    let pick = "$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1; $a=($r | Get-NetAdapter).Name; ";
    let inner = if servers.is_empty() {
        format!("{pick}netsh interface ip set dns name=\"$a\" dhcp")
    } else {
        let mut s = format!("{pick}netsh interface ip set dns name=\"$a\" static {} primary; ", servers[0]);
        for (i, ip) in servers.iter().enumerate().skip(1) {
            s += &format!("netsh interface ip add dns name=\"$a\" {ip} index={}; ", i + 1);
        }
        s
    };
    // The elevated part runs as its own PowerShell, given as base64 (no quoting problems on the way).
    let outer = format!(
        "Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{}'",
        ps_encode(&inner)
    );
    use std::os::windows::process::CommandExt;
    let st = std::process::Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &ps_encode(&outer)])
        .creation_flags(0x0800_0000)
        .status()
        .map_err(|e| format!("Can't run PowerShell ({e})"))?;
    if st.success() {
        Ok(if servers.is_empty() { "DNS set back to automatic".into() } else { "DNS changed".into() })
    } else {
        Err("Windows didn't allow the change (administrator permission was refused or the command failed)".into())
    }
}

#[cfg(windows)]
fn ps_encode(script: &str) -> String {
    use base64::Engine as _;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(target_os = "linux")]
fn platform_apply(servers: &[String]) -> Result<String, String> {
    use std::process::Command;
    let iface = default_iface().ok_or("No default network interface was found")?;
    let steps: Vec<Vec<String>> = if servers.is_empty() {
        vec![vec!["resolvectl".into(), "revert".into(), iface.clone()]]
    } else {
        let mut dns = vec!["resolvectl".to_string(), "dns".into(), iface.clone()];
        dns.extend(servers.iter().cloned());
        // Without "~." the interface's servers are only used for its own domains, so the whole DNS path is set.
        vec![dns, vec!["resolvectl".into(), "domain".into(), iface.clone(), "~.".into()]]
    };
    for step in steps {
        let st = Command::new("pkexec")
            .args(&step)
            .status()
            .map_err(|_| "pkexec is not installed (polkit). Set the DNS in the network settings instead.".to_string())?;
        if !st.success() {
            return Err("The change was refused, or systemd-resolved is not running".into());
        }
    }
    Ok(if servers.is_empty() { "DNS set back to automatic".into() } else { "DNS changed".into() })
}

/// The interface of the default route: the line of /proc/net/route whose destination is 0.0.0.0.
#[cfg(target_os = "linux")]
fn default_iface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    text.lines().skip(1).find_map(|l| {
        let mut f = l.split_whitespace();
        let iface = f.next()?;
        let dest = f.next()?;
        (dest == "00000000").then(|| iface.to_string())
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_apply(_: &[String]) -> Result<String, String> {
    Err("Changing the system DNS is not available on this system".into())
}
