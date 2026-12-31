//! Route to a target: runs the system's own tool (`traceroute` on Linux, `tracert` on Windows) and reads every hop with
//! its address and time. Not available on Android.
//!
//! The route is the system's route. In proxy mode the traffic goes to the local proxy first, so the hops show the
//! network path from this computer, not the path inside the tunnel.

use std::net::IpAddr;

#[derive(Clone, PartialEq, Debug)]
pub struct Hop {
    pub n: u32,
    /// None = no reply from this hop (a `*` line).
    pub ip: Option<String>,
    /// Round-trip time in milliseconds.
    pub rtt: Option<f64>,
}

/// A host name or an address, no options: the value is passed as one argument, never through a shell.
pub fn valid_target(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 253
        && !t.starts_with('-')
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
}

/// Reads the output of traceroute / tracert. Lines that do not start with a hop number are skipped (headers,
/// footers, error text).
pub fn parse(text: &str) -> Vec<Hop> {
    let mut out = Vec::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let Some(n) = toks.first().and_then(|t| t.parse::<u32>().ok()) else {
            continue;
        };
        let ip = toks.iter().skip(1).find(|t| t.parse::<IpAddr>().is_ok()).map(|s| s.to_string());
        // Windows writes "<1 ms" for very short times, so the "<" is dropped before reading the number.
        let rtt = toks.windows(2).find_map(|w| {
            if w[1] == "ms" {
                w[0].trim_start_matches('<').parse::<f64>().ok()
            } else {
                None
            }
        });
        out.push(Hop { n, ip, rtt });
    }
    out
}

/// Shown when the tool is missing on Linux: the install command for the common distributions.
const NOT_INSTALLED: &str = "traceroute is not installed. Install it: Debian/Ubuntu: sudo apt install traceroute · Fedora: sudo dnf install traceroute · Arch: sudo pacman -S traceroute · openSUSE: sudo zypper install traceroute";

/// Runs the tool and returns its hops. Blocks until the tool is done (up to about a minute).
#[cfg(any(windows, target_os = "linux"))]
pub fn run(target: &str) -> Result<Vec<Hop>, String> {
    if !valid_target(target) {
        return Err("Not a valid address or name".into());
    }
    let mut cmd = if cfg!(windows) {
        let mut c = std::process::Command::new("tracert");
        c.args(["-d", "-h", "20", "-w", "1000", target]);
        c
    } else {
        let mut c = std::process::Command::new("traceroute");
        c.args(["-n", "-q", "1", "-w", "2", "-m", "20", target]);
        c
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window for the child process.
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| {
        if cfg!(windows) {
            format!("Can't run tracert ({e})")
        } else if e.kind() == std::io::ErrorKind::NotFound {
            NOT_INSTALLED.to_string()
        } else {
            format!("Can't run traceroute ({e})")
        }
    })?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let hops = parse(&text);
    if hops.is_empty() {
        let first = text.lines().next().unwrap_or("").trim().to_string();
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if !err.is_empty() {
            err
        } else if !first.is_empty() {
            first
        } else {
            "No route found".into()
        });
    }
    Ok(hops)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn run(_: &str) -> Result<Vec<Hop>, String> {
    Err("Route tracing is not available on this system".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_traceroute() {
        let t = "traceroute to 8.8.8.8 (8.8.8.8), 20 hops max\n 1  192.168.1.1  1.234 ms\n 2  * \n 3  10.0.0.1  12.5 ms\n";
        let h = parse(t);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(h[1].ip, None);
        assert_eq!(h[2].rtt, Some(12.5));
    }

    #[test]
    fn parses_windows_tracert() {
        let t = "Tracing route to dns.google [8.8.8.8]\n  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n  2     *        *        *     Request timed out.\n  3    12 ms    11 ms    13 ms  10.0.0.1\n";
        let h = parse(t);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].rtt, Some(1.0));
        assert_eq!(h[1].ip, None);
        assert_eq!(h[2].ip.as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn rejects_option_like_targets() {
        assert!(!valid_target("-f"));
        assert!(!valid_target("a b"));
        assert!(valid_target("8.8.8.8"));
    }
}
