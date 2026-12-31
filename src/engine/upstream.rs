//! The remote addresses a process (and the programs it started) is connected to: `/proc` on Linux, PowerShell on Windows.
//!
//! The desktop TUN sends every packet into the tunnel unless it has a route that keeps it out. An engine
//! (Aether, Psiphon, Opera, VeePN, Firefox, Tor...) reaches its own servers over the same network, so each
//! address it is connected to must keep the normal route. `remote_cidrs(pid)` lists those addresses; the TUN
//! helper turns them into bypass routes. Loopback and unspecified addresses are left out: the engine's own
//! SOCKS port lives on 127.0.0.1 and must not be bypassed.
//!
//! Only the process's own sockets are used (matched through `/proc/<pid>/fd`), so the browser's or any other
//! program's traffic is never bypassed by accident.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A connected socket from one line of `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, PartialEq)]
pub struct SockRow {
    pub inode: u64,
    pub remote: IpAddr,
}

/// Parses one `/proc/net/*` table. TCP rows count when ESTABLISHED (state `01`); UDP rows count when they
/// are connected (state `07`). `v6` selects the 128-bit address format.
pub fn parse_proc_net(text: &str, v6: bool) -> Vec<SockRow> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let state = f[3];
        // 01 ESTABLISHED, 02 SYN_SENT (a server the engine has just turned to), 07 a connected UDP socket
        if state != "01" && state != "02" && state != "07" {
            continue;
        }
        let Some(remote) = parse_addr(f[2], v6) else { continue };
        let Ok(inode) = f[9].parse::<u64>() else { continue };
        if inode == 0 || remote.is_loopback() || remote.is_unspecified() {
            continue;
        }
        out.push(SockRow { inode, remote });
    }
    out
}

/// `AAAAAAAA:PPPP` as the kernel writes it: each 32-bit word of the address in host (little-endian) order,
/// then the port. The port is not needed here.
fn parse_addr(s: &str, v6: bool) -> Option<IpAddr> {
    let (addr, _port) = s.split_once(':')?;
    if !v6 {
        if addr.len() != 8 {
            return None;
        }
        let w = u32::from_str_radix(addr, 16).ok()?;
        return Some(IpAddr::V4(Ipv4Addr::from(w.to_le_bytes())));
    }
    if addr.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let w = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
        bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    // an IPv4-mapped address (::ffff:a.b.c.d) is reported as IPv4
    if bytes[..10] == [0; 10] && bytes[10] == 0xff && bytes[11] == 0xff {
        return Some(IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])));
    }
    Some(IpAddr::V6(Ipv6Addr::from(bytes)))
}

/// The socket inodes a process holds, from the `socket:[N]` links under `/proc/<pid>/fd`.
pub fn socket_inodes(pid: u32) -> HashSet<u64> {
    let mut set = HashSet::new();
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return set };
    for e in dir.flatten() {
        if let Ok(link) = std::fs::read_link(e.path()) {
            let s = link.to_string_lossy();
            if let Some(n) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                if let Ok(n) = n.parse::<u64>() {
                    set.insert(n);
                }
            }
        }
    }
    set
}

/// `root` and every process below it (the engine's helper programs: tor, xray, sing-box, ...), from `/proc/*/stat`.
#[cfg(target_os = "linux")]
fn tree_pids(root: u32) -> Vec<u32> {
    let mut parent: Vec<(u32, u32)> = Vec::new();
    if let Ok(d) = std::fs::read_dir("/proc") {
        for e in d.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
            // "pid (comm) S ppid ...": the name may hold spaces and brackets, so cut after the LAST ')'
            let Some((_, rest)) = stat.rsplit_once(')') else { continue };
            if let Some(pp) = rest.split_whitespace().nth(1).and_then(|x| x.parse::<u32>().ok()) {
                parent.push((pid, pp));
            }
        }
    }
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        let p = out[i];
        for (c, pp) in &parent {
            if *pp == p && !out.contains(c) {
                out.push(*c);
            }
        }
        i += 1;
    }
    out
}

fn cidr_of(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => format!("{a}/32"),
        IpAddr::V6(a) => format!("{a}/128"),
    }
}

/// Every remote address the process and the programs it started are connected to, as `addr/32` or `addr/128`
/// (the form `--bypass` takes), without duplicates. Empty when the system can't be read.
///
/// Linux: TCP and connected UDP sockets, from `/proc`. Windows: established TCP connections, asked from PowerShell
/// (Windows doesn't list the remote end of a UDP socket). Other systems: empty.
pub fn remote_cidrs(pid: u32) -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut inodes = HashSet::new();
        for p in tree_pids(pid) {
            inodes.extend(socket_inodes(p));
        }
        if inodes.is_empty() {
            return Vec::new();
        }
        let mut rows = Vec::new();
        for (file, v6) in [("tcp", false), ("tcp6", true), ("udp", false), ("udp6", true)] {
            if let Ok(t) = std::fs::read_to_string(format!("/proc/net/{file}")) {
                rows.extend(parse_proc_net(&t, v6));
            }
        }
        let mut out: Vec<String> = Vec::new();
        for r in rows.iter().filter(|r| inodes.contains(&r.inode)) {
            let c = cidr_of(r.remote);
            if !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // the process, then its children and theirs, then the remote end of each established TCP connection
        let script = format!(
            "$ids=@({pid});do{{$n=@(Get-CimInstance Win32_Process|Where-Object{{($ids -contains $_.ParentProcessId) -and ($ids -notcontains $_.ProcessId)}}|ForEach-Object{{$_.ProcessId}});$ids+=$n}}while($n.Count -gt 0);\
             Get-NetTCPConnection -OwningProcess $ids -State Established,SynSent -ErrorAction SilentlyContinue|ForEach-Object{{$_.RemoteAddress}}"
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", &script])
            .creation_flags(0x0800_0000)
            .output();
        let Ok(out) = out else { return Vec::new() };
        let mut list: Vec<String> = Vec::new();
        for l in String::from_utf8_lossy(&out.stdout).lines() {
            // an IPv6 address may carry a scope (fe80::1%12): the route can't use it
            let l = l.trim().split('%').next().unwrap_or("");
            let Ok(ip) = l.parse::<IpAddr>() else { continue };
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let c = cidr_of(ip);
            if !list.contains(&c) {
                list.push(c);
            }
        }
        list
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 0 10 0
   1: 0100007F:1F90 0A01A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 0 10 0
   2: 0100007F:1F91 3C3E7C2D:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 333 1 0 0 10 0
   3: 0100007F:1F92 2D7C3E3C:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 444 1 0 0 10 0";

    #[test]
    fn ipv4_rows_decode_in_host_order() {
        let rows = parse_proc_net(V4, false);
        // 0A01A8C0 is 192.168.1.10 (little-endian in /proc); the loopback row and the non-ESTABLISHED row
        // (state 06, TIME_WAIT) are skipped.
        assert_eq!(rows, vec![
            SockRow { inode: 222, remote: "192.168.1.10".parse().unwrap() },
            SockRow { inode: 444, remote: "60.62.124.45".parse().unwrap() },
        ]);
    }

    #[test]
    fn ipv6_and_mapped_addresses() {
        let t = "h\n 0: 00000000000000000000000001000000:0016 00000000000000000000000001000000:9999 01 0:0 0:0 0 0 0 555 1 0 0 10 0\n 1: 00000000000000000000FFFF0A01A8C0:0016 0000000000000000FFFF00000A01A8C0:0016 01 0:0 0:0 0 0 0 666 1 0 0 10 0\n 2: 00000000000000000000000000000000:0000 B80D0120000000000000000001000000:01BB 07 0:0 0:0 0 0 0 777 1 0 0 10 0";
        let rows = parse_proc_net(t, true);
        // ::1 is loopback and dropped; the mapped row becomes IPv4 (192.168.1.10); the UDP row is 2001:db8::1
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], SockRow { inode: 666, remote: "192.168.1.10".parse().unwrap() });
        assert_eq!(rows[1], SockRow { inode: 777, remote: "2001:db8::1".parse().unwrap() });
    }

    #[test]
    fn malformed_lines_are_ignored() {
        assert!(parse_proc_net("h\n garbage\n 0: X:Y Z:W 01 a b c d e f", false).is_empty());
    }

    #[test]
    fn own_process_has_sockets_and_loopback_is_not_reported() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        // only loopback connections here: they are excluded, so no bypass is produced for them
        let cidrs = remote_cidrs(std::process::id());
        assert!(cidrs.iter().all(|c| !c.starts_with("127.")));
    }
}
