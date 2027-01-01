//! Desktop only: one running copy of the app, and commands for it.
//!
//! Starting `x-vpn` again (from the tray, a Start-menu / launcher action, a shortcut) does not open a second app:
//! the new process hands its command to the running one over a loopback socket and exits. Commands:
//! `show`, `connect`, `disconnect`, `quit`, `type:<tor|opera|veepn|aether|psiphon|firefox|auto>`.
//! A random token in the control file keeps other programs (and web pages) from driving the app.

use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::Mutex,
    time::Duration,
};

/// Commands waiting for the UI (polled by `App`).
static QUEUE: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Commands that must not wait for the UI (show the window, force a stuck Quit). Returns true = handled.
type Direct = Box<dyn Fn(&str) -> bool + Send + Sync>;
static DIRECT: std::sync::OnceLock<Direct> = std::sync::OnceLock::new();

pub fn set_direct(f: impl Fn(&str) -> bool + Send + Sync + 'static) {
    let _ = DIRECT.set(Box::new(f));
}

pub fn push(cmd: impl Into<String>) {
    let cmd = cmd.into();
    if DIRECT.get().is_some_and(|h| h(&cmd)) {
        return;
    }
    if let Ok(mut q) = QUEUE.lock() {
        q.push_back(cmd);
    }
}

pub fn pop() -> Option<String> {
    QUEUE.lock().ok().and_then(|mut q| q.pop_front())
}

/// Commands given on the command line of the very first start (everything but `show`).
pub fn push_list(cmds: &str) {
    for c in cmds.split(';').map(str::trim).filter(|c| *c != "show" && known(c)) {
        push(c);
    }
}

fn file() -> PathBuf {
    crate::engine::app_dir().join("control")
}

fn known(cmd: &str) -> bool {
    matches!(cmd, "show" | "connect" | "disconnect" | "quit" | "toggle")
        || cmd.strip_prefix("type:").is_some_and(|k| crate::engine::Kind::parse(k).is_some())
}

/// Turns the process arguments into one command (`--connect`, `--disconnect`, `--type tor` / `--type=tor`, `--quit`).
/// No recognised argument = `show`.
pub fn command_from_args() -> String {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cmds: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--connect" | "connect" => cmds.push("connect".into()),
            "--disconnect" | "disconnect" => cmds.push("disconnect".into()),
            "--toggle" => cmds.push("toggle".into()),
            "--quit" | "quit" => cmds.push("quit".into()),
            "--type" | "-t" | "type" => {
                if let Some(v) = args.get(i + 1) {
                    cmds.push(format!("type:{}", v.to_ascii_lowercase()));
                    i += 1;
                }
            }
            _ => {
                if let Some(v) = a.strip_prefix("--type=") {
                    cmds.push(format!("type:{}", v.to_ascii_lowercase()));
                }
            }
        }
        i += 1;
    }
    // "--type tor --connect": the type is set first, then connect. One process argument list = a command list.
    if cmds.is_empty() {
        "show".into()
    } else {
        cmds.join(";")
    }
}

/// If another copy is already running, gives it `cmds` (`;`-separated) and returns true: the caller should exit.
pub fn forward(cmds: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(file()) else { return false };
    // "port:token" (older versions) or "port:token:pid"
    let mut it = text.trim().split(':');
    let (Some(port), Some(token)) = (it.next(), it.next()) else { return false };
    let Ok(port) = port.parse::<u16>() else { return false };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
    if s.write_all(format!("{token} {cmds}\n").as_bytes()).is_err() {
        return false;
    }
    let mut ok = [0u8; 2];
    s.read_exact(&mut ok).is_ok() && &ok == b"ok"
}

/// Starts listening; the first copy of the app calls this once, from inside the Tokio runtime.
pub async fn serve() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let Ok(l) = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await else { return };
    let Ok(addr) = l.local_addr() else { return };
    let token = {
        let mut b = [0u8; 12];
        let _ = getrandom::getrandom(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    };
    let path = file();
    let _ = std::fs::create_dir_all(path.parent().unwrap_or(std::path::Path::new(".")));
    if std::fs::write(&path, format!("{}:{token}:{}", addr.port(), std::process::id())).is_err() {
        return;
    }
    loop {
        let Ok((c, peer)) = l.accept().await else { continue };
        if !peer.ip().is_loopback() {
            continue;
        }
        let token = token.clone();
        tokio::spawn(async move {
            let mut c = BufReader::new(c);
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(2), c.read_line(&mut line)).await;
            if !matches!(read, Ok(Ok(n)) if n > 0) {
                return;
            }
            let Some((t, cmds)) = line.trim().split_once(' ') else { return };
            if t != token {
                return;
            }
            for cmd in cmds.split(';').map(str::trim).filter(|c| known(c)) {
                push(cmd);
            }
            let _ = c.get_mut().write_all(b"ok").await;
        });
    }
}

/// Removes the control file (on exit), so the next start does not try a dead port.
pub fn cleanup() {
    let _ = std::fs::remove_file(file());
}

/// The pid written in the control file, when that process still exists and is this same program (Linux: compared
/// through /proc/<pid>/exe). `None` = no other copy, or it is already gone.
pub fn stale_owner() -> Option<u32> {
    let text = std::fs::read_to_string(file()).ok()?;
    let pid: u32 = text.trim().split(':').nth(2)?.parse().ok()?;
    if pid == std::process::id() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let theirs = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let mine = std::env::current_exe().ok()?;
        let name = |p: &std::path::Path| p.file_name().map(|n| n.to_string_lossy().trim_end_matches(" (deleted)").to_string());
        if name(&theirs) != name(&mine) {
            return None;
        }
        Some(pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Ends a copy that is registered in the control file but doesn't answer any more (see `stale_owner`): SIGTERM,
/// then SIGKILL after 2 s. Its tray icon disappears with it. The control file is removed so this copy takes over.
pub fn reap_stale() {
    #[cfg(unix)]
    if let Some(pid) = stale_owner() {
        crate::applog::warn("app", format!("An unresponsive X VPN (pid {pid}) was still running; ending it"));
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(100));
            if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
                break;
            }
        }
        if unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }
    cleanup();
}
