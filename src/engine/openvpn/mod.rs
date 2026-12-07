//! OpenVPN: the one engine that uses TUN. Every other engine is a loopback SOCKS5 listener behind the system
//! proxy; OpenVPN can't be (it has no SOCKS inbound), so the real `openvpn` binary runs with administrator
//! rights, creates its own TUN device and routes the whole system through it (`redirect-gateway def1`).
//!
//! Control goes through OpenVPN's management interface on 127.0.0.1 (password protected), never through the
//! process itself: on Linux it runs under pkexec as root, so the app can't signal it directly.
//!   * start: wait for the management port, `state on`, wait for `CONNECTED,SUCCESS` (or a fatal error)
//!   * stop:  `signal SIGTERM` (OpenVPN removes its routes and the TUN device itself)
//!   * crash recovery: the port and password are kept in `openvpn-run/mgmt.txt`; `recover()` stops a leftover.
//!
//! Desktop only. Android would need a VpnService-based OpenVPN library, which this app doesn't ship.

pub mod bin;

use super::{store::Store, Say};
use super::custom::Config;
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::Child,
};

/// True while an OpenVPN tunnel is up (the public-IP check then goes out directly: the TUN carries it).
static UP: AtomicBool = AtomicBool::new(false);

pub fn is_up() -> bool {
    UP.load(Ordering::Relaxed)
}

pub struct Instance {
    child: Child,
    mgmt_port: u16,
    mgmt_pw: String,
    dir: PathBuf,
    name: String,
}

fn run_dir(store: &Store) -> PathBuf {
    store.root().join("openvpn-run")
}

fn rand_hex() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("No free local port ({e})"))?;
    l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())
}

fn write_private(p: &Path, text: &str) -> Result<(), String> {
    std::fs::write(p, text).map_err(|e| format!("Can't write {} ({e})", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Drops directives this app sets itself (management, logging, daemon mode, credentials file), keeps the rest
/// of the profile verbatim (inline <ca>/<cert>/<key>/<tls-auth> blocks included). Returns (profile, wants_auth).
fn sanitize(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len());
    let mut in_block = false;
    let mut wants_auth = false;
    for line in raw.lines() {
        let t = line.trim();
        if let Some(tag) = t.strip_prefix('<').and_then(|x| x.strip_suffix('>')) {
            in_block = !tag.starts_with('/');
        } else if !in_block {
            let key = t.split_whitespace().next().unwrap_or("").trim_start_matches("--").to_ascii_lowercase();
            if key == "auth-user-pass" {
                wants_auth = true;
                continue;
            }
            if key.starts_with("management") || matches!(key.as_str(), "daemon" | "log" | "log-append" | "syslog" | "askpass") {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, wants_auth)
}

impl Instance {
    #[cfg(target_os = "android")]
    pub async fn start(_store: &Store, _cfg: &Config, _say: Say<'_>) -> Result<Instance, String> {
        Err("OpenVPN isn't supported on Android yet (desktop only)".into())
    }

    /// Starts openvpn elevated and waits until the tunnel is up (or fails).
    #[cfg(not(target_os = "android"))]
    pub async fn start(store: &Store, cfg: &Config, say: Say<'_>) -> Result<Instance, String> {
        cfg.validate().map_err(|e| format!("{e} (Server tab → edit the config)"))?;
        stop_leftover(store).await;

        let bin = bin::find(store.root()).await?;
        let dir = run_dir(store);
        std::fs::create_dir_all(&dir).map_err(|e| format!("Can't create {} ({e})", dir.display()))?;
        // Stale output from a previous run, so a failure that happens before openvpn itself is even
        // launched this time (e.g. the UAC prompt is declined) never gets a leftover log read into it.
        let _ = std::fs::remove_file(dir.join("ovpn.log"));

        let (profile, wants_auth) = sanitize(&cfg.ovpn_raw);
        let profile_path = dir.join("profile.ovpn");
        write_private(&profile_path, &profile)?;

        let mgmt_port = free_port()?;
        let mgmt_pw = rand_hex();
        let pw_path = dir.join("mgmt.pw");
        write_private(&pw_path, &format!("{mgmt_pw}\n"))?;
        write_private(&dir.join("mgmt.txt"), &format!("{mgmt_port}\n{mgmt_pw}\n"))?;

        let mut args: Vec<String> = vec![
            "--config".into(),
            profile_path.display().to_string(),
            "--management".into(),
            "127.0.0.1".into(),
            mgmt_port.to_string(),
            pw_path.display().to_string(),
            "--redirect-gateway".into(),
            "def1".into(),
            "--auth-nocache".into(),
            "--connect-retry-max".into(),
            "3".into(),
            "--verb".into(),
            "3".into(),
        ];
        #[cfg(windows)]
        args.push("--block-outside-dns".into());
        // Linux / macOS: openvpn's own output goes to a file (the Windows launch script does the same), so a
        // failed start can say WHY instead of only "exit status 1".
        #[cfg(unix)]
        {
            args.push("--log".into());
            args.push(dir.join("ovpn.log").display().to_string());
        }
        let has_creds = !cfg.user.trim().is_empty();
        if has_creds {
            let auth = dir.join("auth.txt");
            write_private(&auth, &format!("{}\n{}\n", cfg.user.trim(), cfg.pass))?;
            args.push("--auth-user-pass".into());
            args.push(auth.display().to_string());
        } else if wants_auth {
            return Err("This OpenVPN server asks for a username and password: fill them in (Server tab → edit the config)".into());
        }

        say(format!("Starting OpenVPN · {} (approve the administrator prompt)", cfg.title()));
        let child = elevate::spawn(&bin, &args, &dir)?;
        let mut inst = Instance { child, mgmt_port, mgmt_pw, dir, name: cfg.title() };

        match inst.wait_connected(say).await {
            Ok(()) => {
                let _ = std::fs::remove_file(inst.dir.join("auth.txt"));
                UP.store(true, Ordering::Relaxed);
                Ok(inst)
            }
            Err(e) => {
                inst.shutdown().await;
                Err(e)
            }
        }
    }

    async fn open_mgmt(&self) -> Result<BufReader<TcpStream>, String> {
        mgmt_login(self.mgmt_port, &self.mgmt_pw).await
    }

    async fn wait_connected(&mut self, say: Say<'_>) -> Result<(), String> {
        // 1. the management port: openvpn only opens it once the user approved the elevation prompt
        let t = Instant::now();
        let mut conn = loop {
            if let Ok(Some(st)) = self.child.try_wait() {
                return Err(start_failed_msg(st, &self.dir));
            }
            if let Ok(c) = self.open_mgmt().await {
                break c;
            }
            if t.elapsed() > Duration::from_secs(90) {
                return Err("OpenVPN didn't start in time (administrator prompt not answered?)".into());
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        // 2. follow the state until CONNECTED
        conn.get_mut().write_all(b"state on\nstate\n").await.map_err(|e| e.to_string())?;
        let mut last_log = String::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let mut line = String::new();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("OpenVPN didn't connect in 60 s{}", tail(&last_log)));
            }
            match tokio::time::timeout(left, conn.read_line(&mut line)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return Err(format!("OpenVPN stopped{}", tail(&last_log))),
                Ok(Ok(_)) => {}
                Err(_) => continue,
            }
            let l = line.trim();
            // `>STATE:time,NAME,...` (live) or `time,NAME,...` (answer to `state`)
            let state = l.strip_prefix(">STATE:").unwrap_or(l);
            let name = state.split(',').nth(1).unwrap_or("");
            if l.starts_with(">FATAL:") {
                return Err(format!("OpenVPN: {}", &l[7..]));
            }
            if l.starts_with(">PASSWORD:Verification Failed") {
                return Err("OpenVPN: the server rejected the username or password".into());
            }
            match name {
                "CONNECTED" => {
                    let _ = conn.get_mut().write_all(b"state off\nquit\n").await;
                    return Ok(());
                }
                "EXITING" => return Err(format!("OpenVPN exited{}", tail(&last_log))),
                "RECONNECTING" => last_log = state.to_string(),
                "WAIT" | "AUTH" | "GET_CONFIG" | "ASSIGN_IP" | "ADD_ROUTES" | "TCP_CONNECT" | "RESOLVE" | "CONNECTING" => {
                    say(format!("OpenVPN · {}", name.to_ascii_lowercase().replace('_', " ")));
                }
                _ => {}
            }
        }
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn label(&self) -> String {
        format!("OpenVPN · {} · TUN (system-wide)", self.name)
    }

    /// SIGTERM through the management interface, then wait for the process; kill it as the last resort.
    async fn shutdown(&mut self) {
        if let Ok(mut c) = self.open_mgmt().await {
            let _ = c.get_mut().write_all(b"signal SIGTERM\n").await;
        }
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(8) {
            if !matches!(self.child.try_wait(), Ok(None)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill().await;
        }
        for f in ["auth.txt", "mgmt.pw", "mgmt.txt", "profile.ovpn", "launch.ps1", "launch_outer.ps1", "ovpn.log"] {
            let _ = std::fs::remove_file(self.dir.join(f));
        }
        UP.store(false, Ordering::Relaxed);
    }

    pub async fn stop(mut self) {
        self.shutdown().await;
    }
}

/// The last few lines of openvpn's own output, when the Windows launch script captured one (`ovpn.log` in
/// the run dir — see `elevate::spawn`). Empty (and so invisible in the message) everywhere else.
fn log_tail(dir: &Path) -> String {
    match std::fs::read_to_string(dir.join("ovpn.log")) {
        Ok(s) if !s.trim().is_empty() => {
            let mut lines: Vec<&str> = s.lines().rev().take(4).collect();
            lines.reverse();
            format!(" — last lines:\n{}", lines.join("\n"))
        }
        _ => String::new(),
    }
}

/// The process we were tracking (PowerShell on Windows, pkexec/openvpn directly on Linux) already exited
/// before the management port ever opened. `199` is the sentinel the Windows launch script (`elevate::spawn`)
/// exits with specifically when `Start-Process -Verb RunAs` itself threw — i.e. the UAC prompt was declined,
/// dismissed, or elevation wasn't possible on this account/session — as opposed to openvpn.exe itself having
/// started and failed, which keeps openvpn's own exit code and whatever it logged.
#[cfg(windows)]
fn start_failed_msg(st: std::process::ExitStatus, dir: &Path) -> String {
    if st.code() == Some(199) {
        "OpenVPN needs administrator rights to create its network adapter: approve the UAC prompt and try again".to_string()
    } else {
        format!("OpenVPN didn't start ({st}){}", log_tail(dir))
    }
}

#[cfg(not(windows))]
fn start_failed_msg(st: std::process::ExitStatus, dir: &Path) -> String {
    let log = log_tail(dir);
    match st.code() {
        // pkexec: 126 = not authorized / prompt dismissed, 127 = authentication failed
        Some(126) | Some(127) => "OpenVPN needs administrator rights: approve the password prompt and try again".to_string(),
        // openvpn itself ran and failed: its log says why
        _ if !log.is_empty() => format!("OpenVPN didn't start ({st}){log}"),
        _ => format!("OpenVPN didn't start ({st}): the binary failed before it could log anything (is openvpn installed?)"),
    }
}

fn tail(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!(" (last state: {s})")
    }
}

/// Connects to the management port and answers its password prompt.
async fn mgmt_login(port: u16, pw: &str) -> Result<BufReader<TcpStream>, String> {
    let s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(("127.0.0.1", port)))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    r.get_mut().write_all(format!("{pw}\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let t = Instant::now();
    loop {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(3), r.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return Err("management interface didn't answer".into()),
        }
        if line.contains("SUCCESS: password is correct") {
            return Ok(r);
        }
        if line.contains("ERROR: bad password") {
            return Err("management password rejected".into());
        }
        if t.elapsed() > Duration::from_secs(5) {
            return Err("management interface didn't accept the password".into());
        }
    }
}

/// A tunnel a crashed run left behind (routes still pointing into its TUN): stop it.
async fn stop_leftover(store: &Store) {
    let p = run_dir(store).join("mgmt.txt");
    let Ok(t) = std::fs::read_to_string(&p) else { return };
    let mut it = t.lines();
    if let (Some(port), Some(pw)) = (it.next().and_then(|x| x.trim().parse::<u16>().ok()), it.next()) {
        if let Ok(mut c) = mgmt_login(port, pw.trim()).await {
            let _ = c.get_mut().write_all(b"signal SIGTERM\n").await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    let _ = std::fs::remove_file(p);
}

/// Called at app start (from the engine runtime): stops a tunnel left by a run that crashed.
pub async fn recover(store: &Store) {
    stop_leftover(store).await;
    UP.store(false, Ordering::Relaxed);
}

#[cfg(not(target_os = "android"))]
mod elevate {
    use std::{path::Path, process::Stdio};
    use tokio::process::{Child, Command};

    #[cfg(unix)]
    fn is_root() -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
    }

    /// Linux: pkexec (polkit asks for the password), or directly when already root.
    #[cfg(unix)]
    pub fn spawn(bin: &Path, args: &[String], _dir: &Path) -> Result<Child, String> {
        let mut cmd = if is_root() {
            let mut c = Command::new(bin);
            c.args(args);
            c
        } else {
            let mut c = Command::new("pkexec");
            c.arg(bin).args(args);
            c
        };
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "OpenVPN needs administrator rights: install polkit (pkexec) or start the app as root".to_string()
            } else {
                format!("Can't start OpenVPN ({e})")
            }
        })
    }

    /// PowerShell single-quoted string literal.
    #[cfg(windows)]
    fn psq(s: &str) -> String {
        format!("'{}'", s.replace('\'', "''"))
    }

    /// Windows: UAC through PowerShell's `Start-Process -Verb RunAs -Wait`, so the PowerShell child lives exactly
    /// as long as openvpn.exe (that is what `alive()` watches).
    ///
    /// The elevated part is a small script written to the run dir. When openvpn.exe comes from the embedded bundle
    /// (no OpenVPN installed on the PC), it first makes sure a tunnel adapter exists: if `tapctl list` shows none, it
    /// installs the bundled driver packages (ovpn-dco, else tap-windows6) with pnputil and creates one adapter.
    /// This happens once; later connects find the adapter and skip it.
    ///
    /// Both the inner (elevated) and outer (non-elevated) halves are their own `.ps1` files invoked with
    /// `-File` and array arguments, never a `-Command "..."` string with another script's quoting nested
    /// inside it: that megastring used to be one stray quote away from PowerShell failing to parse it at
    /// all, which surfaced here as a bare "exit status 1" indistinguishable from a real OpenVPN failure or
    /// a declined UAC prompt. Now: the inner script redirects openvpn's own output to `ovpn.log` in the run
    /// dir and exits with its real code; the outer script exits 199 specifically when `Start-Process -Verb
    /// RunAs` itself throws (UAC declined, or elevation impossible on this account/session), so the two
    /// causes are no longer conflated.
    #[cfg(windows)]
    pub fn spawn(bin: &Path, args: &[String], dir: &Path) -> Result<Child, String> {
        let bin_dir = bin.parent().map(Path::to_path_buf).unwrap_or_default();
        let arg_list = args.iter().map(|a| psq(a)).collect::<Vec<_>>().join(", ");
        let log_path = dir.join("ovpn.log");
        let inner_script = format!(
            r#"$ErrorActionPreference = 'Continue'
$bin = {bin}
$binDir = {bin_dir}
$log = {log}
$tapctl = Join-Path $binDir 'tapctl.exe'
$drivers = Join-Path $binDir 'drivers'
if ((Test-Path $tapctl) -and (Test-Path $drivers)) {{
  $list = (& $tapctl list 2>$null) | Out-String
  if (-not $list.Trim()) {{
    Get-ChildItem $drivers -Recurse -Filter *.inf | ForEach-Object {{ pnputil /add-driver $_.FullName /install | Out-Null }}
    & $tapctl create --hwid ovpn-dco --name 'XVPN' 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {{ & $tapctl create --hwid root\tap0901 --name 'XVPN' 2>$null | Out-Null }}
  }}
}}
$a = @({args})
& $bin @a *> $log
exit $LASTEXITCODE
"#,
            bin = psq(&bin.display().to_string()),
            bin_dir = psq(&bin_dir.display().to_string()),
            log = psq(&log_path.display().to_string()),
            args = arg_list,
        );
        let inner_path = dir.join("launch.ps1");
        std::fs::write(&inner_path, inner_script).map_err(|e| format!("Can't write {} ({e})", inner_path.display()))?;

        let outer_script = format!(
            r#"$inner = {inner}
try {{
  $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',$inner)
  exit $p.ExitCode
}} catch {{
  exit 199
}}
"#,
            inner = psq(&inner_path.display().to_string()),
        );
        let outer_path = dir.join("launch_outer.ps1");
        std::fs::write(&outer_path, outer_script).map_err(|e| format!("Can't write {} ({e})", outer_path.display()))?;

        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-File"])
            .arg(&outer_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000);
        cmd.spawn().map_err(|e| format!("Can't start PowerShell ({e})"))
    }
}
