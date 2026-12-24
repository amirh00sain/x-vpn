//! Traffic meter: a loopback relay between everything that uses the engine (system proxy gateway, TUN,
//! Android tun2proxy) and the engine's own SOCKS5 port. It copies bytes both ways and counts them, so the
//! Home screen can show live upload / download speed in every mode.
//!
//! Upload = bytes going from the apps to the engine, download = bytes coming back.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    task::JoinHandle,
    time::{sleep, timeout},
};

static UP: AtomicU64 = AtomicU64::new(0);
static DOWN: AtomicU64 = AtomicU64::new(0);
static TASK: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// Total bytes `(uploaded, downloaded)` since the meter was started.
pub fn totals() -> (u64, u64) {
    (UP.load(Relaxed), DOWN.load(Relaxed))
}

pub fn stop() {
    if let Ok(mut g) = TASK.lock() {
        if let Some(t) = g.take() {
            t.abort();
        }
    }
}

/// Opens the meter in front of `engine` (its SOCKS5 port) and returns the meter's own port. Must run in a tokio runtime.
pub async fn start(engine: u16) -> Result<u16, String> {
    stop();
    UP.store(0, Relaxed);
    DOWN.store(0, Relaxed);
    let l = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("Can't open the traffic meter port ({e})"))?;
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    let t = tokio::spawn(async move {
        loop {
            match l.accept().await {
                Ok((c, _)) => {
                    tokio::spawn(relay(c, engine));
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    });
    if let Ok(mut g) = TASK.lock() {
        *g = Some(t);
    }
    Ok(port)
}

/// Rules: ".ir" hosts go directly when this is on. Read by every new connection, set from the Checker tab.
static IR_DIRECT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Bytes of direct (rule) connections. Not shown anywhere: they don't go through the VPN, so they don't count.
static DIRECT: AtomicU64 = AtomicU64::new(0);

pub fn set_ir_direct(on: bool) {
    IR_DIRECT.store(on, Relaxed);
}

async fn relay(c: TcpStream, engine: u16) {
    let _ = c.set_nodelay(true);
    if IR_DIRECT.load(Relaxed) {
        return relay_rules(c, engine).await;
    }
    let Ok(Ok(u)) = timeout(Duration::from_secs(10), TcpStream::connect(("127.0.0.1", engine))).await else {
        return;
    };
    let _ = u.set_nodelay(true);
    let (cr, cw) = c.into_split();
    let (ur, uw) = u.into_split();
    tokio::join!(pump(cr, uw, &UP), pump(ur, cw, &DOWN));
}

async fn pump(mut r: OwnedReadHalf, mut w: OwnedWriteHalf, ctr: &'static AtomicU64) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
        ctr.fetch_add(n as u64, Relaxed);
    }
    let _ = w.shutdown().await;
}

/// Rule on: the SOCKS5 request is read here first. A host ending in ".ir" is dialled from this computer and the
/// client is answered directly. Anything else goes to the engine exactly as it came in: this side answers the
/// greeting with "no authentication" and gives the engine the same greeting, so the engine must accept that.
async fn relay_rules(mut c: TcpStream, engine: u16) {
    use tokio::io::AsyncReadExt as _;
    // Greeting: VER NMETHODS METHODS...
    let mut g = [0u8; 2];
    if c.read_exact(&mut g).await.is_err() || g[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; g[1] as usize];
    if c.read_exact(&mut methods).await.is_err() || c.write_all(&[5, 0]).await.is_err() {
        return;
    }
    // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let mut h = [0u8; 4];
    if c.read_exact(&mut h).await.is_err() {
        return;
    }
    let mut raw = h.to_vec();
    let mut host: Option<String> = None;
    match h[3] {
        1 | 4 => {
            let mut a = vec![0u8; if h[3] == 1 { 4 } else { 16 }];
            if c.read_exact(&mut a).await.is_err() {
                return;
            }
            raw.extend_from_slice(&a);
        }
        3 => {
            let mut l = [0u8; 1];
            if c.read_exact(&mut l).await.is_err() {
                return;
            }
            let mut d = vec![0u8; l[0] as usize];
            if c.read_exact(&mut d).await.is_err() {
                return;
            }
            raw.push(l[0]);
            raw.extend_from_slice(&d);
            host = Some(String::from_utf8_lossy(&d).to_ascii_lowercase());
        }
        _ => return,
    }
    let mut p = [0u8; 2];
    if c.read_exact(&mut p).await.is_err() {
        return;
    }
    raw.extend_from_slice(&p);
    let port = u16::from_be_bytes(p);

    let ir = host.as_deref().map_or(false, |h| {
        let h = h.trim_end_matches('.');
        h == "ir" || h.ends_with(".ir")
    });
    if let (true, true, Some(target)) = (ir, h[1] == 1, host.as_deref()) {
        // Direct: CONNECT to a .ir host, from this computer.
        let Ok(Ok(t)) = timeout(Duration::from_secs(10), TcpStream::connect((target, port))).await else {
            let _ = c.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await; // host unreachable
            return;
        };
        if c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
            return;
        }
        let _ = t.set_nodelay(true);
        let (cr, cw) = c.into_split();
        let (tr, tw) = t.into_split();
        tokio::join!(pump(cr, tw, &DIRECT), pump(tr, cw, &DIRECT));
        return;
    }

    // Through the engine: its own greeting, then the request as the client sent it.
    let Ok(Ok(mut u)) = timeout(Duration::from_secs(10), TcpStream::connect(("127.0.0.1", engine))).await else {
        return;
    };
    let _ = u.set_nodelay(true);
    if u.write_all(&[5, 1, 0]).await.is_err() {
        return;
    }
    let mut ans = [0u8; 2];
    if u.read_exact(&mut ans).await.is_err() || ans != [5, 0] {
        return;
    }
    if u.write_all(&raw).await.is_err() {
        return;
    }
    let (cr, cw) = c.into_split();
    let (ur, uw) = u.into_split();
    tokio::join!(pump(cr, uw, &UP), pump(ur, cw, &DOWN));
}
