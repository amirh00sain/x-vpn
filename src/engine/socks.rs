//! Tiny SOCKS5 client: times how long Tor takes to open a stream through its proxy.

use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

/// Opens a stream through Tor's SOCKS port and returns as soon as Tor says "connected" (no HTTP request).
/// That is the time a fresh circuit needs to carry a first connection.
pub async fn open(port: u16) -> Result<Duration, String> {
    match timeout(Duration::from_secs(10), open_inner(port)).await {
        Ok(r) => r,
        Err(_) => Err("timed out".to_string()),
    }
}

async fn open_inner(port: u16) -> Result<Duration, String> {
    let e = |x: std::io::Error| x.to_string();
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(e)?;
    s.write_all(&[5, 1, 0]).await.map_err(e)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(e)?;
    if r != [5, 0] {
        return Err("SOCKS handshake failed".into());
    }
    let host = b"check.torproject.org";
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&443u16.to_be_bytes());
    s.write_all(&req).await.map_err(e)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(e)?;
    if h[1] != 0 {
        return Err(format!("Tor refused the stream (code {})", h[1]));
    }
    Ok(t.elapsed())
}
