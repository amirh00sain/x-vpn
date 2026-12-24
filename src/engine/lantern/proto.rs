//! The client side of the protocols Lantern's list may use: Shadowsocks (AEAD, SIP004), Trojan and VLESS (over TCP,
//! with or without ordinary TLS). A server that needs anything else (REALITY, ECH, a V2Ray transport, a plugin,
//! multiplexing, Shadowsocks 2022, Lantern's own samizdat / reflex / WATER ...) is skipped, never half-spoken.

use crate::engine::opera::tls;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use rustls::{pki_types::{pem::PemObject, CertificateDer, ServerName}, ClientConfig, RootCertStore};
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub type Stream = Box<dyn Duplex>;

#[derive(Clone)]
pub struct Tls {
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
}

#[derive(Clone)]
pub enum Proto {
    Shadowsocks { alg: &'static ring::aead::Algorithm, key: Vec<u8> },
    Trojan { password_hash: String },
    Vless { uuid: [u8; 16] },
}

#[derive(Clone)]
pub struct Server {
    pub tag: String,
    pub kind: String,
    pub cc: String,
    pub host: String,
    pub port: u16,
    pub proto: Proto,
    pub tls: Option<Tls>,
    /// The server's addresses, resolved once (also what TUN mode keeps outside the tunnel).
    pub addrs: Vec<SocketAddr>,
}

// ---------------------------------------------------------------- reading the list

fn key_from_password(password: &str, len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut key = Vec::new();
    let mut last = Vec::new();
    while key.len() < len {
        let mut h = Md5::new();
        h.update(&last);
        h.update(password.as_bytes());
        last = h.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(len);
    key
}

fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    }
}

fn on(v: &Value) -> bool {
    !v.is_null() && v["enabled"].as_bool() != Some(false)
}

/// `Ok(None)`: no TLS. `Err`: TLS options we can't honour.
fn parse_tls(v: &Value, host: &str) -> Result<Option<Tls>, ()> {
    if v["enabled"].as_bool() != Some(true) {
        return Ok(None);
    }
    if on(&v["reality"]) || on(&v["ech"]) {
        return Err(());
    }
    let name = v["server_name"].as_str().filter(|s| !s.is_empty()).unwrap_or(host);
    let name = ServerName::try_from(name.to_string()).map_err(|_| ())?;
    let pem = strings(&v["certificate"]).join("\n");
    let alpn: Vec<Vec<u8>> = strings(&v["alpn"]).into_iter().map(String::into_bytes).collect();
    let mut config = if v["insecure"].as_bool() == Some(true) {
        (*tls::api_config()).clone()
    } else if !pem.is_empty() {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.map_err(|_| ())?).map_err(|_| ())?;
        }
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| ())?
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        (*tls::std_config()).clone()
    };
    config.enable_sni = v["disable_sni"].as_bool() != Some(true);
    config.alpn_protocols = alpn;
    Ok(Some(Tls { name, config: Arc::new(config) }))
}

/// One entry of `options.outbounds`, when this client can speak it.
pub fn parse(o: &Value, cc: String) -> Option<Server> {
    let kind = o["type"].as_str()?;
    let tag = o["tag"].as_str()?.to_string();
    let host = o["server"].as_str()?.to_string();
    let port = u16::try_from(o["server_port"].as_u64()?).ok().filter(|p| *p != 0)?;
    let needs_more = ["detour", "plugin"].iter().any(|k| o[*k].as_str().is_some_and(|s| !s.is_empty()))
        || on(&o["transport"])
        || o["multiplex"]["enabled"].as_bool() == Some(true);
    if needs_more {
        return None;
    }
    let tls = parse_tls(&o["tls"], &host).ok()?;
    let proto = match kind {
        "shadowsocks" if tls.is_none() => {
            let alg = match o["method"].as_str()? {
                "chacha20-ietf-poly1305" => &CHACHA20_POLY1305,
                "aes-128-gcm" => &AES_128_GCM,
                "aes-256-gcm" => &AES_256_GCM,
                _ => return None,
            };
            Proto::Shadowsocks { alg, key: key_from_password(o["password"].as_str()?, alg.key_len()) }
        }
        "trojan" if tls.is_some() => {
            use sha2::{Digest, Sha224};
            let hash = Sha224::digest(o["password"].as_str()?.as_bytes());
            Proto::Trojan { password_hash: hash.iter().map(|b| format!("{b:02x}")).collect() }
        }
        "vless" if o["flow"].as_str().unwrap_or("").is_empty() => Proto::Vless { uuid: parse_uuid(o["uuid"].as_str()?)? },
        _ => return None,
    };
    Some(Server { tag, kind: kind.to_string(), cc, host, port, proto, tls, addrs: Vec::new() })
}

// ---------------------------------------------------------------- connecting

/// `[type][address]`; the type numbers for a domain and IPv6 differ between SOCKS5 and VLESS.
fn socks_addr(out: &mut Vec<u8>, host: &str, domain_type: u8, v6_type: u8) -> Result<(), String> {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            out.push(1);
            out.extend_from_slice(&a.octets());
        }
        Ok(std::net::IpAddr::V6(a)) => {
            out.push(v6_type);
            out.extend_from_slice(&a.octets());
        }
        Err(_) => {
            let len = u8::try_from(host.len()).map_err(|_| "host name too long".to_string())?;
            out.push(domain_type);
            out.push(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

/// TCP to the server: through `upstream` (relay / chain inbound) when given, else straight to a resolved address.
async fn tcp(s: &Server, upstream: Option<u16>) -> Result<TcpStream, String> {
    if let Some(p) = upstream {
        return crate::engine::relay::net::socks_named(p, &s.host, s.port, 12).await;
    }
    let mut last = format!("{}: no address", s.host);
    for a in &s.addrs {
        match timeout(Duration::from_secs(8), TcpStream::connect(a)).await {
            Ok(Ok(t)) => {
                let _ = t.set_nodelay(true);
                return Ok(t);
            }
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "connect timed out".into(),
        }
    }
    Err(last)
}

/// A stream to `host:port` through server `s`.
pub async fn connect(s: &Server, upstream: Option<u16>, host: &str, port: u16) -> Result<Stream, String> {
    let e = |x: std::io::Error| x.to_string();
    let raw = tcp(s, upstream).await?;
    let mut stream: Stream = match &s.tls {
        Some(t) => Box::new(
            timeout(Duration::from_secs(10), TlsConnector::from(t.config.clone()).connect(t.name.clone(), raw))
                .await
                .map_err(|_| "TLS handshake timed out".to_string())?
                .map_err(|x| format!("TLS: {x}"))?,
        ),
        None => Box::new(raw),
    };
    match &s.proto {
        Proto::Shadowsocks { alg, key } => {
            let mut head = Vec::new();
            socks_addr(&mut head, host, 3, 4)?;
            head.extend_from_slice(&port.to_be_bytes());
            shadowsocks(stream, alg, key, head).await
        }
        Proto::Trojan { password_hash } => {
            let mut head = format!("{password_hash}\r\n").into_bytes();
            head.push(1); // CONNECT
            socks_addr(&mut head, host, 3, 4)?;
            head.extend_from_slice(&port.to_be_bytes());
            head.extend_from_slice(b"\r\n");
            stream.write_all(&head).await.map_err(e)?;
            stream.flush().await.map_err(e)?;
            Ok(stream)
        }
        Proto::Vless { uuid } => {
            let mut head = vec![0u8];
            head.extend_from_slice(uuid);
            head.extend_from_slice(&[0, 1]); // no addons, TCP
            head.extend_from_slice(&port.to_be_bytes());
            let mut addr = Vec::new();
            socks_addr(&mut addr, host, 2, 3)?; // VLESS: 1 = IPv4, 2 = domain, 3 = IPv6
            head.extend_from_slice(&addr);
            stream.write_all(&head).await.map_err(e)?;
            stream.flush().await.map_err(e)?;
            Ok(vless(stream))
        }
    }
}

/// Runs both directions; once ours has ended, a server that never closes is given five minutes and dropped.
async fn finish(up: impl std::future::Future<Output = ()>, down: impl std::future::Future<Output = ()>) {
    let up_then_wait = async {
        up.await;
        tokio::time::sleep(Duration::from_secs(300)).await;
    };
    tokio::select! {
        _ = up_then_wait => {}
        _ = down => {}
    }
}

/// Strips VLESS's answer header (version, addon length, addons), which arrives with the first data.
fn vless(server: Stream) -> Stream {
    let (near, far) = tokio::io::duplex(32 * 1024);
    tokio::spawn(async move {
        let (mut fr, mut fw) = tokio::io::split(far);
        let (mut sr, mut sw) = tokio::io::split(server);
        let up = async {
            let _ = tokio::io::copy(&mut fr, &mut sw).await;
            let _ = sw.shutdown().await;
        };
        let down = async {
            let mut h = [0u8; 2];
            if sr.read_exact(&mut h).await.is_ok() && h[0] == 0 {
                let mut skip = vec![0u8; h[1] as usize];
                if sr.read_exact(&mut skip).await.is_ok() {
                    let _ = tokio::io::copy(&mut sr, &mut fw).await;
                }
            }
            let _ = fw.shutdown().await;
        };
        finish(up, down).await;
    });
    Box::new(near)
}

// ---------------------------------------------------------------- Shadowsocks AEAD

const CHUNK: usize = 0x3fff;

struct Cipher {
    key: LessSafeKey,
    nonce: u64,
}

impl Cipher {
    fn new(alg: &'static ring::aead::Algorithm, master: &[u8], salt: &[u8]) -> Result<Cipher, String> {
        let mut sub = vec![0u8; alg.key_len()];
        hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master)
            .expand(b"ss-subkey", &mut sub)
            .map_err(|_| "key derivation failed".to_string())?;
        let key = UnboundKey::new(alg, &sub).map_err(|_| "bad key".to_string())?;
        Ok(Cipher { key: LessSafeKey::new(key), nonce: 0 })
    }

    fn next(&mut self) -> Nonce {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        self.nonce += 1;
        Nonce::assume_unique_for_key(n)
    }

    fn seal(&mut self, plain: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        let mut buf = plain.to_vec();
        let n = self.next();
        self.key.seal_in_place_append_tag(n, Aad::empty(), &mut buf).map_err(|_| "encryption failed".to_string())?;
        out.extend_from_slice(&buf);
        Ok(())
    }

    /// Reads `len` plaintext bytes (plus their tag) from `r`.
    async fn open<R: AsyncRead + Unpin>(&mut self, r: &mut R, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len + 16];
        r.read_exact(&mut buf).await.ok()?;
        let n = self.next();
        let plain = self.key.open_in_place(n, Aad::empty(), &mut buf).ok()?.len();
        buf.truncate(plain);
        Some(buf)
    }

    fn chunk(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(data.len() + 34);
        self.seal(&(data.len() as u16).to_be_bytes(), &mut out)?;
        self.seal(data, &mut out)?;
        Ok(out)
    }
}

/// Encrypts in a background task and hands back a plain stream.
async fn shadowsocks(mut server: Stream, alg: &'static ring::aead::Algorithm, key: &[u8], head: Vec<u8>) -> Result<Stream, String> {
    let mut salt = vec![0u8; alg.key_len()];
    getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
    let mut enc = Cipher::new(alg, key, &salt)?;
    let mut first = salt;
    first.extend_from_slice(&enc.chunk(&head)?);
    server.write_all(&first).await.map_err(|e| e.to_string())?;

    let key = key.to_vec();
    let (near, far) = tokio::io::duplex(32 * 1024);
    tokio::spawn(async move {
        let (mut fr, mut fw) = tokio::io::split(far);
        let (mut sr, mut sw) = tokio::io::split(server);
        let up = async {
            let mut buf = vec![0u8; CHUNK];
            loop {
                let Ok(n) = fr.read(&mut buf).await else { break };
                if n == 0 {
                    break;
                }
                let Ok(out) = enc.chunk(&buf[..n]) else { break };
                if sw.write_all(&out).await.is_err() || sw.flush().await.is_err() {
                    break;
                }
            }
            let _ = sw.shutdown().await;
        };
        let down = async {
            let mut salt = vec![0u8; alg.key_len()];
            if sr.read_exact(&mut salt).await.is_ok() {
                if let Ok(mut dec) = Cipher::new(alg, &key, &salt) {
                    while let Some(l) = dec.open(&mut sr, 2).await {
                        let len = u16::from_be_bytes([l[0], l[1]]) as usize;
                        let Some(data) = dec.open(&mut sr, len & CHUNK).await else { break };
                        if fw.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = fw.shutdown().await;
        };
        finish(up, down).await;
    });
    Ok(Box::new(near))
}
