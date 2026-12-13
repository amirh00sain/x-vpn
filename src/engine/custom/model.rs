//! The Custom type's data. One `Config` is one Xray outbound, kept as flat strings so the editor can bind to it
//! directly. This file turns a `Config` into
//!   * an Xray client config (`xray_config`),
//!   * a share link (`to_url`) and back (`parse_link`, `parse_many` for subscriptions).
//!
//! Field meaning per protocol (what Xray itself asks for):
//!   vless        user = UUID, method = encryption ("none"), flow, + transport + security
//!   vmess        user = UUID, method = cipher (auto, aes-128-gcm, ...), + transport + security
//!   trojan       pass = password, + transport + security
//!   shadowsocks  method = cipher, pass = password
//!   socks / http user + pass are optional
//!   wireguard    pass = own secret key, pbk = peer public key, local = own address(es), mtu, reserved
//!   hysteria2    pass = auth, sni, insecure, obfs = salamander password (optional)
//! Transport (`net`): tcp, ws, grpc, xhttp, httpupgrade, kcp. Security (`sec`): none, tls, reality.
//! `path` doubles as gRPC serviceName; `mode` is the gRPC multi/gun flag or the XHTTP mode.

use base64::{engine::general_purpose as b64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// ECH value the editor starts with: ask Cloudflare's DoH for the ECH keys (works for every Cloudflare-fronted host).
pub const DEFAULT_ECH: &str = "cloudflare-ech.com+https://1.1.1.1/dns-query";

pub const PROTOS: [(&str, &str); 9] = [
    ("vless", "VLESS"),
    ("vmess", "VMess"),
    ("trojan", "Trojan"),
    ("shadowsocks", "Shadowsocks"),
    ("wireguard", "WireGuard"),
    ("hysteria2", "Hysteria2"),
    ("socks", "SOCKS"),
    ("http", "HTTP"),
    ("openvpn", "OpenVPN"),
];

pub fn proto_name(p: &str) -> &'static str {
    for (k, n) in PROTOS {
        if k == p {
            return n;
        }
    }
    "Custom"
}

pub fn new_id() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub id: String,
    pub name: String,
    pub proto: String,
    pub addr: String,
    pub port: String,
    pub user: String,
    pub pass: String,
    pub method: String,
    pub flow: String,
    pub net: String,
    pub sec: String,
    pub sni: String,
    pub host: String,
    pub path: String,
    pub mode: String,
    pub alpn: String,
    pub fp: String,
    pub insecure: bool,
    pub pbk: String,
    pub sid: String,
    pub spx: String,
    pub ech_on: bool,
    pub ech: String,
    pub frag: bool,
    pub frag_packets: String,
    pub frag_len: String,
    pub frag_int: String,
    pub local: String,
    pub mtu: String,
    pub reserved: String,
    /// WireGuard: optional pre-shared key and persistent keepalive (seconds).
    pub psk: String,
    pub keepalive: String,
    pub obfs: String,
    /// TCP: "http" = HTTP header obfuscation (path/host from `path`/`host`). mKCP: header type (none, srtp, utp,
    /// wechat-video, dtls, wireguard). Empty = none.
    pub header: String,
    /// mKCP seed (optional).
    pub seed: String,
    /// XHTTP "extra" JSON from the share link, passed through to xhttpSettings.extra.
    pub extra: String,
    /// OpenVPN: the whole .ovpn file, verbatim (inline <ca>/<cert>/<key>/<tls-auth> blocks included). This is
    /// what gets written to disk and handed to the real `openvpn` binary — Xray has no OpenVPN outbound.
    pub ovpn_raw: String,
}

impl Config {
    /// A new config with the defaults that make sense for `proto`.
    pub fn new(proto: &str) -> Config {
        let mut c = Config {
            id: new_id(),
            proto: proto.to_string(),
            port: "443".into(),
            frag_packets: "tlshello".into(),
            frag_len: "100-200".into(),
            frag_int: "10-20".into(),
            ech: DEFAULT_ECH.into(),
            ..Default::default()
        };
        match proto {
            "vless" => {
                c.method = "none".into();
                c.net = "tcp".into();
                c.sec = "tls".into();
                c.fp = "chrome".into();
            }
            "vmess" => {
                c.method = "auto".into();
                c.net = "tcp".into();
                c.sec = "tls".into();
                c.fp = "chrome".into();
            }
            "trojan" => {
                c.net = "tcp".into();
                c.sec = "tls".into();
                c.fp = "chrome".into();
            }
            "shadowsocks" => {
                c.port = "8388".into();
                c.method = "chacha20-ietf-poly1305".into();
            }
            "wireguard" => {
                c.port = "51820".into();
                c.local = "172.16.0.2/32".into();
                c.mtu = "1280".into();
            }
            "hysteria2" => {}
            "socks" => c.port = "1080".into(),
            "http" => c.port = "8080".into(),
            "openvpn" => c.port = "1194".into(),
            _ => {}
        }
        c
    }

    pub fn has_stream(&self) -> bool {
        matches!(self.proto.as_str(), "vless" | "vmess" | "trojan")
    }

    /// UDP based: a TCP "ping" would say nothing about it.
    pub fn is_udp(&self) -> bool {
        if self.proto == "openvpn" {
            return self.net != "tcp";
        }
        matches!(self.proto.as_str(), "wireguard" | "hysteria2") || (self.has_stream() && self.net == "kcp")
    }

    pub fn endpoint(&self) -> String {
        if self.addr.contains(':') && !self.addr.starts_with('[') {
            format!("[{}]:{}", self.addr, self.port)
        } else {
            format!("{}:{}", self.addr, self.port)
        }
    }

    pub fn title(&self) -> String {
        let n = self.name.trim();
        if n.is_empty() {
            self.endpoint()
        } else {
            n.to_string()
        }
    }

    /// "VLESS · ws · tls · ECH" style line for the list.
    pub fn summary(&self) -> String {
        let mut s = proto_name(&self.proto).to_string();
        if self.has_stream() {
            s.push_str(&format!(" · {} · {}", self.net, self.sec));
            if self.ech_active() {
                s.push_str(" · ECH");
            }
            if self.frag_active() {
                s.push_str(" · Fragment");
            }
        } else if self.proto == "shadowsocks" {
            s.push_str(&format!(" · {}", self.method));
        }
        s.push_str(&format!(" · {}", self.endpoint()));
        s
    }

    /// Same server, same account: used to keep ids (and so the selection) when a subscription is refreshed.
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}|{}", self.proto, self.addr.trim().to_ascii_lowercase(), self.port.trim(), self.user, self.pass)
    }

    pub fn ech_active(&self) -> bool {
        self.ech_on && !self.ech.trim().is_empty() && self.has_stream() && self.sec == "tls"
    }

    pub fn frag_active(&self) -> bool {
        self.frag && self.has_stream() && self.net != "kcp" && self.sec != "none"
    }

    /// What is missing, in words the editor can show.
    pub fn validate(&self) -> Result<(), String> {
        if self.addr.trim().is_empty() {
            return Err("Enter the server address".into());
        }
        if self.addr.contains(char::is_whitespace) {
            return Err("The address can't contain spaces".into());
        }
        match self.port.trim().parse::<u16>() {
            Ok(p) if p > 0 => {}
            _ => return Err("The port must be a number from 1 to 65535".into()),
        }
        let need = |v: &str, what: &str| -> Result<(), String> {
            if v.trim().is_empty() {
                Err(format!("Enter the {what}"))
            } else {
                Ok(())
            }
        };
        match self.proto.as_str() {
            "vless" | "vmess" => need(&self.user, "UUID")?,
            "trojan" => need(&self.pass, "password")?,
            "shadowsocks" => {
                need(&self.method, "cipher")?;
                need(&self.pass, "password")?;
            }
            "wireguard" => {
                need(&self.pass, "secret key")?;
                need(&self.pbk, "peer public key")?;
                need(&self.local, "local address")?;
            }
            "hysteria2" => need(&self.pass, "password")?,
            "socks" | "http" => {}
            "openvpn" => need(&self.ovpn_raw, "OpenVPN config (.ovpn)")?,
            _ => return Err("Unknown protocol".into()),
        }
        if self.has_stream() && self.sec == "reality" {
            need(&self.pbk, "REALITY public key")?;
            need(&self.sni, "REALITY server name (SNI)")?;
        }
        if self.frag_active() {
            need(&self.frag_len, "fragment length")?;
            need(&self.frag_int, "fragment interval")?;
        }
        if self.ech_on && self.ech.trim().is_empty() {
            return Err("Enter the ECH config, or turn ECH off".into());
        }
        Ok(())
    }

    // ------------------------------------------------------------------ Xray config

    fn tls_settings(&self) -> Value {
        let mut t = Map::new();
        if !self.sni.trim().is_empty() {
            t.insert("serverName".into(), json!(self.sni.trim()));
        }
        if !self.fp.trim().is_empty() {
            t.insert("fingerprint".into(), json!(self.fp.trim()));
        }
        let alpn: Vec<&str> = self.alpn.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        if !alpn.is_empty() {
            t.insert("alpn".into(), json!(alpn));
        }
        if self.insecure {
            t.insert("allowInsecure".into(), json!(true));
        }
        if self.ech_active() {
            t.insert("echConfigList".into(), json!(self.ech.trim()));
            t.insert("echForceQuery".into(), json!("full"));
        }
        Value::Object(t)
    }

    fn stream_settings(&self, dialer: Option<&str>) -> Value {
        let net = if self.net.is_empty() { "tcp" } else { self.net.as_str() };
        let sec = if self.sec.is_empty() { "none" } else { self.sec.as_str() };
        let mut s = json!({ "network": net, "security": sec });
        match sec {
            "tls" => s["tlsSettings"] = self.tls_settings(),
            "reality" => {
                let fp = if self.fp.trim().is_empty() { "chrome" } else { self.fp.trim() };
                s["realitySettings"] = json!({
                    "serverName": self.sni.trim(),
                    "fingerprint": fp,
                    "publicKey": self.pbk.trim(),
                    "shortId": self.sid.trim(),
                    "spiderX": self.spx.trim(),
                });
            }
            _ => {}
        }
        let path = if self.path.trim().is_empty() { "/" } else { self.path.trim() };
        match net {
            "ws" => {
                let mut w = json!({ "path": path });
                if !self.host.trim().is_empty() {
                    w["headers"] = json!({ "Host": self.host.trim() });
                }
                s["wsSettings"] = w;
            }
            "grpc" => {
                s["grpcSettings"] = json!({ "serviceName": self.path.trim(), "multiMode": self.mode == "multi" });
            }
            "xhttp" => {
                let mode = if self.mode.is_empty() { "auto" } else { self.mode.as_str() };
                let mut x = json!({ "path": path, "mode": mode });
                if !self.host.trim().is_empty() {
                    x["host"] = json!(self.host.trim());
                }
                if let Ok(e @ Value::Object(_)) = serde_json::from_str::<Value>(self.extra.trim()) {
                    x["extra"] = e;
                }
                s["xhttpSettings"] = x;
            }
            "httpupgrade" => {
                let mut x = json!({ "path": path });
                if !self.host.trim().is_empty() {
                    x["host"] = json!(self.host.trim());
                }
                s["httpupgradeSettings"] = x;
            }
            "tcp" if self.header == "http" => {
                let paths: Vec<&str> = path.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
                let mut req = json!({ "path": paths });
                let hosts: Vec<&str> = self.host.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
                if !hosts.is_empty() {
                    req["headers"] = json!({ "Host": hosts });
                }
                s["tcpSettings"] = json!({ "header": { "type": "http", "request": req } });
            }
            "kcp" => {
                let mut k = Map::new();
                if !self.header.is_empty() && self.header != "none" {
                    k.insert("header".into(), json!({ "type": self.header }));
                }
                if !self.seed.trim().is_empty() {
                    k.insert("seed".into(), json!(self.seed.trim()));
                }
                if !k.is_empty() {
                    s["kcpSettings"] = Value::Object(k);
                }
            }
            _ => {}
        }
        if let Some(d) = dialer {
            s["sockopt"] = json!({ "dialerProxy": d });
        }
        s
    }

    /// A complete Xray client config: a SOCKS5 inbound on `socks_port` (loopback) and this config as the one
    /// outbound. `relay` = the port of the app's relay chain (Settings -> Advanced -> Relay), if any.
    pub fn xray_config(&self, socks_port: u16, relay: Option<u16>) -> Result<Value, String> {
        self.validate()?;
        let port: u16 = self.port.trim().parse().map_err(|_| "Bad port")?;
        let addr = self.addr.trim();
        let udp = self.is_udp();
        let use_frag = self.frag_active();
        let dialer: Option<&str> = if udp {
            None
        } else if use_frag {
            Some("fragment")
        } else if relay.is_some() {
            Some("relay")
        } else {
            None
        };
        let mut proxy: Value = match self.proto.as_str() {
            "vless" => {
                let enc = if self.method.trim().is_empty() { "none" } else { self.method.trim() };
                let mut u = json!({ "id": self.user.trim(), "encryption": enc });
                if !self.flow.is_empty() && self.flow != "none" {
                    u["flow"] = json!(self.flow);
                }
                json!({ "tag": "proxy", "protocol": "vless",
                        "settings": { "vnext": [{ "address": addr, "port": port, "users": [u] }] } })
            }
            "vmess" => {
                let sc = if self.method.trim().is_empty() { "auto" } else { self.method.trim() };
                json!({ "tag": "proxy", "protocol": "vmess",
                        "settings": { "vnext": [{ "address": addr, "port": port,
                            "users": [{ "id": self.user.trim(), "alterId": 0, "security": sc }] }] } })
            }
            "trojan" => json!({ "tag": "proxy", "protocol": "trojan",
                "settings": { "servers": [{ "address": addr, "port": port, "password": self.pass }] } }),
            "shadowsocks" => json!({ "tag": "proxy", "protocol": "shadowsocks",
                "settings": { "servers": [{ "address": addr, "port": port, "method": self.method.trim(), "password": self.pass }] } }),
            "socks" | "http" => {
                let mut srv = json!({ "address": addr, "port": port });
                if !self.user.trim().is_empty() {
                    srv["users"] = json!([{ "user": self.user.trim(), "pass": self.pass }]);
                }
                json!({ "tag": "proxy", "protocol": self.proto, "settings": { "servers": [srv] } })
            }
            "wireguard" => {
                let endpoint = if addr.contains(':') && !addr.starts_with('[') { format!("[{addr}]:{port}") } else { format!("{addr}:{port}") };
                let local: Vec<&str> = self.local.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
                let mtu: u32 = self.mtu.trim().parse().unwrap_or(1280);
                let mut peer = json!({
                    "publicKey": self.pbk.trim(),
                    "endpoint": endpoint,
                    "allowedIPs": ["0.0.0.0/0", "::/0"],
                });
                if !self.psk.trim().is_empty() {
                    peer["preSharedKey"] = json!(self.psk.trim());
                }
                if let Ok(k) = self.keepalive.trim().parse::<u32>() {
                    if k > 0 {
                        peer["keepAlive"] = json!(k);
                    }
                }
                let mut w = json!({
                    "secretKey": self.pass.trim(),
                    "address": local,
                    "peers": [peer],
                    "mtu": mtu,
                    "noKernelTun": true,
                });
                let rsv: Vec<u8> = self.reserved.split(',').filter_map(|x| x.trim().parse::<u8>().ok()).collect();
                if rsv.len() == 3 {
                    w["reserved"] = json!(rsv);
                }
                json!({ "tag": "proxy", "protocol": "wireguard", "settings": w })
            }
            "hysteria2" => {
                let mut tls = Map::new();
                if !self.sni.trim().is_empty() {
                    tls.insert("serverName".into(), json!(self.sni.trim()));
                }
                tls.insert("alpn".into(), json!(["h3"]));
                if self.insecure {
                    tls.insert("allowInsecure".into(), json!(true));
                }
                let mut s = json!({
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": Value::Object(tls),
                    "hysteriaSettings": { "version": 2, "auth": self.pass },
                });
                if !self.obfs.trim().is_empty() {
                    s["finalmask"] = json!({ "udp": [{ "type": "salamander", "settings": { "password": self.obfs.trim() } }] });
                }
                json!({ "tag": "proxy", "protocol": "hysteria",
                        "settings": { "version": 2, "address": addr, "port": port }, "streamSettings": s })
            }
            "openvpn" => {
                return Err("OpenVPN profiles don't run through Xray: select the profile itself and connect \
                    (it uses its own system-wide TUN, so it can't be a hop in a chain).".into());
            }
            _ => return Err("Unknown protocol".into()),
        };

        if self.has_stream() {
            proxy["streamSettings"] = self.stream_settings(dialer);
        } else if let Some(d) = dialer {
            proxy["streamSettings"] = json!({ "sockopt": { "dialerProxy": d } });
        }

        let mut outbounds: Vec<Value> = vec![proxy];
        if use_frag {
            let mut f = json!({ "tag": "fragment", "protocol": "freedom",
                "settings": { "fragment": {
                    "packets": if self.frag_packets.trim().is_empty() { "tlshello" } else { self.frag_packets.trim() },
                    "length": self.frag_len.trim(),
                    "interval": self.frag_int.trim() } } });
            if relay.is_some() {
                f["streamSettings"] = json!({ "sockopt": { "dialerProxy": "relay" } });
            }
            outbounds.push(f);
        }
        if let (Some(p), false) = (relay, udp) {
            outbounds.push(json!({ "tag": "relay", "protocol": "socks",
                "settings": { "servers": [{ "address": "127.0.0.1", "port": p }] } }));
        }

        Ok(json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{ "tag": "in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                           "settings": { "auth": "noauth", "udp": true } }],
            "outbounds": outbounds,
        }))
    }

    // ------------------------------------------------------------------ share link

    fn stream_params(&self) -> Vec<(&'static str, String)> {
        let mut v: Vec<(&'static str, String)> = Vec::new();
        let mut put = |k: &'static str, val: &str| {
            if !val.trim().is_empty() {
                v.push((k, val.trim().to_string()));
            }
        };
        put("type", &self.net);
        put("security", &self.sec);
        put("sni", &self.sni);
        put("fp", &self.fp);
        put("alpn", &self.alpn);
        put("host", &self.host);
        if self.net == "grpc" {
            put("serviceName", &self.path);
        } else {
            put("path", &self.path);
        }
        put("mode", &self.mode);
        if self.net == "tcp" && self.header == "http" {
            put("headerType", "http");
        }
        if self.net == "kcp" {
            put("headerType", &self.header);
            put("seed", &self.seed);
        }
        if self.net == "xhttp" {
            put("extra", &self.extra);
        }
        put("pbk", &self.pbk);
        put("sid", &self.sid);
        put("spx", &self.spx);
        put("flow", &self.flow);
        if self.insecure {
            put("allowInsecure", "1");
        }
        if self.ech_active() {
            put("ech", &self.ech);
        }
        if self.frag_active() {
            let f = format!("{},{},{}", self.frag_packets.trim(), self.frag_len.trim(), self.frag_int.trim());
            put("fragment", &f);
        }
        v
    }

    pub fn to_url(&self) -> String {
        let host = if self.addr.contains(':') && !self.addr.starts_with('[') { format!("[{}]", self.addr) } else { self.addr.clone() };
        let hp = format!("{}:{}", host, self.port.trim());
        let tag = format!("#{}", pct_encode(&self.title()));
        let join = |v: Vec<(&str, String)>| -> String {
            if v.is_empty() {
                String::new()
            } else {
                format!("?{}", v.iter().map(|(k, x)| format!("{k}={}", pct_encode(x))).collect::<Vec<_>>().join("&"))
            }
        };
        match self.proto.as_str() {
            "vless" => {
                let mut v = vec![("encryption", if self.method.is_empty() { "none".to_string() } else { self.method.clone() })];
                v.extend(self.stream_params());
                format!("vless://{}@{}{}{}", pct_encode(self.user.trim()), hp, join(v), tag)
            }
            "vmess" => {
                let tls = self.sec == "tls";
                let j = json!({
                    "v": "2", "ps": self.title(), "add": self.addr, "port": self.port.trim(), "id": self.user.trim(),
                    "aid": "0", "scy": if self.method.is_empty() { "auto" } else { self.method.as_str() },
                    "net": self.net,
                    "type": match self.net.as_str() {
                        "grpc" => self.mode.clone(),
                        "tcp" | "kcp" if !self.header.is_empty() => self.header.clone(),
                        _ => "none".to_string(),
                    },
                    "host": self.host, "path": if self.net == "kcp" { self.seed.clone() } else { self.path.clone() },
                    "tls": if tls { "tls" } else { "" }, "sni": self.sni, "alpn": self.alpn, "fp": self.fp,
                });
                format!("vmess://{}", b64::STANDARD.encode(j.to_string()))
            }
            "trojan" => format!("trojan://{}@{}{}{}", pct_encode(&self.pass), hp, join(self.stream_params()), tag),
            "shadowsocks" => {
                let cred = b64::URL_SAFE_NO_PAD.encode(format!("{}:{}", self.method.trim(), self.pass));
                format!("ss://{cred}@{hp}{tag}")
            }
            "socks" => {
                if self.user.trim().is_empty() {
                    format!("socks://{hp}{tag}")
                } else {
                    let cred = b64::STANDARD.encode(format!("{}:{}", self.user.trim(), self.pass));
                    format!("socks://{cred}@{hp}{tag}")
                }
            }
            "http" => {
                if self.user.trim().is_empty() {
                    format!("http://{hp}{tag}")
                } else {
                    format!("http://{}:{}@{hp}{tag}", pct_encode(self.user.trim()), pct_encode(&self.pass))
                }
            }
            "wireguard" => {
                let mut v: Vec<(&str, String)> = vec![("publickey", self.pbk.trim().to_string()), ("address", self.local.trim().to_string())];
                if !self.mtu.trim().is_empty() {
                    v.push(("mtu", self.mtu.trim().to_string()));
                }
                if !self.reserved.trim().is_empty() {
                    v.push(("reserved", self.reserved.trim().to_string()));
                }
                if !self.psk.trim().is_empty() {
                    v.push(("presharedkey", self.psk.trim().to_string()));
                }
                if !self.keepalive.trim().is_empty() {
                    v.push(("keepalive", self.keepalive.trim().to_string()));
                }
                format!("wireguard://{}@{}{}{}", pct_encode(self.pass.trim()), hp, join(v), tag)
            }
            "hysteria2" => {
                let mut v: Vec<(&str, String)> = Vec::new();
                if !self.sni.trim().is_empty() {
                    v.push(("sni", self.sni.trim().to_string()));
                }
                if self.insecure {
                    v.push(("insecure", "1".into()));
                }
                if !self.obfs.trim().is_empty() {
                    v.push(("obfs", "salamander".into()));
                    v.push(("obfs-password", self.obfs.trim().to_string()));
                }
                format!("hysteria2://{}@{}{}{}", pct_encode(&self.pass), hp, join(v), tag)
            }
            _ => String::new(),
        }
    }
}

// ---------------------------------------------------------------------- small URL helpers

fn hexv(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `%XX` decoding only ("+" stays a plus: it is a legal base64 / password character here).
pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexv(b[i + 1]), hexv(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn pct_encode(s: &str) -> String {
    let mut o = String::new();
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            o.push(c as char);
        } else {
            o.push_str(&format!("%{c:02X}"));
        }
    }
    o
}

/// Base64 in any of the usual shapes (standard / URL-safe, padded or not) to UTF-8 text.
fn b64_decode(s: &str) -> Option<String> {
    let t: String = s.trim().chars().filter(|c| !c.is_whitespace()).collect();
    let t = t.trim_end_matches('=');
    if t.is_empty() {
        return None;
    }
    for e in [b64::STANDARD_NO_PAD, b64::URL_SAFE_NO_PAD] {
        if let Ok(v) = e.decode(t) {
            if let Ok(s) = String::from_utf8(v) {
                return Some(s);
            }
        }
    }
    None
}

struct Url {
    scheme: String,
    user: String,
    host: String,
    port: String,
    query: Vec<(String, String)>,
    frag: String,
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (pct_decode(k), pct_decode(v)),
            None => (pct_decode(kv), String::new()),
        })
        .collect()
}

fn qv(q: &[(String, String)], k: &str) -> String {
    q.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone()).unwrap_or_default()
}

fn split_host_port(hp: &str) -> (String, String) {
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some(i) = rest.find(']') {
            let host = rest[..i].to_string();
            let port = rest[i + 1..].trim_start_matches(':').to_string();
            return (host, port);
        }
    }
    if hp.matches(':').count() == 1 {
        if let Some((h, p)) = hp.split_once(':') {
            return (h.to_string(), p.to_string());
        }
    }
    (hp.to_string(), String::new())
}

fn split_url(s: &str) -> Option<Url> {
    let s = s.trim();
    let (scheme, rest) = s.split_once("://")?;
    let (rest, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, pct_decode(b)),
        None => (rest, String::new()),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((a, b)) => (a, parse_query(b)),
        None => (rest, Vec::new()),
    };
    let auth = rest.split('/').next().unwrap_or("");
    let (user, hostport) = match auth.rfind('@') {
        Some(i) => (&auth[..i], &auth[i + 1..]),
        None => ("", auth),
    };
    let (host, port) = split_host_port(hostport);
    Some(Url { scheme: scheme.to_ascii_lowercase(), user: user.to_string(), host, port, query, frag })
}

/// Port text from a link: only the leading digits (Hysteria2 links may carry "443,5000-6000").
fn port_of(p: &str) -> String {
    let d: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
    if d.is_empty() {
        "443".to_string()
    } else {
        d
    }
}

pub fn host_of(url: &str) -> String {
    match split_url(url) {
        Some(u) if !u.host.is_empty() => u.host,
        _ => "Subscription".to_string(),
    }
}

/// A single http(s) link without credentials: a subscription, not an HTTP proxy.
pub fn is_sub_url(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.contains(char::is_whitespace) {
        return false;
    }
    let l = t.to_ascii_lowercase();
    if !(l.starts_with("http://") || l.starts_with("https://")) {
        return false;
    }
    match split_url(t) {
        Some(u) => u.user.is_empty() && !u.host.is_empty(),
        None => false,
    }
}

// ---------------------------------------------------------------------- parsing links

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn read_stream(c: &mut Config, q: &[(String, String)]) -> Result<(), String> {
    c.net = match qv(q, "type").to_ascii_lowercase().as_str() {
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "xhttp" | "splithttp" => "xhttp",
        "httpupgrade" => "httpupgrade",
        "kcp" | "mkcp" => "kcp",
        "h2" | "http" => return Err("HTTP/2 (h2) transport was removed from Xray; ask for a ws / grpc / xhttp link".into()),
        "" | "tcp" | "raw" | "none" => "tcp",
        other => return Err(format!("Transport \"{other}\" isn't supported by Xray")),
    }
    .to_string();
    c.sec = match qv(q, "security").to_ascii_lowercase().as_str() {
        "tls" | "xtls" => "tls",
        "reality" => "reality",
        _ => "none",
    }
    .to_string();
    c.sni = {
        let s = qv(q, "sni");
        if s.is_empty() {
            qv(q, "peer")
        } else {
            s
        }
    };
    c.fp = qv(q, "fp");
    c.alpn = qv(q, "alpn");
    c.insecure = truthy(&qv(q, "allowInsecure")) || truthy(&qv(q, "allow_insecure")) || truthy(&qv(q, "insecure"));
    c.host = qv(q, "host");
    c.path = if c.net == "grpc" {
        let sn = qv(q, "serviceName");
        if sn.is_empty() { qv(q, "path") } else { sn }
    } else {
        qv(q, "path")
    };
    c.mode = qv(q, "mode");
    let ht = qv(q, "headerType").to_ascii_lowercase();
    match c.net.as_str() {
        "tcp" if ht == "http" => c.header = "http".into(),
        "kcp" => {
            c.header = if ht.is_empty() { "none".into() } else { ht };
            c.seed = qv(q, "seed");
        }
        _ => {}
    }
    if c.net == "xhttp" {
        c.extra = qv(q, "extra");
    }
    if c.net == "grpc" && c.mode.is_empty() {
        c.mode = "gun".into();
    }
    if c.net == "xhttp" && c.mode.is_empty() {
        c.mode = "auto".into();
    }
    c.pbk = qv(q, "pbk");
    c.sid = qv(q, "sid");
    c.spx = qv(q, "spx");
    c.flow = qv(q, "flow");
    if c.sec == "reality" && c.fp.is_empty() {
        c.fp = "chrome".into();
    }
    let ech = qv(q, "ech");
    if !ech.is_empty() {
        c.ech = ech;
        c.ech_on = true;
    }
    let fr = qv(q, "fragment");
    if !fr.is_empty() {
        let p: Vec<&str> = fr.split(',').map(str::trim).collect();
        c.frag = true;
        if p.len() >= 3 {
            c.frag_packets = p[0].to_string();
            c.frag_len = p[1].to_string();
            c.frag_int = p[2].to_string();
        }
    }
    Ok(())
}

/// `user:pass` plain, or base64 of it (socks / ss style).
fn creds(raw: &str) -> (String, String) {
    if raw.is_empty() {
        return (String::new(), String::new());
    }
    let plain = pct_decode(raw);
    let text = if plain.contains(':') { plain } else { b64_decode(raw).unwrap_or(plain) };
    match text.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (text, String::new()),
    }
}

fn base(proto: &str, u: &Url) -> Result<Config, String> {
    if u.host.is_empty() {
        return Err("The link has no server address".into());
    }
    let mut c = Config::new(proto);
    c.addr = u.host.clone();
    c.port = port_of(&u.port);
    c.name = u.frag.clone();
    Ok(c)
}

fn parse_vless(u: Url) -> Result<Config, String> {
    let mut c = base("vless", &u)?;
    c.user = pct_decode(&u.user);
    let enc = qv(&u.query, "encryption");
    c.method = if enc.is_empty() { "none".into() } else { enc };
    read_stream(&mut c, &u.query)?;
    Ok(c)
}

fn parse_trojan(u: Url) -> Result<Config, String> {
    let mut c = base("trojan", &u)?;
    c.pass = pct_decode(&u.user);
    read_stream(&mut c, &u.query)?;
    // Trojan is TLS unless the link says otherwise
    if qv(&u.query, "security").is_empty() {
        c.sec = "tls".into();
    }
    Ok(c)
}

fn parse_vmess(s: &str) -> Result<Config, String> {
    let body = s[8..].split('#').next().unwrap_or("");
    let json_text = b64_decode(body).filter(|t| t.trim_start().starts_with('{'));
    let Some(text) = json_text else {
        // "vmess://uuid@host:port?type=ws&security=tls..." (the VLESS-style form some panels export)
        let u = split_url(s).ok_or("Not a valid VMess link")?;
        if u.user.is_empty() {
            return Err("Not a valid VMess link".into());
        }
        let mut c = base("vmess", &u)?;
        c.user = pct_decode(&u.user);
        let enc = qv(&u.query, "encryption");
        c.method = if enc.is_empty() || enc == "none" { "auto".into() } else { enc };
        read_stream(&mut c, &u.query)?;
        if c.sec == "reality" {
            c.sec = "tls".into();
        }
        return Ok(c);
    };
    let v: Value = serde_json::from_str(&text).map_err(|_| "Not a valid VMess link")?;
    let g = |k: &str| -> String {
        match v.get(k) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let mut c = Config::new("vmess");
    c.name = g("ps");
    c.addr = g("add");
    c.port = port_of(&g("port"));
    c.user = g("id");
    if c.addr.is_empty() || c.user.is_empty() {
        return Err("The VMess link has no address or UUID".into());
    }
    let scy = g("scy");
    c.method = if scy.is_empty() { "auto".into() } else { scy };
    let net = g("net");
    c.net = match net.as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" => "ws",
        "grpc" => "grpc",
        "httpupgrade" => "httpupgrade",
        "xhttp" | "splithttp" => "xhttp",
        "kcp" | "mkcp" => "kcp",
        "h2" | "http" => return Err("VMess over HTTP/2 (h2) was removed from Xray; ask for a ws / grpc / xhttp link".into()),
        other => return Err(format!("VMess transport \"{other}\" isn't supported by Xray")),
    }
    .to_string();
    c.host = g("host");
    c.path = g("path");
    let ty = g("type").to_ascii_lowercase();
    match c.net.as_str() {
        "grpc" => c.mode = if ty == "multi" { "multi".into() } else { "gun".into() },
        "xhttp" => {
            let m = g("mode");
            c.mode = if m.is_empty() { "auto".into() } else { m };
        }
        "tcp" if ty == "http" => c.header = "http".into(),
        "kcp" => {
            c.header = if ty.is_empty() { "none".into() } else { ty };
            c.seed = std::mem::take(&mut c.path);
        }
        _ => {}
    }
    c.sec = if g("tls").eq_ignore_ascii_case("tls") { "tls".into() } else { "none".into() };
    c.sni = g("sni");
    c.alpn = g("alpn");
    c.fp = g("fp");
    c.insecure = truthy(&g("allowInsecure")) || truthy(&g("insecure")) || truthy(&g("skip-cert-verify"));
    Ok(c)
}

fn parse_ss(s: &str) -> Result<Config, String> {
    let rest = &s[5..];
    let (rest, name) = match rest.split_once('#') {
        Some((a, b)) => (a, pct_decode(b)),
        None => (rest, String::new()),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((a, b)) => (a, parse_query(b)),
        None => (rest, Vec::new()),
    };
    if !qv(&query, "plugin").is_empty() {
        return Err("Shadowsocks plugins aren't supported by Xray".into());
    }
    let rest = rest.trim_end_matches('/');
    let (cred, hp): (String, String) = match rest.rfind('@') {
        Some(i) => (rest[..i].to_string(), rest[i + 1..].to_string()),
        None => {
            // old form: the whole "method:password@host:port" is base64
            let d = b64_decode(rest).ok_or("Not a valid Shadowsocks link")?;
            match d.rfind('@') {
                Some(i) => (d[..i].to_string(), d[i + 1..].to_string()),
                None => return Err("Not a valid Shadowsocks link".into()),
            }
        }
    };
    let cred_plain = match b64_decode(&cred) {
        Some(d) if d.contains(':') => d,
        _ => pct_decode(&cred),
    };
    let (method, pass) = cred_plain.split_once(':').ok_or("Not a valid Shadowsocks link")?;
    let (host, port) = split_host_port(&hp);
    if host.is_empty() {
        return Err("The link has no server address".into());
    }
    let mut c = Config::new("shadowsocks");
    c.addr = host;
    c.port = port_of(&port);
    c.name = name;
    c.method = method.to_string();
    c.pass = pass.to_string();
    Ok(c)
}

fn parse_socks_http(proto: &str, u: Url) -> Result<Config, String> {
    let mut c = base(proto, &u)?;
    if proto == "http" {
        let (a, b) = match u.user.split_once(':') {
            Some((a, b)) => (pct_decode(a), pct_decode(b)),
            None => (pct_decode(&u.user), String::new()),
        };
        c.user = a;
        c.pass = b;
        if u.port.is_empty() {
            c.port = "8080".into();
        }
    } else {
        let (a, b) = creds(&u.user);
        c.user = a;
        c.pass = b;
        if u.port.is_empty() {
            c.port = "1080".into();
        }
    }
    Ok(c)
}

fn parse_wg(u: Url) -> Result<Config, String> {
    let mut c = base("wireguard", &u)?;
    c.pass = pct_decode(&u.user);
    let pk = qv(&u.query, "publickey");
    c.pbk = if pk.is_empty() { qv(&u.query, "pbk") } else { pk };
    let a = qv(&u.query, "address");
    let a = if a.is_empty() { qv(&u.query, "ip") } else { a };
    if !a.is_empty() {
        c.local = with_cidr(&a);
    }
    let m = qv(&u.query, "mtu");
    if !m.is_empty() {
        c.mtu = m;
    }
    c.reserved = qv(&u.query, "reserved");
    let psk = qv(&u.query, "presharedkey");
    c.psk = if psk.is_empty() { qv(&u.query, "psk") } else { psk };
    c.keepalive = qv(&u.query, "keepalive");
    Ok(c)
}

/// "10.0.0.2, fd00::2" -> "10.0.0.2/32,fd00::2/128": Xray wants every WireGuard address with a prefix length.
fn with_cidr(v: &str) -> String {
    v.split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| if a.contains('/') { a.to_string() } else if a.contains(':') { format!("{a}/128") } else { format!("{a}/32") })
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_hy2(u: Url) -> Result<Config, String> {
    let mut c = base("hysteria2", &u)?;
    c.pass = pct_decode(&u.user);
    c.sni = qv(&u.query, "sni");
    c.insecure = truthy(&qv(&u.query, "insecure")) || truthy(&qv(&u.query, "allowInsecure"));
    let ob = qv(&u.query, "obfs");
    if ob.is_empty() || ob.eq_ignore_ascii_case("salamander") {
        let pw = qv(&u.query, "obfs-password");
        c.obfs = if pw.is_empty() { qv(&u.query, "obfs_password") } else { pw };
    }
    Ok(c)
}

/// A wg-quick file ([Interface] + [Peer]): PrivateKey, Address, MTU / PublicKey, PresharedKey, Endpoint, PersistentKeepalive.
/// DNS and AllowedIPs are not needed: the app routes through the local proxy port, and Xray sends everything to the peer.
pub fn parse_wg_conf(text: &str) -> Result<Config, String> {
    let mut c = Config::new("wireguard");
    let mut sec = String::new();
    let mut peers = 0;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            sec = line.trim_matches(|ch| ch == '[' || ch == ']').to_ascii_lowercase();
            if sec == "peer" {
                peers += 1;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
        match (sec.as_str(), k.as_str()) {
            ("interface", "privatekey") => c.pass = v,
            ("interface", "address") => c.local = with_cidr(&v),
            ("interface", "mtu") => c.mtu = v,
            ("peer", "publickey") if peers == 1 => c.pbk = v,
            ("peer", "presharedkey") if peers == 1 => c.psk = v,
            ("peer", "persistentkeepalive") if peers == 1 => c.keepalive = v,
            ("peer", "endpoint") if peers == 1 => {
                let (h, p) = split_host_port(&v);
                c.addr = h;
                c.port = port_of(&p);
            }
            _ => {}
        }
    }
    if c.pass.is_empty() || c.pbk.is_empty() || c.addr.is_empty() {
        return Err("This WireGuard file needs PrivateKey, a [Peer] PublicKey and Endpoint".into());
    }
    c.name = c.endpoint();
    Ok(c)
}

/// An OpenVPN client config (.ovpn): pulls out the first `remote host port [proto]` line (for display) and keeps
/// the whole file verbatim in `ovpn_raw` — inline `<ca>`/`<cert>`/`<key>`/`<tls-auth>`/`<tls-crypt>` blocks and all.
pub fn parse_ovpn_conf(text: &str) -> Result<Config, String> {
    let mut c = Config::new("openvpn");
    let mut in_block = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        // Skip over inline <ca>...</ca> etc. certificate/key blocks: they're never directives.
        if let Some(tag) = trimmed.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
            in_block = !tag.starts_with('/');
            continue;
        }
        if in_block {
            continue;
        }
        let line = raw.split('#').next().unwrap_or("").split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        match it.next() {
            Some("remote") if c.addr.is_empty() => {
                if let Some(host) = it.next() {
                    c.addr = host.to_string();
                    c.port = port_of(it.next().unwrap_or("1194"));
                    if let Some(p) = it.next() {
                        c.net = if p.to_ascii_lowercase().starts_with("tcp") { "tcp".into() } else { "udp".into() };
                    }
                }
            }
            Some("proto") => {
                if let Some(p) = it.next() {
                    let p = p.to_ascii_lowercase();
                    c.net = if p.starts_with("tcp") { "tcp".into() } else { "udp".into() };
                }
            }
            _ => {}
        }
    }
    if c.addr.is_empty() {
        return Err("This doesn't look like an OpenVPN config (no 'remote' line found)".into());
    }
    if c.net.is_empty() {
        c.net = "udp".into();
    }
    c.ovpn_raw = text.trim().to_string();
    c.name = c.endpoint();
    Ok(c)
}

/// Loose sniff for whether `text` is an .ovpn file, used to route pasted/opened text before trying the share-link
/// parsers: a `remote` directive (its own line) plus at least one telltale OpenVPN keyword (inline cert blocks,
/// tun/tap, TLS auth, ...), so plain prose or another format that happens to mention "remote" isn't mistaken for one.
fn looks_like_ovpn(l: &str) -> bool {
    let has_remote = l.lines().any(|ln| ln.trim_start().starts_with("remote "));
    has_remote
        && (l.contains("<ca>") || l.contains("dev tun") || l.contains("dev tap") || l.contains("tls-auth")
            || l.contains("tls-crypt") || l.contains("remote-cert-tls") || l.contains("\nclient")
            || l.starts_with("client"))
}

/// One share link (vless / vmess / trojan / ss / socks / http / wireguard / hysteria2) or a pasted/opened
/// WireGuard .conf / OpenVPN .ovpn file, to a config.
pub fn parse_link(s: &str) -> Result<Config, String> {
    let s = s.trim();
    let l = s.to_ascii_lowercase();
    if l.contains("[interface]") {
        return parse_wg_conf(s);
    }
    if looks_like_ovpn(&l) {
        return parse_ovpn_conf(s);
    }
    if s.starts_with('{') || s.starts_with('[') {
        return parse_json(s).into_iter().next().ok_or_else(|| "No usable outbound in this JSON config".to_string());
    }
    if l.starts_with("vmess://") {
        return parse_vmess(s);
    }
    if l.starts_with("ss://") {
        return parse_ss(s);
    }
    let u = split_url(s).ok_or("This isn't a link")?;
    match u.scheme.as_str() {
        "vless" => parse_vless(u),
        "trojan" => parse_trojan(u),
        "socks" | "socks5" | "socks5h" => parse_socks_http("socks", u),
        "http" | "https" => parse_socks_http("http", u),
        "wireguard" | "wg" => parse_wg(u),
        "hysteria2" | "hy2" => parse_hy2(u),
        "ssr" => Err("ShadowsocksR isn't supported by Xray".into()),
        "tuic" => Err("TUIC isn't supported by Xray".into()),
        "hysteria" | "hy" => Err("Hysteria v1 isn't supported; use a hysteria2:// link".into()),
        other => Err(format!("Unsupported link type: {other}")),
    }
}

/// Everything usable in `text`: one link per line, or a whole subscription body (plain lines or base64 of them).
/// Returns the configs and how many lines were skipped.
pub fn parse_many(text: &str) -> (Vec<Config>, usize) {
    let t = text.trim();
    let l = t.to_ascii_lowercase();
    if l.contains("[interface]") {
        return match parse_wg_conf(t) {
            Ok(c) => (vec![c], 0),
            Err(_) => (Vec::new(), 1),
        };
    }
    if looks_like_ovpn(&l) {
        return match parse_ovpn_conf(t) {
            Ok(c) => (vec![c], 0),
            Err(_) => (Vec::new(), 1),
        };
    }
    if t.starts_with('{') || t.starts_with('[') {
        let v = parse_json(t);
        let bad = usize::from(v.is_empty());
        return (v, bad);
    }
    let mut body = t.to_string();
    if !t.contains("://") {
        if let Some(d) = b64_decode(t) {
            body = d;
        }
    }
    let mut ok = Vec::new();
    let mut bad = 0usize;
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match parse_link(line) {
            Ok(c) => ok.push(c),
            Err(_) => bad += 1,
        }
    }
    (ok, bad)
}

// ---------------------------------------------------------------------- Xray / V2Ray JSON

fn js(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for k in path {
        match cur.get(*k) {
            Some(x) => cur = x,
            None => return String::new(),
        }
    }
    match cur {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "1".into() } else { String::new() },
        Value::Array(a) => a.iter().filter_map(|x| match x {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

/// streamSettings of an Xray outbound -> transport/security fields.
fn read_stream_json(c: &mut Config, ss: &Value) {
    let net = js(ss, &["network"]).to_ascii_lowercase();
    c.net = match net.as_str() {
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "xhttp" | "splithttp" => "xhttp",
        "httpupgrade" => "httpupgrade",
        "kcp" | "mkcp" => "kcp",
        _ => "tcp",
    }
    .to_string();
    let sec = js(ss, &["security"]).to_ascii_lowercase();
    c.sec = match sec.as_str() {
        "tls" | "xtls" => "tls",
        "reality" => "reality",
        _ => "none",
    }
    .to_string();
    if c.sec == "tls" {
        let t = ss.get("tlsSettings").or_else(|| ss.get("xtlsSettings")).cloned().unwrap_or(Value::Null);
        c.sni = js(&t, &["serverName"]);
        c.fp = js(&t, &["fingerprint"]);
        c.alpn = js(&t, &["alpn"]);
        c.insecure = js(&t, &["allowInsecure"]) == "1";
        let ech = js(&t, &["echConfigList"]);
        if !ech.is_empty() {
            c.ech = ech;
            c.ech_on = true;
        }
    } else if c.sec == "reality" {
        let r = ss.get("realitySettings").cloned().unwrap_or(Value::Null);
        c.sni = js(&r, &["serverName"]);
        c.fp = js(&r, &["fingerprint"]);
        c.pbk = js(&r, &["publicKey"]);
        c.sid = js(&r, &["shortId"]);
        c.spx = js(&r, &["spiderX"]);
        if c.fp.is_empty() {
            c.fp = "chrome".into();
        }
    } else {
        c.fp.clear();
    }
    match c.net.as_str() {
        "ws" => {
            let w = ss.get("wsSettings").cloned().unwrap_or(Value::Null);
            c.path = js(&w, &["path"]);
            c.host = js(&w, &["host"]);
            if c.host.is_empty() {
                c.host = js(&w, &["headers", "Host"]);
            }
        }
        "httpupgrade" => {
            let w = ss.get("httpupgradeSettings").cloned().unwrap_or(Value::Null);
            c.path = js(&w, &["path"]);
            c.host = js(&w, &["host"]);
        }
        "xhttp" => {
            let w = ss.get("xhttpSettings").or_else(|| ss.get("splithttpSettings")).cloned().unwrap_or(Value::Null);
            c.path = js(&w, &["path"]);
            c.host = js(&w, &["host"]);
            c.mode = js(&w, &["mode"]);
            if c.mode.is_empty() {
                c.mode = "auto".into();
            }
            if let Some(e) = w.get("extra") {
                c.extra = e.to_string();
            }
        }
        "grpc" => {
            let w = ss.get("grpcSettings").cloned().unwrap_or(Value::Null);
            c.path = js(&w, &["serviceName"]);
            c.mode = if js(&w, &["multiMode"]) == "1" { "multi".into() } else { "gun".into() };
        }
        "tcp" => {
            let h = ss.get("tcpSettings").or_else(|| ss.get("rawSettings")).and_then(|t| t.get("header")).cloned().unwrap_or(Value::Null);
            if js(&h, &["type"]) == "http" {
                c.header = "http".into();
                c.path = js(&h, &["request", "path"]);
                c.host = js(&h, &["request", "headers", "Host"]);
            }
        }
        "kcp" => {
            let k = ss.get("kcpSettings").cloned().unwrap_or(Value::Null);
            let ht = js(&k, &["header", "type"]);
            c.header = if ht.is_empty() { "none".into() } else { ht };
            c.seed = js(&k, &["seed"]);
        }
        _ => {}
    }
}

/// One Xray outbound object -> Config (None for freedom / blackhole / dns / unsupported).
fn from_outbound(o: &Value, name: &str) -> Option<Config> {
    let proto = js(o, &["protocol"]).to_ascii_lowercase();
    let st = o.get("settings").cloned().unwrap_or(Value::Null);
    let ss = o.get("streamSettings").cloned().unwrap_or(Value::Null);
    let first = |k: &str| -> Value { st.get(k).and_then(|a| a.get(0)).cloned().unwrap_or(Value::Null) };
    let mut c = match proto.as_str() {
        "vless" | "vmess" => {
            let mut c = Config::new(&proto);
            let vn = first("vnext");
            // new flat form: settings.address / settings.id
            let (srv, user) = if vn.is_null() {
                (st.clone(), st.clone())
            } else {
                (vn.clone(), vn.get("users").and_then(|u| u.get(0)).cloned().unwrap_or(Value::Null))
            };
            c.addr = js(&srv, &["address"]);
            c.port = js(&srv, &["port"]);
            c.user = js(&user, &["id"]);
            if proto == "vless" {
                let e = js(&user, &["encryption"]);
                c.method = if e.is_empty() { "none".into() } else { e };
                c.flow = js(&user, &["flow"]);
            } else {
                let e = js(&user, &["security"]);
                c.method = if e.is_empty() { "auto".into() } else { e };
            }
            read_stream_json(&mut c, &ss);
            c
        }
        "trojan" | "shadowsocks" | "socks" | "http" => {
            let mut c = Config::new(&proto);
            let s0 = first("servers");
            let srv = if s0.is_null() { st.clone() } else { s0 };
            c.addr = js(&srv, &["address"]);
            c.port = js(&srv, &["port"]);
            match proto.as_str() {
                "trojan" => {
                    c.pass = js(&srv, &["password"]);
                    read_stream_json(&mut c, &ss);
                }
                "shadowsocks" => {
                    c.method = js(&srv, &["method"]);
                    c.pass = js(&srv, &["password"]);
                }
                _ => {
                    let u = srv.get("users").and_then(|u| u.get(0)).cloned().unwrap_or(Value::Null);
                    c.user = js(&u, &["user"]);
                    c.pass = js(&u, &["pass"]);
                }
            }
            c
        }
        "wireguard" => {
            let mut c = Config::new("wireguard");
            c.pass = js(&st, &["secretKey"]);
            c.local = with_cidr(&js(&st, &["address"]));
            let m = js(&st, &["mtu"]);
            if !m.is_empty() {
                c.mtu = m;
            }
            c.reserved = js(&st, &["reserved"]);
            let p = st.get("peers").and_then(|p| p.get(0)).cloned().unwrap_or(Value::Null);
            c.pbk = js(&p, &["publicKey"]);
            c.psk = js(&p, &["preSharedKey"]);
            c.keepalive = js(&p, &["keepAlive"]);
            let (h, port) = split_host_port(&js(&p, &["endpoint"]));
            c.addr = h;
            c.port = port_of(&port);
            c
        }
        "hysteria" => {
            let mut c = Config::new("hysteria2");
            c.addr = js(&st, &["address"]);
            c.port = js(&st, &["port"]);
            c.pass = js(&ss, &["hysteriaSettings", "auth"]);
            c.sni = js(&ss, &["tlsSettings", "serverName"]);
            c.insecure = js(&ss, &["tlsSettings", "allowInsecure"]) == "1";
            c
        }
        _ => return None,
    };
    if c.addr.trim().is_empty() {
        return None;
    }
    c.port = port_of(&c.port);
    let tag = js(o, &["tag"]);
    c.name = if !name.is_empty() { name.to_string() } else if !tag.is_empty() && tag != "proxy" { tag } else { c.endpoint() };
    Some(c)
}

/// An Xray / V2Ray JSON config (or an array of them, as some subscriptions send), or a bare outbound / outbound list.
/// Takes the main proxy outbound of each config (the one tagged "proxy", else the first usable one).
pub fn parse_json(text: &str) -> Vec<Config> {
    let Ok(v) = serde_json::from_str::<Value>(text.trim()) else { return Vec::new() };
    let items: Vec<Value> = match v {
        Value::Array(a) => a,
        o => vec![o],
    };
    let mut out = Vec::new();
    for it in items {
        if let Some(obs) = it.get("outbounds").and_then(Value::as_array) {
            let name = js(&it, &["remarks"]);
            let pick = obs.iter().find(|o| js(o, &["tag"]) == "proxy").and_then(|o| from_outbound(o, &name))
                .or_else(|| obs.iter().find_map(|o| from_outbound(o, &name)));
            out.extend(pick);
        } else if it.get("protocol").is_some() {
            out.extend(from_outbound(&it, ""));
        }
    }
    out
}
