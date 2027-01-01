#!/usr/bin/env python3
"""Live test of the Proton type against a stand-in server on this machine: WireGuard (sing-box), a TLS and a TCP
entry in front of it (Proton's framing), and a SOCKS proxy playing the relay / chain inbound.
   PROTON_BRIDGE=/path/to/proton-bridge SING_BOX=/path/to/sing-box python3 scripts/test-proton.py [cargo args]"""
import base64, http.server, json, os, select, socket, ssl, struct, subprocess, sys, tempfile, threading, time

BRIDGE, SB = os.environ["PROTON_BRIDGE"], os.environ["SING_BOX"]
WG, TLS, TCP, DEAD, PROXY, PAGE = 17820, 17443, 17444, 17999, 19051, 18082
d = tempfile.mkdtemp()

def keys():
    out = subprocess.run([SB, "generate", "wg-keypair"], capture_output=True, text=True, check=True).stdout.split()
    return out[1], out[3]
client_priv, client_pub = keys()
server_priv, server_pub = keys()

def read(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise OSError("closed")
        b += x
    return b

def entry(c, tls):
    """One Proton TCP / Stealth connection: 2-byte header (type, length), type 2 = WireGuard data without its header."""
    try:
        if tls: c = tls.wrap_socket(c, server_side=True)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(("127.0.0.1", WG))
        def back():
            try:
                while True:
                    p = u.recv(65535); c.sendall(struct.pack(">H", len(p)) + p)
            except OSError: pass
        threading.Thread(target=back, daemon=True).start()
        prefix, count = b"", 0
        while True:
            h = struct.unpack(">H", read(c, 2))[0]
            p = read(c, h & 0x3FFF)
            if h >> 14 == 2:
                count += 1
                p = prefix + struct.pack("<Q", count) + p
            elif p[0] == 4:
                prefix, count = p[:8], struct.unpack("<Q", p[8:16])[0]
            u.send(p)
    except OSError: c.close()

used = []
def proxy(c):
    try:
        read(c, read(c, 2)[1]); c.sendall(b"\x05\x00")
        t = read(c, 4)[3]
        host = socket.inet_ntoa(read(c, 4)) if t == 1 else read(c, read(c, 1)[0]).decode()
        port = struct.unpack(">H", read(c, 2))[0]; used.append(port)
        up = socket.create_connection((host, port))
        c.sendall(b"\x05\x00\x00\x01\0\0\0\0\0\0")
        while True:
            for s in select.select([c, up], [], [])[0]:
                x = s.recv(65536)
                if not x: c.close(); up.close(); return
                (up if s is c else c).sendall(x)
    except OSError: c.close()

def listen(port, handle):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(64)
    def run():
        while True: threading.Thread(target=handle, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()

subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "2", "-subj", "/CN=x"], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
listen(TLS, lambda c: entry(c, ctx)); listen(TCP, lambda c: entry(c, None)); listen(PROXY, proxy)

class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
web = http.server.ThreadingHTTPServer(("127.0.0.1", PAGE), Page); threading.Thread(target=web.serve_forever, daemon=True).start()

json.dump({"log": {"level": "error"},
    "dns": {"servers": [{"type": "hosts", "tag": "h", "predefined": {"cp.cloudflare.com": "198.18.0.1", "connectivitycheck.gstatic.com": "198.18.0.1"}}]},
    "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.2.0.1/32"], "private_key": server_priv, "listen_port": WG,
                   "peers": [{"public_key": client_pub, "allowed_ips": ["10.2.0.2/32"]}]}],
    "outbounds": [{"type": "direct", "tag": "direct"}],
    "route": {"rules": [{"port": 53, "action": "hijack-dns"}, {"ip_cidr": ["198.18.0.1/32"], "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": PAGE}]}},
    open(f"{d}/server.json", "w"))

def srv(name, cc, udp):
    e = lambda port: {"ip": "127.0.0.1", "ports": [port]}
    return {"name": name, "country": cc, "tier": 0, "score": 1.0, "entry_ip": "127.0.0.1", "public_key": server_pub,
            "entries": {"WireGuardUDP": e(udp), "WireGuardTLS": e(TLS), "WireGuardTCP": e(TCP), "OpenVPNTCP": e(443)}}
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
later = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 6 * 86400))
json.dump({"username": "test", "uid": "u", "access_token": "a", "refresh_token": "r"}, open(f"{d}/session.json", "w"))
json.dump({"private_key_base64": client_priv, "certificate_pem": "CERT", "ed25519_key_pem": "KEY", "expires_at": later}, open(f"{d}/wg_cert.json", "w"))
json.dump({"updated_at": now, "servers": [srv("NL#1", "NL", WG), srv("DE#1", "DE", DEAD)]}, open(f"{d}/servers.json", "w"))

server = subprocess.Popen([SB, "run", "-c", f"{d}/server.json"], stdout=open(f"{d}/sb.log", "w"), stderr=subprocess.STDOUT)
try:
    time.sleep(1)
    home = f"{d}/home"; os.makedirs(home)
    env = {**os.environ, "PROTON_TEST_DIR": d, "PROTON_TEST_UPSTREAM": str(PROXY), "X_VPN_PROTON_BRIDGE_BIN": BRIDGE, "X_VPN_SING_BOX_BIN": SB,
           "XDG_CONFIG_HOME": home, "CARGO_HOME": os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))}
    r = subprocess.run(["cargo", "test", *sys.argv[1:], "proton::tests", "--", "--include-ignored", "--nocapture", "--test-threads=1"], env=env)
    print(f"connections through the upstream proxy: {len(used)}")
    if r.returncode: print(open(f"{d}/sb.log").read()[-3000:])
    sys.exit(r.returncode)
finally:
    server.kill()
