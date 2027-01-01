#!/usr/bin/env python3
"""Live test of the Lantern protocols against real servers on this machine.
   XRAY=/path/to/xray python3 scripts/test-lantern.py [cargo test arguments]"""
import json, os, select, socket, struct, subprocess, sys, tempfile, threading, time, http.server

def listen(port, handle):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(64)
    def run():
        while True: threading.Thread(target=handle, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()

def echo(c):
    while d := c.recv(65536): c.sendall(d)

def read(c, n):
    d = b""
    while len(d) < n:
        x = c.recv(n - len(d))
        if not x: raise OSError("closed")
        d += x
    return d

socks_used = []
def socks(c):
    """The stand-in for a relay / chain inbound."""
    read(c, read(c, 2)[1]); c.sendall(b"\x05\x00")
    t = read(c, 4)[3]
    host = socket.inet_ntoa(read(c, 4)) if t == 1 else read(c, read(c, 1)[0]).decode()
    port = struct.unpack(">H", read(c, 2))[0]; socks_used.append(port)
    up = socket.create_connection((host, port))
    c.sendall(b"\x05\x00\x00\x01\0\0\0\0\0\0")
    while True:
        for s in select.select([c, up], [], [])[0]:
            d = s.recv(65536)
            if not d: c.close(); up.close(); return
            (up if s is c else c).sendall(d)

class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass

d = tempfile.mkdtemp()
sh = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True)
sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test-ca")
sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "req.pem", "-subj", "/CN=lantern.test")
open(f"{d}/ext", "w").write("subjectAltName=DNS:lantern.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
sh("openssl", "x509", "-req", "-in", "req.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "cert.pem", "-days", "2", "-extfile", "ext")

listen(18081, echo); listen(19050, socks)
web = http.server.ThreadingHTTPServer(("127.0.0.1", 18080), Page); threading.Thread(target=web.serve_forever, daemon=True).start()

UUID = "11111111-2222-3333-4444-555555555555"
tls = {"security": "tls", "tlsSettings": {"certificates": [{"certificateFile": f"{d}/cert.pem", "keyFile": f"{d}/key.pem"}]}}
inbounds, outbounds, where = [], [], {}
def add(tag, port, protocol, settings, outbound, stream=None):
    inbounds.append({"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings, **({"streamSettings": stream} if stream else {})})
    outbounds.append({"tag": tag, "server": "127.0.0.1", "server_port": port, **outbound})
    where[tag] = {"country_code": ["NL", "DE", "FR"][len(where) % 3]}
for n, method in enumerate(["chacha20-ietf-poly1305", "aes-128-gcm", "aes-256-gcm"]):
    add(f"ss-{method}", 18101 + n, "shadowsocks", {"method": method, "password": "pw", "network": "tcp"},
        {"type": "shadowsocks", "method": method, "password": "pw"})
client_tls = {"enabled": True, "server_name": "lantern.test", "certificate": open(f"{d}/ca.pem").read().splitlines()}
add("trojan-tls", 18111, "trojan", {"clients": [{"password": "pw"}]}, {"type": "trojan", "password": "pw", "tls": client_tls}, tls)
add("vless-tls", 18112, "vless", {"clients": [{"id": UUID}], "decryption": "none"}, {"type": "vless", "uuid": UUID, "tls": client_tls}, tls)
add("vless-plain", 18113, "vless", {"clients": [{"id": UUID}], "decryption": "none"}, {"type": "vless", "uuid": UUID})
# port 80 (the connectivity check) goes to the local page; everything else goes where it asked
xray = {"log": {"loglevel": "warning"}, "inbounds": inbounds,
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
                      {"tag": "page", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:18080", "finalRules": [{"action": "allow"}]}}],
        "routing": {"rules": [{"type": "field", "port": "80", "outboundTag": "page"}]}}
json.dump(xray, open(f"{d}/xray.json", "w"))
json.dump({"options": {"outbounds": outbounds}, "outbound_locations": where}, open(f"{d}/list.json", "w"))

procs = [subprocess.Popen([os.environ["XRAY"], "run", "-c", f"{d}/xray.json"], stdout=open(f"{d}/xray.log", "w"), stderr=subprocess.STDOUT)]
time.sleep(1.5)
try:
    r = subprocess.run(["cargo", "test", *sys.argv[1:], "lantern::tests", "--", "--include-ignored", "--nocapture"],
                       env={**os.environ, "LANTERN_TEST_DIR": d, "LANTERN_TEST_UPSTREAM": "19050"})
    print(f"connections that went through the upstream proxy: {len(socks_used)}")
    if r.returncode: print(open(f"{d}/xray.log").read()[-3000:])
    sys.exit(r.returncode)
finally:
    for p in procs: p.kill()
