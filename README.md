<div align="center">

<img src="docs/hero.svg" alt="X VPN — one-button Tor client" width="100%">

<br><br>

<img src="docs/status.svg" alt="Status" width="100%">

<br><br>

<img src="docs/screens.svg" alt="Interface" width="100%">

<br><br>

<img src="docs/whats-new.svg" alt="What's new" width="100%">

<br><br>

<img src="docs/modes.svg" alt="Modes" width="100%">

<br>

<img src="docs/tun-flow.svg" alt="TUN flow" width="100%">

<br><br>

<img src="docs/limits.svg" alt="Limits of TUN" width="100%">

<br><br>

<img src="docs/build.svg" alt="Build" width="100%">

<br><br>

<img src="docs/not-done.svg" alt="Not done" width="100%">

<br><br>

<img src="docs/layout.svg" alt="Layout" width="100%">

<br><br>

<img src="docs/footer.svg" alt="X VPN · Rust · Dioxus · Tor · MIT" width="100%">

<sub><a href="docs/NOTES.md">Full technical notes</a></sub>

</div>

---

## Engines (Settings → Type)

| Type | What it is |
| --- | --- |
| **Tor** | Tor with bridges (obfs4 / webtunnel / snowflake), as before. |
| **Opera** | Opera's free VPN (SurfEasy), written in Rust in `src/engine/opera/`. Press connect and it does everything: finds the API through DNS-over-HTTPS, registers an anonymous device, **discovers** the servers of all regions, tests them in parallel, keeps the working ones (fastest first, the rest as fail-over) and renews the login every 4 h. |
| **VeePN** | The free VeePN network (the one behind the Chrome extension), a Rust port of the Python VPeeN client's protocol in `src/engine/veepn/`. Fully automatic: it races all of VeePN's API domains (DNS-over-HTTPS when system DNS lies, Tor as a last resort), logs in as a guest, asks for the servers of **every** free location, tests them all with a real `CONNECT` and uses the **fastest location**; the rest stay as fail-over. Credentials are renewed every 3 h or as soon as a server refuses them. |

| **Aether** | Cloudflare WARP through [Aether](https://github.com/CluvexStudio/Aether) (`src/engine/aether/`, run as a child process like Tor). Connect first goes **straight** to plain WireGuard / MASQUE (the saved Scan-tab endpoints, then Aether's own scan) and uses the first that carries traffic. Only if none does, it tunes by itself: h2 + fragmenting / other SNI / **ECH** with every resolver of `ECH_LIST` (UDP, DoH, fronted DoH, TCP), ECH over h3, obfuscated WireGuard, **WARP in WARP**, then WARP **chained through Psiphon**. The winner is remembered. Registers itself if needed (after the first connect through another type if the API is blocked). TUN + system proxy work. |
| **Psiphon** | `aether --psiphon-only`: connects to Psiphon's locations by itself. Settings → Psiphon (accordion, closed by default) takes SNI names and IPs that go **only** to Psiphon's CDN domain-fronting scan; if the automatic attempt fails and entries exist, a fronted-only attempt follows. |
| **Auto** | Starts Aether, Psiphon, Opera, VeePN, Firefox and Tor side by side; each one that connects shows up on Home with **ping and speed** (a method that hasn't connected after **60 s** is dropped, nobody waits for it); tap one, the rest are stopped, then system proxy / TUN is set up for it. |

Settings top centre: two pills, **MASQUE** and **WARP** (WireGuard), green = registered, red = not yet. At first launch the app registers MASQUE + WireGuard identities and does Psiphon's first bootstrap in the background, and again right after the first successful connect if something is still red.

Scan tab (Settings → Turn on scanner) has three sub-tabs, **WireGuard · MASQUE · Tor**, each one button; the fastest endpoints (top 3 per kind) are saved.

All engines end as a SOCKS5 listener on `127.0.0.1`, so **system proxy** and **TUN** work the same for either
(TUN bypass list = the engine's own addresses: Tor's bridge/guards, or all Opera servers + the Opera API).

## Bridge scanner (Settings → Turn on scanner)

Turn it on and a **Scan** tab appears between Home and Settings. Tap **Scan** and the app tests every Tor
bridge it knows (your `bridges.txt`, bridges that worked before, the downloaded lists, the bundle's built-ins):
obfs4 with a real handshake, webtunnel / plain bridges with a TCP connect. The fastest one is saved (plus the next
two as fail-over). While the scanner is on, **Connect** in Tor mode goes through that saved bridge only. With the
scanner off, Tor connects the usual automatic way. The scan needs a normal (disconnected) network, and a Scan
can be cancelled by tapping the button again.

## Home: IP and speed

While connected, under the button: the **public IP** (read through the engine, so it is the exit / server address)
and live **download / upload speed**. Speed comes from a small loopback meter that sits between the system proxy /
TUN and the engine's SOCKS port, so it works the same in every mode.

## TUN safety

> **Note:** the TUN switch (and the Kill switch, which only applies to TUN) was removed from Settings on desktop; the connection self-test ("Testing the tunnel") is gone too. Android still uses its VpnService.


* **IPv6** is not tunnelled, so it is blocked while TUN is up. Linux: black-hole routes. Windows: a Windows
  Firewall rule (`X VPN IPv6 block`) on the physical adapters; apps fall back to IPv4 at once.
* **Kill switch** (Settings, TUN only, on by default). While the tunnel is up, everything that is not going
  through the tunnel device, to the engine's own servers, to loopback or to the local network is dropped.
  If Tor / the Opera engine / tun2proxy dies, or the helper is killed, traffic does not fall back to the
  plain route. Linux: nftables (iptables fallback). Windows: firewall block rules `X VPN kill switch`.
  The app shows "… stopped. Traffic is blocked" and a tap on the button reconnects.
  * Normal disconnect, or the app closing the control socket: everything is undone.
  * Helper killed / crashed: the rules stay (fail closed). The next connect (or disconnect) asks for
    administrator rights once and runs `x-vpn-helper --cleanup`.
  * Local-network traffic (router, printers, DHCP) is not blocked. On Windows only the adapters that were
    up at connect time are covered, and Windows Firewall must be on.

## "Testing the tunnel…" never finishing

The test now runs in three named stages and the status line shows which one is running:
**traffic** (fixed public IPs, no DNS), **names** (the system resolver must be answered by the tunnel's
virtual DNS, otherwise the error says the DNS leaks / got a block-page address), **page** (Tor check page,
or a plain 204 page for Opera). The error message names the stage that failed.
