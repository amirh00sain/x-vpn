<div align="center">

<img src="docs/hero.svg" alt="X VPN" width="100%">

<br/>

# X VPN

**One button. Every route tested. The fastest one wins.**

A free, open-source circumvention client for Windows, Linux and Android, written in Rust.

<br/>

[![Release](https://img.shields.io/github/v/release/amirh00sain/x-vpn?style=flat-square&color=38bdf8)](https://github.com/amirh00sain/x-vpn/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/amirh00sain/x-vpn/total?style=flat-square&color=0b1d3a)](https://github.com/amirh00sain/x-vpn/releases)
[![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)](#license)
![Platforms](https://img.shields.io/badge/platforms-Windows%20·%20Linux%20·%20Android-64748b?style=flat-square)
![Rust + Dioxus](https://img.shields.io/badge/rust-dioxus%200.7-b7410e?style=flat-square&logo=rust&logoColor=white)

**English** &nbsp;·&nbsp; [فارسی](README.fa.md)

[Download](#download) · [Engines](#engines) · [Features](#features) · [Build](#build-from-source)

</div>

---

## Overview

Press the button. X VPN starts its engines side by side, measures ping and speed on each, and connects through the best one. If that route dies, it moves to the next.

Every engine ends up as a plain SOCKS5 port on `127.0.0.1`. The system proxy, the speed meter, TUN mode and LAN sharing all sit on top of that port, so they behave the same whichever engine you pick.

> [!NOTE]
> X VPN is a young project. Expect rough edges, and read [Known limits](#known-limits) before relying on it.

## Download

Get the latest build from [**Releases**](https://github.com/amirh00sain/x-vpn/releases/latest).

| OS | Architecture | File |
|---|---|---|
| Windows | 64-bit | `XVPN-portable.exe` · `XVPN-setup.exe` |
| Windows | 32-bit | `XVPN-win32-portable.exe` · `XVPN-win32-setup.exe` |
| Linux | x86_64 | `XVPN-x86_64.AppImage` · `XVPN-amd64.deb` |
| Linux | arm64 | `XVPN-aarch64.AppImage` · `XVPN-arm64.deb` |
| Android 7.0+ | arm64 (most phones) | `XVPN-arm64-v8a.apk` |
| Android 7.0+ | arm32 (older phones) | `XVPN-armeabi-v7a.apk` |
| Android 7.0+ | all ABIs | `XVPN-universal.apk` |

**Quick start:** download, open, press the big button. Nothing else to install: Tor, Aether, Psiphon, Xray, OpenVPN and the Proton helpers are packed inside. The app updates itself from GitHub Releases; a button appears in the top-right corner when a newer version exists.

The Windows 32-bit build has no Aether and no Proton (neither publishes a 32-bit build). There is no 32-bit ARM Linux build, because Tor ships no Expert Bundle for it.

## Engines

Pick one in **Settings → Type**, or leave it on **Auto**.

| Engine | What it is | Location chips |
|---|---|---|
| **Auto** | Races Aether, Psiphon, Opera, VeePN, Firefox and Tor (plus Proton once you are logged in). Shows ping and speed per method, drops what hasn't connected in about 30 s, connects to the winner. Tap a row to override. | |
| **Tor** | Tor Expert Bundle with obfs4, webtunnel and snowflake bridges. Candidates are tested with a real handshake; the fastest three race to bootstrap. | |
| **Opera** | Opera's free VPN, reimplemented in Rust. Finds servers in every region, keeps the working ones, renews its login every 4 h. | Region |
| **VeePN** | The free VeePN network, as a guest. Probes every free location and uses the fastest. | Country |
| **Firefox** | Mozilla's built-in VPN through a Firefox Account (50 GB/month). A default account is bundled; you can sign in with your own. | City |
| **Proton** | Proton VPN with your own account: WireGuard, Stealth (WireGuard over TLS) or WireGuard TCP through sing-box, whichever carries traffic. OpenVPN profiles can be added to the Config tab. | Country |
| **Aether** | Cloudflare WARP through [Aether](https://github.com/CluvexStudio/Aether), over WireGuard or MASQUE (HTTP/3, HTTP/2), with ECH and ClientHello fragmenting. | |
| **Psiphon** | Psiphon's network via `aether --psiphon-only`, trying CDN fronting and direct shapes in parallel. Retried through Tor if none connects. | |
| **Custom** | Your own Xray configs (VLESS, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2, SOCKS, HTTP) from links, QR codes or subscriptions, with chains. Also OpenVPN profiles (desktop). | |
| **MITM** | A local TLS proxy that fronts ~380 domains with a benign SNI and fragmented ClientHello. Profile is editable without rebuilding. | |
| **Direct** | Uses your own [Relay](#relay) as the way out, with no VPN engine in between. Appears when a relay is on. | |

While connected, the location chips sit above the button. Tap one to change the exit country on the spot.

**Proton:** log in once under Settings → Proton VPN (the password is never saved). After that, Connect picks the fastest server by itself, and the chips switch country by restarting the tunnel on the same local port.

Automatic mode tries the WireGuard transports on several servers and ports. As the outbound of a chain, or behind a relay, only Stealth and TCP are used. Settings → Proton VPN can pin one transport, or add an OpenVPN profile (a system-wide tunnel run by the OpenVPN engine). Live test against a local stand-in server: `PROTON_BRIDGE=… SING_BOX=… python3 scripts/test-proton.py`.

## Features

- **Live status.** Exit IP (hidden until you tap the eye), download and upload speed, ping.
- **Connection modes.** System proxy (Windows, GNOME, KDE), TUN for the whole system (Windows, Linux), Android `VpnService`. Local HTTP/SOCKS5 ports are configurable (Settings → Advanced) and default to 20809/20808.
- **Per-app routing on Android.** All apps, only the selected ones, or all except the selected ones.
- **Checker tab.** IP, geolocation, speed, latency, leak and route checks, service reachability, and reachability from many countries through check-host.net. Also changes the system DNS on Windows and Linux.
- **Scanner (optional).** Tests Tor bridges, WireGuard endpoints and MASQUE endpoints, then saves the fastest. A Manual entry lets you type your own.
- **Share on LAN.** Exposes the local HTTP and SOCKS5 gateway to other devices on your network.
- **Bypass `.ir` sites.** Iranian domains leave directly instead of entering the tunnel (not in TUN mode).
- **Connect via Tor.** When Opera, VeePN or Firefox can't reach their servers, Tor starts just long enough to fetch them, then the app connects directly.
- **Tray and CLI.** Closing the window hides it; a second launch hands its command to the first.
- **Log tab.** Live, searchable and colour-coded, kept in memory only.
- **Themes.** Dark and light, plus a lite mode that turns off blur and animation on slow machines.

<details>
<summary><b>Command line</b></summary>

<br/>

```bash
x-vpn                       # show the window
x-vpn --connect             # connect with the saved engine
x-vpn --disconnect
x-vpn --toggle
x-vpn --type <engine> [--connect]   # tor, opera, veepn, firefox, proton, aether, psiphon, custom, mitm, direct, auto
x-vpn --quit
```

On bare compositors (Hyprland, Sway) the tray needs a bar that hosts StatusNotifierItems, for example `"tray"` in Waybar. Without one, bind the CLI instead: `bind = SUPER, V, exec, x-vpn --toggle`.

</details>

<details id="relay">
<summary><b>Relay</b> (Settings → Advanced → Relay)</summary>

<br/>

Carries all of the app's traffic through a small server of your own: *My network* (default, nothing changes), *Railway*, *Vercel*, *Worker Cloudflare* or *Custom*.

1. Pick a platform and paste its API token. The app starts Tor, deploys the relay through it and verifies it.
2. Connect as usual. Every engine, including its server tests and discovery, runs through a local SOCKS5 port that tunnels over WebSocket to your relay. Only the update check stays outside.
3. The relay answers one thing only: this device's id (bottom of Settings). Anything else gets a plain 404.

With a relay on, *Connect via Tor* is switched off automatically and the **Direct** engine appears. A *Custom* relay takes the address of a proxy you already have (SOCKS5, SOCKS4, HTTP or HTTPS, tried side by side; password-protected proxies are not supported yet).

If the relay stops answering, the app asks before switching back to *My network*; it never switches or redeploys on its own. The relay is a TCP gateway, so UDP-based transports (WireGuard, MASQUE h3, Snowflake) can't use it, and Vercel Functions may cut WebSocket connections. Tokens are stored in `relay.json` in the app folder. `node src/engine/relay/server/selftest.js` tests the server code locally.

</details>

<details>
<summary><b>Custom, MITM and sign-in details</b></summary>

<br/>

- **Custom** keeps everything in `<config>/x-vpn/custom.json`. Xray configs run as a loopback SOCKS5 port like every other engine; OpenVPN is the one engine that creates its own TUN and needs administrator rights (desktop only).
- **MITM** reads `assets/mitm-domainfronting.json`: per site it picks DNS (DoH, system or redirect IPs), SNI and a fragment shape (`oob`, `fragA`, `fragB`); unlisted sites get a real IP over DoH, an `example.com` SNI and a fragmented ClientHello. The fastest shape is remembered. Add sites in `<config>/x-vpn/mitm/profile.json`. On Android the CA is installed through the system dialog (no root); apps that don't trust user CAs fall back to a plain tunnel.
- **Firefox sign-in** handles email codes, authenticator codes, unblock codes, confirmation links and captchas. If Fastly blocks the direct route, use *Sign in with browser* (needs `webkit2gtk-4.1` on Linux).
- **Tor bridges.** Put your own in `<config>/x-vpn/bridges.txt`, one per line. Lists are also downloaded from [Tor-Bridges-Collector](https://github.com/scriptzteam/Tor-Bridges-Collector) (jsDelivr as fallback); extra https list URLs go in `<config>/x-vpn/sources.txt`.

</details>

## How it fits together

```mermaid
flowchart TB
    UI["Dioxus UI"] --> M["Engine manager"]
    M --> E["Tor · Opera · VeePN · Firefox · Proton · Aether · Psiphon · Custom · MITM"]
    E --> S["SOCKS5 on 127.0.0.1"]
    S --> R["Traffic meter"]
    R --> G["HTTP + SOCKS5 gateway"]
    G --> P["System proxy (desktop)"]
    G -.->|optional| L["Your LAN"]
    R --> T["TUN helper (Windows, Linux)"]
    R --> D["VpnService + tun2proxy (Android)"]
```

On desktop the system proxy is the default. Your previous proxy settings are saved first, restored on disconnect, and restored again at the next start if the app crashed. TUN mode (Settings → Advanced) sends the whole computer through the chosen engine with a small elevated helper (`helper/`, tun2proxy inside). On Android a `VpnService` builds the TUN device and the app excludes itself, so the engines keep their own network path.

## Known limits

- **TUN mode is TCP only.** UDP is dropped except DNS (QUIC falls back to TCP). IPv6 is blackholed on Linux and can leak on Windows. Snowflake is skipped. The kill switch is not finished yet.
- **No macOS build.**
- **Proton:** switching country while connected is not verified in TUN mode yet.
- **Relay:** TCP only, see above.

## Build from source

Requires a recent stable Rust toolchain and `dioxus-cli`. On Linux, also the GTK 3 and `webkit2gtk-4.1` development packages.

```bash
git clone https://github.com/amirh00sain/x-vpn.git && cd x-vpn
cargo install dioxus-cli --version 0.7.10 --locked

# UI preview, nothing is routed
dx serve --platform desktop --features demo

# real engines, using an unpacked Tor Expert Bundle
X_VPN_TOR_DIR=/path/to/bundle dx serve --platform desktop

# single-file release with everything embedded (what CI does)
dx bundle --platform linux --release --package-types appimage \
  --features embed-tor,embed-helper,embed-aether,embed-xray,embed-openvpn,embed-extra
```

| Feature | Bakes into the executable |
|---|---|
| `embed-tor` | `sidecar/tor-bundle.tar.gz` |
| `embed-aether` | `sidecar/aether-bundle.tar.gz` (Aether and Psiphon) |
| `embed-xray` | Xray, for the Custom engine |
| `embed-openvpn` | `sidecar/openvpn-bundle.tar.gz` (fetched by `build.rs` when missing) |
| `embed-extra` | `sidecar/extra-bundle.tar.gz` (`proton-bridge` from `core-go/proton-bridge`, plus `sing-box`) |
| `embed-helper` | The elevated TUN helper |
| `demo` | A fake connection, for UI work |

Helper programs are looked up in `X_VPN_<NAME>_BIN` (for example `X_VPN_PROTON_BRIDGE_BIN`), the unpacked bundle, the data folder's `bin/`, next to the executable, then `PATH`.

For Android releases set the repository secrets `ANDROID_KEYSTORE_B64` and `ANDROID_KEYSTORE_PASSWORD` (optionally `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`). Updates only install over an APK signed with the same key.

<details>
<summary><b>Repository layout</b></summary>

<br/>

```
src/main.rs          UI: Home, Scan, Checker, Log, Settings
src/engine/          one module per engine, plus auto, share, sysproxy, update
core-go/             proton-bridge (Go helper for the Proton engine)
android/             VpnService and Kotlin glue
helper/              elevated tun2proxy helper (separate crate)
assets/  bridges/    CSS/JS, MITM profile, default Firefox account, built-in bridges
docs/                README graphics
.github/workflows/   CI for AppImage, .deb, Windows, Android and releases
```

</details>

## Contributing

Issues and pull requests are welcome. For a bug report, include your OS, the engine you used and the Log tab output.

Community: [Telegram](https://t.me/amirh00sain) · [Support](https://t.me/spider_vpn1)

## License

MIT, see [LICENSE](LICENSE).

Built on [Dioxus](https://dioxuslabs.com), the [Tor Expert Bundle](https://www.torproject.org), [Aether](https://github.com/CluvexStudio/Aether) (AGPL-3.0, run as a separate process), [Xray-core](https://github.com/XTLS/Xray-core), [sing-box](https://github.com/SagerNet/sing-box), [OpenVPN](https://openvpn.net) and [tun2proxy](https://github.com/tun2proxy/tun2proxy).

<div align="center">

<sub>[⬆ Back to top](#x-vpn)</sub>

</div>

## Lantern type

Uses the free servers of [Lantern](https://github.com/getlantern/lantern). Written in Rust (`src/engine/lantern/`), nothing extra to bundle.

- The list comes from Lantern's API (anonymous account, then `config-new`) and is cached in `lantern.json`.
- Protocols: Shadowsocks (AEAD), Trojan, VLESS (TCP, ordinary TLS). Lantern's own protocols (samizdat, reflex, WATER, ...), REALITY and domain fronting are not implemented.
- TCP only, like the other in-app engines.
- Test against real local servers: `XRAY=/path/to/xray python3 scripts/test-lantern.py`
