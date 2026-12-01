<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0b1d3a,50:1d4ed8,100:38bdf8&height=220&section=header&text=X%20VPN&fontSize=70&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=One-Button%20Multi-Engine%20VPN%20Client&descAlignY=58&descSize=18" width="100%"/>

<a href="#-english"><img src="https://img.shields.io/badge/🇬🇧-English-0b1d3a?style=for-the-badge" /></a>
<a href="#-فارسی"><img src="https://img.shields.io/badge/🇮🇷-فارسی-1d4ed8?style=for-the-badge" /></a>

<br/>

![Typing SVG](https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=22&pause=1000&color=1D4ED8&center=true&vCenter=true&width=700&lines=One+Button.+Everything+Routed.;Tor+%7C+Opera+%7C+VeePN+%7C+WARP+%7C+Psiphon+%7C+Firefox;Built+with+Rust+%2B+Dioxus;Windows+%7C+Linux+%7C+Android)

<br/>

[![Rust](https://img.shields.io/badge/Rust-2021-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Dioxus](https://img.shields.io/badge/Dioxus-0.7-1d4ed8?style=for-the-badge)](https://dioxuslabs.com)
[![Platforms](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20Android-0b1d3a?style=for-the-badge)](#-download)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](./LICENSE)

![Stars](https://img.shields.io/github/stars/amirh00sain/x-vpn?style=social)
![Forks](https://img.shields.io/github/forks/amirh00sain/x-vpn?style=social)
![Last Commit](https://img.shields.io/github/last-commit/amirh00sain/x-vpn?color=1d4ed8)
![Repo Size](https://img.shields.io/github/repo-size/amirh00sain/x-vpn?color=0b1d3a)

<br/>

<img src="docs/hero.svg" alt="X VPN — one-button VPN client" width="100%">

</div>

<br/>

---

<div align="center">
<h1>🇬🇧 English</h1>
</div>

## 📖 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Engines](#-engines)
- [Architecture](#-architecture)
- [Project Structure](#-project-structure)
- [Download](#-download)
- [Command Line](#-command-line)
- [Build From Source](#-build-from-source)
- [Modes](#-modes)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)
- [Credits](#-credits)

<br/>

## 🚀 Overview

**X VPN** is a fast, modern, **one-button VPN client** written in **Rust + Dioxus**. Press **Connect** and the app does the rest: it finds a working route, tests servers in parallel, picks the fastest one, and routes your traffic through it.

Under one clean interface it bundles several independent engines — **Tor, Opera, VeePN, Cloudflare WARP (Aether), Psiphon and Firefox VPN** — plus an **Auto** mode that races them all and connects to the best one by itself.

> 💡 Every engine ends as a local **SOCKS5 listener on `127.0.0.1`**, so the system proxy, speed meter, LAN sharing and tray controls behave exactly the same no matter which engine you pick.

> ⚠️ **Status:** the project is under heavy development. See [`docs/NOTES.md`](docs/NOTES.md) for the full technical notes and the list of things that are still unverified.

<br/>

## ✨ Features

<table>
<tr>
<td width="50%">

### 🔌 Connectivity
- One-button connect / cancel mid-connect
- 6 engines + **Auto** mode
- Automatic fail-over between servers
- Tor bridges: obfs4 / webtunnel / snowflake
- DNS-over-HTTPS when system DNS lies

</td>
<td width="50%">

### 📊 Home Screen
- Public IP (the real exit address)
- Live download / upload speed
- Location chips (VeePN, Opera, Firefox) — tap to switch exit instantly
- Dark / light theme with circular reveal

</td>
</tr>
<tr>
<td width="50%">

### 🛡️ Reliability
- System proxy with save / restore, also after a crash
- Connection tests: real obfs4 handshake, real `CONNECT`
- Credentials auto-renewed in the background
- `.ir` bypass in system-proxy mode

</td>
<td width="50%">

### 🧰 Tools
- Local **HTTP + SOCKS5 gateway**, with **Share on LAN**
- Bridge / WireGuard / MASQUE **scanner**
- Live colour-coded **Log** tab (memory only)
- Tray icon + CLI + single-instance handoff
- **In-app update** from GitHub Releases

</td>
</tr>
</table>

<br/>

## 🌐 Engines

| Engine | What it is | Status |
|---|---|:---:|
| **Tor** | Tor with bridges (obfs4 / webtunnel / snowflake), fastest bridges raced in parallel | ✅ |
| **Opera** | Opera's free VPN (SurfEasy) in pure Rust: DoH API lookup, anonymous registration, region discovery, parallel server test, 4-hourly renewal | ✅ |
| **VeePN** | Free VeePN network: races all API domains, guest login, tests every free location, uses the fastest, renews credentials every 3 h | ✅ |
| **Aether (WARP)** | Cloudflare WARP via [Aether](https://github.com/CluvexStudio/Aether): **Auto · WireGuard · MASQUE** transports, ECH, fragmenting, WARP-in-WARP, chained through Psiphon | ✅ |
| **Psiphon** | `aether --psiphon-only`: CDN-fronting, automatic and direct shapes raced in parallel | ✅ |
| **Firefox** | Mozilla's built-in VPN via a Firefox Account, carried over Fastly CONNECT proxies, with a full FxA sign-in flow | ✅ |
| **Auto** | Starts Aether, Psiphon, Opera, VeePN, Firefox and Tor side by side, shows ping + speed for each, connects to the best by itself | ✅ |

<br/>

## 🏗️ Architecture

```mermaid
flowchart LR
    A[UI · Dioxus<br/>Home / Scan / Log / Settings] --> B(Engine Manager<br/>src/engine/mod.rs)
    B --> C{Engine}
    C --> D[Tor + bridges]
    C --> E[Opera / SurfEasy]
    C --> F[VeePN]
    C --> G[Aether: WARP · Psiphon]
    C --> H[Firefox VPN]
    D & E & F & G & H --> I[SOCKS5 · 127.0.0.1]
    I --> J[Gateway<br/>HTTP + SOCKS5 · optional LAN]
    J --> K[System proxy<br/>Windows · GNOME · KDE]
    I --> L[Android VpnService<br/>tun2proxy]
    style B fill:#1d4ed8,stroke:#0b1d3a,color:#fff
    style I fill:#38bdf8,stroke:#0b1d3a,color:#0b1d3a
```

<br/>

## 📂 Project Structure

```
x-vpn/
├── src/
│   ├── main.rs               # UI: dock, Home, Scan, Log, Settings
│   ├── platform.rs           # Platform helpers
│   ├── ipc.rs                # Single-instance command handoff
│   ├── applog.rs             # In-memory live log
│   └── engine/
│       ├── mod.rs            # Prefs, status, connect / disconnect / recover
│       ├── auto.rs           # Auto mode (race all engines)
│       ├── tor.rs            # Tor child process, torrc, ControlPort
│       ├── bridges.rs        # Bridge parsing + probing
│       ├── ptprobe.rs        # Real obfs4 handshake probe
│       ├── opera/            # SurfEasy API, TLS, proxy
│       ├── veepn/            # VeePN API + proxy
│       ├── aether/           # WARP / Psiphon via Aether, scanner
│       ├── firefox/          # Firefox VPN + FxA sign-in
│       ├── share.rs          # HTTP + SOCKS5 gateway, Share on LAN
│       ├── sysproxy.rs       # System proxy with save / restore
│       ├── meter.rs          # Speed meter
│       └── update.rs         # In-app updater
├── android/                  # VpnService + Kotlin glue
├── helper/                   # Elevated tun2proxy helper (own crate)
├── assets/                   # CSS, JS, default Firefox account
├── bridges/                  # Built-in bridge list
├── docs/                     # Notes + README graphics
├── .github/workflows/        # CI: AppImage, Windows, Android, release
├── Cargo.toml
└── Dioxus.toml
```

<br/>

## ⬇️ Download

Grab the latest build for your platform from the [**Releases**](https://github.com/amirh00sain/x-vpn/releases/latest) page:

| Platform | File |
|---|---|
| 🐧 Linux | `XVPN-x86_64.AppImage` |
| 🪟 Windows | `XVPN-portable.exe` or `XVPN-setup.exe` |
| 🤖 Android | `XVPN-universal.apk` |

Tor, Aether and Psiphon are **embedded** in the executable and unpacked on first run, so every download is a single file.

> 🔄 The app checks GitHub Releases at launch and after each successful connect. When a newer version exists, a download button appears at the top right — one tap downloads and installs it for your platform.

**Linux tray note (Hyprland / Sway / bare compositors):** the tray icon is a StatusNotifierItem, so you need a bar that hosts one (Waybar: add `"tray"` to `modules-right`). If none is running, a notification tells you, and the CLI still works — e.g. `bind = SUPER, V, exec, x-vpn --toggle`.

<br/>

## ⌨️ Command Line

Closing the window only **hides** it while the VPN is connecting or connected. Starting the app again never opens a second copy — it hands the command to the running one.

```bash
x-vpn                     # show the window
x-vpn --connect           # connect with the saved type
x-vpn --disconnect
x-vpn --toggle
x-vpn --type tor|opera|veepn|aether|psiphon|firefox|auto [--connect]
x-vpn --quit
```

<br/>

## 🔨 Build From Source

```bash
# Clone
git clone https://github.com/amirh00sain/x-vpn.git
cd x-vpn

# Install the Dioxus CLI
cargo install dioxus-cli --version 0.7.10 --locked

# UI preview only (pretends to connect, routes nothing)
dx serve --platform desktop --features demo

# Real engines without embedding: point to an unpacked Tor Expert Bundle
X_VPN_TOR_DIR=/path/to/bundle dx serve --platform desktop

# Release bundle with everything embedded (what CI does)
dx bundle --platform linux --release --package-types appimage \
  --features embed-tor,embed-helper,embed-aether
```

| Feature flag | Purpose |
|---|---|
| `desktop` *(default)* | Desktop build |
| `mobile` | Mobile build |
| `demo` | UI preview, no real routing |
| `embed-tor` | Embed `sidecar/tor-bundle.tar.gz` |
| `embed-aether` | Embed `sidecar/aether-bundle.tar.gz` (Aether + Psiphon) |
| `embed-helper` | Embed the elevated helper (`sidecar/x-vpn-helper.bin`) |

**Linux dependencies:** `webkit2gtk-4.1` and `python-gobject` (needed for the *Sign in with browser* Firefox flow). On Arch: `sudo pacman -S webkit2gtk-4.1 python-gobject`.

**Your own Tor bridges:** `<config>/x-vpn/bridges.txt`, one per line (from bridges.torproject.org, Tor Browser or Orbot). Extra https list URLs go into `sources.txt`.

**Android release signing:** add the repo secrets `ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD` and optionally `ANDROID_KEY_ALIAS` / `ANDROID_KEY_PASSWORD`. Updates only install if the APK is signed with the same key as the installed one.

<br/>

## 🧭 Modes

| Platform | Mode | Details |
|---|---|---|
| 🖥️ Desktop | **System proxy** | Local gateway set as the system proxy (Windows registry + WinINet, GNOME gsettings, KDE `kioslaverc`). Previous settings are restored on disconnect and after a crash. |
| 🤖 Android | **VpnService** | Creates the TUN interface; the app itself is excluded so engines keep their own path; `tun2proxy` forwards to the engine's SOCKS5 port. |

> TUN mode was removed on desktop (elevated helper, kill switch and tunnel test are gone). The system proxy is the only desktop mode. Android keeps its VpnService.

<br/>

## 🗺️ Roadmap

- [x] Tor, Opera, VeePN, Aether (WARP), Psiphon and Firefox engines
- [x] Auto mode with ping + speed ranking
- [x] Bridge / WireGuard / MASQUE scanner
- [x] Tray, CLI and single-instance handoff
- [x] In-app update
- [ ] macOS support
- [ ] Verify checksums / signatures of the downloaded Tor bundle
- [ ] Meek-fronted access to the circumvention API
- [ ] Android: VPN-revoked state callback

<br/>

## 🤝 Contributing

Issues and pull requests are welcome — bug fixes, optimizations, new engines and documentation. Please open an issue first if you'd like to discuss a bigger change.

<br/>

## 📄 License

Released under the **MIT License**. See [LICENSE](./LICENSE) for details.

<br/>

## ❤️ Credits

- [Aether](https://github.com/CluvexStudio/Aether) — WARP / Psiphon engine (AGPL-3.0, run as a separate process)
- [Tor Project](https://www.torproject.org) — Tor Expert Bundle & pluggable transports
- [Dioxus](https://dioxuslabs.com) — UI framework
- [tun2proxy](https://github.com/tun2proxy/tun2proxy) — TUN → SOCKS5 on Android

<div align="center">

**Made with ❤️ by [amirh00sain](https://github.com/amirh00sain)**

</div>

<br/>

---

<br/>

<div align="center" dir="rtl">
<h1>🇮🇷 فارسی</h1>
</div>

## 📖 فهرست مطالب

- [معرفی](#-معرفی)
- [ویژگی‌ها](#-ویژگیها)
- [موتورها](#-موتورها)
- [معماری](#-معماری)
- [ساختار پروژه](#-ساختار-پروژه)
- [دانلود](#-دانلود)
- [خط فرمان](#-خط-فرمان)
- [ساخت از سورس](#-ساخت-از-سورس)
- [حالت‌ها](#-حالتها)
- [نقشه راه](#-نقشه-راه)
- [مشارکت](#-مشارکت)
- [لایسنس](#-لایسنس)
- [سپاس‌ها](#-سپاسها)

<br/>

## 🚀 معرفی

**X VPN** یک کلاینت VPN سریع، مدرن و **تک‌دکمه‌ای** است که با **Rust + Dioxus** نوشته شده. فقط روی **Connect** بزنید؛ برنامه خودش یک مسیر کارآمد پیدا می‌کند، سرورها را موازی تست می‌کند، سریع‌ترین را انتخاب می‌کند و ترافیک شما را از آن عبور می‌دهد.

در یک رابط کاربری ساده، چند موتور مستقل کنار هم قرار گرفته‌اند — **Tor، Opera، VeePN، Cloudflare WARP (Aether)، Psiphon و Firefox VPN** — به‌علاوه حالت **Auto** که همه را همزمان اجرا می‌کند و خودش به بهترین نتیجه وصل می‌شود.

> 💡 هر موتور در نهایت یک **شنونده SOCKS5 روی `127.0.0.1`** است؛ بنابراین پروکسی سیستم، سرعت‌سنج، اشتراک روی LAN و کنترل‌های تری، مستقل از موتور انتخابی، یکسان کار می‌کنند.

> ⚠️ **وضعیت:** پروژه در حال توسعه فعال است. برای یادداشت‌های فنی کامل و فهرست بخش‌های تأییدنشده، فایل [`docs/NOTES.md`](docs/NOTES.md) را ببینید.

<br/>

## ✨ ویژگی‌ها

<table dir="rtl">
<tr>
<td width="50%">

### 🔌 اتصال
- اتصال با یک دکمه / لغو در میانه اتصال
- ۶ موتور + حالت **Auto**
- فیل‌اور خودکار بین سرورها
- بریج‌های Tor: obfs4 / webtunnel / snowflake
- DNS-over-HTTPS وقتی DNS سیستم دروغ می‌گوید

</td>
<td width="50%">

### 📊 صفحه اصلی
- IP عمومی (آدرس واقعی خروجی)
- سرعت دانلود / آپلود لحظه‌ای
- چیپ‌های لوکیشن (VeePN، Opera، Firefox) — با یک لمس خروجی عوض می‌شود
- تم تیره / روشن با انیمیشن دایره‌ای

</td>
</tr>
<tr>
<td width="50%">

### 🛡️ پایداری
- پروکسی سیستم با ذخیره / بازگردانی، حتی بعد از کرش
- تست واقعی اتصال: هندشیک واقعی obfs4 و `CONNECT` واقعی
- تمدید خودکار اعتبارنامه‌ها در پس‌زمینه
- بای‌پس `.ir` در حالت پروکسی سیستم

</td>
<td width="50%">

### 🧰 ابزارها
- **گیت‌وی HTTP + SOCKS5** محلی، همراه با **Share on LAN**
- **اسکنر** بریج / WireGuard / MASQUE
- تب **Log** زنده و رنگی (فقط در حافظه)
- آیکون تری + خط فرمان + اجرای تک‌نمونه
- **به‌روزرسانی داخل برنامه** از GitHub Releases

</td>
</tr>
</table>

<br/>

## 🌐 موتورها

| موتور | توضیح | وضعیت |
|---|---|:---:|
| **Tor** | Tor با بریج‌ها (obfs4 / webtunnel / snowflake)؛ سریع‌ترین بریج‌ها به‌صورت موازی رقابت می‌کنند | ✅ |
| **Opera** | VPN رایگان Opera (SurfEasy) به‌صورت کامل در Rust: یافتن API با DoH، ثبت‌نام ناشناس، کشف مناطق، تست موازی سرورها، تمدید هر ۴ ساعت | ✅ |
| **VeePN** | شبکه رایگان VeePN: رقابت همه دامنه‌های API، ورود مهمان، تست همه لوکیشن‌های رایگان، استفاده از سریع‌ترین، تمدید هر ۳ ساعت | ✅ |
| **Aether (WARP)** | Cloudflare WARP از طریق [Aether](https://github.com/CluvexStudio/Aether): ترنسپورت **Auto · WireGuard · MASQUE**، ECH، فرگمنت، WARP-in-WARP، زنجیره از طریق Psiphon | ✅ |
| **Psiphon** | `aether --psiphon-only`: حالت‌های CDN-fronting، خودکار و مستقیم به‌صورت موازی رقابت می‌کنند | ✅ |
| **Firefox** | VPN داخلی Mozilla از طریق حساب Firefox، روی پروکسی‌های CONNECT شرکت Fastly، با جریان کامل ورود FxA | ✅ |
| **Auto** | Aether، Psiphon، Opera، VeePN، Firefox و Tor را کنار هم اجرا می‌کند، پینگ + سرعت هرکدام را نشان می‌دهد و خودش به بهترین وصل می‌شود | ✅ |

<br/>

## 🏗️ معماری

```mermaid
flowchart RL
    A[رابط کاربری · Dioxus<br/>Home / Scan / Log / Settings] --> B(مدیر موتورها<br/>src/engine/mod.rs)
    B --> C{موتور}
    C --> D[Tor + بریج‌ها]
    C --> E[Opera / SurfEasy]
    C --> F[VeePN]
    C --> G[Aether: WARP · Psiphon]
    C --> H[Firefox VPN]
    D & E & F & G & H --> I[SOCKS5 · 127.0.0.1]
    I --> J[گیت‌وی<br/>HTTP + SOCKS5 · اختیاری LAN]
    J --> K[پروکسی سیستم<br/>Windows · GNOME · KDE]
    I --> L[Android VpnService<br/>tun2proxy]
    style B fill:#1d4ed8,stroke:#0b1d3a,color:#fff
    style I fill:#38bdf8,stroke:#0b1d3a,color:#0b1d3a
```

<br/>

## 📂 ساختار پروژه

```
x-vpn/
├── src/
│   ├── main.rs               # رابط کاربری: داک، Home، Scan، Log، Settings
│   ├── platform.rs           # توابع کمکی پلتفرم
│   ├── ipc.rs                # ارسال دستور به نمونه در حال اجرا
│   ├── applog.rs             # لاگ زنده درون‌حافظه
│   └── engine/
│       ├── mod.rs            # تنظیمات، وضعیت، اتصال / قطع / بازیابی
│       ├── auto.rs           # حالت Auto (رقابت همه موتورها)
│       ├── tor.rs            # پروسه Tor، torrc، ControlPort
│       ├── bridges.rs        # پارس و تست بریج‌ها
│       ├── ptprobe.rs        # تست هندشیک واقعی obfs4
│       ├── opera/            # API سرف‌ایزی، TLS، پروکسی
│       ├── veepn/            # API و پروکسی VeePN
│       ├── aether/           # WARP / Psiphon از طریق Aether، اسکنر
│       ├── firefox/          # Firefox VPN + ورود FxA
│       ├── share.rs          # گیت‌وی HTTP + SOCKS5، Share on LAN
│       ├── sysproxy.rs       # پروکسی سیستم با ذخیره / بازگردانی
│       ├── meter.rs          # سرعت‌سنج
│       └── update.rs         # به‌روزرسان داخلی
├── android/                  # VpnService + کد Kotlin
├── helper/                   # هلپر ارتقایافته tun2proxy (کریت جدا)
├── assets/                   # CSS، JS، حساب پیش‌فرض Firefox
├── bridges/                  # لیست بریج‌های داخلی
├── docs/                     # یادداشت‌ها + گرافیک‌های README
├── .github/workflows/        # CI: AppImage، ویندوز، اندروید، ریلیز
├── Cargo.toml
└── Dioxus.toml
```

<br/>

## ⬇️ دانلود

آخرین نسخه برای پلتفرم خود را از صفحه [**Releases**](https://github.com/amirh00sain/x-vpn/releases/latest) دریافت کنید:

| پلتفرم | فایل |
|---|---|
| 🐧 لینوکس | `XVPN-x86_64.AppImage` |
| 🪟 ویندوز | `XVPN-portable.exe` یا `XVPN-setup.exe` |
| 🤖 اندروید | `XVPN-universal.apk` |

Tor، Aether و Psiphon داخل فایل اجرایی **جاسازی** شده‌اند و در اولین اجرا استخراج می‌شوند؛ پس هر دانلود فقط یک فایل است.

> 🔄 برنامه در زمان اجرا و بعد از هر اتصال موفق، GitHub Releases را بررسی می‌کند. اگر نسخه جدیدتری باشد، یک دکمه دانلود بالا سمت راست ظاهر می‌شود — با یک لمس، نسخه مخصوص پلتفرم شما دانلود و نصب می‌شود.

**نکته تری در لینوکس (Hyprland / Sway و کامپوزیتورهای ساده):** آیکون تری از نوع StatusNotifierItem است، پس به نواری نیاز دارید که آن را میزبانی کند (در Waybar عبارت `"tray"` را به `modules-right` اضافه کنید). اگر هیچ میزبانی فعال نباشد، یک نوتیفیکیشن اطلاع می‌دهد و خط فرمان همچنان کار می‌کند — مثلاً `bind = SUPER, V, exec, x-vpn --toggle`.

<br/>

## ⌨️ خط فرمان

بستن پنجره، تا وقتی VPN در حال اتصال یا متصل است فقط آن را **مخفی** می‌کند. اجرای دوباره برنامه هیچ‌وقت نمونه دوم باز نمی‌کند — دستور را به نمونه در حال اجرا می‌دهد.

```bash
x-vpn                     # نمایش پنجره
x-vpn --connect           # اتصال با نوع ذخیره‌شده
x-vpn --disconnect
x-vpn --toggle
x-vpn --type tor|opera|veepn|aether|psiphon|firefox|auto [--connect]
x-vpn --quit
```

<br/>

## 🔨 ساخت از سورس

```bash
# کلون کردن
git clone https://github.com/amirh00sain/x-vpn.git
cd x-vpn

# نصب Dioxus CLI
cargo install dioxus-cli --version 0.7.10 --locked

# فقط پیش‌نمایش رابط (اتصال ظاهری، هیچ مسیری تغییر نمی‌کند)
dx serve --platform desktop --features demo

# موتورهای واقعی بدون جاسازی: اشاره به Tor Expert Bundle استخراج‌شده
X_VPN_TOR_DIR=/path/to/bundle dx serve --platform desktop

# بیلد ریلیز با همه‌چیز جاسازی‌شده (کاری که CI انجام می‌دهد)
dx bundle --platform linux --release --package-types appimage \
  --features embed-tor,embed-helper,embed-aether
```

| فلگ فیچر | کاربرد |
|---|---|
| `desktop` *(پیش‌فرض)* | بیلد دسکتاپ |
| `mobile` | بیلد موبایل |
| `demo` | پیش‌نمایش رابط، بدون مسیریابی واقعی |
| `embed-tor` | جاسازی `sidecar/tor-bundle.tar.gz` |
| `embed-aether` | جاسازی `sidecar/aether-bundle.tar.gz` (Aether + Psiphon) |
| `embed-helper` | جاسازی هلپر ارتقایافته (`sidecar/x-vpn-helper.bin`) |

**وابستگی‌های لینوکس:** `webkit2gtk-4.1` و `python-gobject` (برای جریان *Sign in with browser* در Firefox). روی Arch: `sudo pacman -S webkit2gtk-4.1 python-gobject`.

**بریج‌های Tor شخصی:** در `<config>/x-vpn/bridges.txt`، هر بریج در یک خط (از bridges.torproject.org، Tor Browser یا Orbot). آدرس‌های https لیست اضافه در `sources.txt` قرار می‌گیرد.

**امضای APK اندروید:** سکرت‌های `ANDROID_KEYSTORE_B64`، `ANDROID_KEYSTORE_PASSWORD` و در صورت نیاز `ANDROID_KEY_ALIAS` / `ANDROID_KEY_PASSWORD` را به ریپو اضافه کنید. آپدیت فقط وقتی نصب می‌شود که APK با همان کلید نسخه نصب‌شده امضا شده باشد.

<br/>

## 🧭 حالت‌ها

| پلتفرم | حالت | توضیح |
|---|---|---|
| 🖥️ دسکتاپ | **پروکسی سیستم** | گیت‌وی محلی به‌عنوان پروکسی سیستم تنظیم می‌شود (رجیستری ویندوز + WinINet، gsettings گنوم، `kioslaverc` کی‌دی‌ای). تنظیمات قبلی هنگام قطع اتصال و بعد از کرش بازگردانده می‌شود. |
| 🤖 اندروید | **VpnService** | اینترفیس TUN را می‌سازد؛ خود برنامه مستثنا می‌شود تا موتورها مسیر خودشان را داشته باشند؛ `tun2proxy` به پورت SOCKS5 موتور فوروارد می‌کند. |

> حالت TUN روی دسکتاپ حذف شده است (هلپر ارتقایافته، کیل‌سوییچ و مرحله تست تونل دیگر وجود ندارند). پروکسی سیستم تنها حالت دسکتاپ است. اندروید همچنان VpnService دارد.

<br/>

## 🗺️ نقشه راه

- [x] موتورهای Tor، Opera، VeePN، Aether (WARP)، Psiphon و Firefox
- [x] حالت Auto با رتبه‌بندی پینگ + سرعت
- [x] اسکنر بریج / WireGuard / MASQUE
- [x] تری، خط فرمان و اجرای تک‌نمونه
- [x] به‌روزرسانی داخل برنامه
- [ ] پشتیبانی از macOS
- [ ] راستی‌آزمایی چک‌سام / امضای باندل دانلودشده Tor
- [ ] دسترسی Meek-fronted به API دور زدن سانسور
- [ ] اندروید: کال‌بک وضعیت لغو VPN

<br/>

## 🤝 مشارکت

Issue و Pull Request برای رفع باگ، بهینه‌سازی، موتورهای جدید و مستندسازی خوش‌آمد است. برای تغییرات بزرگ‌تر، ابتدا یک Issue باز کنید.

<br/>

## 📄 لایسنس

این پروژه تحت **لایسنس MIT** منتشر شده است. برای جزئیات به فایل [LICENSE](./LICENSE) مراجعه کنید.

<br/>

## ❤️ سپاس‌ها

- [Aether](https://github.com/CluvexStudio/Aether) — موتور WARP / Psiphon (AGPL-3.0، به‌صورت پروسه جدا اجرا می‌شود)
- [Tor Project](https://www.torproject.org) — Tor Expert Bundle و پلاگین‌ترنسپورت‌ها
- [Dioxus](https://dioxuslabs.com) — فریم‌ورک رابط کاربری
- [tun2proxy](https://github.com/tun2proxy/tun2proxy) — TUN به SOCKS5 در اندروید

<div align="center">

**ساخته‌شده با ❤️ توسط [amirh00sain](https://github.com/amirh00sain)**

</div>

<br/>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:38bdf8,50:1d4ed8,100:0b1d3a&height=120&section=footer" width="100%"/>
