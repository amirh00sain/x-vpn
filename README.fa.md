<div align="center">

<img src="docs/hero.svg" alt="X VPN" width="100%">

<br/>

# X VPN

**یک دکمه. همه مسیرها تست می‌شوند. سریع‌ترین انتخاب می‌شود.**

کلاینت رایگان و متن‌باز دور زدن فیلتر برای ویندوز، لینوکس و اندروید، نوشته‌شده با Rust.

<br/>

[![Release](https://img.shields.io/github/v/release/amirh00sain/x-vpn?style=flat-square&color=38bdf8)](https://github.com/amirh00sain/x-vpn/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/amirh00sain/x-vpn/total?style=flat-square&color=0b1d3a)](https://github.com/amirh00sain/x-vpn/releases)
[![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)](#لایسنس)
![Platforms](https://img.shields.io/badge/platforms-Windows%20·%20Linux%20·%20Android-64748b?style=flat-square)
![Rust + Dioxus](https://img.shields.io/badge/rust-dioxus%200.7-b7410e?style=flat-square&logo=rust&logoColor=white)

[English](README.md) &nbsp;·&nbsp; **فارسی**

[دانلود](#دانلود) · [موتورها](#موتورها) · [امکانات](#امکانات) · [ساخت از سورس](#ساخت-از-سورس)

</div>

---

<div dir="rtl" align="right">

## معرفی

روی دکمه بزنید. X VPN موتورهایش را کنار هم اجرا می‌کند، پینگ و سرعت هرکدام را می‌سنجد و از بهترین‌شان وصل می‌شود. اگر آن مسیر قطع شود، به مسیر بعدی می‌رود.

هر موتور در نهایت فقط یک پورت SOCKS5 روی `127.0.0.1` است. پروکسی سیستم، سرعت‌سنج، حالت TUN و اشتراک روی شبکه محلی همه روی همین پورت سوار می‌شوند؛ پس با هر موتوری که انتخاب کنید یکسان کار می‌کنند.

> [!NOTE]
> X VPN هنوز پروژه‌ای جوان است. انتظار ایرادهای کوچک را داشته باشید و پیش از تکیه کردن روی آن، بخش [محدودیت و نکات](#محدودیت-و-نکات) را بخوانید.

## دانلود

آخرین نسخه را از صفحه [**Releases**](https://github.com/amirh00sain/x-vpn/releases/latest) بگیرید.

| سیستم‌عامل | معماری | فایل |
|---|---|---|
| ویندوز | ۶۴ بیتی | `XVPN-portable.exe` · `XVPN-setup.exe` |
| ویندوز | ۳۲ بیتی | `XVPN-win32-portable.exe` · `XVPN-win32-setup.exe` |
| لینوکس | x86_64 | `XVPN-x86_64.AppImage` · `XVPN-amd64.deb` |
| لینوکس | arm64 | `XVPN-aarch64.AppImage` · `XVPN-arm64.deb` |
| اندروید ۷.۰ به بالا | arm64 (اکثر گوشی‌ها) | `XVPN-arm64-v8a.apk` |
| اندروید ۷.۰ به بالا | arm32 (گوشی‌های قدیمی) | `XVPN-armeabi-v7a.apk` |
| اندروید ۷.۰ به بالا | همه معماری‌ها | `XVPN-universal.apk` |

**شروع سریع:** دانلود کنید، باز کنید، دکمه بزرگ را بزنید. چیز دیگری لازم نیست نصب کنید: Tor، Aether، Psiphon، Xray، OpenVPN و ابزارهای Proton داخل برنامه هستند. برنامه خودش از GitHub Releases آپدیت می‌شود و وقتی نسخه جدیدتری باشد، دکمه‌ای بالا سمت راست ظاهر می‌شود.

نسخه ۳۲ بیتی ویندوز Aether و Proton ندارد (هیچ‌کدام نسخه ۳۲ بیتی منتشر نمی‌کنند). نسخه لینوکس arm ۳۲ بیتی هم ساخته نمی‌شود، چون Tor برایش Expert Bundle منتشر نمی‌کند.

## موتورها

از **تنظیمات ← Type** انتخاب کنید، یا روی **Auto** بگذارید.

| موتور | چیست | چیپ لوکیشن |
|---|---|---|
| **Auto** | Aether، Psiphon، Opera، VeePN، Firefox و Tor را (و Proton را پس از ورود به حساب) همزمان اجرا می‌کند. پینگ و سرعت هر روش را نشان می‌دهد، هرچه تا حدود ۳۰ ثانیه وصل نشود کنار می‌رود و از برنده وصل می‌شود. با لمس هر ردیف می‌توانید دستی عوضش کنید. | |
| **Tor** | Tor Expert Bundle با بریج‌های obfs4، webtunnel و snowflake. بریج‌های کاندیدا با هندشیک واقعی تست می‌شوند و سه‌تای سریع‌تر برای بوت‌استرپ رقابت می‌کنند. | |
| **Opera** | VPN رایگان Opera که از نو با Rust نوشته شده. سرورهای همه مناطق را پیدا می‌کند، سالم‌ها را نگه می‌دارد و هر ۴ ساعت ورودش را تمدید می‌کند. | منطقه |
| **VeePN** | شبکه رایگان VeePN، به‌عنوان مهمان. همه لوکیشن‌های رایگان را می‌سنجد و سریع‌ترین را برمی‌دارد. | کشور |
| **Firefox** | VPN داخلی Mozilla از طریق حساب Firefox (۵۰ گیگابایت در ماه). یک حساب پیش‌فرض داخل برنامه هست و می‌توانید با حساب خودتان وارد شوید. | شهر |
| **Proton** | Proton VPN با حساب خودتان، WireGuard از طریق sing-box. دکمه اتصال سریع‌ترین سرور را برمی‌دارد. | کشور |
| **Aether** | Cloudflare WARP از طریق [Aether](https://github.com/CluvexStudio/Aether)، روی WireGuard یا MASQUE (HTTP/3 و HTTP/2)، با ECH و فرگمنت‌کردن ClientHello. | |
| **Psiphon** | شبکه Psiphon با `aether --psiphon-only`؛ حالت‌های CDN-fronting و مستقیم را همزمان امتحان می‌کند. اگر هیچ‌کدام وصل نشد، از طریق Tor دوباره امتحان می‌شود. | |
| **Custom** | کانفیگ‌های Xray خودتان (VLESS، VMess، Trojan، Shadowsocks، WireGuard، Hysteria2، SOCKS، HTTP) از لینک، QR یا ساب‌اسکریپشن، همراه با زنجیره. پروفایل OpenVPN هم (فقط دسکتاپ). | |
| **MITM** | یک پراکسی TLS محلی که حدود ۳۸۰ دامنه را با SNI بی‌خطر و ClientHello تکه‌تکه‌شده جلو می‌برد. پروفایلش بدون rebuild قابل ویرایش است. | |
| **Direct** | [ریلی](#ریلی) خودتان را راه خروج می‌کند، بدون موتور VPN در میان. وقتی ریلی روشن باشد ظاهر می‌شود. | |

وقتی وصل هستید، چیپ‌های لوکیشن بالای دکمه ظاهر می‌شوند. لمس هر چیپ، کشور خروجی را همان لحظه عوض می‌کند.

**Proton:** یک بار در تنظیمات ← Proton VPN وارد شوید (رمز هرگز ذخیره نمی‌شود). از آن پس دکمه اتصال خودش سریع‌ترین سرور را برمی‌دارد و چیپ‌ها با راه‌اندازی دوباره تونل روی همان پورت محلی، کشور را عوض می‌کنند.

## امکانات

- **وضعیت زنده.** IP خروجی (تا وقتی روی چشم نزنید پنهان است)، سرعت دانلود و آپلود، پینگ.
- **حالت‌های اتصال.** پروکسی سیستم (ویندوز، GNOME، KDE)، TUN برای کل سیستم (ویندوز و لینوکس)، و `VpnService` اندروید.
- **مسیردهی برای هر برنامه در اندروید.** همه برنامه‌ها، فقط برنامه‌های انتخاب‌شده، یا همه به‌جز انتخاب‌شده‌ها.
- **تب Checker.** IP، موقعیت جغرافیایی، سرعت، تأخیر، بررسی نشت و مسیر، دسترسی به سرویس‌ها، و دسترسی از کشورهای مختلف از طریق check-host.net. در ویندوز و لینوکس DNS سیستم را هم عوض می‌کند.
- **اسکنر (اختیاری).** بریج‌های Tor و اندپوینت‌های WireGuard و MASQUE را تست می‌کند و سریع‌ترین‌ها را ذخیره می‌کند. با حالت Manual می‌توانید مقدار دلخواه بدهید.
- **Share on LAN.** گیت‌وی محلی HTTP و SOCKS5 را برای بقیه دستگاه‌های شبکه باز می‌کند.
- **Bypass سایت‌های `.ir`.** دامنه‌های ایرانی به‌جای ورود به تونل مستقیم می‌روند (در حالت TUN کار نمی‌کند).
- **Connect via Tor.** وقتی Opera، VeePN یا Firefox به سرورهایشان نمی‌رسند، Tor فقط تا گرفتن سرورها بالا می‌آید و بعد برنامه مستقیم وصل می‌شود.
- **تری و خط فرمان.** بستن پنجره فقط آن را مخفی می‌کند؛ اجرای دوباره برنامه، دستورش را به نمونه اول می‌دهد.
- **تب Log.** زنده، قابل جستجو و رنگی، فقط در حافظه می‌ماند.
- **تم.** تیره و روشن، و حالت lite که روی سیستم‌های ضعیف بلور و انیمیشن را خاموش می‌کند.

<details>
<summary><b>خط فرمان</b></summary>

<br/>

<div dir="ltr" align="left">

```bash
x-vpn                       # show the window
x-vpn --connect             # connect with the saved engine
x-vpn --disconnect
x-vpn --toggle
x-vpn --type <engine> [--connect]   # tor, opera, veepn, firefox, proton, aether, psiphon, custom, mitm, direct, auto
x-vpn --quit
```

</div>

روی کامپوزیتورهای ساده (Hyprland، Sway) آیکون تری به نواری نیاز دارد که StatusNotifierItem را میزبانی کند، مثلاً `"tray"` در Waybar. اگر چنین نواری ندارید، خط فرمان را بایند کنید: `bind = SUPER, V, exec, x-vpn --toggle`.

</details>

<details id="ریلی">
<summary><b>ریلی</b> (تنظیمات ← Advanced ← Relay)</summary>

<br/>

تمام ترافیک برنامه را از یک سرور کوچک شخصی عبور می‌دهد: *My network* (پیش‌فرض، چیزی عوض نمی‌شود)، *Railway*، *Vercel*، *Worker Cloudflare* یا *Custom*.

1. یک پلتفرم انتخاب کنید و توکن API آن را بچسبانید. برنامه Tor را بالا می‌آورد، ریلی را از طریق آن دیپلوی می‌کند و درستی‌اش را می‌سنجد.
2. مثل همیشه وصل شوید. همه موتورها، از جمله تست سرورها و کشفشان، از یک پورت SOCKS5 محلی می‌گذرند که روی WebSocket به ریلی شما تونل می‌شود. فقط بررسی آپدیت بیرون می‌ماند.
3. ریلی فقط به یک چیز جواب می‌دهد: شناسه (id) همین دستگاه (پایین تنظیمات). هر چیز دیگری یک 404 ساده می‌گیرد.

با روشن بودن ریلی، *Connect via Tor* خودکار خاموش می‌شود و موتور **Direct** ظاهر می‌شود. ریلی *Custom* آدرس پراکسی‌ای را می‌گیرد که از قبل دارید (SOCKS5، SOCKS4، HTTP یا HTTPS که کنار هم امتحان می‌شوند؛ پراکسی‌های رمزدار هنوز پشتیبانی نمی‌شوند).

اگر ریلی جواب ندهد، برنامه قبل از برگشتن به *My network* از شما می‌پرسد و هیچ‌وقت خودش جابه‌جا یا دوباره دیپلوی نمی‌کند. ریلی یک گیت‌وی TCP است، پس انتقال‌های مبتنی بر UDP (WireGuard، MASQUE h3، Snowflake) نمی‌توانند از آن استفاده کنند، و Vercel Functions ممکن است اتصال WebSocket را قطع کند. توکن‌ها در `relay.json` داخل پوشه برنامه ذخیره می‌شوند. دستور `node src/engine/relay/server/selftest.js` کد سرور را محلی تست می‌کند.

</details>

<details>
<summary><b>جزئیات Custom، MITM و ورود به Firefox</b></summary>

<br/>

- **Custom** همه چیز را در `<config>/x-vpn/custom.json` نگه می‌دارد. کانفیگ‌های Xray مثل بقیه موتورها روی یک پورت SOCKS5 محلی اجرا می‌شوند؛ OpenVPN تنها موتوری است که TUN خودش را می‌سازد و به دسترسی ادمین نیاز دارد (فقط دسکتاپ).
- **MITM** از `assets/mitm-domainfronting.json` می‌خواند: برای هر سایت DNS (DoH، سیستم یا IPهای ریدایرکت)، SNI و شکل تکه‌سازی (`oob`، `fragA`، `fragB`) را تعیین می‌کند؛ سایت‌های خارج از لیست IP واقعی را از DoH می‌گیرند، SNI آن‌ها `example.com` می‌شود و ClientHelloشان تکه‌تکه می‌شود. سریع‌ترین شکل ذخیره می‌شود. سایت‌های بیشتر را در `<config>/x-vpn/mitm/profile.json` اضافه کنید. روی اندروید CA با دیالوگ سیستم و بدون روت نصب می‌شود؛ برنامه‌هایی که CA کاربر را قبول ندارند به تونل ساده می‌روند.
- **ورود به Firefox** کد ایمیل، کد احراز هویت، کد unblock، لینک تأیید و کپچا را پشتیبانی می‌کند. اگر Fastly مسیر مستقیم را ببندد، گزینه *Sign in with browser* هست (روی لینوکس به `webkit2gtk-4.1` نیاز دارد).
- **بریج‌های Tor.** بریج‌های خودتان را در `<config>/x-vpn/bridges.txt` بگذارید، هر کدام در یک خط. لیست‌ها خودکار از [Tor-Bridges-Collector](https://github.com/scriptzteam/Tor-Bridges-Collector) هم دانلود می‌شوند (با jsDelivr به‌عنوان پشتیبان)؛ آدرس‌های https اضافه را در `<config>/x-vpn/sources.txt` بگذارید.

</details>

## ساختار کلی

<div dir="ltr" align="left">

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

</div>

روی دسکتاپ، پروکسی سیستم پیش‌فرض است. تنظیمات قبلی پروکسی شما اول ذخیره می‌شود، هنگام قطع اتصال برمی‌گردد، و اگر برنامه کرش کند در اجرای بعدی دوباره برمی‌گردد. حالت TUN (تنظیمات ← Advanced) کل کامپیوتر را با یک هلپر کوچک با دسترسی مدیر (`helper/`، tun2proxy داخلش است) از موتور انتخاب‌شده عبور می‌دهد. روی اندروید یک `VpnService` دستگاه TUN را می‌سازد و خود برنامه از VPN مستثنا می‌شود تا موتورها مسیر شبکه خودشان را داشته باشند.

## محدودیت و نکات

- **حالت TUN فقط TCP است.** UDP جز DNS دور ریخته می‌شود (QUIC به TCP برمی‌گردد). IPv6 روی لینوکس مسدود می‌شود و روی ویندوز ممکن است نشت کند. Snowflake کنار گذاشته می‌شود. کیل‌سوییچ هنوز تمام نشده است.
- **نسخه macOS وجود ندارد.**
- **Proton:** عوض کردن کشور در حالت اتصال، در حالت TUN هنوز تست نشده است.
- **ریلی:** فقط TCP، مطابق توضیح بالا.

## ساخت از سورس

به یک Rust پایدار جدید و `dioxus-cli` نیاز دارید. روی لینوکس، پکیج‌های توسعه GTK 3 و `webkit2gtk-4.1` هم لازم است.

<div dir="ltr" align="left">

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

</div>

| فیچر | داخل فایل اجرایی جاسازی می‌شود |
|---|---|
| `embed-tor` | `sidecar/tor-bundle.tar.gz` |
| `embed-aether` | `sidecar/aether-bundle.tar.gz` (Aether و Psiphon) |
| `embed-xray` | Xray، برای موتور Custom |
| `embed-openvpn` | `sidecar/openvpn-bundle.tar.gz` (اگر نباشد `build.rs` می‌گیرد) |
| `embed-extra` | `sidecar/extra-bundle.tar.gz` (`proton-bridge` از `core-go/proton-bridge` و `sing-box`) |
| `embed-helper` | هلپر TUN با دسترسی مدیر |
| `demo` | اتصال ظاهری، برای کار روی رابط |

برنامه‌های کمکی به این ترتیب پیدا می‌شوند: `X_VPN_<NAME>_BIN` (مثلاً `X_VPN_PROTON_BRIDGE_BIN`)، بسته باز‌شده، پوشه `bin/` داخل پوشه داده برنامه، کنار فایل اجرایی، و بعد `PATH`.

برای ریلیز اندروید، سکرت‌های `ANDROID_KEYSTORE_B64` و `ANDROID_KEYSTORE_PASSWORD` (و در صورت نیاز `ANDROID_KEY_ALIAS` و `ANDROID_KEY_PASSWORD`) را در ریپو تنظیم کنید. آپدیت فقط روی APK‌ای نصب می‌شود که با همان کلید امضا شده باشد.

<details>
<summary><b>ساختار ریپو</b></summary>

<br/>

<div dir="ltr" align="left">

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

</div>

</details>

## مشارکت

Issue و Pull Request خوش‌آمد است. برای گزارش باگ، سیستم‌عامل، موتور استفاده‌شده و خروجی تب Log را بنویسید.

جامعه: [تلگرام](https://t.me/amirh00sain2) · [پشتیبانی](https://t.me/spider_vpn1)

## لایسنس

MIT، فایل [LICENSE](LICENSE) را ببینید.

روی [Dioxus](https://dioxuslabs.com)، [Tor Expert Bundle](https://www.torproject.org)، [Aether](https://github.com/CluvexStudio/Aether) (با لایسنس AGPL-3.0 و به‌صورت پروسه جدا اجرا می‌شود)، [Xray-core](https://github.com/XTLS/Xray-core)، [sing-box](https://github.com/SagerNet/sing-box)، [OpenVPN](https://openvpn.net) و [tun2proxy](https://github.com/tun2proxy/tun2proxy) ساخته شده است.

</div>

<div align="center">

<sub>[⬆ بازگشت به بالا](#x-vpn)</sub>

</div>
