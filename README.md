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

| **Aether** | Cloudflare WARP through [Aether](https://github.com/CluvexStudio/Aether) (`src/engine/aether/`, run as a child process like Tor). A three-way selector on Home picks the transport: **Auto · WireGuard · MASQUE** (Connect no longer flips anything; picking another one while connected restarts the tunnel with it). **Auto** tests WireGuard, MASQUE h3 and MASQUE h2 side by side; **WireGuard** and **MASQUE** use only their own transport (MASQUE tests h3 and h2 together). All setups run through one sliding window (4 processes on Android, 6 on desktop): as soon as one fails the next starts, the first tunnel that carries traffic wins. Order: plain setups (saved Scan-tab endpoints, then Aether's own scan), then tuned ones with h3 and h2 interleaved: fragmenting, **ECH** with every resolver of `ECH_LIST`, other SNI, obfuscated WireGuard, **WARP in WARP** (Auto only), WARP **chained through Psiphon**. Every attempt works on its own copy of the config, and a failed attempt's output is kept in `aether/logs/` (the error shows each setup's reason). Registers itself if needed. The Scan tab scans MASQUE h3 and h2 at the same time. The system proxy works. |
| **Psiphon** | `aether --psiphon-only`: connects to Psiphon's locations by itself. **CDN fronting, automatic and direct shapes are raced in parallel** (each with a fresh data folder), so the first that carries traffic wins instead of waiting 150 s for a shape that may never come up. Settings → Psiphon (accordion, closed by default) takes SNI names and IPs that go **only** to Psiphon's CDN domain-fronting scan. |
| **Auto** | Starts Aether, Psiphon, Opera, VeePN, Firefox and Tor side by side; each one that connects shows up on Home with **ping and speed** (a method that hasn't connected after **30 s** is dropped, nobody waits for it). It **connects to the best result by itself** (median ping, steady-state speed, tap any row to override), then the rest are stopped and the system proxy is set up for it. |

Settings top centre: two pills, **MASQUE** and **WARP** (WireGuard), green = registered, red = not yet. At first launch the app registers MASQUE + WireGuard identities and does Psiphon's first bootstrap in the background, and again right after the first successful connect if something is still red.

Settings → **Log** adds a **Log** tab to the left of Home: a live, colour-coded list of what the app is doing (connect steps and
results, scans, update progress, the output of the Aether processes, each Aether setup that failed and why). Level chips
(All · Warnings · Errors with counts), search, pause / follow, copy (what is shown) and clear. The log is kept in memory
only (last 1500 lines, nothing is written to disk) and is collected while the toggle is off too, so turning it on after a
failed connect still shows what happened.

Scan tab (Settings → Turn on scanner) has three sub-tabs, **WireGuard · MASQUE · Tor**, each one button; the fastest endpoints (top 3 per kind) are saved.

All engines end as a SOCKS5 listener on `127.0.0.1`, so the **system proxy** works the same for either.

## Background, tray and commands (desktop)

Closing the window only **hides** it. While the VPN is connecting / connected the app keeps running with a **tray icon**
(Open · Connect · Disconnect · Type ▸ · Quit). With the VPN off, closing the window ends the app. Starting the app again
never opens a second copy: it hands its command to the running one. Command line (also used by the Linux launcher's
right-click menu, which the AppImage build adds):

```
x-vpn                     # show the window
x-vpn --connect           # connect with the saved type
x-vpn --disconnect
x-vpn --type tor|opera|veepn|aether|psiphon|firefox|auto [--connect]
x-vpn --quit
```

**Hyprland / Sway / other bare compositors.** The tray icon is a StatusNotifierItem, so it needs a bar that hosts one
(Waybar: add `"tray"` to `modules-right`; or `snixembed`/`nm-applet`-style hosts). The AppImage now ships
`libayatana-appindicator3` itself, so nothing extra has to be installed. If no tray host is running when the window is
hidden while connected, a desktop notification says so, and these still work: `x-vpn` (show), `x-vpn --toggle`,
`x-vpn --quit`, e.g. `bind = SUPER, V, exec, x-vpn --toggle` in `hyprland.conf`.

## Theme

Home, top right: a button switches between the dark theme and the light one (blue and white), with a circular reveal
from the button. The choice is remembered.

## Firefox account (Arman-style sign-in)

`assets/firefox_default.json` is the built-in account (its refresh token renews the access token by itself). Signing in
under Settings → Firefox replaces it until you sign out.

The sign-in dialog follows the same state machine as Arman VPN (`core/internal/service/signin_flow.go`), in the
background so the UI can keep polling it:

| FxA asks for | Dialog step |
| --- | --- |
| emailed code | `need_email_code` (up to 5 tries, wrong-code errors stay on the prompt) |
| authenticator code | `need_totp` (up to 5 tries) |
| unusual sign-in | `need_unblock_code` — sends the code first, accepts up to 5 tries |
| confirmation link | `need_email_link` — press **I opened the link** |
| Fastly image CAPTCHA | `need_captcha` — the image is displayed in the dialog, the answer goes back into the challenge solver |

When Fastly blocks the direct sign-in from this network (`blocked` / `token_blocked`), use **Sign in with browser** in the same dialog. This is Arman's browser flow: a WebKit window opens accounts.firefox.com as Firefox desktop's sync sign-in, every code and CAPTCHA is handled on the page itself, and only the `fxaccounts:login` WebChannel session token is handed to the app. Rust then waits for `/recovery_email/status` to confirm the session (every 3 s), exchanges the token for offline OAuth credentials, destroys the sign-in session and closes the window. Needs `webkit2gtk-4.1` and `python-gobject` on Linux (`sudo pacman -S webkit2gtk-4.1 python-gobject`); the app shows that hint if the bindings are missing.

Also ported: FxA's typed errno handling (`no_account`, `wrong_password`, `no_password`, `too_many_attempts`,
`blocked`, `token_blocked`, `network`, ...), the email letter-case correction (`originalLoginEmail`), the plain-login
fallback for servers that reject `verificationMethod`, Persian/Arabic-Indic digit normalization of pasted codes, a
15-minute sign-in deadline, and destroying the temporary sign-in session once the OAuth tokens are saved. Fastly's
proof-of-work / PAT / metrics challenges are still solved automatically; the image CAPTCHA is now answered by the person.

### Psiphon

Psiphon's datastore lock could make `TryDatastoreOpenDB` time out and kill `psiphon-tunnel-core` before it was ready
(a stale lock from the previous run, or two processes sharing one data folder). Each launch now gets a fresh
`aether/psiphon/run-<pid>-<n>` directory and old runs' directories are cleaned up, so a connect and a background
bootstrap can never contend for the same database.

## Bridge scanner (Settings → Turn on scanner)

Turn it on and a **Scan** tab appears between Home and Settings. Tap **Scan** and the app tests every Tor
bridge it knows (your `bridges.txt`, bridges that worked before, the downloaded lists, the bundle's built-ins):
obfs4 with a real handshake, webtunnel / plain bridges with a TCP connect. The fastest one is saved (plus the next
two as fail-over). While the scanner is on, **Connect** in Tor mode goes through that saved bridge only. With the
scanner off, Tor connects the usual automatic way. The scan needs a normal (disconnected) network, and a Scan
can be cancelled by tapping the button again.

## Home: IP and speed

While connected, under the button: the **public IP** (read through the engine, so it is the exit / server address)
and live **download / upload speed**. Speed comes from a small loopback meter that sits between the system proxy and
the engine's SOCKS port.

## Locations (Home)

For the engines that let you choose where to exit (**VeePN**, **Opera**, **Firefox**), a row of location chips
appears **above the connect button** once you are connected. Each chip has a pin icon; the active one is green.
Swipe the row (or use the mouse wheel / drag) to scroll it sideways, tap a chip to move new connections to that
location at once; the public IP under the button refreshes. Fail-over keeps working as before.

> TUN mode was removed on desktop (the elevated helper, the kill switch and the "Testing the tunnel" step are gone);
> the system proxy is the only desktop mode. Android keeps its VpnService.
