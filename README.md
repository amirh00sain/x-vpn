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

| **Aether** | Cloudflare WARP through [Aether](https://github.com/CluvexStudio/Aether) (`src/engine/aether/`, run as a child process like Tor). Connect first goes **straight** to plain WireGuard / MASQUE (the saved Scan-tab endpoints, then Aether's own scan) and uses the first that carries traffic. Only if none does, it tunes by itself: h2 + fragmenting / other SNI / **ECH** with every resolver of `ECH_LIST` (UDP, DoH, fronted DoH, TCP), ECH over h3, obfuscated WireGuard, **WARP in WARP**, then WARP **chained through Psiphon**. The winner is remembered. Registers itself if needed (after the first connect through another type if the API is blocked). The system proxy works. |
| **Psiphon** | `aether --psiphon-only`: connects to Psiphon's locations by itself. Settings → Psiphon (accordion, closed by default) takes SNI names and IPs that go **only** to Psiphon's CDN domain-fronting scan; if the automatic attempt fails and entries exist, a fronted-only attempt follows. |
| **Auto** | Starts Aether, Psiphon, Opera, VeePN, Firefox and Tor side by side; each one that connects shows up on Home with **ping and speed** (a method that hasn't connected after **60 s** is dropped, nobody waits for it); tap one, the rest are stopped, then system proxy is set up for it. |

Settings top centre: two pills, **MASQUE** and **WARP** (WireGuard), green = registered, red = not yet. At first launch the app registers MASQUE + WireGuard identities and does Psiphon's first bootstrap in the background, and again right after the first successful connect if something is still red.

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
