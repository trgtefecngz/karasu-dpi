# Karasu DPI

A small Windows tray app that gets past the website blocking (DPI and DNS) used by Turkish internet providers, for example for Discord. It is not a VPN: your traffic goes straight to the site, and your IP address stays the same.

[Türkçe kullanım](README.tr.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)

> **26.12.1 · Early version.** The version uses year, month and release number within the month. The app has been tested against a local DPI simulator. Results from Turkish internet providers are still needed.

## Use it
1. Start `karasu-dpi.exe` and allow the administrator prompt. The app needs it to work with network packets.
2. Click the shield next to the clock, then **Connect**.

In **Auto** the app looks up your provider, checks every enabled site on your list, tries the methods one by one, and keeps the one that opens the most without breaking the sites that already worked. If it stops working later, the app looks for another one by itself. Large lists take longer to check. If no safe method works, DPI packet changes are suspended while Auto keeps looking.

| Setting | What it does |
|---|---|
| My sites | Discord, Roblox, Wattpad, Pastebin, Bitly and archive.today are there from the start. Add as many sites as you need and remove any that you do not want. Each site comes with its known addresses. |
| Mode: Targeted | DPI changes target the sites under **My sites**. Some encrypted or split handshakes use learned destination IPs, which can be shared by multiple sites. |
| Mode: General | Every site. VPNs and tunnels that only use QUIC stop working in this mode. |
| Method | Auto, or one method by hand |
| Secure DNS | Applies to ordinary system DNS lookups, sending them encrypted to Cloudflare, Google or Quad9. Local names are passed through. |
| Start with Windows | Starts in the tray and connects by itself |

It cannot open a site whose server address is blocked completely. That needs a VPN.

## What it changes on your PC
- While connected, it filters packets through the [WinDivert](https://github.com/basil00/WinDivert) driver. **Disconnect** and **Exit** end that.
- Its files are in `%ProgramData%\KarasuDPI`: settings, logs, reports and the driver.
- "Start with Windows" makes one scheduled task named *Karasu DPI* and a copy of the app in `C:\Program Files\KarasuDPI`. Switching it off removes both. If the app runs from that copy at the moment, the copy goes the next time you start the app from another place.
- A site you add that the app does not know is asked once, after connecting, which other addresses belong to it.
- It sends nothing to the developer. To find your provider it asks ipinfo.io (or ip-api.com) once per connection or network change.

To update it: **Exit** first, then start the new exe. If it starts with Windows, the copy is updated too.

To remove it: switch off "Start with Windows", **Exit** and restart Windows (the driver file stays in use until then, without doing anything). Then delete the exe, `%ProgramData%\KarasuDPI` and, if it is there, `C:\Program Files\KarasuDPI`.

## Build
You need Rust (MSVC) on Windows.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

To look at the panel without administrator rights or a driver:

```powershell
cargo run --features preview --bin karasu-dpi-preview
```

## Code
| Where | What |
|---|---|
| `src/app/`, `ui/panel.slint` | The tray icon and its panel (Slint). `control.rs` is the worker that owns the engine, `text.rs` holds every sentence, `fake.rs` a fake engine for the preview |
| `src/engine/` | The packet engine on WinDivert: which packets to change and how (`plan.rs`), the loop (`runtime.rs`), QUIC and UDP (`udp.rs`) |
| `src/dns/` | Encrypted DNS: catches the system's lookups and answers them over DoH |
| `src/auto/` | Auto: measures the sites, tries the methods (`select.rs`), watches and searches again (`monitor.rs`), remembers per network (`cache.rs`) |
| `src/sites.rs`, `res/catalogue.txt` | The list of sites and which addresses belong to each (from v2fly/domain-list-community, `scripts/make-catalogue.mjs`) |
| `src/scan.rs` | Asks a site that is not in the catalogue for its other addresses |
| `src/diag.rs` | The diagnostics report; `scripts/read-reports.mjs` turns reports into `res/measured.txt` |
| `src/platform/` | Windows: protected data folder, driver files, Start with Windows |
| `src/sim/` | A DPI simulator for tests (`--features sim`); `scripts/verify-*.ps1` use it for live checks with the real driver |

```powershell
cargo test --features preview,sim
```

## Licence
[AGPL-3.0-only](LICENSE). Parts by others: [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
