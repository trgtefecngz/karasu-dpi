<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/logo-brand-dark.svg">
    <img src="ui/logo-brand-light.svg" width="64" height="64" alt="Karasu DPI split shield">
  </picture>
</p>

<h1 align="center">Karasu DPI</h1>

<p align="center">
  Automatic, local DPI and DNS bypass for Windows.
</p>

<p align="center">
  <strong>26.12.3</strong> · Windows x64 · Rust · AGPL-3.0
</p>

<p align="center">
  <a href="../../releases/latest"><strong>Download</strong></a> ·
  <a href="README.tr.md">Türkçe kullanım</a> ·
  <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a>
</p>

<p align="center">
  <img src="res/screenshots/panel.png" width="260" alt="The connected panel">
  &nbsp;
  <img src="res/screenshots/sites.png" width="260" alt="The Sites page">
  &nbsp;
  <img src="res/screenshots/test.png" width="260" alt="The Test page with a finished connection test">
</p>

<p align="center"><sub>The interface, shown with a simulated engine.</sub></p>

## Overview

Karasu DPI is an open-source Windows tray application designed to restore access to websites restricted through deep packet inspection (DPI) and DNS filtering. It processes network packets locally with WinDivert, so connections continue directly to their destinations.

The application automatically tests bypass methods and chooses a safe strategy for the user's network. All controls are available from a compact system tray panel.

> **Release status — 26.12.3.** The DPI methods are the same as in 26.12.2, for which the first field reports from Türk Telekom and Superonline showed access to all tested blocked addresses. Installing, updating from 26.12.2 and connecting with 26.12.3 were tried on a PC without DPI blocks; field reports for this version are still to come. Compatibility can vary by provider, network and service, and feedback from other networks is welcome.
>
> **Use the latest version.** Security and bug fixes are made only in the newest release; older versions do not receive updates.

## New in 26.12.3

- **A real installer.** One setup file installs, updates, repairs and removes the app, and keeps your settings.
- **Secure DNS on Auto compares the providers** and stays with the one that opens more of your sites.
- **Lost Internet and sleep no longer end the connection at once.** The app waits and goes on by itself.
- **Changes wait for Apply** while you are connected, so several settings need only one reconnect.
- **The connection test also checks your own Internet**, so a provider fault is not taken for a block.
- **Security fixes** for programs that try to use the app's administrator rights, and safer handling of damaged settings.

## Features

- **Automatic strategy selection** — checks the enabled sites, tries available methods and selects the one that opens the most sites while protecting previously working connections.
- **Self-healing** — detects connection problems and searches for a working method again. Results are cached per network.
- **My Sites** — an editable list with no fixed site-count limit and a search by brand, app or address. Known addresses can be switched individually, and you can add your own. Newly discovered addresses wait for your approval.
- **Network profiles** — keep different settings for home, mobile or work, and optionally let the app switch with the network.
- **Connection test** — compares up to 48 enabled sites without the app, with Secure DNS only, and with the DPI method as well. The report states how many sites were omitted by the test limit.
- **Targeted and General modes** — restrict DPI processing to selected sites or apply it broadly.
- **Secure DNS** — automatic or preferred encrypted DNS via Cloudflare, Google or Quad9, or a custom HTTPS endpoint, with a startup readiness check, provider failover and local-name handling.
- **Manual control** — choose a specific strategy, connect or disconnect at any time, and optionally start with Windows.
- **Internet check** — the connection test and the report first measure the connection without the app and say in one sentence whether it works, has a problem of its own, or cannot be judged (for example while a VPN runs).
- **Diagnostics** — a short report for the clipboard, a full report on disk and local logs help identify connection problems and improve future releases.

## Getting started

### Requirements

- Windows x64
- Administrator permission to load the WinDivert network driver

### Install

1. Quit other DPI bypass tools and VPNs.
2. Download `karasu-dpi-<version>-setup.exe` from the [latest release](../../releases/latest), run it and approve the Windows administrator prompt. Windows may show an unknown publisher notice, because the files are currently unsigned; you can compare the SHA-256 published with the release.
3. Press **Install**, then **Open Karasu DPI**. Later you find it in the Start menu.

### Connect

1. Select the shield in the notification area (behind **^** if it is hidden) and press **Connect**.
2. Wait for the automatic check. The first time may take a minute or two, and longer with a large site list.
3. Restart the browser or application that was blocked.

**Advanced** opens the Sites, Network, Test and Settings pages.

### Update or remove

- **Update:** run the setup file of the new version. Your settings stay.
- **Remove:** use **Installed apps** in the Windows settings. Your settings are kept unless you choose otherwise. Only files the setup knows are deleted, and a driver file that Windows still uses goes with the next restart.

Setup asks you to quit Karasu DPI first and then goes on by itself.

### While connected

- Settings that need a new connection wait for **Apply**; **Discard** takes them back.
- If the Internet goes away, the app waits for it: 90 seconds, or five minutes after the start or sleep. After that it disconnects, and you connect again by hand.
- **Disconnect** stops packet processing. **Quit Karasu DPI** in the tray menu closes the application and its driver handles.

## Settings

| Setting | Description |
| --- | --- |
| **Sites** | Add websites, review their addresses and approve discovered ones. Discord, Roblox, Wattpad, Pastebin, Bitly and archive.today are preconfigured. |
| **Targeted** | Focuses DPI changes on selected sites. IP-only handling is skipped when the address is known to be shared with ordinary traffic. |
| **General** | Applies DPI processing broadly. QUIC-only applications and tunnels may be affected. |
| **DPI method** | Auto or a manually selected strategy. Auto suspends DPI changes if no safe method is found. |
| **Secure DNS** | Auto connects with a provider that works, then compares Cloudflare, Google and Quad9 in the background: the one whose addresses open more of your sites wins, and only when that is equal the one whose addresses clearly connect faster. The choice is remembered per network. You can also choose a preferred provider, configure a custom HTTPS endpoint or turn encrypted DNS processing off. |
| **Network profile** | A saved set of mode, method, provider, DNS and QUIC settings. Changes are kept in a profile when you press **Save** under **Manage**. |
| **Block QUIC** | Depending on the selected mode and target identification, blocks QUIC connection attempts to encourage TCP fallback, where the DPI methods work. |
| **Auto-check updates** | Looks for a newer release once a day and shows a link. Nothing is downloaded automatically. |
| **Start with Windows** | Optionally starts the app from an administrator-protected scheduled task. |

The site check distinguishes confirmed accessibility from partial results, unreachable hosts and sites that open without a DPI method. Secure DNS can help even when a DPI method is unnecessary.

Server IP blocks and other network-level restrictions may require a different solution. See the [troubleshooting guide](docs/TROUBLESHOOTING.md) for known limitations.

## Privacy

Network traffic is processed on your PC, and websites see your normal IP address. There is no account, and the app sends no usage data. These are the connections it makes itself:

| When | To whom | What for |
| --- | --- | --- |
| Connecting | ipinfo.io, or IP.SB as a fallback | To recognise your Internet provider |
| **Secure DNS** is on | The provider in use | The names your PC looks up, and a fixed public test name. A built-in provider that stops answering is replaced by another one; a custom endpoint is not |
| **Secure DNS** is on **Auto** | Cloudflare, Google **and** Quad9 | About once a day per network, and when sites or method change: the names of your enabled sites (up to 16 addresses), to compare the answers. Choose a provider by hand and nothing is compared |
| Checking sites | Your enabled sites and a few control sites | Whether they open |
| Looking for addresses | A site you added under **My Sites** | Which other addresses belong to it |
| Connection test and report | Also public resolver addresses and your router | Whether the Internet itself works. There is no speed test |
| **Auto-check updates** is on | The GitHub API | About once a day: is there a newer release? |

- **DNS details.** Local names are never sent for the comparison. When encrypted DNS becomes unavailable, queries can pass through to the system resolver. Names that a provider reports as nonexistent are also asked there, because they can belong to a company network or VPN; so a name that the provider blocks on purpose can still resolve.
- **Reports** stay on your PC until you share them. They contain no addresses and no names of other programs, and the names of sites you added are masked.
- **How a report is made.** It compares the system's DNS answers for your enabled sites with those of the provider you chose, or on **Auto** of the first built-in one that answers; with Secure DNS **Off**, sites you added are left out of this comparison. It then tests the methods: it connects to all enabled sites and looks up their names as a connection with your settings does. It also looks for a VPN adapter and known DPI tools among the running programs.
- **Report code.** Reports and summaries carry a code such as `K7F3-Q2MD`. It is random, made once on the PC, and only shows which reports come from the same PC. It is not derived from hardware, addresses or names. Delete `%ProgramData%\KarasuDPI\report-code.txt` to get a new one.
- **Files.** Configuration, logs, reports, the strategy cache and the driver files are in `%ProgramData%\KarasuDPI`. Following the network uses a hash of the router's hardware address, stored only there.

## Build from source

Install the Rust MSVC toolchain, the MSVC build tools and the Windows SDK.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

The release files and their SHA-256 checksums are written to `target/package/`. The setup file needs the source of the installer, [karasu-setup](https://github.com/trgtefecngz/karasu-setup), in a folder given with `-SetupProject`; without it only the ZIP is made.

Run the tray interface with a simulated engine for development:

```powershell
cargo run --features preview --bin karasu-dpi-preview
```

Run the unit and offline simulator tests:

```powershell
cargo test --locked --features preview,sim --lib
```

The live Windows driver and browser verification script requires administrator permission and an internet connection.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-all.ps1
```

## Architecture

| Component | Location |
| --- | --- |
| Windows tray interface | `src/app/`, `ui/` |
| WinDivert packet engine | `src/engine/` |
| DNS over HTTPS | `src/dns/` |
| Connection test | `src/compare.rs` |
| Strategy selection and recovery | `src/auto/` |
| Site catalogue and address discovery | `src/sites.rs`, `src/scan.rs`, `res/catalogue.txt` |
| Windows integration | `src/platform/` |
| Diagnostics and DPI simulator | `src/diag.rs`, `src/sim/` |

## Feedback and contributions

Please report reproducible problems in [Issues](../../issues). Include your Windows version, the internet provider, the affected website or app, and the observed behavior. A diagnostic report is especially useful for connection and strategy-selection issues. Review any information before sharing it.

## License

Karasu DPI is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).

It uses [WinDivert](https://github.com/basil00/WinDivert), [Slint](https://slint.dev/) and other open-source components. Their licenses and acknowledgements are provided in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
