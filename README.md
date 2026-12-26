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
  <strong>26.12.5</strong> · Windows x64 · Rust · AGPL-3.0
</p>

<p align="center">
  <a href="../../releases/latest"><strong>Download</strong></a> ·
  <a href="README.tr.md">Türkçe kullanım</a> ·
  <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a>
</p>

<p align="center">
  <img src="res/screenshots/panel.png" width="260" alt="The connected panel">
  &nbsp;
  <img src="res/screenshots/scan.png" width="260" alt="A finished Scan: every method and what it opened">
  &nbsp;
  <img src="res/screenshots/test.png" width="260" alt="The Test page with a finished connection test">
</p>

<p align="center">
  <img src="res/screenshots/sites.png" width="260" alt="The Sites page">
  &nbsp;
  <img src="res/screenshots/speed.png" width="260" alt="Internet speed, without the app and with it">
  &nbsp;
  <img src="res/screenshots/report.png" width="260" alt="Send report, in three steps">
</p>

<p align="center"><sub>The interface, shown with a simulated engine.</sub></p>

## Overview

Karasu DPI is an open-source Windows tray application designed to restore access to websites restricted through deep packet inspection (DPI) and DNS filtering. It processes network packets locally with WinDivert, so connections continue directly to their destinations.

The application automatically tests bypass methods and chooses a safe strategy for the user's network. All controls are available from a compact system tray panel.

> **Release status — 26.12.5.** A small fix version of 26.12.4; the bypass methods are the same. With earlier versions, field reports from Türk Telekom and Superonline showed access to all tested blocked addresses. 26.12.4 kept those methods, corrected them and added four new ones, which were tried against simulated DPI boxes and with ordinary sites on a PC without DPI blocks; whether they are needed on real providers is what the reports have to show. Compatibility can vary by provider, network and service, and [a report](#feedback-and-contributions) from your network helps, also when everything works.
>
> **Use the latest version.** Security and bug fixes are made only in the newest release; older versions do not receive updates.

## Fixed in 26.12.5

- **Secure DNS no longer tells the provider which program asks.** Until now every question to Cloudflare, Google, Quad9 or your own DNS server carried the name of the app.
- **A stricter check of the app's folders.** A permission of a kind the app cannot read now counts as "not trusted", as it does in the installer. No way to misuse the earlier check was found.

## New in 26.12.4

- **Scan** tries every method on your sites and shows side by side what each opens and how fast. It also tells what it could find out about the box that blocks. One click chooses a method.
- **Four new methods** that rest on other tricks than the known ones. Three of them do not need a decoy that runs out before it reaches the site. Auto turns to them by itself, but only when no known method opens anything.
- **The known methods were reviewed.** Site names are now cut inside the blocked name, repeated packets no longer undo a method, and each method shows what the reports say of it: Proven, Reserve or Experimental.
- **Send report** makes the report, lets you read it and opens a prepared form on GitHub. The app itself sends nothing.
- **Internet speed** compares speed, delay and lost tries without the app and with it, only when you press the button.
- **After Connect** the panel reminds you once that a program that still cannot connect should be closed and opened again.

## Features

- **Automatic strategy selection** — checks the enabled sites, tries available methods and selects the one that opens the most sites while protecting previously working connections.
- **Self-healing** — detects connection problems and searches for a working method again. Results are cached per network.
- **My Sites** — an editable list with no fixed site-count limit and a search by brand, app or address. Known addresses can be switched individually, and you can add your own. Newly discovered addresses wait for your approval.
- **Network profiles** — keep different settings for home, mobile or work, and optionally let the app switch with the network.
- **Scan** — tries every method twice on the enabled sites, small and browser-sized messages apart, in at most two minutes. It changes nothing by itself, and the connection comes back as it was.
- **Connection test** — compares up to 48 enabled sites without the app, with Secure DNS only, and with the DPI method as well. The report states how many sites were omitted by the test limit.
- **Targeted and General modes** — restrict DPI processing to selected sites or apply it broadly.
- **Secure DNS** — automatic or preferred encrypted DNS via Cloudflare, Google or Quad9, or a custom HTTPS endpoint, with a startup readiness check, provider failover and local-name handling.
- **Manual control** — choose a specific strategy, connect or disconnect at any time, and optionally start with Windows.
- **Internet check** — the connection test and the report first measure the connection without the app and say in one sentence whether it works, has a problem of its own, or cannot be judged (for example while a VPN runs).
- **Internet speed** — download, upload, delay, how much it varies and lost tries, without the app and with it. It says beforehand how much data it may use (100 MB at most) and stops there.
- **Diagnostics** — a short report for the clipboard, a full report on disk and local logs help identify connection problems and improve future releases. **Send report** leads through sharing one. Both hold the last Scan and the last speed measurement, if there is one.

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
| **DPI method** | Auto or a manually selected strategy. Auto suspends DPI changes if no safe method is found. The list says of each method whether it is **Proven** (opened most blocked sites on at least two PCs), **Reserve** (no such evidence, kept for providers nobody has reported from) or **Experimental** (new). **Scan** beside it compares them all. |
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
| **Secure DNS** is on | The provider in use | The names your PC looks up, and a fixed public test name. The provider sees your IP address, but is not told that you use this app. A built-in provider that stops answering is replaced by another one; a custom endpoint is not |
| **Secure DNS** is on **Auto** | Cloudflare, Google **and** Quad9 | About once a day per network, and when sites or method change: the names of your enabled sites (up to 16 addresses), to compare the answers. Choose a provider by hand and nothing is compared |
| Checking sites | Your enabled sites and a few control sites | Whether they open |
| Looking for addresses | A site you added under **My Sites** | Which other addresses belong to it |
| Connection test and report | Also public resolver addresses and your router | Whether the Internet itself works |
| **Scan** | Your enabled sites and a control site such as example.com | What each method opens. To find out how the block works, the control site is sent the name of one blocked site of the built-in catalogue, never of a site you added |
| **Internet speed**, only when you press Start | GitHub (`raw.githubusercontent.com`) | Reads a small file of this project: has a measuring server been stopped? GitHub sees your IP address |
| **Internet speed**, after that | One public [LibreSpeed](https://librespeed.org) server: CESNET in Prague; if it does not answer Turris in Prague, then Clouvider in Frankfurt. A stopped server is left out | Random data back and forth, up to 100 MB in all. The server sees your IP address, as every website does. It is not told that you use this app, and it gets no result |
| **Open form** under Send report | GitHub, in your own browser | Opens an empty form. The address is always the same and holds nothing about you |
| **Auto-check updates** is on | The GitHub API | About once a day: is there a newer release? |

- **DNS details.** Local names are never sent for the comparison. When encrypted DNS becomes unavailable, queries can pass through to the system resolver. Names that a provider reports as nonexistent are also asked there, because they can belong to a company network or VPN; so a name that the provider blocks on purpose can still resolve.
- **Reports** stay on your PC until you share them yourself. The form on GitHub is public, and your GitHub name stands beside it, so read the file before you attach it. Your IP address is not in them; other programs are named only when they are known DPI tools, and the names of sites you added are masked. The comparison of DNS answers shows which address your provider gives for a site of the catalogue.
- **How a report is made.** It compares the system's DNS answers for your enabled sites with those of the provider you chose, or on **Auto** of the first built-in one that answers; with Secure DNS **Off**, sites you added are left out of this comparison. It then tests the methods: it connects to all enabled sites and looks up their names as a connection with your settings does. It also looks for a VPN adapter and known DPI tools among the running programs.
- **Report code.** Reports and summaries carry a code such as `K7F3-Q2MD`. It is random, made once on the PC, and only shows which reports come from the same PC. On the public form it ties your reports to each other and to your GitHub name. It is not derived from hardware, addresses or names. Delete `%ProgramData%\KarasuDPI\report-code.txt` to get a new one.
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
| Connection test, Scan, Internet speed | `src/compare.rs`, `src/method_scan.rs` and `src/dpi.rs`, `src/speed.rs` |
| Strategy selection and recovery | `src/auto/` |
| Site catalogue and address discovery | `src/sites.rs`, `src/scan.rs`, `res/catalogue.txt` |
| Windows integration | `src/platform/` |
| Diagnostics and DPI simulator | `src/diag.rs`, `src/sim/` |

## Feedback and contributions

**Reports from Turkish providers decide what is built next**, also those that say that everything works:

1. **Network → Scan**, wait until it is done.
2. **Test → Send report → Make report**, then **Open file** and read it.
3. **Open form**, answer the questions and drag the file into it. The form is public and needs a GitHub account.

Other problems belong in [Issues](../../issues) too. Say which Windows version, provider, website or app it is about, and what happened.

## License

Karasu DPI is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).

It uses [WinDivert](https://github.com/basil00/WinDivert), [Slint](https://slint.dev/) and other open-source components. Their licenses and acknowledgements are provided in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
