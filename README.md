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
  <strong>26.12.2</strong> · Windows x64 · Rust · AGPL-3.0
</p>

<p align="center">
  <a href="../../releases">Releases</a> ·
  <a href="README.tr.md">Türkçe kullanım</a> ·
  <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a>
</p>

<p align="center">
  <img src="res/screenshots/panel.png" width="330" alt="The connected panel">
  &nbsp;
  <img src="res/screenshots/sites.png" width="330" alt="The Sites page">
</p>

<p align="center"><sub>The interface, shown with a simulated engine.</sub></p>

## Overview

Karasu DPI is an open-source Windows tray application designed to restore access to websites restricted through deep packet inspection (DPI) and DNS filtering. It processes network packets locally with WinDivert, so connections continue directly to their destinations.

The application automatically tests bypass methods and chooses a safe strategy for the user's network. All controls are available from a compact system tray panel.

> **Release status — 26.12.2.** Verified with the WinDivert driver against a local DPI simulator, including a real browser, and by hand on a network without blocks. Feedback from Turkish internet service providers is still needed to establish real-world compatibility.

## Features

- **Automatic strategy selection** — checks the enabled sites, tries available methods and selects the one that opens the most sites while protecting previously working connections.
- **Self-healing** — detects connection problems and searches for a working method again. Results are cached per network.
- **My Sites** — an editable list with no fixed site-count limit and a search by brand, app or address. Known addresses can be switched individually, and you can add your own. Newly discovered addresses wait for your approval.
- **Network profiles** — keep different settings for home, mobile or work, and optionally let the app switch with the network.
- **Connection test** — compares the same sites without the app, with Secure DNS only, and with the DPI method as well.
- **Targeted and General modes** — restrict DPI processing to selected sites or apply it broadly.
- **Secure DNS** — automatic or preferred encrypted DNS via Cloudflare, Google or Quad9, with a startup readiness check, provider failover and local-name handling.
- **Manual control** — choose a specific strategy, connect or disconnect at any time, and optionally start with Windows.
- **Diagnostics** — a short report for the clipboard, a full report on disk and local logs help identify connection problems and improve future releases.

## Getting started

### Requirements

- Windows x64
- Administrator permission to load the WinDivert network driver

### Installation and use

1. Download the version ZIP from [Releases](../../releases), then extract it.
2. Close other DPI bypass tools or VPNs before testing.
3. Run `karasu-dpi.exe` and approve the Windows administrator prompt.
4. Select the shield in the notification area and press **Connect**. **Advanced** opens Sites, Network, Test and Settings.
5. Wait for the automatic check, then reopen the website or application.

The first connection may take a minute or two. Large site lists take longer because all enabled sites are checked in bounded batches.

Windows may show an unknown publisher notification because the application executable is currently unsigned.

## Settings

| Setting | Description |
| --- | --- |
| **Sites** | Add websites, review their addresses and approve discovered ones. Discord, Roblox, Wattpad, Pastebin, Bitly and archive.today are preconfigured. |
| **Targeted** | Focuses DPI changes on selected sites. Shared destination IPs can still affect IP-based handling when the hostname is unavailable. |
| **General** | Applies DPI processing broadly. QUIC-only applications and tunnels may be affected. |
| **DPI method** | Auto or a manually selected strategy. Auto suspends DPI changes if no safe method is found. |
| **Secure DNS** | Auto checks the built-in providers and remembers a working choice per network. Select a preferred provider or turn encrypted DNS processing off. |
| **Network profile** | A saved set of mode, method, provider, DNS and QUIC settings. Changes are kept in a profile when you press **Save** under **Manage**. |
| **Block QUIC** | Keeps browsers on TCP, where the DPI methods work. |
| **Auto-check updates** | Looks for a newer release once a day and shows a link. Nothing is downloaded automatically. |
| **Start with Windows** | Optionally starts the app from an administrator-protected scheduled task. |

The site check distinguishes confirmed accessibility from partial results, unreachable hosts and sites that open without a DPI method. Secure DNS can help even when a DPI method is unnecessary.

Server IP blocks and other network-level restrictions may require a different solution. See the [troubleshooting guide](docs/TROUBLESHOOTING.md) for known limitations.

## Privacy and system changes

Karasu DPI stores its configuration, logs, reports, strategy cache and driver files under `%ProgramData%\KarasuDPI`.

- Network traffic is processed locally. The destination sees the user's normal IP address.
- Provider detection queries ipinfo.io or, as a fallback, IP.SB over HTTPS. Address discovery may contact a site added under **My Sites**.
- Secure DNS checks a fixed public test name before interception and during provider recovery. Auto checks the built-in resolvers; an explicit choice tries its preferred provider first. Custom DoH uses only its configured encrypted endpoint. When encrypted DNS becomes unavailable, queries can pass through to the system resolver.
- While **Auto-check updates** is on, the app asks the GitHub API for the latest release of this project about once a day. Switch it off under **Settings**.
- Following the network uses a hash of the gateway's hardware address, stored only in the local configuration.
- Diagnostic reports remain on the device until shared. Personal site names are masked in the generated reports.
- **Disconnect** stops packet processing. **Quit Karasu DPI** in the tray menu closes the application and its active driver handles.

To update, quit Karasu DPI and run the new executable. To uninstall, disable **Start with Windows**, quit the app, restart Windows, then remove the executable and its Karasu DPI folders under ProgramData and Program Files.

## Build from source

Install the Rust MSVC toolchain, the MSVC build tools and the Windows SDK.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

The release archive and its SHA-256 checksum are written to `target/package/`.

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
