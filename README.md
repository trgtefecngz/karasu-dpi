<p align="center">
  <img src="ui/tray-good.svg" width="64" height="64" alt="Karasu DPI shield">
</p>

<h1 align="center">Karasu DPI</h1>

<p align="center">
  Automatic, local DPI and DNS bypass for Windows.
</p>

<p align="center">
  <strong>26.12.1</strong> · Windows x64 · Rust · AGPL-3.0
</p>

<p align="center">
  <a href="../../releases">Releases</a> ·
  <a href="README.tr.md">Türkçe kullanım</a> ·
  <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a>
</p>

## Overview

Karasu DPI is an open-source Windows tray application designed to restore access to websites restricted through deep packet inspection (DPI) and DNS filtering. It processes network packets locally with WinDivert, so connections continue directly to their destinations.

The application automatically tests bypass methods and chooses a safe strategy for the user's network. All controls are available from a compact system tray panel.

> **Release status — 26.12.1.** Verified with a local DPI simulator, a real browser and the WinDivert driver. Feedback from Turkish internet service providers is needed to establish real-world compatibility.

## Features

- **Automatic strategy selection** — checks the enabled sites, tries available methods and selects the one that opens the most sites while protecting previously working connections.
- **Self-healing** — detects connection problems and searches for a working method again. Results are cached per network.
- **My sites** — an editable list with no fixed site-count limit. Known addresses are added automatically and can be individually enabled or disabled.
- **Targeted and General modes** — restrict DPI processing to selected sites or apply it broadly.
- **Secure DNS** — encrypted DNS via Cloudflare, Google or Quad9, with provider failover and local-name handling.
- **Manual control** — choose a specific strategy, connect or disconnect at any time, and optionally start with Windows.
- **Diagnostics** — local reports and logs help identify connection problems and improve future releases.

## Getting started

### Requirements

- Windows x64
- Administrator permission to load the WinDivert network driver

### Installation and use

1. Download the version ZIP from [Releases](../../releases) when available, then extract it.
2. Close other DPI bypass tools or VPNs before testing.
3. Run `karasu-dpi.exe` and approve the Windows administrator prompt.
4. Select the shield in the notification area and press **Connect**.
5. Wait for the automatic check, then reopen the website or application.

The first connection may take a minute or two. Large site lists take longer because all enabled sites are checked in bounded batches.

Windows may show an unknown publisher notification because the application executable is currently unsigned.

## Settings

| Setting | Description |
| --- | --- |
| **My sites** | Add websites and review their known addresses. Discord, Roblox, Wattpad, Pastebin, Bitly and archive.today are preconfigured. |
| **Targeted** | Focuses DPI changes on selected sites. Shared destination IPs can still affect IP-based handling when the hostname is unavailable. |
| **General** | Applies DPI processing broadly. QUIC-only applications and tunnels may be affected. |
| **Method** | Auto or a manually selected strategy. Auto suspends DPI changes if no safe method is found. |
| **Secure DNS** | Select an encrypted DNS provider, or turn encrypted DNS processing off. |
| **Start with Windows** | Optionally starts the app from an administrator-protected scheduled task. |

The site check distinguishes confirmed accessibility from partial results, unreachable hosts and sites that open without a DPI method. Secure DNS can help even when a DPI method is unnecessary.

Server IP blocks and other network-level restrictions may require a different solution. See the [troubleshooting guide](docs/TROUBLESHOOTING.md) for known limitations.

## Privacy and system changes

Karasu DPI stores its configuration, logs, reports, strategy cache and driver files under `%ProgramData%\KarasuDPI`.

- Network traffic is processed locally. The destination sees the user's normal IP address.
- Provider detection queries ipinfo.io or, as a fallback, ip-api.com. Address discovery may contact a site added under **My sites**.
- Secure DNS uses the selected public resolver. If encrypted DNS becomes unavailable, the app can pass queries through to the system resolver.
- Diagnostic reports remain on the device until shared. Personal site names are masked in the generated reports.
- **Disconnect** stops packet processing. **Exit** closes the application and its active driver handles.

To update, exit Karasu DPI and run the new executable. To uninstall, disable **Start with Windows**, exit the app, restart Windows, then remove the executable and its Karasu DPI folders under ProgramData and Program Files.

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
| Windows tray interface | `src/app/`, `ui/panel.slint` |
| WinDivert packet engine | `src/engine/` |
| DNS over HTTPS | `src/dns/` |
| Strategy selection and recovery | `src/auto/` |
| Site catalogue and address discovery | `src/sites.rs`, `src/scan.rs`, `res/catalogue.txt` |
| Windows integration | `src/platform/` |
| Diagnostics and DPI simulator | `src/diag.rs`, `src/sim/` |

## Feedback and contributions

Please report reproducible problems in [Issues](../../issues). Include your Windows version, the internet provider, the affected website or app, and the observed behavior. A diagnostic report is especially useful for connection and strategy-selection issues. Review any information before sharing it.

## License

Karasu DPI is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).

It uses [WinDivert](https://github.com/basil00/WinDivert), [Slint](https://slint.dev/) and other open-source components. Their licenses and acknowledgements are provided in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
