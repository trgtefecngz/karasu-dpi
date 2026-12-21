# Troubleshooting

First look at what the panel says; then **Open logs**. If you ask for help, send the file made by **Diagnostics report**: names and addresses of your PC are masked in it.

## "Could not start"
The number in brackets is the Windows error code of the network driver (WinDivert).

| Code | Meaning | What to do |
|---|---|---|
| 2, 3 | The driver file is missing | An antivirus has probably removed it. Allow `%ProgramData%\KarasuDPI\bin` there, then **Try again** |
| 5 | Access denied | Start the app as administrator |
| 225, 226 | An antivirus blocked the driver | Allow it there, then **Try again** |
| 577 | Windows does not accept the driver's signature | Install Windows updates; check that the exe comes from the official page |
| 654 | Another app has loaded a different WinDivert version | Close other DPI tools, then restart Windows |
| 1058, 1060 | The driver's service is switched off or missing | Restart Windows |
| 1257 | Security software blocked the driver | Allow it there |
| 1275 | Windows blocked the driver | Look at Windows Security → Device security → Core isolation. Think twice before switching Memory integrity off: it protects the whole PC |
| 1753 | The service "Base Filtering Engine" is off | Switch it on in `services.msc` |

Some antivirus programs flag WinDivert itself, because other tools use it too. The files are the unmodified official ones; their checksums are in `third_party/windivert/SHA256SUMS`.

## "Not getting through"
- Close VPNs and other DPI tools; they work against each other.
- Set **Method** to Auto and **Secure DNS** to something other than Off.
- Some blocks are on the server's address. No method helps there.
- Send a diagnostics report: it shows which methods work on your provider.

## Connected, but a site still does not open
Open **My sites**: under each site stands how it did.

| It says | Meaning |
|---|---|
| Opened by the app | It is blocked here and the method opens it. If your browser still does not, see below |
| Opens without DPI method | It opens with the DPI method paused. Secure DNS may be helping. |
| Could not open | The method does not open it. With Auto, **Try again** on the first page searches anew; otherwise set **Method** to Auto |
| Only some check addresses open | Part of the site answered. Other required addresses could not be reached or opened, so the app does not count the site as fully open. |
| No verdict from the check | The TLS connection could not be evaluated. The address may be unreachable, name resolution may have failed, or the server may be down. If **Secure DNS** is off, switch it on first. |

- Restart the browser, or Discord. Old connections do not change.
- In Targeted mode, the site must be under **My sites**. Open its card: every address the site needs must be there and switched on. Some sites load parts from other addresses; add those too.
- One method works for all sites at once. Auto picks the one that opens the most sites of your list, so a single site can stay closed. If that site matters most, remove the others or try the methods by hand.
- A browser with its own secure DNS may hide the site's IP address from the app. A shared IP learned for both a target and an ordinary site is also left alone for IP-only decisions. Browsers may then continue using QUIC (HTTP/3). Try the browser with its own secure DNS disabled, or with General mode.
- If Auto cannot find a safe method, it suspends DPI packet changes and continues looking. Secure DNS remains available when enabled.

## "Secure DNS unavailable"
None of the encrypted DNS providers answers, so lookups go to your internet provider. The app keeps trying. Try another provider under **Secure DNS**.

## A normal site or app stopped working
Press **Disconnect**. If it works again, tell us which site or app it was. In General mode, VPNs that only use QUIC do not work; use Targeted mode.

## The app could not prepare its data folder
`%ProgramData%\KarasuDPI` was made by someone else and is in use, so it was not trusted and could not be moved. Restart Windows and try again. A folder that could be moved is kept next to the new one as `KarasuDPI.untrusted-…`.
