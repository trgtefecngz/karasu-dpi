# Troubleshooting

First look at what the panel says, then run **Advanced → Test**. **Open logs** is on the same page. If you ask for help, send the file made by **Full diagnostics** there: names and addresses of your PC are masked in it. **Copy summary** copies a short summary without the names of the sites you added. Both carry a random report code, which only shows that two reports come from the same PC.

## Is it a block, or my Internet?
Run the connection test. The line **Your Internet** is measured without the app:

| It says | Meaning |
|---|---|
| Works | The connection is fine. Sites that do not open are probably blocked |
| Problem | Nothing answers, many tries fail, or your DNS server does not answer. No DPI method helps with that; restart the router or ask your provider. If only DNS fails, **Secure DNS** may help |
| Not clear | A VPN or another DPI tool is running, a few tries failed, or the connection is slow or uneven. Close such programs and test again |

A router that does not answer a ping is normal and is not counted as a fault.

## "Ready · No lookups seen"
Secure DNS works, but no lookup has reached it although there is traffic. Windows or a browser may be using encrypted DNS of its own, or another program answers the lookups. If your sites open, nothing needs to be done. If they do not, switch that other encrypted DNS off (Windows: **Settings → Network & internet → your connection → DNS server assignment**) and connect again.

## "Connection failed"
The code is the Windows error code of the network driver (WinDivert).

| Code | Meaning | What to do |
|---|---|---|
| 2, 3 | The driver file is missing | An antivirus has probably removed it. Allow `%ProgramData%\KarasuDPI\bin` there, then **Retry Connect** |
| 5 | Access denied | Start the app as administrator |
| 225, 226 | An antivirus blocked the driver | Allow it there, then **Retry Connect** |
| 577 | Windows does not accept the driver's signature | Install Windows updates; check that the exe comes from the official page |
| 654 | Another app has loaded a different WinDivert version | Close other DPI tools, then restart Windows |
| 1058, 1060 | The driver's service is switched off or missing | Restart Windows |
| 1257 | Security software blocked the driver | Allow it there |
| 1275 | Windows blocked the driver | Look at Windows Security → Device security → Core isolation. Think twice before switching Memory integrity off: it protects the whole PC |
| 1753 | The service "Base Filtering Engine" is off | Switch it on in `services.msc` |

Some antivirus programs flag WinDivert itself, because other tools use it too. The files are the unmodified official ones; their checksums are in `third_party/windivert/SHA256SUMS`.

## "Not getting through"
- Close VPNs and other DPI tools; they work against each other.
- Set **DPI method** to Auto and **Secure DNS** to something other than Off.
- Some blocks are on the server's address. No method helps there.
- Run the connection test. When a site opens under **DNS only** but not under **DNS + DPI**, or the other way round, that tells which part helps.
- Run **Network → Scan**: it shows side by side what each method opens on your line.
- Send a report (**Test → Send report**): it shows which methods work on your provider.

## Connected, but a site still does not open
Open **Advanced → Sites**: each site shows how it did.

| It says | Meaning |
|---|---|
| Reachable | It opens, with or without the DPI method. If your browser still does not open it, see below |
| Not opened | The method does not open it. With Auto, **Try again** next to **DPI method** on the Network page searches anew; otherwise set the method to Auto |
| Partly open | Part of the site answered. Other required addresses could not be reached or opened, so the app does not count the site as fully open. |
| Main address off | The address the site is checked by is switched off in its list |
| No answer | The TLS connection could not be evaluated. The address may be unreachable, name resolution may have failed, or the server may be down. If **Secure DNS** is off, switch it on first. |

- Restart the browser, or Discord. Old connections do not change.
- In Targeted mode, the site must be under **My Sites**. Click it: every address the site needs must be there and switched on. Some sites load parts from other addresses; add those under **Edit**, or press **Discover** and approve what belongs to the site.
- One method works for all sites at once. Auto picks the one that opens the most sites of your list, so a single site can stay closed. If that site matters most, remove the others or try the methods by hand.
- A browser with its own secure DNS may hide the site's IP address from the app. A shared IP learned for both a target and an ordinary site is also left alone for IP-only decisions. Browsers may then continue using QUIC (HTTP/3). Try the browser with its own secure DNS disabled, or with General mode.
- If Auto cannot find a safe method, it suspends DPI packet changes and continues looking. Secure DNS remains available when enabled.

## "Secure DNS unavailable"
**Starting** means the encrypted resolver is still being checked, **Ready** shows the verified provider and the check latency, and **Re-checking** means the provider changed. An unreachable provider is reported after its check fails. When all permitted providers fail, lookups go to the system resolver while the app periodically retries encrypted DNS. You can select **Auto** to try the built-in providers and remember a working choice for your network.

With **Auto** the provider can change about a minute after connecting. The app then has compared the three providers in three short rounds: more open sites count first, then a clearly shorter connection time. The log says why it changed. The comparison is skipped while a site list has no steady result, without a recognisable router (some mobile connections and VPNs), and when a provider was chosen by hand.

## "Disconnected · Internet connection lost"
The app stopped DPI and DNS interception after repeated checks with interception removed found no working connection. Once Internet access returns, press **Connect** again. If an ISP or method fails while ordinary traffic is reachable, automatic strategy recovery continues.

## A normal site or app stopped working
Press **Disconnect**. If it works again, tell us which site or app it was. In General mode, VPNs that only use QUIC do not work; use Targeted mode.

## The app could not prepare its data folder
`%ProgramData%\KarasuDPI` was made by someone else and is in use, so it was not trusted and could not be moved. Restart Windows and try again. A folder that could be moved is kept next to the new one as `KarasuDPI.untrusted-…`.
