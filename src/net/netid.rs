//! Network identity: a short stable id for "this network", derived from the default
//! gateway MAC, falling back to the ASN. The raw MAC never leaves this module (it is only hashed).
//!
//! Id forms: 16 hex chars (gateway MAC known), `asn:<n>` (no MAC), `unknown` (neither).
//! Callers must pass only an ASN from the main provider (see `IspInfo::https_asn`).

use sha2::{Digest, Sha256};

/// Pure id function. With a gateway MAC the id is a hash of the MAC alone: whether the ASN
/// lookup worked must never change it (a failed lookup would look like a network change).
/// Without a MAC the id is `asn:<n>`, and `unknown` when neither is available.
pub fn netid_from(mac: Option<[u8; 6]>, asn: Option<u32>) -> String {
    match (mac, asn) {
        (Some(mac), _) => {
            let mut h = Sha256::new();
            h.update(b"karasu-dpi netid v2|mac=");
            h.update(mac);
            let digest = h.finalize();
            digest[..8].iter().map(|b| format!("{b:02x}")).collect()
        }
        (None, Some(asn)) => format!("asn:{asn}"),
        (None, None) => "unknown".to_string(),
    }
}

/// Which kind of id this is: how much a change of it can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetIdKind {
    /// Hash of the gateway MAC: stable, a change is a real change of network.
    Mac,
    /// `asn:<n>`: no MAC was found (the neighbour cache can be empty for a moment).
    Asn,
    /// `unknown`: neither a MAC nor an ASN.
    Unknown,
}

/// A network id together with its kind, so callers never have to parse the string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetId {
    pub id: String,
    pub kind: NetIdKind,
}

/// Like [`netid_from`], with the kind.
pub fn net_id_from(mac: Option<[u8; 6]>, asn: Option<u32>) -> NetId {
    let kind = match (mac, asn) {
        (Some(_), _) => NetIdKind::Mac,
        (None, Some(_)) => NetIdKind::Asn,
        (None, None) => NetIdKind::Unknown,
    };
    NetId {
        id: netid_from(mac, asn),
        kind,
    }
}

/// Like [`current`], with the kind.
pub fn current_id(https_asn: Option<u32>) -> NetId {
    net_id_from(gateway_mac(), https_asn)
}

/// Id of the current network. Never panics; falls back as described in the module docs.
pub fn current(https_asn: Option<u32>) -> String {
    netid_from(gateway_mac(), https_asn)
}

/// MAC of the IPv4 default gateway, if it can be determined (it must be in the neighbour
/// cache, which is normally true once any traffic has flowed).
#[cfg(windows)]
fn gateway_mac() -> Option<[u8; 6]> {
    gateway().map(|(mac, _)| mac)
}

/// How this PC reaches the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    WiFi,
    Ethernet,
    Mobile,
    Other,
}

/// The network this PC is on, when it can be told apart from others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The hash of the gateway's MAC address. Never one of the fallback ids: those can stand
    /// for many networks.
    pub id: String,
    pub kind: LinkKind,
}

/// Look at the current network. `None` without a gateway (a VPN, no network) and while its
/// address is not known yet. Only local tables are read; the network's name is not, because
/// Windows guards that as location data.
#[cfg(windows)]
pub fn current_link() -> Option<Link> {
    let (mac, if_index) = gateway()?;
    Some(Link {
        id: netid_from(Some(mac), None),
        kind: adapter(if_index).kind,
    })
}

/// The way to the Internet, also when there is no gateway to know the network by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub kind: LinkKind,
    pub vpn: bool,
}

/// `None` when there is no way to the Internet at all. Local tables only.
#[cfg(windows)]
pub fn route() -> Option<Route> {
    best_route().map(|(_, if_index)| adapter(if_index))
}

#[cfg(windows)]
fn adapter(if_index: u32) -> Route {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    // SAFETY: all-zero is valid for this plain struct, the index names the row to fill, and the
    // pointer is valid for the call.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceIndex = if_index;
        if GetIfEntry2(&mut row) != 0 {
            return adapter_kind(0, "");
        }
        let end = row.Description.iter().position(|c| *c == 0).unwrap_or(row.Description.len());
        adapter_kind(row.Type, &String::from_utf16_lossy(&row.Description[..end]))
    }
}

/// What an adapter is, from its type and the description its driver gives it.
#[cfg(windows)]
fn adapter_kind(kind: u32, description: &str) -> Route {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_PROP_VIRTUAL,
        IF_TYPE_TUNNEL, IF_TYPE_WWANPP, IF_TYPE_WWANPP2,
    };
    const VPN: [&str; 9] = ["vpn", "wireguard", "wintun", "tap-windows", "tap-win32", "nordlynx", "tailscale", "zerotier", "warp"];
    let text = description.to_ascii_lowercase();
    // Some lines are dialled from the PC with PPPoE; that is no VPN.
    let tunnel = matches!(kind, IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL) || kind == IF_TYPE_PPP && !text.contains("pppoe");
    Route {
        kind: match kind {
            IF_TYPE_IEEE80211 => LinkKind::WiFi,
            IF_TYPE_ETHERNET_CSMACD => LinkKind::Ethernet,
            IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => LinkKind::Mobile,
            _ => LinkKind::Other,
        },
        vpn: tunnel || VPN.iter().any(|v| text.contains(v)),
    }
}

/// Does the default gateway answer a ping? `None` without one. Many never do, so no answer does
/// not mean that it is down. Its address does not leave this function.
#[cfg(windows)]
pub fn gateway_answers(timeout: std::time::Duration) -> Option<bool> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
    };
    let (gw, _) = best_route()?;
    if gw == [0, 0, 0, 0] {
        return None;
    }
    let data = [0u8; 8];
    // Room for one reply with the data, and the 8 bytes an ICMP error needs. As u64 for alignment.
    let mut reply = [0u64; (std::mem::size_of::<ICMP_ECHO_REPLY>() + 32) / 8 + 1];
    // SAFETY: valid pointers with their sizes, and the handle is closed once.
    unsafe {
        let icmp = IcmpCreateFile();
        if icmp == INVALID_HANDLE_VALUE {
            return Some(false);
        }
        let n = IcmpSendEcho(
            icmp,
            u32::from_ne_bytes(gw),
            data.as_ptr().cast(),
            data.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            std::mem::size_of_val(&reply) as u32,
            timeout.as_millis() as u32,
        );
        IcmpCloseHandle(icmp);
        // One reply whose status is `IP_SUCCESS`.
        Some(n > 0 && (*reply.as_ptr().cast::<ICMP_ECHO_REPLY>()).Status == 0)
    }
}

/// Stands for the way to the Internet: the next hop and the adapter. It tells networks apart that
/// have no gateway address to know them by. Compare it only with one from the same run of the app.
#[cfg(windows)]
pub fn way() -> Option<u64> {
    best_route().map(|(hop, if_index)| u64::from(u32::from_be_bytes(hop)) << 32 | u64::from(if_index))
}

#[cfg(not(windows))]
pub fn way() -> Option<u64> {
    None
}

/// The next hop towards the Internet (zeros when there is none on the way) and its interface.
#[cfg(windows)]
fn best_route() -> Option<([u8; 4], u32)> {
    use std::mem::zeroed;
    use std::ptr::null;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

    // Route lookup towards a public address; nothing is sent, the stack only consults its
    // routing table. 1.1.1.1 in network byte order.
    unsafe {
        // SAFETY: all-zero is a valid bit pattern for these plain C structs/unions.
        let mut dest: SOCKADDR_INET = zeroed();
        dest.Ipv4.sin_family = AF_INET;
        dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
        let mut route: MIB_IPFORWARD_ROW2 = zeroed();
        let mut src: SOCKADDR_INET = zeroed();
        // SAFETY: every pointer is valid for the duration of the call; the null LUID/source
        // pointers are documented as optional.
        let rc = GetBestRoute2(null(), 0, null(), &dest, 0, &mut route, &mut src);
        if rc != 0 || route.NextHop.si_family != AF_INET {
            return None;
        }
        Some((
            route.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            route.InterfaceIndex,
        ))
    }
}

/// The default gateway's MAC address and the interface it is on.
#[cfg(windows)]
fn gateway() -> Option<([u8; 6], u32)> {
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let (gw, if_index) = best_route()?;
    if gw == [0, 0, 0, 0] {
        return None; // on-link route, no gateway
    }

    let mut table: *mut MIB_IPNET_TABLE2 = null_mut();
    // SAFETY: `table` is a valid out-pointer. On success the API owns the allocation, which
    // we free below on every path after this point.
    if unsafe { GetIpNetTable2(AF_INET, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let mut found = None;
    // SAFETY: `table` is non-null and was filled by GetIpNetTable2; `Table` is a flexible
    // array of `NumEntries` rows, so the slice stays inside the allocation. Reads only.
    unsafe {
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        for row in rows {
            if row.InterfaceIndex == if_index
                && row.Address.si_family == AF_INET
                && row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() == gw
                && row.PhysicalAddressLength == 6
            {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&row.PhysicalAddress[..6]);
                if mac != [0; 6] {
                    found = Some(mac);
                    break;
                }
            }
        }
        // SAFETY: `table` came from GetIpNetTable2 and is freed exactly once; `found` holds
        // copies, not references into it.
        FreeMibTable(table as *const c_void);
    }
    found.map(|mac| (mac, if_index))
}

#[cfg(not(windows))]
fn gateway_mac() -> Option<[u8; 6]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_follows_the_inputs() {
        let mac = Some([1, 2, 3, 4, 5, 6]);
        assert_eq!(net_id_from(mac, Some(1)).kind, NetIdKind::Mac);
        assert_eq!(net_id_from(mac, None).kind, NetIdKind::Mac);
        let a = net_id_from(None, Some(9121));
        assert_eq!((a.id.as_str(), a.kind), ("asn:9121", NetIdKind::Asn));
        let u = net_id_from(None, None);
        assert_eq!((u.id.as_str(), u.kind), ("unknown", NetIdKind::Unknown));
    }

    #[test]
    fn netid_is_stable_and_hides_mac() {
        let mac = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        let a = netid_from(Some(mac), Some(9121));
        assert_eq!(a, netid_from(Some(mac), Some(9121)));
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        for needle in ["001a2b3c4d5e", "00:1a:2b", "00-1a-2b", "001A2B3C4D5E"] {
            assert!(!a.contains(needle));
        }
        // The ASN lookup may fail on some runs: it must never change the id.
        assert_eq!(a, netid_from(Some(mac), Some(47331)));
        assert_eq!(a, netid_from(Some(mac), None));
        assert_ne!(a, netid_from(Some([1, 2, 3, 4, 5, 6]), Some(9121)));
        assert_eq!(netid_from(None, Some(9121)), "asn:9121");
        assert_eq!(netid_from(None, None), "unknown");
        assert_eq!(netid_from(None, None), netid_from(None, None));
    }

    #[test]
    fn a_vpn_is_told_from_a_line() {
        let vpn = |kind, text| adapter_kind(kind, text).vpn;
        assert!(vpn(53, "WireGuard Tunnel") && vpn(131, "Teredo") && vpn(23, "WAN Miniport (IKEv2)"));
        assert!(vpn(6, "TAP-Windows Adapter V9") && vpn(6, "ExpressVPN TAP Adapter"));
        assert!(!vpn(23, "WAN Miniport (PPPOE)") && !vpn(6, "Realtek PCIe GbE") && !vpn(71, "Intel(R) Wi-Fi 6"));
        assert!(!vpn(6, "Hyper-V Virtual Ethernet Adapter") && !vpn(243, "Mobile Broadband"));
        assert_eq!(adapter_kind(71, "x").kind, LinkKind::WiFi);
        println!("route: {:?}, the router answers: {:?}", route(), gateway_answers(std::time::Duration::from_millis(500)));
    }

    #[test]
    fn current_never_panics() {
        let a = current(Some(9121));
        assert!(a == "asn:9121" || a.len() == 16);
        println!("gateway mac resolved: {}", a.len() == 16);
        let _ = current(None);
        let link = current_link();
        println!("link: {:?}", link.as_ref().map(|l| l.kind));
        assert!(link.is_none_or(|l| l.id.len() == 16));
    }
}
