//! Network identity: a short stable id for "this network", derived from the default
//! gateway MAC, falling back to the ASN. The raw MAC never leaves this module (it is only hashed).
//!
//! Id forms: 16 hex chars (gateway MAC known), `asn:<n>` (no MAC), `unknown` (neither).
//! Callers must pass only a *trusted* ASN (see `IspInfo::trusted_asn`).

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
pub fn current_id(trusted_asn: Option<u32>) -> NetId {
    net_id_from(gateway_mac(), trusted_asn)
}

/// Id of the current network. Never panics; falls back as described in the module docs.
pub fn current(trusted_asn: Option<u32>) -> String {
    netid_from(gateway_mac(), trusted_asn)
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
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIfEntry2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_WWANPP, IF_TYPE_WWANPP2,
        MIB_IF_ROW2,
    };
    let (mac, if_index) = gateway()?;
    // SAFETY: all-zero is valid for this plain struct, the index names the row to fill, and the
    // pointer is valid for the call.
    let kind = unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceIndex = if_index;
        if GetIfEntry2(&mut row) == 0 {
            row.Type
        } else {
            0
        }
    };
    Some(Link {
        id: netid_from(Some(mac), None),
        kind: match kind {
            IF_TYPE_IEEE80211 => LinkKind::WiFi,
            IF_TYPE_ETHERNET_CSMACD => LinkKind::Ethernet,
            IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => LinkKind::Mobile,
            _ => LinkKind::Other,
        },
    })
}

/// The default gateway's MAC address and the interface it is on.
#[cfg(windows)]
fn gateway() -> Option<([u8; 6], u32)> {
    use std::ffi::c_void;
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetBestRoute2, GetIpNetTable2, MIB_IPFORWARD_ROW2, MIB_IPNET_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

    // Route lookup towards a public address; nothing is sent, the stack only consults its
    // routing table. 1.1.1.1 in network byte order.
    let (gw, if_index) = unsafe {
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
        (
            route.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            route.InterfaceIndex,
        )
    };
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
