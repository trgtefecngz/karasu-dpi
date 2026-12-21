//! WinDivert filter string for the packet engine.

use crate::config::Mode;

/// IPv4 ranges that are never diverted: loopback, RFC 1918, link-local.
const V4_EXCLUDED: &[(&str, &str)] = &[
    ("127.0.0.0", "127.255.255.255"),
    ("10.0.0.0", "10.255.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.168.0.0", "192.168.255.255"),
    ("169.254.0.0", "169.254.255.255"),
];

/// IPv6 ranges that are never diverted: unique local `fc00::/7`, link-local `fe80::/10`.
const V6_EXCLUDED: &[(&str, &str)] = &[
    ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
];

/// Condition "address is outside every excluded range" for one direction.
///
/// WinDivert cannot negate a parenthesised expression, so each range becomes
/// `(field < lo or field > hi)`. Those comparisons are false for the other IP version, hence the
/// explicit `ip` / `ipv6` guards.
fn exclusions(v4_field: &str, v6_field: &str) -> String {
    let v4: Vec<String> = V4_EXCLUDED
        .iter()
        .map(|(lo, hi)| format!("({v4_field} < {lo} or {v4_field} > {hi})"))
        .collect();
    let v6: Vec<String> = V6_EXCLUDED
        .iter()
        .map(|(lo, hi)| format!("({v6_field} < {lo} or {v6_field} > {hi})"))
        .collect();
    format!(
        "((ip and {}) or (ipv6 and {}))",
        v4.join(" and "),
        v6.join(" and ")
    )
}

/// Build the filter for the engine handle.
///
/// Captures outbound TCP SYNs and data segments (never pure ACKs) to ports 443/80 and, for hop
/// learning and RST detection, inbound TCP RST and SYN-ACK from ports 443/80. Loopback,
/// private and link-local destinations/sources are
/// excluded so LAN traffic is never touched. Both modes capture the same packets: the
/// Targeted/General decision is made per ClientHello from the SNI, not in the kernel filter.
pub fn divert_filter(mode: Mode) -> String {
    let _ = mode;
    let out = format!(
        "outbound and tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) \
         and (tcp.Syn or tcp.PayloadLength > 0) and {}",
        exclusions("ip.DstAddr", "ipv6.DstAddr")
    );
    let inb = format!(
        "inbound and tcp and (tcp.SrcPort == 443 or tcp.SrcPort == 80) and (tcp.Rst or (tcp.Syn and tcp.Ack)) and {}",
        exclusions("ip.SrcAddr", "ipv6.SrcAddr")
    );
    format!("!loopback and (({out}) or ({inb}))")
}

/// First and last UDP destination port of the Discord voice range that sits below 50000.
pub const VOICE_LOW: (u16, u16) = (19294, 19344);
/// First UDP destination port of the high voice range (up to 65535).
pub const VOICE_HIGH_FROM: u16 = 50000;

/// Build the filter for the UDP handle, or `None` when no UDP feature is on (then the handle is
/// not opened at all and no UDP packet is touched).
///
/// - `quic_block`: outbound UDP/443 datagrams of at least 1200 bytes whose first byte is a long
///   header with the fixed bit set and a type that can be an Initial (`0xC0..=0xDF`: QUIC v1
///   Initial is `0xC0..=0xCF`, v2 Initial `0xD0..=0xDF`). The exact check is done in user space;
///   the filter only keeps small packets, short headers and other protocols out of user space.
///   WinDivert 2.2 has no bit operators, hence the range on the whole byte.
/// - `udp_fake`: the Discord voice port ranges. Busy flows of games and calls on those ports
///   only go through user space while this experimental feature is on.
///
/// Port 53 is in neither part (the DNS handle owns it). Loopback, private and link-local
/// destinations are excluded like for TCP. The filter does not depend on the Targeted/General
/// mode or on `paused`: those only change what user space does with the packet.
pub fn udp_filter(quic_block: bool, udp_fake: bool) -> Option<String> {
    let mut parts = Vec::new();
    if quic_block {
        parts.push(
            "(udp.DstPort == 443 and udp.PayloadLength >= 1200 \
             and udp.Payload[0] >= 0xC0 and udp.Payload[0] <= 0xDF)"
                .to_owned(),
        );
    }
    if udp_fake {
        parts.push(format!(
            "((udp.DstPort >= {} and udp.DstPort <= {}) or udp.DstPort >= {})",
            VOICE_LOW.0, VOICE_LOW.1, VOICE_HIGH_FROM
        ));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "!loopback and outbound and udp and ({}) and {}",
        parts.join(" or "),
        exclusions("ip.DstAddr", "ipv6.DstAddr")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{c_char, c_void, CString};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::OnceLock;
    use windivert::address::WinDivertAddress;
    use windivert::layer::NetworkLayer;

    #[test]
    fn filter_excludes_private_and_loopback() {
        for mode in [Mode::Targeted, Mode::General] {
            let f = divert_filter(mode);
            assert!(f.starts_with("!loopback and "), "{f}");
            for (lo, hi) in V4_EXCLUDED {
                for field in ["ip.DstAddr", "ip.SrcAddr"] {
                    assert!(f.contains(&format!("({field} < {lo} or {field} > {hi})")));
                }
            }
            for (lo, hi) in V6_EXCLUDED {
                for field in ["ipv6.DstAddr", "ipv6.SrcAddr"] {
                    assert!(f.contains(&format!("({field} < {lo} or {field} > {hi})")));
                }
            }
            for needle in [
                "10.0.0.0",
                "172.16.0.0",
                "172.31.255.255",
                "192.168.0.0",
                "169.254.0.0",
                "127.0.0.0",
                "fc00::",
                "fe80::",
                "tcp.DstPort == 443",
                "tcp.SrcPort == 443",
                "tcp.SrcPort == 80",
                "tcp.Rst",
                "outbound",
                "inbound",
            ] {
                assert!(f.contains(needle), "missing {needle}");
            }
        }
    }

    type CompileFn = unsafe extern "C" fn(
        *const c_char,
        u32,
        *mut c_char,
        u32,
        *mut *const c_char,
        *mut u32,
    ) -> i32;
    type EvalFn = unsafe extern "C" fn(*const c_char, *const c_void, u32, *const c_void) -> i32;

    /// Load the vendored WinDivert.dll (no driver, no elevation) and resolve the filter helpers.
    fn helpers() -> (CompileFn, EvalFn) {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
        };
        static FNS: OnceLock<(usize, usize)> = OnceLock::new();
        let (c, e) = *FNS.get_or_init(|| {
            let dll = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("third_party")
                .join("windivert")
                .join("WinDivert.dll");
            let wide: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: valid NUL-terminated path; the module stays loaded for the test process.
            let h = unsafe {
                LoadLibraryExW(
                    wide.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                )
            };
            assert!(!h.is_null(), "cannot load {}", dll.display());
            // SAFETY: NUL-terminated symbol names.
            let c = unsafe { GetProcAddress(h, c"WinDivertHelperCompileFilter".as_ptr().cast()) };
            let e = unsafe { GetProcAddress(h, c"WinDivertHelperEvalFilter".as_ptr().cast()) };
            (
                c.expect("CompileFilter export") as usize,
                e.expect("EvalFilter export") as usize,
            )
        });
        // SAFETY: signatures taken from windivert.h.
        unsafe {
            (
                std::mem::transmute::<usize, CompileFn>(c),
                std::mem::transmute::<usize, EvalFn>(e),
            )
        }
    }

    /// Run the real WinDivert filter compiler on the filter.
    #[test]
    fn filter_compiles_with_windivert() {
        let (compile, _) = helpers();
        for mode in [Mode::Targeted, Mode::General] {
            let f = CString::new(divert_filter(mode)).unwrap();
            let mut obj = vec![0 as c_char; 16 * 1024];
            let mut err: *const c_char = std::ptr::null();
            let mut pos = 0u32;
            // SAFETY: all pointers valid for the call; layer 0 = WINDIVERT_LAYER_NETWORK.
            let ok = unsafe {
                compile(
                    f.as_ptr(),
                    0,
                    obj.as_mut_ptr(),
                    obj.len() as u32,
                    &mut err,
                    &mut pos,
                )
            };
            let msg = if err.is_null() {
                String::new()
            } else {
                // SAFETY: WinDivert returns a static NUL-terminated string.
                unsafe { std::ffi::CStr::from_ptr(err) }
                    .to_string_lossy()
                    .into_owned()
            };
            assert!(
                ok != 0,
                "filter rejected at {pos}: {msg}\n{}",
                f.to_string_lossy()
            );
        }
    }

    fn tcp_hdr(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[12] = 0x50;
        t[13] = flags;
        t[14] = 0x20;
        t
    }

    /// An outbound data segment: ACK header plus 5 payload bytes.
    fn data_seg(sport: u16, dport: u16) -> Vec<u8> {
        let mut t = tcp_hdr(sport, dport, 0x10);
        t.extend_from_slice(b"hello");
        t
    }

    fn v4(src: [u8; 4], dst: [u8; 4], tcp: Vec<u8>) -> Vec<u8> {
        let total = 20 + tcp.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            1,
            0x40,
            0,
            64,
            6,
            0,
            0,
        ];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend(tcp);
        p
    }

    fn v6(src: [u8; 16], dst: [u8; 16], tcp: Vec<u8>) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, tcp.len() as u8, 6, 64];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend(tcp);
        p
    }

    fn v6addr(first: u16, last: u16) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[0..2].copy_from_slice(&first.to_be_bytes());
        a[14..16].copy_from_slice(&last.to_be_bytes());
        a
    }

    /// Evaluate the filter against synthetic packets with WinDivert's own matcher.
    fn matches(pkt: &[u8], outbound: bool, loopback: bool) -> bool {
        eval(&divert_filter(Mode::General), pkt, outbound, loopback)
    }

    /// Evaluate `filter` against one synthetic packet.
    fn eval(filter: &str, pkt: &[u8], outbound: bool, loopback: bool) -> bool {
        let (_, eval) = helpers();
        let f = CString::new(filter).unwrap();
        // SAFETY: a zeroed address is valid input for EvalFilter once the flags are set.
        let mut addr = unsafe { WinDivertAddress::<NetworkLayer>::new() };
        let raw = addr.as_mut();
        raw.set_outbound(outbound);
        raw.set_ipv6(pkt[0] >> 4 == 6);
        raw.set_loopback(loopback);
        // SAFETY: valid pointers and lengths.
        let r = unsafe {
            eval(
                f.as_ptr(),
                pkt.as_ptr().cast(),
                pkt.len() as u32,
                (&addr as *const WinDivertAddress<NetworkLayer>).cast(),
            )
        };
        r != 0
    }

    #[test]
    fn filter_matches_expected_traffic() {
        let syn = 0x02;
        let ack = 0x10;
        let rst = 0x04;
        let pubv4 = [93, 184, 216, 34];
        let me = [192, 168, 1, 10];
        // Outbound public 443 and 80 are diverted.
        assert!(matches(&v4(me, pubv4, data_seg(5000, 443)), true, false));
        assert!(matches(&v4(me, pubv4, data_seg(5000, 80)), true, false));
        // Only SYN and data are diverted outbound: a pure ACK is not, even to public :443/:80.
        assert!(!matches(
            &v4(me, pubv4, tcp_hdr(5000, 443, ack)),
            true,
            false
        ));
        assert!(!matches(
            &v4(me, pubv4, tcp_hdr(5000, 80, ack)),
            true,
            false
        ));
        assert!(matches(
            &v4(me, pubv4, tcp_hdr(5000, 443, syn)),
            true,
            false
        ));
        assert!(matches(&v4(me, pubv4, tcp_hdr(5000, 80, syn)), true, false));
        assert!(!matches(
            &v6(
                v6addr(0x2001, 1),
                v6addr(0x2606, 4700),
                tcp_hdr(5000, 443, ack)
            ),
            true,
            false
        ));
        // Other ports are not.
        assert!(!matches(&v4(me, pubv4, data_seg(5000, 8443)), true, false));
        // Private, link-local and loopback destinations are never diverted.
        for dst in [
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 168, 0, 9],
            [169, 254, 1, 1],
            [127, 0, 0, 1],
        ] {
            assert!(
                !matches(&v4(me, dst, data_seg(5000, 443)), true, false),
                "{dst:?}"
            );
        }
        // Just outside the private ranges is diverted.
        for dst in [
            [172, 15, 255, 255],
            [172, 32, 0, 0],
            [11, 0, 0, 1],
            [192, 169, 0, 1],
        ] {
            assert!(
                matches(&v4(me, dst, data_seg(5000, 443)), true, false),
                "{dst:?}"
            );
        }
        // Loopback flag wins even for a public address.
        assert!(!matches(&v4(me, pubv4, data_seg(5000, 443)), true, true));
        // IPv6: public goes through, ULA / link-local do not.
        let me6 = v6addr(0x2001, 1);
        assert!(matches(
            &v6(me6, v6addr(0x2606, 4700), data_seg(5000, 443)),
            true,
            false
        ));
        assert!(!matches(
            &v6(me6, v6addr(0xfd12, 5), data_seg(5000, 443)),
            true,
            false
        ));
        assert!(!matches(
            &v6(me6, v6addr(0xfe80, 5), data_seg(5000, 443)),
            true,
            false
        ));
        assert!(matches(
            &v6(me6, v6addr(0xfec0, 5), data_seg(5000, 443)),
            true,
            false
        ));
        // Inbound: only SYN-ACK and RST from public :443.
        assert!(matches(
            &v4(pubv4, me, tcp_hdr(443, 5000, syn | ack)),
            false,
            false
        ));
        assert!(matches(
            &v4(pubv4, me, tcp_hdr(443, 5000, rst)),
            false,
            false
        ));
        assert!(!matches(
            &v4(pubv4, me, tcp_hdr(443, 5000, ack)),
            false,
            false
        ));
        assert!(!matches(
            &v4([10, 0, 0, 5], me, tcp_hdr(443, 5000, rst)),
            false,
            false
        ));
        assert!(matches(
            &v4(pubv4, me, tcp_hdr(80, 5000, syn | ack)),
            false,
            false
        ));
        assert!(matches(
            &v4(pubv4, me, tcp_hdr(80, 5000, rst)),
            false,
            false
        ));
        assert!(!matches(
            &v4(pubv4, me, tcp_hdr(80, 5000, ack)),
            false,
            false
        ));
        assert!(!matches(
            &v4(pubv4, me, tcp_hdr(8080, 5000, rst)),
            false,
            false
        ));
        // Outbound that is not TCP-443-ish and inbound data never match.
        assert!(!matches(
            &v4(pubv4, me, tcp_hdr(443, 5000, ack | 0x08)),
            false,
            false
        ));
    }

    // ---- UDP filter ----

    fn udp_pkt(dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let ulen = 8 + payload.len();
        let mut u = vec![0x13, 0x88, (dport >> 8) as u8, dport as u8];
        u.extend_from_slice(&(ulen as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        let total = 20 + u.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            1,
            0x40,
            0,
            64,
            17,
            0,
            0,
        ];
        p.extend_from_slice(&[192, 168, 1, 10]);
        p.extend_from_slice(&dst);
        p.extend(u);
        p
    }

    fn udp_pkt6(dst: [u8; 16], dport: u16, payload: &[u8]) -> Vec<u8> {
        let ulen = 8 + payload.len();
        let mut p = vec![0x60, 0, 0, 0, (ulen >> 8) as u8, ulen as u8, 17, 64];
        p.extend_from_slice(&v6addr(0x2001, 1));
        p.extend_from_slice(&dst);
        p.extend_from_slice(&[0x13, 0x88, (dport >> 8) as u8, dport as u8]);
        p.extend_from_slice(&(ulen as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn quic_like(first: u8, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        v[0] = first;
        v
    }

    fn umatch(filter: &Option<String>, pkt: &[u8]) -> bool {
        eval(filter.as_deref().expect("filter present"), pkt, true, false)
    }

    #[test]
    fn udp_filter_is_none_when_nothing_is_enabled() {
        assert_eq!(udp_filter(false, false), None);
        assert!(udp_filter(true, false).is_some());
        assert!(udp_filter(false, true).is_some());
    }

    #[test]
    fn udp_filters_compile_with_windivert() {
        let (compile, _) = helpers();
        for (q, f) in [(true, false), (false, true), (true, true)] {
            let s = udp_filter(q, f).unwrap();
            let c = CString::new(s.clone()).unwrap();
            let mut obj = vec![0 as c_char; 16 * 1024];
            let mut err: *const c_char = std::ptr::null();
            let mut pos = 0u32;
            // SAFETY: all pointers valid for the call; layer 0 = WINDIVERT_LAYER_NETWORK.
            let ok = unsafe {
                compile(
                    c.as_ptr(),
                    0,
                    obj.as_mut_ptr(),
                    obj.len() as u32,
                    &mut err,
                    &mut pos,
                )
            };
            let msg = if err.is_null() {
                String::new()
            } else {
                // SAFETY: WinDivert returns a static NUL-terminated string.
                unsafe { std::ffi::CStr::from_ptr(err) }
                    .to_string_lossy()
                    .into_owned()
            };
            assert!(ok != 0, "udp filter rejected at {pos}: {msg}\n{s}");
        }
    }

    #[test]
    fn udp_quic_filter_only_diverts_possible_initials() {
        let f = udp_filter(true, false);
        let pubv4 = [93, 184, 216, 34];
        // Possible Initials (v1 0xC0..0xCF, v2 0xD0..0xDF), 1200 bytes or more.
        for first in [0xC0, 0xC3, 0xCF, 0xD0, 0xDF] {
            assert!(umatch(&f, &udp_pkt(pubv4, 443, &quic_like(first, 1200))));
            assert!(umatch(&f, &udp_pkt(pubv4, 443, &quic_like(first, 1350))));
        }
        // Short header, other first bytes, small datagrams.
        for first in [0x00, 0x40, 0x7F, 0x80, 0xBF, 0xE0, 0xFF] {
            assert!(!umatch(&f, &udp_pkt(pubv4, 443, &quic_like(first, 1300))));
        }
        assert!(!umatch(&f, &udp_pkt(pubv4, 443, &quic_like(0xC0, 1199))));
        assert!(!umatch(&f, &udp_pkt(pubv4, 443, &[])));
        // Other ports are not diverted by the QUIC part.
        assert!(!umatch(&f, &udp_pkt(pubv4, 444, &quic_like(0xC0, 1300))));
        assert!(!umatch(&f, &udp_pkt(pubv4, 53, &quic_like(0xC0, 1300))));
        // IPv6 works the same.
        let dst6 = v6addr(0x2606, 4700);
        assert!(umatch(&f, &udp_pkt6(dst6, 443, &quic_like(0xC1, 1252))));
        assert!(!umatch(&f, &udp_pkt6(dst6, 443, &quic_like(0x40, 1252))));
    }

    #[test]
    fn game_traffic_is_not_diverted_unless_udp_fake_is_on() {
        let pubv4 = [93, 184, 216, 34];
        let quic_only = udp_filter(true, false);
        let both = udp_filter(true, true);
        let fake_only = udp_filter(false, true);
        for dport in [19294, 19320, 19344, 50000, 54321, 65535] {
            let pkt = udp_pkt(pubv4, dport, b"game");
            assert!(!umatch(&quic_only, &pkt), "{dport}");
            assert!(umatch(&both, &pkt), "{dport}");
            assert!(umatch(&fake_only, &pkt), "{dport}");
        }
        for dport in [19293, 19345, 49999, 3074, 27015, 5060, 3478] {
            let pkt = udp_pkt(pubv4, dport, b"game");
            assert!(!umatch(&both, &pkt), "{dport}");
        }
        // The fake part does not divert QUIC-sized packets on 443 by itself.
        assert!(!umatch(
            &fake_only,
            &udp_pkt(pubv4, 443, &quic_like(0xC0, 1300))
        ));
    }

    #[test]
    fn dns_and_private_ranges_are_never_diverted_by_udp() {
        let both = udp_filter(true, true);
        let pubv4 = [93, 184, 216, 34];
        // DNS: never, whatever the payload.
        assert!(!umatch(&both, &udp_pkt(pubv4, 53, &quic_like(0xC0, 1300))));
        assert!(!umatch(&both, &udp_pkt(pubv4, 53, b"query")));
        for dst in [
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 168, 0, 9],
            [169, 254, 1, 1],
            [127, 0, 0, 1],
        ] {
            assert!(!umatch(&both, &udp_pkt(dst, 50000, b"x")), "{dst:?}");
            assert!(
                !umatch(&both, &udp_pkt(dst, 443, &quic_like(0xC0, 1300))),
                "{dst:?}"
            );
        }
        for dst in [[172, 15, 255, 255], [172, 32, 0, 0], [11, 0, 0, 1]] {
            assert!(umatch(&both, &udp_pkt(dst, 50000, b"x")), "{dst:?}");
        }
        assert!(!umatch(&both, &udp_pkt6(v6addr(0xfd12, 5), 50000, b"x")));
        assert!(!umatch(
            &both,
            &udp_pkt6(v6addr(0xfe80, 5), 443, &quic_like(0xC0, 1300))
        ));
        assert!(umatch(&both, &udp_pkt6(v6addr(0x2606, 1), 50000, b"x")));
        // Inbound and loopback-flagged packets are never diverted.
        let pkt = udp_pkt(pubv4, 50000, b"x");
        assert!(!eval(both.as_deref().unwrap(), &pkt, false, false));
        assert!(!eval(both.as_deref().unwrap(), &pkt, true, true));
        // Non-UDP traffic on those ports is not matched.
        assert!(!umatch(
            &both,
            &v4([192, 168, 1, 10], pubv4, data_seg(5000, 50000))
        ));
    }
}
