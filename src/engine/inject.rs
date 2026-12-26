//! Pure packet builders used by the engine: split, disorder and fake injection.
//!
//! Inputs and outputs are full IP packets (no link layer). Nothing here panics on malformed input;
//! every failure is an [`InjectError`] and the caller re-injects the original packet unchanged.

use std::fmt;
use std::net::IpAddr;

/// Why a packet could not be rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectError {
    /// Truncated or inconsistent headers.
    Malformed,
    /// Not IPv4/IPv6 carrying TCP directly.
    NotTcp,
    /// Not IPv4/IPv6 carrying UDP directly.
    NotUdp,
    /// IPv4 fragment (MF set or offset non-zero).
    Fragmented,
    /// IPv6 with extension headers before TCP, or a jumbo payload.
    Ipv6Extension,
    /// TCP segment carries no payload.
    NoPayload,
    /// Cuts empty, unsorted, duplicated or outside `1..payload_len`.
    BadCuts,
    /// Resulting packet would exceed the IP length field.
    TooLarge,
}

impl fmt::Display for InjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Malformed => "malformed packet",
            Self::NotTcp => "not a TCP packet",
            Self::NotUdp => "not a UDP packet",
            Self::Fragmented => "fragmented IPv4 packet",
            Self::Ipv6Extension => "IPv6 extension headers not supported",
            Self::NoPayload => "TCP segment has no payload",
            Self::BadCuts => "invalid cut offsets",
            Self::TooLarge => "packet too large",
        };
        f.write_str(s)
    }
}

impl std::error::Error for InjectError {}

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

struct Parsed {
    v6: bool,
    /// Length of the IP header (including IPv4 options).
    ip_hlen: usize,
    /// Length of the TCP header (including options).
    tcp_hlen: usize,
    /// Total packet length as declared by the IP header (trailing padding trimmed).
    total: usize,
}

impl Parsed {
    fn payload_off(&self) -> usize {
        self.ip_hlen + self.tcp_hlen
    }
    fn payload_len(&self) -> usize {
        self.total - self.payload_off()
    }
}

/// Parse the IP header of a packet that must carry `proto` directly. Returns
/// `(is_v6, ip_header_len, total_len)`; `total_len` is the length declared by the IP header
/// (trailing padding trimmed).
fn parse_ip(p: &[u8], proto: u8) -> Result<(bool, usize, usize), InjectError> {
    let wrong_proto = if proto == IPPROTO_UDP {
        InjectError::NotUdp
    } else {
        InjectError::NotTcp
    };
    let first = *p.first().ok_or(InjectError::Malformed)?;
    match first >> 4 {
        4 => {
            if p.len() < 20 {
                return Err(InjectError::Malformed);
            }
            let ihl = usize::from(first & 0x0F) * 4;
            let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
            if ihl < 20 || total < ihl || total > p.len() {
                return Err(InjectError::Malformed);
            }
            let frag = u16::from_be_bytes([p[6], p[7]]);
            if frag & 0x3FFF != 0 {
                return Err(InjectError::Fragmented);
            }
            if p[9] != proto {
                return Err(wrong_proto);
            }
            Ok((false, ihl, total))
        }
        6 => {
            if p.len() < 40 {
                return Err(InjectError::Malformed);
            }
            let plen = usize::from(u16::from_be_bytes([p[4], p[5]]));
            if p[6] != proto {
                return Err(if matches!(p[6], 0 | 43 | 44 | 50 | 51 | 60 | 135) {
                    InjectError::Ipv6Extension
                } else {
                    wrong_proto
                });
            }
            if plen == 0 || 40 + plen > p.len() {
                return Err(InjectError::Malformed);
            }
            Ok((true, 40, 40 + plen))
        }
        _ => Err(InjectError::Malformed),
    }
}

/// Parse the IP and TCP headers; the payload may be empty (SYN, pure ACK).
fn parse_headers(p: &[u8]) -> Result<Parsed, InjectError> {
    let (v6, ip_hlen, total) = parse_ip(p, IPPROTO_TCP)?;
    if total < ip_hlen + 20 {
        return Err(InjectError::Malformed);
    }
    let tcp_hlen = usize::from(p[ip_hlen + 12] >> 4) * 4;
    if tcp_hlen < 20 || ip_hlen + tcp_hlen > total {
        return Err(InjectError::Malformed);
    }
    Ok(Parsed {
        v6,
        ip_hlen,
        tcp_hlen,
        total,
    })
}

/// Like [`parse_headers`] but requires at least one payload byte.
fn parse(p: &[u8]) -> Result<Parsed, InjectError> {
    let parsed = parse_headers(p)?;
    if parsed.payload_len() == 0 {
        return Err(InjectError::NoPayload);
    }
    Ok(parsed)
}

/// Ones-complement sum of `data` as big-endian 16-bit words, added into `acc` (unfolded).
pub(crate) fn sum_words(mut acc: u32, data: &[u8]) -> u32 {
    for (i, &b) in data.iter().enumerate() {
        acc += if i % 2 == 0 {
            u32::from(b) << 8
        } else {
            u32::from(b)
        };
    }
    acc
}

pub(crate) fn fold(mut acc: u32) -> u16 {
    while acc > 0xFFFF {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    acc as u16
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    !fold(sum_words(0, header))
}

/// Transport checksum with pseudo-header. `pkt` is the full packet; the checksum field of the
/// transport header must be zero.
fn l4_checksum(pkt: &[u8], v6: bool, ip_hlen: usize, proto: u8) -> u16 {
    let seg = &pkt[ip_hlen..];
    let mut acc = 0u32;
    if v6 {
        acc = sum_words(acc, &pkt[8..40]);
        acc += (seg.len() >> 16) as u32 + (seg.len() & 0xFFFF) as u32;
    } else {
        acc = sum_words(acc, &pkt[12..20]);
        acc += seg.len() as u32;
    }
    acc += u32::from(proto);
    !fold(sum_words(acc, seg))
}

/// TCP checksum with pseudo-header. `pkt` is the full packet; the TCP checksum field must be zero.
fn tcp_checksum(pkt: &[u8], v6: bool, ip_hlen: usize) -> u16 {
    l4_checksum(pkt, v6, ip_hlen, IPPROTO_TCP)
}

/// Is the TCP checksum of `pkt` right? For the simulator.
#[cfg(feature = "sim")]
pub(crate) fn checksum_ok(pkt: &[u8]) -> bool {
    // Summed with its checksum in place, a good segment gives zero.
    parse_headers(pkt).is_ok_and(|p| tcp_checksum(&pkt[..p.total], p.v6, p.ip_hlen) == 0)
}

/// UDP checksum with pseudo-header. A computed value of zero is sent as `0xFFFF`: zero means
/// "no checksum" in IPv4 and is illegal in IPv6.
fn udp_checksum(pkt: &[u8], v6: bool, ip_hlen: usize) -> u16 {
    match l4_checksum(pkt, v6, ip_hlen, IPPROTO_UDP) {
        0 => 0xFFFF,
        c => c,
    }
}

/// Assemble one packet from the original headers plus a new payload and fix lengths/checksums.
struct Tweaks {
    seq: u32,
    ip_id_add: u16,
    flags_clear: u8,
    ttl: Option<u8>,
    bad_checksum: bool,
}

fn assemble(orig: &[u8], pp: &Parsed, payload: &[u8], tw: Tweaks) -> Result<Vec<u8>, InjectError> {
    let Tweaks {
        seq,
        ip_id_add,
        flags_clear,
        ttl,
        bad_checksum,
    } = tw;
    let hdr = pp.payload_off();
    let total = hdr + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&orig[..hdr]);
    out.extend_from_slice(payload);

    if pp.v6 {
        let plen = u16::try_from(total - 40).map_err(|_| InjectError::TooLarge)?;
        out[4..6].copy_from_slice(&plen.to_be_bytes());
        if let Some(t) = ttl {
            out[7] = t;
        }
    } else {
        let t = u16::try_from(total).map_err(|_| InjectError::TooLarge)?;
        out[2..4].copy_from_slice(&t.to_be_bytes());
        let id = u16::from_be_bytes([out[4], out[5]]).wrapping_add(ip_id_add);
        out[4..6].copy_from_slice(&id.to_be_bytes());
        if let Some(t) = ttl {
            out[8] = t;
        }
        out[10] = 0;
        out[11] = 0;
        let c = ipv4_checksum(&out[..pp.ip_hlen]);
        out[10..12].copy_from_slice(&c.to_be_bytes());
    }

    let t = pp.ip_hlen;
    out[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
    out[t + 13] &= !flags_clear;
    out[t + 16] = 0;
    out[t + 17] = 0;
    let mut c = tcp_checksum(&out, pp.v6, pp.ip_hlen);
    if bad_checksum {
        // Flipping one bit changes the ones-complement sum by a non-zero amount mod 0xFFFF,
        // so the result can never verify.
        c ^= 0x0001;
    }
    out[t + 16..t + 18].copy_from_slice(&c.to_be_bytes());
    Ok(out)
}

fn orig_seq(orig: &[u8], pp: &Parsed) -> u32 {
    let t = pp.ip_hlen;
    u32::from_be_bytes([orig[t + 4], orig[t + 5], orig[t + 6], orig[t + 7]])
}

/// Read-only view of a TCP packet: flow identity, flags and payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpView<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    /// Raw TCP flag byte (FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10).
    pub flags: u8,
    /// IPv4 TTL / IPv6 hop limit as seen on the wire.
    pub ttl: u8,
    pub payload: &'a [u8],
}

impl TcpView<'_> {
    pub fn is_syn(&self) -> bool {
        self.flags & TCP_SYN != 0
    }
    pub fn is_rst(&self) -> bool {
        self.flags & TCP_RST != 0
    }
    pub fn is_ack(&self) -> bool {
        self.flags & TCP_ACK != 0
    }
}

/// Parse `orig` into a [`TcpView`]. The payload may be empty (SYN, pure ACK). Fails (never
/// panics) for non-TCP, fragments, IPv6 extension headers and truncated packets.
pub fn view(orig: &[u8]) -> Result<TcpView<'_>, InjectError> {
    let pp = parse_headers(orig)?;
    let t = pp.ip_hlen;
    let (src, dst) = if pp.v6 {
        let a: [u8; 16] = orig[8..24].try_into().map_err(|_| InjectError::Malformed)?;
        let b: [u8; 16] = orig[24..40]
            .try_into()
            .map_err(|_| InjectError::Malformed)?;
        (IpAddr::from(a), IpAddr::from(b))
    } else {
        let a: [u8; 4] = orig[12..16]
            .try_into()
            .map_err(|_| InjectError::Malformed)?;
        let b: [u8; 4] = orig[16..20]
            .try_into()
            .map_err(|_| InjectError::Malformed)?;
        (IpAddr::from(a), IpAddr::from(b))
    };
    Ok(TcpView {
        src,
        dst,
        sport: u16::from_be_bytes([orig[t], orig[t + 1]]),
        dport: u16::from_be_bytes([orig[t + 2], orig[t + 3]]),
        seq: orig_seq(orig, &pp),
        flags: orig[t + 13],
        ttl: if pp.v6 { orig[7] } else { orig[8] },
        payload: &orig[pp.payload_off()..pp.total],
    })
}

/// Read-only view of a UDP datagram: flow identity and payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpView<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    /// IPv4 TTL / IPv6 hop limit as seen on the wire.
    pub ttl: u8,
    pub payload: &'a [u8],
}

/// Parse the IP and UDP headers: `(is_v6, ip_header_len, udp_length_field)`. The UDP length must
/// be at least 8 and fit inside the IP packet.
fn parse_udp(p: &[u8]) -> Result<(bool, usize, usize), InjectError> {
    let (v6, ip_hlen, total) = parse_ip(p, IPPROTO_UDP)?;
    if total < ip_hlen + 8 {
        return Err(InjectError::Malformed);
    }
    let ulen = usize::from(u16::from_be_bytes([p[ip_hlen + 4], p[ip_hlen + 5]]));
    if ulen < 8 || ip_hlen + ulen > total {
        return Err(InjectError::Malformed);
    }
    Ok((v6, ip_hlen, ulen))
}

/// Parse `orig` into a [`UdpView`]. Fails (never panics) for non-UDP, fragments, IPv6 extension
/// headers and truncated or inconsistent packets.
pub fn view_udp(orig: &[u8]) -> Result<UdpView<'_>, InjectError> {
    let (v6, ip_hlen, ulen) = parse_udp(orig)?;
    let (src, dst) = if v6 {
        let a: [u8; 16] = orig[8..24].try_into().map_err(|_| InjectError::Malformed)?;
        let b: [u8; 16] = orig[24..40]
            .try_into()
            .map_err(|_| InjectError::Malformed)?;
        (IpAddr::from(a), IpAddr::from(b))
    } else {
        let a: [u8; 4] = orig[12..16]
            .try_into()
            .map_err(|_| InjectError::Malformed)?;
        let b: [u8; 4] = orig[16..20]
            .try_into()
            .map_err(|_| InjectError::Malformed)?;
        (IpAddr::from(a), IpAddr::from(b))
    };
    let t = ip_hlen;
    Ok(UdpView {
        src,
        dst,
        sport: u16::from_be_bytes([orig[t], orig[t + 1]]),
        dport: u16::from_be_bytes([orig[t + 2], orig[t + 3]]),
        ttl: if v6 { orig[7] } else { orig[8] },
        payload: &orig[t + 8..t + ulen],
    })
}

/// Build a UDP datagram that goes the same way as `orig` (same addresses, ports and IP header
/// fields) but carries `payload`. `ttl` overrides the TTL / hop limit. Lengths and both
/// checksums are valid (a computed UDP checksum of zero is sent as `0xFFFF`).
pub fn build_udp(orig: &[u8], payload: &[u8], ttl: Option<u8>) -> Result<Vec<u8>, InjectError> {
    let (v6, ip_hlen, _) = parse_udp(orig)?;
    let total = ip_hlen + 8 + payload.len();
    let ulen = u16::try_from(8 + payload.len()).map_err(|_| InjectError::TooLarge)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&orig[..ip_hlen + 8]);
    out.extend_from_slice(payload);
    out[ip_hlen + 4..ip_hlen + 6].copy_from_slice(&ulen.to_be_bytes());
    out[ip_hlen + 6] = 0;
    out[ip_hlen + 7] = 0;
    if v6 {
        out[4..6].copy_from_slice(&ulen.to_be_bytes());
        if let Some(t) = ttl {
            out[7] = t;
        }
    } else {
        let t = u16::try_from(total).map_err(|_| InjectError::TooLarge)?;
        out[2..4].copy_from_slice(&t.to_be_bytes());
        if let Some(t) = ttl {
            out[8] = t;
        }
        out[10] = 0;
        out[11] = 0;
        let c = ipv4_checksum(&out[..ip_hlen]);
        out[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let c = udp_checksum(&out, v6, ip_hlen);
    out[ip_hlen + 6..ip_hlen + 8].copy_from_slice(&c.to_be_bytes());
    Ok(out)
}

/// Split the TCP payload of `orig` at `cuts` (payload offsets) into several full IP packets.
///
/// Sequence numbers advance by the segment start offset, IP lengths and checksums are rebuilt,
/// IPv4 segments get distinct IDs (`orig id + index in stream order`). PSH and FIN stay only on
/// the last-in-stream segment. With `reverse` the later segments are returned first.
pub fn build_segments(
    orig: &[u8],
    cuts: &[usize],
    reverse: bool,
) -> Result<Vec<Vec<u8>>, InjectError> {
    let pp = parse(orig)?;
    let plen = pp.payload_len();
    if cuts.is_empty()
        || cuts[0] == 0
        || cuts.windows(2).any(|w| w[0] >= w[1])
        || cuts[cuts.len() - 1] >= plen
    {
        return Err(InjectError::BadCuts);
    }
    let payload = &orig[pp.payload_off()..pp.total];
    let base = orig_seq(orig, &pp);
    let mut bounds = Vec::with_capacity(cuts.len() + 2);
    bounds.push(0);
    bounds.extend_from_slice(cuts);
    bounds.push(plen);
    let n = bounds.len() - 1;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let (s, e) = (bounds[i], bounds[i + 1]);
        let clear = if i + 1 == n { 0 } else { TCP_PSH | TCP_FIN };
        // `s < 2^32` always holds for a packet-sized payload; wrapping matches TCP semantics.
        let seq = base.wrapping_add(s as u32);
        let tw = Tweaks {
            seq,
            ip_id_add: i as u16,
            flags_clear: clear,
            ttl: None,
            bad_checksum: false,
        };
        out.push(assemble(orig, &pp, &payload[s..e], tw)?);
    }
    if reverse {
        out.reverse();
    }
    Ok(out)
}

/// Build a fake packet: same headers and seq as `orig`, payload replaced by `fake_payload`.
///
/// `ttl` overrides the TTL / hop limit. With `bad_checksum` the TCP checksum is deliberately
/// wrong (the receiver drops it, the DPI box may not check).
pub fn build_fake(
    orig: &[u8],
    fake_payload: &[u8],
    ttl: Option<u8>,
    bad_checksum: bool,
) -> Result<Vec<u8>, InjectError> {
    let pp = parse(orig)?;
    if fake_payload.is_empty() {
        return Err(InjectError::NoPayload);
    }
    let seq = orig_seq(orig, &pp);
    assemble(
        orig,
        &pp,
        fake_payload,
        Tweaks {
            seq,
            ip_id_add: 0,
            // A decoy must never close the connection or push data early.
            flags_clear: TCP_FIN | TCP_PSH,
            ttl,
            bad_checksum,
        },
    )
}

/// One packet of a hand-made plan: `payload` at `offset` from the start of `orig`'s payload (may be
/// negative: bytes the receiver has already).
pub struct Piece<'a> {
    pub offset: i32,
    pub payload: &'a [u8],
    /// Added to the IPv4 id.
    pub id_add: u16,
    /// Keep PSH and FIN of `orig`: only for the piece that ends its payload.
    pub ends: bool,
}

/// Build one [`Piece`] with the headers of `orig` and valid lengths and checksums.
pub fn build_piece(orig: &[u8], piece: &Piece<'_>) -> Result<Vec<u8>, InjectError> {
    let pp = parse(orig)?;
    if piece.payload.is_empty() {
        return Err(InjectError::NoPayload);
    }
    let tw = Tweaks {
        seq: orig_seq(orig, &pp).wrapping_add_signed(piece.offset),
        ip_id_add: piece.id_add,
        flags_clear: if piece.ends { 0 } else { TCP_FIN | TCP_PSH },
        ttl: None,
        bad_checksum: false,
    };
    assemble(orig, &pp, piece.payload, tw)
}

/// Payload bytes a packet with the headers of `orig` may carry on this path without being too
/// large for it. `orig` itself fits, unless it is a large packet the network card would cut.
pub fn room(orig: &[u8]) -> Result<usize, InjectError> {
    /// Every IPv6 path carries this, and every IPv4 path in practice.
    const SAFE: usize = 1280;
    const LARGEST: usize = 1500;
    let pp = parse(orig)?;
    let size = if pp.total <= LARGEST { pp.total.max(SAFE) } else { SAFE };
    Ok(size.saturating_sub(pp.payload_off()))
}

/// Rebuild `orig` with a different payload: same headers, seq and flags, fresh lengths and
/// checksums. Used for same-length rewrites (HTTP Host mangling); a payload of another length
/// would leave a hole in (or overlap) the TCP stream, so callers keep the length equal.
pub fn build_rewritten(orig: &[u8], payload: &[u8]) -> Result<Vec<u8>, InjectError> {
    let pp = parse(orig)?;
    if payload.is_empty() {
        return Err(InjectError::NoPayload);
    }
    let seq = orig_seq(orig, &pp);
    assemble(
        orig,
        &pp,
        payload,
        Tweaks {
            seq,
            ip_id_add: 0,
            flags_clear: 0,
            ttl: None,
            bad_checksum: false,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent verifier: sums pseudo-header + segment in one go as u64 and checks that the
    /// ones-complement total is 0xFFFF. Deliberately shares no code with the builder.
    fn verify_sum(words: &[u8], extra: u64) -> bool {
        let mut s: u64 = extra;
        for i in (0..words.len()).step_by(2) {
            let hi = u64::from(words[i]);
            let lo = if i + 1 < words.len() {
                u64::from(words[i + 1])
            } else {
                0
            };
            s += hi * 256 + lo;
        }
        while s >> 16 != 0 {
            s = (s & 0xFFFF) + (s >> 16);
        }
        s == 0xFFFF
    }

    fn tcp_ok(p: &[u8]) -> bool {
        let v6 = p[0] >> 4 == 6;
        let (ihl, mut pseudo) = if v6 {
            (40usize, 0u64)
        } else {
            (usize::from(p[0] & 15) * 4, 0u64)
        };
        let seg = &p[ihl..];
        let addrs = if v6 { &p[8..40] } else { &p[12..20] };
        for c in addrs.chunks(2) {
            pseudo += u64::from(c[0]) * 256 + u64::from(c[1]);
        }
        pseudo += 6 + seg.len() as u64;
        verify_sum(seg, pseudo)
    }

    fn ip4_ok(p: &[u8]) -> bool {
        verify_sum(&p[..usize::from(p[0] & 15) * 4], 0)
    }

    fn mk_v4(payload: &[u8], opts: &[u8], flags: u8, mf: bool) -> Vec<u8> {
        let thl = 20 + opts.len();
        let total = 20 + thl + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0x12,
            0x34,
            if mf { 0x20 } else { 0x40 },
            0,
            64,
            6,
            0,
            0,
        ];
        p.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 7]);
        let mut t = vec![
            0x30, 0x39, 0x01, 0xBB, 0xFF, 0xFF, 0xFF, 0xF0, 0, 0, 0x11, 0x22,
        ];
        t.push(((thl / 4) as u8) << 4);
        t.push(flags);
        t.extend_from_slice(&[0x20, 0, 0, 0, 0, 0]);
        t.extend_from_slice(opts);
        p.extend_from_slice(&t);
        p.extend_from_slice(payload);
        let c = ipv4_checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let c = tcp_checksum(&p, false, 20);
        p[36..38].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn mk_v6(payload: &[u8], nh: u8) -> Vec<u8> {
        let plen = 20 + payload.len();
        let mut p = vec![0x60, 0, 0, 0, (plen >> 8) as u8, plen as u8, nh, 64];
        p.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut t = vec![
            0x30, 0x39, 0x01, 0xBB, 0, 0, 0, 100, 0, 0, 0, 0, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0,
        ];
        p.append(&mut t);
        p.extend_from_slice(payload);
        let c = tcp_checksum(&p, true, 40);
        p[56..58].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn pl(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + 3) as u8).collect()
    }

    fn seq_of(p: &[u8]) -> u32 {
        let t = if p[0] >> 4 == 6 {
            40
        } else {
            usize::from(p[0] & 15) * 4
        };
        u32::from_be_bytes([p[t + 4], p[t + 5], p[t + 6], p[t + 7]])
    }

    fn payload_of(p: &[u8]) -> &[u8] {
        let t = if p[0] >> 4 == 6 {
            40
        } else {
            usize::from(p[0] & 15) * 4
        };
        &p[t + usize::from(p[t + 12] >> 4) * 4..]
    }

    #[test]
    fn split_seq_numbers() {
        let data = pl(100);
        let o = mk_v4(&data, &[], 0x18, false);
        assert!(tcp_ok(&o) && ip4_ok(&o));
        let segs = build_segments(&o, &[10, 40], false).unwrap();
        assert_eq!(segs.len(), 3);
        let base = 0xFFFF_FFF0u32;
        let starts = [0usize, 10, 40];
        let mut joined = Vec::new();
        for (i, s) in segs.iter().enumerate() {
            assert_eq!(seq_of(s), base.wrapping_add(starts[i] as u32));
            assert!(tcp_ok(s), "tcp checksum seg {i}");
            assert!(ip4_ok(s), "ip checksum seg {i}");
            assert_eq!(usize::from(u16::from_be_bytes([s[2], s[3]])), s.len());
            joined.extend_from_slice(payload_of(s));
            let id = u16::from_be_bytes([s[4], s[5]]);
            assert_eq!(id, 0x1234 + i as u16);
        }
        assert_eq!(joined, data);
    }

    #[test]
    fn disorder_reverses_order() {
        let o = mk_v4(&pl(50), &[], 0x18, false);
        let fwd = build_segments(&o, &[5, 20], false).unwrap();
        let rev = build_segments(&o, &[5, 20], true).unwrap();
        let mut r = rev.clone();
        r.reverse();
        assert_eq!(fwd, r);
        assert_eq!(seq_of(&rev[0]).wrapping_sub(seq_of(&rev[2])), 20);
    }

    #[test]
    fn fake_has_ttl_and_same_seq() {
        let o = mk_v4(&pl(50), &[], 0x18, false);
        let f = build_fake(&o, b"fakefakefake", Some(3), false).unwrap();
        assert_eq!(f[8], 3);
        assert_eq!(seq_of(&f), seq_of(&o));
        assert_eq!(payload_of(&f), b"fakefakefake");
        assert!(tcp_ok(&f) && ip4_ok(&f));
        let keep = build_fake(&o, b"x", None, false).unwrap();
        assert_eq!(keep[8], 64);
        let o6 = mk_v6(&pl(30), 6);
        let f6 = build_fake(&o6, b"abc", Some(5), false).unwrap();
        assert_eq!(f6[7], 5);
        assert!(tcp_ok(&f6));
    }

    #[test]
    fn fake_clears_fin_and_psh() {
        // ACK|PSH|FIN on the original; the decoy keeps only ACK.
        let o = mk_v4(&pl(50), &[], 0x19 | 0x08, false);
        let f = build_fake(&o, b"decoy", Some(3), false).unwrap();
        assert_eq!(f[20 + 13], 0x10);
        assert!(tcp_ok(&f) && ip4_ok(&f));
        let o6 = mk_v6(&pl(30), 6);
        let f6 = build_fake(&o6, b"decoy", None, true).unwrap();
        assert_eq!(f6[40 + 13] & 0x09, 0);
    }

    #[test]
    fn view_reports_flow_and_flags() {
        let o = mk_v4(&pl(10), &[], 0x12, false);
        let v = view(&o).unwrap();
        assert_eq!(v.src, IpAddr::from([192, 0, 2, 1]));
        assert_eq!(v.dst, IpAddr::from([198, 51, 100, 7]));
        assert_eq!((v.sport, v.dport), (0x3039, 443));
        assert_eq!(v.seq, 0xFFFF_FFF0);
        assert!(v.is_syn() && !v.is_rst());
        assert_eq!(v.payload, &pl(10)[..]);
        let o6 = mk_v6(&pl(5), 6);
        let v6 = view(&o6).unwrap();
        assert!(v6.dst.is_ipv6());
        assert_eq!(view(&mk_v6(&pl(5), 0)), Err(InjectError::Ipv6Extension));
        assert_eq!(view(&[]), Err(InjectError::Malformed));
        let syn = mk_v4(&[], &[], 0x02, false);
        let v = view(&syn).unwrap();
        assert!(v.is_syn() && v.payload.is_empty());
    }

    #[test]
    fn fake_bad_checksum_is_invalid() {
        for n in 1..40 {
            let o = mk_v4(&pl(n), &[], 0x18, false);
            let f = build_fake(&o, &pl(n + 1), None, true).unwrap();
            assert!(!tcp_ok(&f), "len {n}");
            assert!(ip4_ok(&f), "ip header stays valid");
            let o6 = mk_v6(&pl(n), 6);
            assert!(!tcp_ok(&build_fake(&o6, &pl(n), None, true).unwrap()));
        }
    }

    #[test]
    fn ipv6_packet_passthrough_or_split() {
        let data = pl(60);
        let o = mk_v6(&data, 6);
        assert!(tcp_ok(&o));
        let segs = build_segments(&o, &[1, 30], true).unwrap();
        assert_eq!(segs.len(), 3);
        let mut by_seq: Vec<&Vec<u8>> = segs.iter().collect();
        by_seq.sort_by_key(|s| seq_of(s));
        let mut joined = Vec::new();
        for s in &by_seq {
            assert!(tcp_ok(s));
            assert_eq!(usize::from(u16::from_be_bytes([s[4], s[5]])), s.len() - 40);
            joined.extend_from_slice(payload_of(s));
        }
        assert_eq!(joined, data);
        assert_eq!(seq_of(by_seq[1]), 101);
        // Extension header before TCP is rejected, not mangled.
        assert_eq!(
            build_segments(&mk_v6(&data, 0), &[1], false),
            Err(InjectError::Ipv6Extension)
        );
    }

    #[test]
    fn tcp_options_preserved() {
        let opts = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        let o = mk_v4(&pl(40), &opts, 0x18, false);
        assert!(tcp_ok(&o));
        for s in build_segments(&o, &[7], false).unwrap() {
            assert_eq!(&s[40..52], &opts);
            assert_eq!(s[32] >> 4, 8);
            assert!(tcp_ok(&s));
        }
        let f = build_fake(&o, b"zz", None, false).unwrap();
        assert_eq!(&f[40..52], &opts);
    }

    #[test]
    fn psh_only_on_last() {
        let o = mk_v4(&pl(40), &[], 0x19, false); // ACK|PSH|FIN
        let segs = build_segments(&o, &[10, 20], false).unwrap();
        assert_eq!(segs[0][33] & 0x09, 0);
        assert_eq!(segs[1][33] & 0x09, 0);
        assert_eq!(segs[2][33], 0x19);
        assert_eq!(segs[0][33] & 0x10, 0x10, "ACK kept");
    }

    #[test]
    fn rejects_bad_input() {
        let o = mk_v4(&pl(40), &[], 0x18, true);
        assert_eq!(
            build_segments(&o, &[5], false),
            Err(InjectError::Fragmented)
        );
        assert_eq!(
            build_fake(&o, b"x", None, false),
            Err(InjectError::Fragmented)
        );
        let mut off = mk_v4(&pl(40), &[], 0x18, false);
        off[7] = 8;
        assert_eq!(
            build_segments(&off, &[5], false),
            Err(InjectError::Fragmented)
        );
        let mut udp = mk_v4(&pl(40), &[], 0x18, false);
        udp[9] = 17;
        assert_eq!(build_segments(&udp, &[5], false), Err(InjectError::NotTcp));
        let empty = mk_v4(&[], &[], 0x10, false);
        assert_eq!(
            build_segments(&empty, &[1], false),
            Err(InjectError::NoPayload)
        );
        let ok = mk_v4(&pl(40), &[], 0x18, false);
        for bad in [&[][..], &[0], &[40], &[41], &[10, 10], &[20, 10]] {
            assert_eq!(
                build_segments(&ok, bad, false),
                Err(InjectError::BadCuts),
                "{bad:?}"
            );
        }
        assert!(build_fake(&ok, &[], None, false).is_err());
        assert!(build_segments(&[], &[1], false).is_err());
    }

    #[test]
    fn fuzz_no_panic() {
        let bases = [
            mk_v4(&pl(60), &[1, 1, 1, 1], 0x18, false),
            mk_v6(&pl(60), 6),
        ];
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for b in &bases {
            for len in 0..=b.len() {
                let _ = build_segments(&b[..len], &[1, 5], true);
                let _ = build_fake(&b[..len], b"x", Some(1), true);
            }
            for _ in 0..20_000 {
                let mut p = b.clone();
                for _ in 0..=(next() % 4) {
                    let i = (next() % p.len() as u64) as usize;
                    p[i] ^= 1 << (next() % 8);
                }
                if next() % 3 == 0 {
                    p.truncate((next() % p.len() as u64) as usize);
                }
                let cuts = [(next() % 80) as usize, (next() % 80) as usize];
                let _ = build_segments(&p, &cuts, next() % 2 == 0);
                let _ = build_fake(&p, &pl((next() % 70) as usize), Some(2), next() % 2 == 0);
            }
        }
    }
}
