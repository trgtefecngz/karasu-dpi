//! What each method really puts on the wire, held against what it is meant to put there. The
//! expected packets are put together here, apart from the engine's packet code: place in the
//! message, TTL, checksum, flags, IPv4 id and bytes; every other header field must be that of the
//! original. Only the decoy hello itself comes from the code under test (and is looked at apart).

use super::plan::{Outcome, Prepared, Processor};
use super::targets::TargetIps;
use super::{EngineOptions, StrategyId};
use crate::proto::tls::{fake_client_hello, find_sni, probe_client_hello};
use std::net::IpAddr;
use std::time::Duration;

pub(crate) const HOST: &str = "gateway.discord.gg";
/// Near the end of the number space, so the message wraps around.
pub(crate) const SEQ: u32 = 0xFFFF_FF00;
pub(crate) const MSS: usize = 1460;
const METHODS: [StrategyId; 6] = [
    StrategyId::SplitSni,
    StrategyId::Disorder,
    StrategyId::FakeTtlSplit,
    StrategyId::FakeTtl,
    StrategyId::FakeBadSum,
    StrategyId::Split1,
];

/// One packet on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    /// Offset of its first byte in the message.
    at: usize,
    ttl: u8,
    sum_ok: bool,
    /// ACK alone, or with PSH on the packet that ends what the client sent in one go.
    push: bool,
    /// Added to the IPv4 id of the original (0 for IPv6).
    id: u16,
    data: Vec<u8>,
}

fn sum(data: &[u8]) -> u64 {
    data.chunks(2)
        .map(|c| u64::from(c[0]) * 256 + u64::from(*c.get(1).unwrap_or(&0)))
        .sum()
}

fn folded(mut s: u64) -> u64 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s
}

fn ip_header(v6: bool) -> usize {
    if v6 { 40 } else { 20 }
}

fn tcp_sum(p: &[u8], v6: bool) -> u64 {
    let ip = ip_header(v6);
    let addresses = if v6 { &p[8..40] } else { &p[12..20] };
    folded(sum(addresses) + 6 + (p.len() - ip) as u64 + sum(&p[ip..]))
}

pub(crate) fn packet(v6: bool, at: usize, data: &[u8], last: bool) -> Vec<u8> {
    let mut p = if v6 {
        let mut h = vec![0x60, 0, 0, 0];
        h.extend(((20 + data.len()) as u16).to_be_bytes());
        h.extend([6, 64]);
        h.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        h.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        h
    } else {
        let mut h = vec![0x45, 0];
        h.extend(((40 + data.len()) as u16).to_be_bytes());
        h.extend([0x12, 0x34, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 7]);
        let c = !(folded(sum(&h)) as u16);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        h
    };
    let t = p.len();
    p.extend([0xC0, 0, 0x01, 0xBB]);
    p.extend(SEQ.wrapping_add(at as u32).to_be_bytes());
    p.extend([0, 0, 0, 9, 0x50, if last { 0x18 } else { 0x10 }, 4, 0, 0, 0, 0, 0]);
    p.extend(data);
    let c = !(tcp_sum(&p, v6) as u16);
    p[t + 16..t + 18].copy_from_slice(&c.to_be_bytes());
    p
}

fn read(p: &[u8]) -> Sent {
    let v6 = p[0] >> 4 == 6;
    let t = ip_header(v6);
    if v6 {
        assert_eq!(usize::from(u16::from_be_bytes([p[4], p[5]])), p.len() - 40);
    } else {
        assert_eq!(usize::from(u16::from_be_bytes([p[2], p[3]])), p.len());
        assert_eq!(folded(sum(&p[..20])), 0xFFFF, "IP header checksum");
    }
    let seq = u32::from_be_bytes([p[t + 4], p[t + 5], p[t + 6], p[t + 7]]);
    // Whatever no method may touch: addresses, ports, acknowledged number, header length, window.
    let model = packet(v6, 0, &[0], false);
    let ends = if v6 { 8..40 } else { 12..20 };
    assert_eq!(p[ends.clone()], model[ends]);
    assert_eq!(p[t..t + 4], model[t..t + 4]);
    assert_eq!(p[t + 8..t + 13], model[t + 8..t + 13]);
    assert_eq!(p[t + 14..t + 16], model[t + 14..t + 16]);
    assert!([0x10, 0x18].contains(&p[t + 13]), "flags {:#x}", p[t + 13]);
    Sent {
        push: p[t + 13] == 0x18,
        id: if v6 { 0 } else { u16::from_be_bytes([p[4], p[5]]).wrapping_sub(0x1234) },
        at: seq.wrapping_sub(SEQ) as usize,
        ttl: if v6 { p[7] } else { p[8] },
        sum_ok: tcp_sum(p, v6) == 0xFFFF,
        data: p[t + 20..].to_vec(),
    }
}

/// The hello of the app's own test, as rustls writes it.
pub(crate) fn small_hello() -> Vec<u8> {
    hello_for(HOST)
}

pub(crate) fn hello_for(host: &str) -> Vec<u8> {
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap();
    let mut c = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
    let mut out = Vec::new();
    c.write_tls(&mut out).unwrap();
    out
}

pub(crate) fn large_hello() -> Vec<u8> {
    large_hello_for(HOST)
}

pub(crate) fn large_hello_for(host: &str) -> Vec<u8> {
    probe_client_hello(host, &[7; 32], &[8; 32], &[9; 32])
}

pub(crate) fn syn(v6: bool) -> Vec<u8> {
    let mut p = packet(v6, 0, &[], false);
    let t = ip_header(v6);
    p[t + 4..t + 8].copy_from_slice(&SEQ.wrapping_sub(1).to_be_bytes());
    p[t + 13] = 0x02;
    p
}

pub(crate) fn dst(v6: bool) -> IpAddr {
    if v6 {
        "2001:db8::2".parse().unwrap()
    } else {
        "198.51.100.7".parse().unwrap()
    }
}

pub(crate) fn engine(v6: bool, known: bool) -> Processor {
    let ips = TargetIps::new();
    if known {
        ips.insert(dst(v6), Duration::from_secs(60));
    }
    let mut pr = Processor::with_target_ips(ips);
    // The connection begins.
    pr.process(&options(StrategyId::Split1), true, &syn(v6));
    pr
}

pub(crate) fn options(strategy: StrategyId) -> Prepared {
    Prepared::new(&EngineOptions {
        strategy,
        targets: vec!["discord.gg".into()],
        ..EngineOptions::default()
    })
}

/// Sends `hello` through the engine in pieces of `size` bytes. Returns what left it and how many of
/// the pieces were changed.
fn send(pr: &mut Processor, s: StrategyId, v6: bool, hello: &[u8], size: usize) -> (Vec<Sent>, usize) {
    let p = options(s);
    let (mut out, mut changed) = (Vec::new(), 0);
    let count = hello.len().div_ceil(size);
    for (i, data) in hello.chunks(size).enumerate() {
        let pkt = packet(v6, i * size, data, i + 1 == count);
        match pr.process(&p, true, &pkt) {
            Outcome::Modified(list) => {
                changed += 1;
                out.extend(list.iter().map(|p| read(p.as_slice())));
            }
            Outcome::Pass => out.push(read(&pkt)),
            other => panic!("{s}: {other:?}"),
        }
    }
    (out, changed)
}

fn real(hello: &[u8], from: usize, to: usize) -> Sent {
    let data = hello[from..to].to_vec();
    Sent { at: from, ttl: 64, sum_ok: true, push: to == hello.len(), id: 0, data }
}

/// The intent for one TCP segment `from..to` of the message. `cut`: where a method that cuts cuts;
/// `decoy`: what a method with a decoy sends in front.
fn intent(s: StrategyId, v6: bool, hello: &[u8], from: usize, to: usize, cut: usize, decoy: &[u8]) -> Vec<Sent> {
    let decoy = |ttl, sum_ok| Sent { at: from, ttl, sum_ok, push: false, id: 0, data: decoy.to_vec() };
    let whole = real(hello, from, to);
    let (a, b) = (real(hello, from, cut), Sent { id: u16::from(!v6), ..real(hello, cut, to) });
    match s {
        StrategyId::SplitSni | StrategyId::Split1 => vec![a, b],
        StrategyId::Disorder => vec![b, a],
        StrategyId::FakeTtlSplit => vec![decoy(3, true), a, b],
        StrategyId::FakeTtl => vec![decoy(3, true), whole],
        StrategyId::FakeBadSum => vec![decoy(64, false), whole],
        _ => unreachable!("only the methods the reports know"),
    }
}

/// The decoy in front of a later segment: as long as that segment.
fn later_decoy(len: usize) -> Vec<u8> {
    fake_client_hello("www.w3.org").into_iter().cycle().take(len).collect()
}

fn name_middle(hello: &[u8]) -> usize {
    let sni = find_sni(hello).unwrap();
    assert_eq!(&hello[sni.offset..sni.offset + sni.len], HOST.as_bytes());
    // The middle of `discord.gg`.
    sni.offset + "gateway.".len() + 5
}

fn assembled(sent: &[Sent]) -> Vec<u8> {
    let mut parts: Vec<&Sent> = sent.iter().filter(|p| p.ttl == 64 && p.sum_ok).collect();
    parts.sort_by_key(|p| p.at);
    let mut all = Vec::new();
    for p in parts {
        assert_eq!(p.at, all.len(), "a gap or an overlap");
        all.extend(&p.data);
    }
    all
}

#[test]
fn a_small_hello_leaves_as_intended() {
    let hello = small_hello();
    assert!(hello.len() < 600);
    let decoy = fake_client_hello("www.w3.org");
    for v6 in [false, true] {
        for known in [false, true] {
            for s in METHODS {
                let cut = if s == StrategyId::Split1 { 1 } else { name_middle(&hello) };
                let want = intent(s, v6, &hello, 0, hello.len(), cut, &decoy);
                let mut pr = engine(v6, known);
                assert_eq!(send(&mut pr, s, v6, &hello, MSS), (want.clone(), 1), "{s}");
                assert_eq!(assembled(&want), hello);
                // Sent again by Windows: the same once more, and counted.
                assert_eq!(send(&mut pr, s, v6, &hello, MSS), (want, 1), "{s} again");
                assert_eq!(pr.take_hello_retransmits(), 1, "{s}");
            }
        }
    }
}

/// The name stands in the second segment. When the address is known to belong to a site on the
/// list, both segments are changed; the first one has no name in it, so every cut is after byte 1.
#[test]
fn a_browser_sized_hello_to_a_known_address_leaves_as_intended() {
    let hello = large_hello();
    let middle = name_middle(&hello);
    assert!(middle > MSS && hello.len() < 2 * MSS);
    for v6 in [false, true] {
        for s in METHODS {
            let mut want = intent(s, v6, &hello, 0, MSS, 1, &fake_client_hello("www.w3.org"));
            let cuts_at_name = matches!(
                s,
                StrategyId::SplitSni | StrategyId::Disorder | StrategyId::FakeTtlSplit
            );
            if cuts_at_name {
                let decoy = later_decoy(hello.len() - MSS);
                want.extend(intent(s, v6, &hello, MSS, hello.len(), middle, &decoy));
            } else {
                // One decoy, or one cut after byte 1, is all these methods are.
                want.push(real(&hello, MSS, hello.len()));
            }
            let changed = 1 + usize::from(cuts_at_name);
            let mut pr = engine(v6, true);
            assert_eq!(send(&mut pr, s, v6, &hello, MSS), (want.clone(), changed), "{s}");
            assert_eq!(assembled(&want), hello);
            assert_eq!(send(&mut pr, s, v6, &hello, MSS), (want, changed), "{s} again");
            assert_eq!(pr.take_hello_retransmits(), 1, "{s}");
        }
    }
}

/// The same hello when nobody has told the engine whose address it is: the first segment leaves
/// as it came, because its owner is not known yet. So the start of the message is whole on the
/// wire, and `split1` cuts one byte off a segment in which that means nothing.
#[test]
fn a_browser_sized_hello_to_an_unknown_address_starts_unchanged() {
    let hello = large_hello();
    for v6 in [false, true] {
        for s in METHODS {
            let cut = if s == StrategyId::Split1 { MSS + 1 } else { name_middle(&hello) };
            let mut want = vec![real(&hello, 0, MSS)];
            let decoy = later_decoy(hello.len() - MSS);
            want.extend(intent(s, v6, &hello, MSS, hello.len(), cut, &decoy));
            let mut pr = engine(v6, false);
            assert_eq!(send(&mut pr, s, v6, &hello, MSS), (want.clone(), 1), "{s}");
            assert_eq!(assembled(&want), hello);
            assert_eq!(want[0].data.len(), MSS, "{s}");
            assert_eq!(send(&mut pr, s, v6, &hello, MSS), (want, 1), "{s} again");
            assert_eq!(pr.take_hello_retransmits(), 1, "{s}");
        }
    }
}

/// Windows may hand over the whole message as one large packet.
#[test]
fn a_browser_sized_hello_in_one_packet_leaves_as_intended() {
    let hello = large_hello();
    for (v6, known) in [(false, false), (false, true), (true, false), (true, true)] {
        for s in METHODS {
            let cut = if s == StrategyId::Split1 { 1 } else { name_middle(&hello) };
            let want = intent(s, v6, &hello, 0, hello.len(), cut, &fake_client_hello("www.w3.org"));
            let mut pr = engine(v6, known);
            for _ in 0..2 {
                assert_eq!(send(&mut pr, s, v6, &hello, 65_000), (want.clone(), 1), "{s}");
            }
            assert_eq!(pr.take_hello_retransmits(), 1, "{s}");
        }
    }
}

/// The decoy names an allowed host and nothing else, as a whole TLS record.
#[test]
fn the_decoy_is_a_whole_hello_for_an_allowed_host() {
    let d = fake_client_hello("www.w3.org");
    assert_eq!(d[..3], [0x16, 3, 1]);
    assert_eq!(usize::from(u16::from_be_bytes([d[3], d[4]])), d.len() - 5);
    assert_eq!(d[5..9], [1, 0, ((d.len() - 9) >> 8) as u8, (d.len() - 9) as u8]);
    let entry = b"\x00\x00\x00\x0f\x00\x0d\x00\x00\x0awww.w3.org";
    assert_eq!(d.windows(entry.len()).filter(|w| w == entry).count(), 1);
}

/// The distance to the server, read from its answer, sets the TTL of the decoy: 16 hops give 10,
/// 9 give 5; a server three hops away gets no decoy at all.
#[test]
fn the_decoy_lives_as_long_as_the_distance_allows() {
    let hello = small_hello();
    let decoy = fake_client_hello("www.w3.org");
    for v6 in [false, true] {
        for (hops, ttl) in [(16u8, Some(10u8)), (9, Some(5)), (3, None)] {
            for s in [StrategyId::FakeTtl, StrategyId::FakeTtlSplit] {
                let mut answer = packet(v6, 0, &[], false);
                let t = ip_header(v6);
                let (from, to, size) = if v6 { (8, 24, 16) } else { (12, 16, 4) };
                for i in 0..size {
                    answer.swap(from + i, to + i);
                }
                answer.swap(t, t + 2);
                answer.swap(t + 1, t + 3);
                answer[t + 13] = 0x12;
                answer[if v6 { 7 } else { 8 }] = 64 - hops;
                let mut pr = engine(v6, true);
                assert_eq!(pr.process(&options(s), false, &answer), Outcome::Pass);
                let mut want = intent(s, v6, &hello, 0, hello.len(), name_middle(&hello), &decoy);
                match ttl {
                    Some(ttl) => want[0].ttl = ttl,
                    None => drop(want.remove(0)),
                }
                assert_eq!(send(&mut pr, s, v6, &hello, MSS).0, want, "{s} {hops}");
            }
        }
    }
}

/// How many packets a round of the report changes tells which of the two ways a PC went. Seven
/// sites, one small and one browser-sized hello each: 7 + 14 with known addresses, 7 + 7 without.
/// (The reports show up to four more: some servers ask for a second hello.)
#[test]
fn the_number_of_changed_packets_tells_the_two_ways_apart() {
    let changed = |s, known| {
        send(&mut engine(false, known), s, false, &small_hello(), MSS).1
            + send(&mut engine(false, known), s, false, &large_hello(), MSS).1
    };
    for s in [StrategyId::SplitSni, StrategyId::Disorder, StrategyId::FakeTtlSplit] {
        assert_eq!((7 * changed(s, true), 7 * changed(s, false)), (21, 14), "{s}");
    }
    for s in [StrategyId::Split1, StrategyId::FakeTtl, StrategyId::FakeBadSum] {
        assert_eq!((7 * changed(s, true), 7 * changed(s, false)), (14, 14), "{s}");
    }
}

/// Lengths, for the notes: `cargo test wire_lengths -- --ignored --nocapture`.
#[test]
#[ignore]
fn wire_lengths() {
    println!(
        "decoy {}, small hello {}, browser-sized {}",
        fake_client_hello("www.w3.org").len(),
        small_hello().len(),
        large_hello().len()
    );
    for (what, known, hello) in [
        ("small", true, small_hello()),
        ("large, known address", true, large_hello()),
        ("large, unknown address", false, large_hello()),
    ] {
        for s in METHODS {
            let (sent, _) = send(&mut engine(false, known), s, false, &hello, MSS);
            let line: Vec<String> = sent
                .iter()
                .map(|p| {
                    let kind = if p.ttl != 64 { " ttl" } else if !p.sum_ok { " badsum" } else { "" };
                    format!("{}+{}{kind}", p.at, p.data.len())
                })
                .collect();
            println!("{what:<24} {s:<15} {}", line.join(" | "));
        }
    }
}
