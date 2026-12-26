//! Weak spots that once let a site name through whole, or a method pass by.

use super::plan::{Outcome, Prepared, Processor};
use super::targets::TargetIps;
use super::wire_test::{dst, engine, hello_for, large_hello_for, packet, MSS, SEQ};
use super::{EngineOptions, StrategyId};
use crate::config::Mode;
use crate::engine::inject;
use std::time::Duration;
use StrategyId::*;

const CUT_AT_NAME: [StrategyId; 3] = [SplitSni, Disorder, FakeTtlSplit];
const NOTHING_FALSE: [StrategyId; 3] = [Split1, SplitSni, Disorder];

fn options(strategy: StrategyId, mode: Mode, targets: &[&str]) -> Prepared {
    Prepared::new(&EngineOptions {
        strategy,
        mode,
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        ..EngineOptions::default()
    })
}

/// The packet from `from` on, as the engine sends it: offset in the hello and bytes, decoys left out.
fn real(pr: &mut Processor, p: &Prepared, hello: &[u8], from: usize, to: usize) -> Vec<(usize, Vec<u8>)> {
    let pkt = packet(false, from, &hello[from..to], to == hello.len());
    let list = match pr.process(p, true, &pkt) {
        Outcome::Modified(list) => list,
        Outcome::Pass => vec![pkt],
        other => panic!("{other:?}"),
    };
    list.iter()
        .map(|p| inject::view(p).unwrap())
        .filter(|v| v.ttl == 64)
        .map(|v| (v.seq.wrapping_sub(SEQ) as usize, v.payload.to_vec()))
        .collect()
}

fn shows(sent: &[(usize, Vec<u8>)], name: &str) -> bool {
    sent.iter().any(|(_, d)| d.windows(name.len()).any(|w| w == name.as_bytes()))
}

/// The middle of a long name lies before the blocked part of it.
#[test]
fn a_long_name_is_cut_inside_the_registered_domain() {
    for (host, domain) in [
        ("images-ext-1.discordapp.net", "discordapp.net"),
        ("gateway-us-east1-b.discord.gg", "discord.gg"),
        ("assetdelivery.roblox.com", "roblox.com"),
        ("a.very.long.name.of.a.page.site.com.tr", "site.com.tr"),
        ("discord.com", "discord.com"),
    ] {
        for s in CUT_AT_NAME {
            for hello in [hello_for(host), large_hello_for(host)] {
                let (p, mut pr) = (options(s, Mode::Targeted, &[domain]), engine(false, false));
                let mut sent = Vec::new();
                for from in (0..hello.len()).step_by(MSS) {
                    sent.extend(real(&mut pr, &p, &hello, from, hello.len().min(from + MSS)));
                }
                assert!(!shows(&sent, domain), "{s} {host} {}", hello.len());
            }
            let request = format!("GET / HTTP/1.1\r\nHost: {host}:80\r\nAccept: */*\r\n\r\n");
            let mut pkt = packet(false, 0, request.as_bytes(), true);
            pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
            let p = options(s, Mode::Targeted, &[domain]);
            let Outcome::Modified(list) = engine(false, false).process(&p, true, &pkt) else {
                panic!("{s} {host}: not changed");
            };
            let sent: Vec<_> = list
                .iter()
                .map(|p| inject::view(p).unwrap())
                .filter(|v| v.ttl == 64)
                .map(|v| (0, v.payload.to_vec()))
                .collect();
            assert!(!shows(&sent, domain), "HTTP {s} {host}");
        }
    }
}

/// Windows may cut a repeat elsewhere: after a smaller segment size, or because it joins what is
/// left of two. Whatever its borders, no packet holds the name.
#[test]
fn a_repeat_with_other_borders_does_not_show_the_name() {
    let hello = large_hello_for("gateway.discord.gg");
    let small = hello_for("gateway.discord.gg");
    for known in [false, true] {
        for s in CUT_AT_NAME {
            let p = options(s, Mode::Targeted, &["discord.gg"]);
            for hello in [&hello, &small] {
                let mut pr = engine(false, known);
                for from in (0..hello.len()).step_by(MSS) {
                    real(&mut pr, &p, hello, from, hello.len().min(from + MSS));
                }
                for (from, to) in [(0, 536), (536, 1072), (1072, 1608), (1300, 1708), (100, 1500), (1, 1460), (1, 1708), (40, 310)] {
                    let to = to.min(hello.len());
                    if from >= to {
                        continue;
                    }
                    let sent = real(&mut pr, &p, hello, from, to);
                    assert!(!shows(&sent, "discord.gg"), "{s} {known} {from}..{to}");
                    let mut parts = sent.clone();
                    parts.sort();
                    let all: Vec<u8> = parts.iter().flat_map(|(_, d)| d.clone()).collect();
                    assert_eq!(all, hello[from..to], "{s} {from}..{to}");
                }
            }
        }
    }
}

/// What follows the hello on the connection is never touched, whatever it holds.
#[test]
fn what_follows_the_hello_is_left_alone() {
    let hello = hello_for("gateway.discord.gg");
    for s in CUT_AT_NAME {
        let p = options(s, Mode::Targeted, &["discord.gg"]);
        let mut pr = engine(false, true);
        real(&mut pr, &p, &hello, 0, hello.len());
        for at in [hello.len(), hello.len() + 5000] {
            let pkt = packet(false, at, b"\x17\x03\x03\x00\x20 discord.gg discord.gg discord.gg", true);
            assert_eq!(pr.process(&p, true, &pkt), Outcome::Pass, "{s}");
        }
    }
}

/// General mode: the first bytes of the hello come alone, then the rest.
#[test]
fn first_bytes_that_arrive_alone_do_not_switch_a_method_off() {
    let hello = hello_for("gateway.discord.gg");
    for s in StrategyId::all() {
        for first in [1, 5, 8] {
            let p = options(*s, Mode::General, &[]);
            let mut pr = Processor::new();
            let start = packet(false, 0, &hello[..first], false);
            assert_eq!(pr.process(&p, true, &start), Outcome::Pass);
            let rest = packet(false, first, &hello[first..], true);
            assert!(matches!(pr.process(&p, true, &rest), Outcome::Modified(_)), "{s} {first}");
        }
    }
}

fn answer(port: u16, hops: u8) -> Vec<u8> {
    let mut a = packet(false, 0, &[], false);
    for i in 12..16 {
        a.swap(i, i + 4);
    }
    a[20..22].copy_from_slice(&port.to_be_bytes());
    a[22..24].copy_from_slice(&49_152u16.to_be_bytes());
    a[33] = 0x12;
    a[8] = 64 - hops;
    a
}

/// A proxy of the provider may answer on port 80 from close by, for an address far away.
#[test]
fn the_distance_is_known_per_port() {
    let hello = hello_for("gateway.discord.gg");
    let p = options(FakeTtl, Mode::Targeted, &["discord.gg"]);
    let mut pr = engine(false, true);
    pr.process(&p, false, &answer(443, 16));
    pr.process(&p, false, &answer(80, 2));
    let Outcome::Modified(list) = pr.process(&p, true, &packet(false, 0, &hello, true)) else {
        panic!("the answer from port 80 took the decoy away");
    };
    assert_eq!(inject::view(&list[0]).unwrap().ttl, 10);
}

fn both_segments(pr: &mut Processor, p: &Prepared, host: &str) -> Vec<Outcome> {
    let hello = large_hello_for(host);
    let mut port = [0; 22];
    new_port(&mut port);
    let mut start = super::wire_test::syn(false);
    start[20..22].copy_from_slice(&port[20..]);
    pr.process(p, true, &start);
    (0..hello.len())
        .step_by(MSS)
        .map(|from| {
            let to = hello.len().min(from + MSS);
            let mut pkt = packet(false, from, &hello[from..to], to == hello.len());
            pkt[20..22].copy_from_slice(&port[20..]);
            pr.process(p, true, &pkt)
        })
        .collect()
}

/// A new connection: another local port.
fn new_port(pkt: &mut [u8]) {
    static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(2000);
    let port = PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    pkt[20..22].copy_from_slice(&port.to_be_bytes());
}

/// Nobody saw a lookup. The first browser-sized hello tells whose address it is, the second one is
/// changed from its start, for the methods that go by names; all others act as before.
#[test]
fn a_name_that_was_read_tells_whose_address_it_is() {
    for s in StrategyId::all() {
        let p = options(*s, Mode::Targeted, &["discord.gg"]);
        let mut pr = engine(false, false);
        let first = both_segments(&mut pr, &p, "gateway.discord.gg");
        assert_eq!(first[0], Outcome::Pass, "{s}");
        assert!(matches!(first[1], Outcome::Modified(_)), "{s}");
        let late = u64::from(![OverlapReversed, FakeCopy].contains(s));
        assert_eq!(pr.take_late_starts(), late, "{s}");
        let second = both_segments(&mut pr, &p, "gateway.discord.gg");
        if NOTHING_FALSE.contains(s) || *s == Overlap {
            assert!(matches!(second[0], Outcome::Modified(_)), "{s}");
            assert_eq!(second[1] == Outcome::Pass, *s == Split1, "{s}");
            assert_eq!(pr.take_late_starts(), 0, "{s}");
        } else if [OverlapReversed, FakeCopy].contains(s) {
            // These have nothing to do before the name.
            assert!(matches!((&second[0], &second[1]), (Outcome::Pass, Outcome::Modified(_))), "{s}");
        } else {
            assert_eq!(second[0], Outcome::Pass, "{s}");
            assert!(matches!(second[1], Outcome::Modified(_)), "{s}");
        }
    }
}

/// Another site on the same address ends that, whichever name is read first, with browser-sized
/// hellos only and for `split1` too.
#[test]
fn an_address_two_sites_share_is_left_alone() {
    for s in NOTHING_FALSE {
        for small in [false, true] {
            let p = options(s, Mode::Targeted, &["discord.gg"]);
            let mut pr = engine(false, false);
            both_segments(&mut pr, &p, "gateway.discord.gg");
            if small {
                let other = hello_for("example.com");
                assert_eq!(pr.process(&p, true, &packet(false, 0, &other, true)), Outcome::Pass);
            } else {
                // Only the start of it, cut in two: nothing false, nothing lost.
                let other = both_segments(&mut pr, &p, "example.com");
                assert!(matches!(other[0], Outcome::Modified(_)), "{s}");
                assert_eq!(other[1], Outcome::Pass, "{s}");
            }
            for host in ["example.com", "gateway.discord.gg", "example.com"] {
                let sent = both_segments(&mut pr, &p, host);
                assert_eq!(sent[0], Outcome::Pass, "{s} {host}");
                assert_eq!(sent[1] == Outcome::Pass, host == "example.com", "{s} {host}");
            }
        }
    }
}

/// Contrary evidence from DNS answers counts as well, and none of this reaches the set that QUIC,
/// UDP and the decoys go by.
#[test]
fn what_names_tell_stays_apart_from_what_dns_tells() {
    let p = options(Split1, Mode::Targeted, &["discord.gg"]);
    let ips = TargetIps::new();
    let mut pr = Processor::with_target_ips(ips.clone());
    both_segments(&mut pr, &p, "gateway.discord.gg");
    assert!(ips.is_empty());
    ips.observe_other(dst(false), Duration::from_secs(60));
    assert_eq!(both_segments(&mut pr, &p, "gateway.discord.gg")[0], Outcome::Pass);
}

/// While the engine is paused (that is how Auto begins) names are read, and nothing is changed.
#[test]
fn names_are_read_while_paused() {
    let mut p = options(Split1, Mode::Targeted, &["discord.gg"]);
    let mut pr = engine(false, false);
    p.paused = true;
    let small = hello_for("gateway.discord.gg");
    assert_eq!(pr.process(&p, true, &packet(false, 0, &small, true)), Outcome::Pass);
    p.paused = false;
    assert!(matches!(both_segments(&mut pr, &p, "gateway.discord.gg")[0], Outcome::Modified(_)));
}

/// Within one connection nothing changes sides: a start that left whole leaves whole again.
#[test]
fn a_connection_keeps_what_it_began_with() {
    let hello = large_hello_for("gateway.discord.gg");
    for s in NOTHING_FALSE {
        let p = options(s, Mode::Targeted, &["discord.gg"]);
        let mut pr = engine(false, false);
        let segment = |from: usize, to: usize| packet(false, from, &hello[from..to], to == hello.len());
        assert_eq!(pr.process(&p, true, &segment(0, MSS)), Outcome::Pass);
        // Another connection tells in between.
        both_segments(&mut pr, &p, "gateway.discord.gg");
        assert_eq!(pr.process(&p, true, &segment(0, MSS)), Outcome::Pass, "{s}");
        let second = pr.process(&p, true, &segment(MSS, hello.len()));
        assert!(matches!(second, Outcome::Modified(_)), "{s}");
        assert_eq!(pr.process(&p, true, &segment(0, MSS)), Outcome::Pass, "{s}");
        assert_eq!(pr.process(&p, true, &segment(MSS, hello.len())), second, "{s}");
    }
}

/// The first bytes came alone, and the repeat brings them together with what follows.
#[test]
fn a_repeat_that_joins_lone_first_bytes_is_treated() {
    let hello = large_hello_for("gateway.discord.gg");
    for s in CUT_AT_NAME {
        let p = options(s, Mode::General, &[]);
        let mut pr = Processor::new();
        real(&mut pr, &p, &hello, 0, 5);
        real(&mut pr, &p, &hello, 0, MSS);
        let sent = real(&mut pr, &p, &hello, MSS, hello.len());
        assert!(!shows(&sent, "discord.gg"), "{s}");
    }
}

/// A hello in three segments; the repeat joins the last two.
#[test]
fn a_repeat_that_grows_over_the_name_is_cut_in_it() {
    let hello = large_hello_for("gateway.discord.gg");
    for s in CUT_AT_NAME {
        let p = options(s, Mode::Targeted, &["discord.gg"]);
        let mut pr = engine(false, true);
        for (from, to) in [(0, 700), (700, 1400), (1400, hello.len())] {
            real(&mut pr, &p, &hello, from, to);
        }
        let sent = real(&mut pr, &p, &hello, 700, hello.len());
        assert!(!shows(&sent, "discord.gg"), "{s}");
    }
}

/// Auto changes the method while a connection is still sending its hello again: the connection
/// keeps the one it began with, a new connection gets the new one.
#[test]
fn a_connection_keeps_its_method() {
    for hello in [hello_for("gateway.discord.gg"), large_hello_for("gateway.discord.gg")] {
        for a in StrategyId::all() {
            for b in StrategyId::all() {
                let (old, new) = [*a, *b].map(|s| options(s, Mode::Targeted, &["discord.gg"])).into();
                let mut pr = engine(false, true);
                let segments: Vec<_> = (0..hello.len())
                    .step_by(MSS)
                    .map(|i| {
                        let to = hello.len().min(i + MSS);
                        packet(false, i, &hello[i..to], to == hello.len())
                    })
                    .collect();
                let first: Vec<_> = segments.iter().map(|s| pr.process(&old, true, s)).collect();
                let again: Vec<_> = segments.iter().map(|s| pr.process(&new, true, s)).collect();
                // Except that `overlap-reversed` sends its wrong byte only once; then it cuts.
                if *a == OverlapReversed {
                    let mut unchanged = engine(false, true);
                    segments.iter().for_each(|s| drop(unchanged.process(&old, true, s)));
                    let same: Vec<_> = segments.iter().map(|s| unchanged.process(&old, true, s)).collect();
                    assert_eq!(again, same, "{a} then {b}");
                    assert_ne!(again, first);
                } else {
                    assert_eq!(again, first, "{a} then {b}");
                }
            }
        }
    }
}
