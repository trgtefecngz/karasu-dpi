//! The boxes of [`field`](super::field) against the engine and two kinds of servers: first that
//! they give the table of the reports, then what they stand for.

use super::field::{Flow, Rules, Seen, FIRST_RECORD, NO_DECOYS, NO_LOW_TTL, PLAIN, SUPERONLINE, WINDOW};
use super::server::{Kind, Server};
use crate::engine::inject::{self, build_fake, build_segments};
use crate::engine::plan::Outcome;
use crate::engine::wire_test::{
    engine, hello_for, large_hello, large_hello_for, options, packet, small_hello, MSS, SEQ,
};
use crate::engine::StrategyId::{self, *};
use crate::proto::tls::fake_client_hello;

const KNOWN: [StrategyId; 6] = [FakeTtl, FakeTtlSplit, FakeBadSum, Split1, SplitSni, Disorder];
pub(super) const HOPS: u8 = 12;

/// The name in a hello, in however many records it comes.
pub(super) fn joined_name(hello: &[u8]) -> String {
    let one = super::field::joined(hello).unwrap();
    crate::proto::tls::find_sni(&one).unwrap().host
}

fn listed(host: &str) -> bool {
    host.ends_with("discord.gg")
}

/// What leaves the engine for `hello`, or the hello itself without a method. `address`: does the
/// engine know whose address it is?
pub(super) fn sent(s: Option<StrategyId>, address: bool, hello: &[u8]) -> Vec<Vec<u8>> {
    let count = hello.len().div_ceil(MSS);
    let packets = hello.chunks(MSS).enumerate();
    let packets = packets.map(|(i, d)| packet(false, i * MSS, d, i + 1 == count));
    let Some(s) = s else {
        return packets.collect();
    };
    let (p, mut pr) = (options(s), engine(false, address));
    packets
        .flat_map(|pkt| match pr.process(&p, true, &pkt) {
            Outcome::Modified(list) => list,
            _ => vec![pkt],
        })
        .collect()
}

/// The packets through the box to the server: what the server's program reads, or `None` when the
/// box cut the connection.
pub(super) fn through(rules: Rules, kind: Kind, packets: &[Vec<u8>]) -> Option<Vec<u8>> {
    let (mut dpi, mut server) = (Flow::new(rules, SEQ), Server::new(kind, HOPS, SEQ));
    for p in packets {
        let v = inject::view(p).unwrap();
        let sum_ok = inject::checksum_ok(p);
        if dpi.packet(&v, sum_ok, &listed) == Seen::Listed {
            return None;
        }
        server.packet(&v, sum_ok);
    }
    Some(server.read)
}

fn opens(rules: Rules, s: Option<StrategyId>, address: bool, hello: &[u8]) -> bool {
    let packets = sent(s, address, hello);
    let got = [Kind::Unix, Kind::Windows].map(|k| through(rules, k, &packets));
    assert_eq!(got[0], got[1], "the known methods send nothing two servers read differently");
    match &got[0] {
        Some(read) => {
            assert_eq!(read, hello, "{s:?}: the server got something else");
            true
        }
        None => false,
    }
}

fn row(rules: Rules, address: bool, s: Option<StrategyId>) -> (bool, bool) {
    (opens(rules, s, address, &small_hello()), opens(rules, s, address, &large_hello()))
}

/// Türk Telekom in the reports: decoys open, any decoy; cutting does not. `split1` opened a third
/// there, which this box does not try to copy.
#[test]
fn the_plain_box_gives_the_table_of_turk_telekom() {
    assert_eq!(row(PLAIN, true, None), (false, false));
    for s in [FakeTtl, FakeTtlSplit, FakeBadSum] {
        assert_eq!(row(PLAIN, true, Some(s)), (true, true), "{s}");
    }
    for s in [SplitSni, Disorder] {
        assert_eq!(row(PLAIN, true, Some(s)), (false, false), "{s}");
    }
}

/// Superonline in the reports, small and browser-sized: 2026-12-21, when the engine knew the
/// addresses, and 2026-12-23 and 24, when it did not.
#[test]
fn the_superonline_box_gives_both_of_its_tables() {
    let table = |address| KNOWN.map(|s| (s, row(SUPERONLINE, address, Some(s))));
    assert_eq!(row(SUPERONLINE, true, None), (false, false));
    assert_eq!(
        table(true),
        [
            (FakeTtl, (true, true)),
            (FakeTtlSplit, (true, true)),
            (FakeBadSum, (false, false)),
            (Split1, (true, true)),
            (SplitSni, (false, true)),
            (Disorder, (false, true)),
        ]
    );
    assert_eq!(
        table(false),
        [
            (FakeTtl, (true, true)),
            (FakeTtlSplit, (true, true)),
            (FakeBadSum, (false, false)),
            (Split1, (true, false)),
            (SplitSni, (false, false)),
            (Disorder, (false, false)),
        ]
    );
}

/// Where the danger is: nothing the app knew before this version opens a site once low TTLs and
/// broken checksums are noticed.
#[test]
fn no_known_method_opens_a_box_that_notices_low_ttls() {
    for rules in [NO_LOW_TTL, NO_DECOYS] {
        for s in KNOWN {
            for address in [false, true] {
                assert_eq!(row(rules, address, Some(s)), (false, false), "{s} {rules:?}");
            }
        }
    }
    for s in [FakeTtl, FakeTtlSplit] {
        assert_eq!(row(WINDOW, true, Some(s)), (true, true), "{s}");
    }
}

#[test]
fn a_site_that_is_not_listed_is_never_cut_off() {
    for rules in [PLAIN, SUPERONLINE, NO_LOW_TTL, WINDOW, NO_DECOYS, FIRST_RECORD] {
        for hello in [hello_for("example.com"), large_hello_for("example.com")] {
            assert!(opens(rules, None, false, &hello));
        }
    }
}

fn shifted(p: &[u8], by: u32) -> Vec<u8> {
    let v = inject::view(p).unwrap();
    let mut q = p.to_vec();
    q[24..28].copy_from_slice(&v.seq.wrapping_sub(by).to_be_bytes());
    q[36..38].fill(0);
    inject::build_rewritten(&q, v.payload).unwrap()
}

/// What tells the boxes apart, one property at a time, with packets made here.
#[test]
fn every_rule_does_what_it_says() {
    let hello = small_hello();
    let whole = packet(false, 0, &hello, true);
    let decoy = fake_client_hello("www.w3.org");
    let low = build_fake(&whole, &decoy, Some(5), false).unwrap();
    let broken = build_fake(&whole, &decoy, None, true).unwrap();
    let before = shifted(&build_fake(&whole, &decoy, None, false).unwrap(), 10_000);
    let behind = |first: &Vec<u8>| vec![first.clone(), whole.clone()];
    let byte = build_segments(&whole, &[1], false).unwrap();
    let open = |rules, packets: &[Vec<u8>]| match through(rules, Kind::Unix, packets) {
        Some(read) => {
            assert_eq!(read, hello);
            true
        }
        None => false,
    };
    //            low TTL, broken sum, before the start, one byte first
    for (rules, want) in [
        (PLAIN, [true, true, true, false]),
        (SUPERONLINE, [true, false, true, true]),
        (NO_LOW_TTL, [false, false, true, false]),
        (WINDOW, [true, false, false, false]),
        (NO_DECOYS, [false, false, false, false]),
        (FIRST_RECORD, [false, false, false, false]),
    ] {
        let got = [behind(&low), behind(&broken), behind(&before), byte.clone()];
        assert_eq!(got.map(|p| open(rules, &p)), want, "{rules:?}");
    }
}

/// `hello` as two TLS records, the first with `cut` bytes of the message.
pub(super) fn two_records(hello: &[u8], cut: usize) -> Vec<u8> {
    let mut two = hello[..3].to_vec();
    two.extend((cut as u16).to_be_bytes());
    two.extend(&hello[5..5 + cut]);
    two.extend(&hello[..3]);
    two.extend(((hello.len() - 5 - cut) as u16).to_be_bytes());
    two.extend(&hello[5 + cut..]);
    two
}

/// A hello over two TLS records: hidden from a box that reads the first one only, unless the name
/// is whole in it; no box that joins records is fooled. However TCP cuts it.
#[test]
fn the_name_must_be_cut_to_hide_behind_a_record() {
    let hello = small_hello();
    let sni = crate::proto::tls::find_sni(&hello).unwrap();
    let (from, to) = (sni.offset - 5, sni.offset - 5 + sni.len);
    // The name may stand at the very end: the order of the parts changes from hello to hello.
    let last = hello.len() - 6;
    for cut in [1, 2, 3, 5, from, from + 1, to - 1, to, to + 1, last].into_iter().filter(|cut| *cut <= last) {
        let two = two_records(&hello, cut);
        for piece in [two.len(), 1, 7, 10, 100] {
            let packets: Vec<Vec<u8>> = two
                .chunks(piece)
                .enumerate()
                .map(|(i, d)| packet(false, i * piece, d, (i + 1) * piece >= two.len()))
                .collect();
            let hidden = through(FIRST_RECORD, Kind::Unix, &packets);
            assert_eq!(hidden, (cut < to).then(|| two.clone()), "{cut} {piece}");
            for rules in [NO_DECOYS, PLAIN] {
                assert_eq!(through(rules, Kind::Unix, &packets), None, "{cut} {piece}");
            }
        }
    }
    // One record in many pieces is read as before.
    let packets: Vec<Vec<u8>> =
        hello.chunks(3).enumerate().map(|(i, d)| packet(true, i * 3, d, false)).collect();
    for rules in [PLAIN, FIRST_RECORD] {
        assert_eq!(through(rules, Kind::Unix, &packets), None);
    }
}

/// The first copy of a byte counts for the box, also between two pieces that came early.
#[test]
fn the_box_keeps_the_first_copy() {
    let (real, other) = (small_hello(), hello_for("gateway.example.xy"));
    let at = crate::proto::tls::find_sni(&real).unwrap().offset;
    let mut fake = real.clone();
    let place = crate::proto::tls::find_sni(&other).unwrap().offset;
    fake[at..at + 18].copy_from_slice(&other[place..place + 18]);
    let early = |h: &[u8]| packet(false, 40, &h[40..], true);
    let start = packet(false, 0, &real[..40], false);
    let seen = |list: &[Vec<u8>]| through(PLAIN, Kind::Unix, list).is_none();
    assert!(!seen(&[early(&fake), early(&real), start.clone()]));
    assert!(seen(&[early(&real), early(&fake), start]));
}

/// Nothing a connection may hold makes the box panic, hang or grow without end.
#[test]
fn the_box_survives_garbage() {
    let mut x = 0xACE1_u64;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let hello = two_records(&small_hello(), 60);
    for rules in [PLAIN, SUPERONLINE, NO_DECOYS, FIRST_RECORD] {
        for _ in 0..400 {
            let mut flow = Flow::new(rules, SEQ);
            for _ in 0..40 {
                let from = next(hello.len());
                let mut d = hello[from..from + 1 + next(hello.len() - from)].to_vec();
                let n = d.len();
                d[next(n)] = next(256) as u8;
                let at = if next(5) == 0 { next(70_000) } else { from };
                let p = packet(false, at, &d, false);
                flow.packet(&inject::view(&p).unwrap(), true, &listed);
            }
        }
    }
}

/// Any cut into any number of pieces in any order: a box that only puts together still sees the
/// name, and both servers get the hello.
#[test]
fn pieces_in_any_order_hide_nothing_from_a_box_that_puts_them_together() {
    let hello = small_hello();
    let whole = packet(false, 0, &hello, true);
    let mut x = 0x1234_5678_9ABC_DEF1u64;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    for _ in 0..2000 {
        let mut cuts: Vec<usize> = (0..1 + next(6)).map(|_| 1 + next(hello.len() - 1)).collect();
        cuts.sort_unstable();
        cuts.dedup();
        let mut pieces = build_segments(&whole, &cuts, false).unwrap();
        for i in (1..pieces.len()).rev() {
            pieces.swap(i, next(i + 1));
        }
        assert_eq!(through(PLAIN, Kind::Unix, &pieces), None, "{cuts:?}");
        for kind in [Kind::Unix, Kind::Windows] {
            let mut s = Server::new(kind, HOPS, SEQ);
            for p in &pieces {
                s.packet(&inject::view(p).unwrap(), true);
            }
            assert_eq!(s.read, hello);
        }
    }
}

/// Two copies of a byte that differ, before the gap in front of it is closed: here the servers
/// part ways, and the box keeps the first copy.
#[test]
fn the_servers_differ_where_two_copies_of_a_byte_differ() {
    let hello = small_hello();
    let cut = 100;
    let mut later = vec![hello[cut - 1] ^ 1];
    later.extend(&hello[cut..]);
    let later = packet(false, cut - 1, &later, true);
    let first = packet(false, 0, &hello[..cut], false);
    let read = |kind| {
        let mut s = Server::new(kind, HOPS, SEQ);
        for p in [&later, &first] {
            s.packet(&inject::view(p).unwrap(), true);
        }
        s.read
    };
    assert_eq!(read(Kind::Unix), hello);
    let mut wrong = hello.clone();
    wrong[cut - 1] ^= 1;
    assert_eq!(read(Kind::Windows), wrong);
}

/// What the addresses learned from names are for: without a single lookup seen, `split1` opens
/// browser-sized hellos on the Superonline box from the second connection on.
#[test]
fn a_learned_address_lets_split1_open_browser_sized_hellos() {
    let hello = large_hello();
    let (p, mut pr) = (options(Split1), engine(false, false));
    let mut connect = |port: u16| {
        let packets: Vec<Vec<u8>> = hello
            .chunks(MSS)
            .enumerate()
            .flat_map(|(i, d)| {
                let mut pkt = packet(false, i * MSS, d, (i + 1) * MSS >= hello.len());
                pkt[20..22].copy_from_slice(&port.to_be_bytes());
                pkt[36..38].fill(0);
                let pkt = inject::build_rewritten(&pkt, d).unwrap();
                match pr.process(&p, true, &pkt) {
                    Outcome::Modified(list) => list,
                    _ => vec![pkt],
                }
            })
            .collect();
        through(SUPERONLINE, Kind::Unix, &packets)
    };
    assert_eq!(connect(2001), None);
    assert_eq!(connect(2002), Some(hello.clone()));
}

/// The same through the simulator's own door: the SYN gives the start, a checksum the network card
/// still has to write counts as right, and a connection it did not see begin is judged as well.
#[test]
fn the_simulator_uses_the_boxes_as_they_are() {
    use super::{Flows, SimMode, Verdict};
    let blocked = vec!["discord.gg".to_owned()];
    let mut syn = packet(false, 0, &[], false);
    syn[24..28].copy_from_slice(&SEQ.wrapping_sub(1).to_be_bytes());
    syn[33] = 0x02;
    let mode = SimMode::FieldSuperonline;
    for (s, open) in [(None, false), (Some(FakeTtl), true), (Some(FakeBadSum), false), (Some(Disorder), false)] {
        let mut flows = Flows::new();
        assert_eq!(flows.decide_at(&syn, &blocked, mode, true), Verdict::Allow);
        let all = sent(s, true, &small_hello())
            .iter()
            .all(|p| flows.decide_at(p, &blocked, mode, true) == Verdict::Allow);
        assert_eq!(all, open, "{s:?}");
    }
    let mut unwritten = packet(false, 0, &small_hello(), true);
    unwritten[36] ^= 0xFF;
    assert_eq!(Flows::new().decide_at(&unwritten, &blocked, mode, true), Verdict::Allow);
    assert_eq!(Flows::new().decide_at(&unwritten, &blocked, mode, false), Verdict::Block);
}
