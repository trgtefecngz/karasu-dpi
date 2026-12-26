//! The four new methods: what they put on the wire, which boxes they open, and that a server gets
//! the client's bytes and nothing else.

use super::field::{Rules, FIRST_RECORD, NO_DECOYS, NO_LOW_TTL, PLAIN, SUPERONLINE, WINDOW};
use super::field_test::{sent, through, HOPS};
use super::server::{Kind, Server};
use crate::engine::inject::{self, view};
use crate::engine::plan::Outcome;
use crate::engine::wire_test::{
    engine, hello_for, large_hello, large_hello_for, options, packet, small_hello, syn, HOST, MSS, SEQ,
};
use crate::engine::StrategyId::{self, *};
use crate::proto::tls::{allowed_name, fake_client_hello, find_sni};

const NEW: [StrategyId; 4] = [Overlap, FakeSeq, OverlapReversed, FakeCopy];
const BOXES: [Rules; 6] = [PLAIN, SUPERONLINE, NO_LOW_TTL, WINDOW, NO_DECOYS, FIRST_RECORD];

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Offset from the start of the hello, TTL, IPv4 id added, ends the message, bytes.
type Wire = (i32, u8, u16, bool, Vec<u8>);

fn wire(p: &[u8]) -> Wire {
    assert!(inject::checksum_ok(p));
    let v = view(p).unwrap();
    let id = if v.src.is_ipv4() { u16::from_be_bytes([p[4], p[5]]).wrapping_sub(0x1234) } else { 0 };
    (v.seq.wrapping_sub(SEQ) as i32, v.ttl, id, v.flags == 0x18, v.payload.to_vec())
}

fn change(s: StrategyId, v6: bool, hello: &[u8]) -> Vec<Vec<u8>> {
    match engine(v6, true).process(&options(s), true, &packet(v6, 0, hello, true)) {
        Outcome::Modified(list) => list,
        other => panic!("{s}: {other:?}"),
    }
}

/// Byte for byte, a small hello in one packet, IPv4 and IPv6.
#[test]
fn the_new_methods_send_what_they_are_meant_to() {
    let hello = small_hello();
    let cut = find_sni(&hello).unwrap().offset + "gateway.".len() + 5;
    let decoy = fake_client_hello("www.w3.org");
    for v6 in [false, true] {
        let second = u16::from(!v6);
        let rest = (cut as i32, 64, second, true, hello[cut..].to_vec());
        let first = (0, 64, 0, false, hello[..cut].to_vec());
        let of = |s| change(s, v6, &hello).iter().map(|p| wire(p)).collect::<Vec<_>>();

        let joined = [&decoy[..], &hello[..cut]].concat();
        assert_eq!(of(Overlap), [(-(decoy.len() as i32), 64, 0, false, joined), rest.clone()]);
        assert_eq!(of(FakeSeq), [(-10_000, 64, 0, false, decoy.clone()), first.clone(), rest.clone()]);

        let got = of(OverlapReversed);
        assert_eq!(got[1], first);
        assert_eq!((got[0].0, got[0].1, got[0].2, got[0].3), (cut as i32 - 1, 64, second, true));
        assert_eq!(got[0].4[1..], hello[cut..]);
        assert_ne!(got[0].4[0], hello[cut - 1]);
        assert_eq!(got.len(), 2);

        let got = of(FakeCopy);
        assert_eq!((got[0].0, got[0].1, got[0].2, got[0].3), (0, 3, 0, false));
        assert_eq!(got[1..], [first, rest]);
        let (a, b) = (find_sni(&hello).unwrap(), find_sni(&got[0].4).unwrap());
        assert_eq!((got[0].4.len(), b.offset, b.len), (hello.len(), a.offset, a.len));
        assert_eq!(b.host, allowed_name(HOST.len()).unwrap());
        assert_eq!(of(FakeCopy), got, "a repeat gets the same decoy");
    }
}

/// The copy differs from the hello where one connection differs from the next, and nowhere else.
#[test]
fn the_copy_keeps_everything_but_name_and_random_values() {
    for hello in [small_hello(), large_hello()] {
        let copy = change(FakeCopy, false, &hello)[0].clone();
        let copy = view(&copy).unwrap().payload.to_vec();
        let sni = find_sni(&hello).unwrap();
        // key_share: type, length, length of the list, group, length of the key.
        let at = (0..hello.len() - 10)
            .find(|&i| {
                let n = |k: usize| usize::from(u16::from_be_bytes([hello[i + k], hello[i + k + 1]]));
                n(0) == 0x33 && n(2) == n(4) + 2 && n(4) == n(8) + 4
            })
            .unwrap();
        let share = at + 10..at + 10 + usize::from(hello[at + 9]);
        let session = 44 + usize::from(hello[43]);
        for i in 0..hello.len() {
            let own = (11..43).contains(&i)
                || (44..session).contains(&i)
                || (sni.offset..sni.offset + sni.len).contains(&i)
                || share.contains(&i);
            assert!(own || copy[i] == hello[i], "byte {i}");
        }
        assert_ne!(copy[11..43], hello[11..43]);
        assert_ne!(copy[44..session], hello[44..session]);
        assert_ne!(copy[share.clone()], hello[share]);
    }
}

#[test]
fn allowed_names_have_the_length_asked_for_and_are_names() {
    for n in 0..=253 {
        let Some(name) = allowed_name(n) else {
            assert!(n < 4, "{n}");
            continue;
        };
        assert_eq!(name.len(), n);
        assert!(crate::targets::normalize_entry(&name).is_ok_and(|x| x == name), "{name}");
    }
}

/// Which box each method opens: (small, browser-sized with the address known, not known).
#[test]
fn every_new_method_opens_the_boxes_it_is_meant_for() {
    let opens = |rules, s, address, hello: &[u8]| {
        let got = through(rules, Kind::Unix, &sent(Some(s), address, hello));
        assert!(got.as_ref().is_none_or(|read| read == hello), "{s}: the server got something else");
        got.is_some()
    };
    let (small, large) = (small_hello(), large_hello());
    for rules in BOXES {
        for s in NEW {
            let got = (
                opens(rules, s, false, &small),
                opens(rules, s, true, &large),
                opens(rules, s, false, &large),
            );
            let want = match s {
                // Both rest on bytes from before the start. In front of the second segment
                // `Overlap` would stand on bytes that have been read, so it needs the first one.
                Overlap => (!rules.window, !rules.window, false),
                FakeSeq => (!rules.window, !rules.window, !rules.window),
                OverlapReversed => (true, true, true),
                _ => (!rules.ttl, !rules.ttl, !rules.ttl),
            };
            assert_eq!(got, want, "{s} {rules:?}");
        }
    }
}

/// Any hello, cut by Windows anywhere, IPv4 and IPv6, address known or not, sent again in part:
/// both servers read exactly what the client sent. Only `overlap-reversed` is misread by Windows
/// servers, in one byte per cut. And no packet is larger than what the path is known to carry.
#[test]
fn servers_read_exactly_what_the_client_sent() {
    let mut rng = Rng(0xD1CE_5EED_0BAD_F00D);
    for round in 0..3000 {
        let n = 1 + rng.next(40);
        let label: String = (0..n).map(|_| (b'a' + rng.next(26) as u8) as char).collect();
        let host = format!("{label}.discord.gg");
        let hello = if rng.next(2) == 0 { hello_for(&host) } else { large_hello_for(&host) };
        let v6 = rng.next(2) == 0;
        let mss = [MSS, 536, 1200, 65_000, 1 + rng.next(1400)][rng.next(5)].max(hello.len() / 40);
        let s = NEW[rng.next(4)];
        let (p, mut pr) = (options(s), engine(v6, rng.next(2) == 0));
        let mut packets = Vec::new();
        let mut feed = |from: usize, to: usize| {
            let pkt = packet(v6, from, &hello[from..to], to == hello.len());
            match pr.process(&p, true, &pkt) {
                Outcome::Modified(list) => {
                    for q in &list {
                        assert!(inject::checksum_ok(q), "{s}");
                        assert!(q.len() <= pkt.len().max(1280), "{s}: {} of {}", q.len(), pkt.len());
                    }
                    packets.extend(list);
                }
                Outcome::Pass => packets.push(pkt),
                other => panic!("{s}: {other:?}"),
            }
        };
        for from in (0..hello.len()).step_by(mss) {
            feed(from, hello.len().min(from + mss));
            if rng.next(4) == 0 {
                let a = rng.next(hello.len());
                feed(a, a + 1 + rng.next(hello.len() - a));
            }
        }
        // Some of it is lost and the client sends all of it again.
        packets.retain(|_| rng.next(8) != 0);
        for from in (0..hello.len()).step_by(mss) {
            let to = hello.len().min(from + mss);
            let pkt = packet(v6, from, &hello[from..to], to == hello.len());
            match pr.process(&p, true, &pkt) {
                Outcome::Modified(list) => packets.extend(list),
                _ => packets.push(pkt),
            }
        }
        for kind in [Kind::Unix, Kind::Windows] {
            let mut server = Server::new(kind, HOPS, SEQ);
            for q in &packets {
                server.packet(&view(q).unwrap(), true);
            }
            if s == OverlapReversed && kind == Kind::Windows {
                assert_eq!(server.read.len(), hello.len(), "{s} {round}");
            } else {
                assert_eq!(server.read, hello, "{s} {round} {kind:?} mss {mss}");
            }
        }
    }
}

/// Loss as it is: the client sends again what the server lacks, sometimes more, in packets of any
/// size. Every byte the server reads is the client's, on the first and the second hello and for
/// HTTP; Windows servers and `overlap-reversed` apart.
#[test]
fn holes_are_filled_with_the_right_bytes() {
    // The hellos are different in every run anyway.
    let mut rng = Rng(0x0DDB_A115_EED5_1234 ^ u64::from_le_bytes(hello_for(HOST)[11..19].try_into().unwrap()) | 1);
    for round in 0..4000 {
        let s = NEW[rng.next(4)];
        let n = 1 + rng.next(30);
        let host: String = (0..n).map(|_| (b'a' + rng.next(26) as u8) as char).collect::<String>() + ".discord.gg";
        let http = rng.next(4) == 0;
        let mut sent = if http {
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nCookie: a=b\r\n\r\n").into_bytes()
        } else if rng.next(2) == 0 {
            hello_for(&host)
        } else {
            large_hello_for(&host)
        };
        let first = sent.len();
        if !http {
            // The second hello, its ChangeCipherSpec record in a packet of its own or not.
            sent.extend([0x14, 3, 3, 0, 1, 1]);
            sent.extend(hello_for(&host));
        }
        let known = rng.next(2) == 0;
        let (p, mut pr) = (options(s), engine(false, known));
        let port80 = |mut q: Vec<u8>, data: &[u8]| {
            q[22..24].copy_from_slice(&80u16.to_be_bytes());
            if data.is_empty() { q } else { inject::build_rewritten(&q, data).unwrap() }
        };
        if http {
            pr.process(&p, true, &port80(syn(false), &[]));
        }
        let mut servers = [Server::new(Kind::Unix, HOPS, SEQ), Server::new(Kind::Windows, HOPS, SEQ)];
        let alone = rng.next(2) == 0;
        let mss = 1 + rng.next(MSS);
        let mss = mss.max(sent.len() / 30);
        let mut put = |servers: &mut [Server; 2], rng: &mut Rng, from: usize, to: usize, loss: usize| {
            let mut pkt = packet(false, from, &sent[from..to], to == sent.len());
            if http {
                pkt = port80(pkt, &sent[from..to]);
            }
            let list = match pr.process(&p, true, &pkt) {
                Outcome::Modified(list) => list,
                _ => vec![pkt],
            };
            for q in list {
                if loss == 0 || rng.next(loss) != 0 {
                    servers.iter_mut().for_each(|x| x.packet(&view(&q).unwrap(), true));
                }
            }
        };
        // The second message leaves when the first one has been read.
        for (begin, end) in [(0, first), (first, sent.len())] {
            let mut from = begin;
            while from < end {
                let to = if from == first && alone { from + 6 } else { (from + mss).min(end) };
                put(&mut servers, &mut rng, from, to, 3);
                from = to;
            }
            for tries in 0.. {
                let holes = servers[0].lacks(end);
                if holes.is_empty() {
                    break;
                }
                for (from, to) in holes {
                    // Sometimes more than that, over what the server holds already.
                    let to = if rng.next(3) == 0 { to + rng.next(end - to + 1) } else { to };
                    let mut at = from;
                    while at < to {
                        let next = (at + mss).min(to);
                        put(&mut servers, &mut rng, at, next, if tries < 4 { 3 } else { 0 });
                        at = next;
                    }
                }
            }
        }
        assert!(servers[0].read == sent, "{s} {round} known {known} http {http} mss {mss}");
        if s != OverlapReversed && servers[1].lacks(sent.len()).is_empty() {
            assert!(servers[1].read == sent, "{s} {round} Windows");
        }
    }
}

/// `overlap-reversed` where nothing is lost: Unix servers read the hello, Windows servers one
/// wrong byte. This is the known risk of the method.
#[test]
fn only_windows_servers_misread_overlap_reversed() {
    for hello in [small_hello(), large_hello()] {
        let packets = sent(Some(OverlapReversed), false, &hello);
        assert_eq!(through(PLAIN, Kind::Unix, &packets), Some(hello.clone()));
        let read = through(PLAIN, Kind::Windows, &packets).unwrap();
        assert_eq!(read.iter().zip(&hello).filter(|(a, b)| a != b).count(), 1);
    }
}

/// HTTP requests: the server gets the request, no packet shows the site's domain.
#[test]
fn http_requests_reach_the_server_whole() {
    for host in ["cdn.discord.gg", "discord.gg:80"] {
        let request = format!("GET /x HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n\r\n").into_bytes();
        for s in NEW {
            let mut pkt = packet(false, 0, &request, true);
            pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
            pkt[36..38].fill(0);
            let pkt = inject::build_rewritten(&pkt, &request).unwrap();
            let Outcome::Modified(list) = engine(false, false).process(&options(s), true, &pkt) else {
                panic!("{s}: not changed");
            };
            let mut server = Server::new(Kind::Unix, HOPS, SEQ);
            for q in &list {
                let v = view(q).unwrap();
                assert!(!v.payload.windows(10).any(|w| w == b"discord.gg"), "{s}");
                server.packet(&v, inject::checksum_ok(q));
            }
            assert_eq!(server.read, request, "{s} {host}");
        }
    }
}

/// The second hello of a connection, after a ChangeCipherSpec record, gets the method too.
#[test]
fn the_second_hello_a_server_asks_for_is_changed_too() {
    let hello = small_hello();
    let mut second = vec![0x14, 3, 3, 0, 1, 1];
    second.extend(small_hello());
    for s in NEW {
        let (p, mut pr) = (options(s), engine(false, false));
        let mut server = Server::new(Kind::Unix, HOPS, SEQ);
        for (at, data) in [(0, &hello), (hello.len(), &second)] {
            for _ in 0..2 {
                let Outcome::Modified(list) = pr.process(&p, true, &packet(false, at, data, true)) else {
                    panic!("{s}: not changed at {at}");
                };
                for q in &list {
                    let v = view(q).unwrap();
                    assert!(!v.payload.windows(10).any(|w| w == b"discord.gg"), "{s}");
                    server.packet(&v, true);
                }
            }
        }
        assert_eq!(server.read, [&hello[..], &second[..]].concat(), "{s}");
    }
}

/// A server too near for a decoy with a short life: the methods that need none go on as they are,
/// `fake-copy` only cuts.
#[test]
fn a_near_server_gets_no_short_lived_decoy() {
    let mut answer = packet(false, 0, &[], false);
    for i in 12..16 {
        answer.swap(i, i + 4);
    }
    answer.swap(20, 22);
    answer.swap(21, 23);
    answer[33] = 0x12;
    answer[8] = 62;
    let hello = small_hello();
    for (s, count) in [(Overlap, 2), (FakeSeq, 3), (OverlapReversed, 2), (FakeCopy, 2)] {
        let mut pr = engine(false, true);
        pr.process(&options(s), false, &answer);
        let Outcome::Modified(list) = pr.process(&options(s), true, &packet(false, 0, &hello, true)) else {
            panic!("{s}");
        };
        assert_eq!(list.len(), count, "{s}");
        assert!(list.iter().all(|q| view(q).unwrap().ttl == 64), "{s}");
    }
}

/// The hole ends right before the wrong byte's neighbour and the repeat is longer than what was lost.
#[test]
fn a_longer_repeat_does_not_uncover_the_wrong_byte() {
    let hello = small_hello();
    let cut = find_sni(&hello).unwrap().offset + "gateway.".len() + 5;
    let (p, mut pr) = (options(OverlapReversed), engine(false, true));
    let mut server = Server::new(Kind::Unix, HOPS, SEQ);
    // Lost: everything before the byte in front of the cut, and the small piece with that byte.
    pr.process(&p, true, &packet(false, 0, &hello[..cut - 1], false));
    let Outcome::Modified(list) = pr.process(&p, true, &packet(false, cut - 1, &hello[cut - 1..], true)) else {
        panic!("not changed");
    };
    server.packet(&view(&list[0]).unwrap(), true);
    for to in [hello.len().min(cut + 40), hello.len()] {
        let again = packet(false, 0, &hello[..to], to == hello.len());
        let list = match pr.process(&p, true, &again) {
            Outcome::Modified(list) => list,
            _ => vec![again],
        };
        list.iter().for_each(|q| server.packet(&view(q).unwrap(), true));
        assert_eq!(server.read[..to], hello[..to]);
    }
}
