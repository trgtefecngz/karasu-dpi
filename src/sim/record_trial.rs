//! A trial, not a method of the app: the hello leaves as TWO TLS records. Nothing false is sent, but
//! the second record header adds 5 bytes to the stream, so from then on every packet of the
//! connection, in both directions, needs its numbers moved until it ends.
//!
//! The figures for the decision: `cargo test --release --all-features --lib record_trial --
//! --include-ignored --nocapture`.

use super::field::{Rules, FIRST_RECORD, NO_DECOYS, NO_LOW_TTL, PLAIN, SUPERONLINE, WINDOW};
use super::field_test::{through, two_records};
use super::server::{Kind, Server};
use crate::engine::inject::{self, build_piece, build_segments, view, Piece};
use crate::engine::wire_test::{hello_for, large_hello, packet, small_hello, HOST, MSS, SEQ};
use crate::proto::tls::find_sni;

/// Length of a TLS record header.
const ADDED: i32 = 5;

/// One connection whose hello was cut into two records.
struct Shift {
    /// Client sequence number of the first byte of the hello.
    start: u32,
    /// Offset in the hello before which the second header goes.
    point: i32,
    /// Bytes of the hello, without its record header.
    len: i32,
    version: [u8; 3],
}

impl Shift {
    /// The hello must be known up to its name before its first byte leaves: the first header holds
    /// the length of the first record.
    fn new(start: u32, hello: &[u8], point: usize) -> Shift {
        Shift {
            start,
            point: point as i32,
            len: hello.len() as i32 - ADDED,
            version: [hello[0], hello[1], hello[2]],
        }
    }

    fn outbound(&self, pkt: &[u8]) -> Vec<Vec<u8>> {
        let v = view(pkt).unwrap();
        let at = v.seq.wrapping_sub(self.start) as i32;
        if at > self.point {
            return vec![moved(pkt, 4, v.seq.wrapping_add(ADDED as u32))];
        }
        if v.payload.is_empty() {
            return vec![pkt.to_vec()];
        }
        let (one, two) = (self.point - ADDED, self.len - (self.point - ADDED));
        let mut data = Vec::with_capacity(v.payload.len() + 5);
        for (x, b) in (at..).zip(v.payload) {
            if x == self.point {
                data.extend(self.version);
                data.extend((two as u16).to_be_bytes());
            }
            data.push(match x {
                3 => (one >> 8) as u8,
                4 => one as u8,
                _ => *b,
            });
        }
        // The five bytes more may not fit: then they go in a packet of their own.
        let fits = v.payload.len();
        let mut out = Vec::new();
        for (i, part) in data.chunks(fits.max(6)).enumerate() {
            let offset = (i * fits.max(6)) as i32;
            let ends = offset as usize + part.len() == data.len();
            out.push(build_piece(pkt, &Piece { offset, payload: part, id_add: i as u16, ends }).unwrap());
        }
        out
    }

    /// A number the server acknowledges, as the client counts.
    fn back(&self, ack: u32) -> u32 {
        let y = ack.wrapping_sub(self.start) as i32;
        let x = if y <= self.point { y } else { (y - ADDED).max(self.point) };
        self.start.wrapping_add_signed(x)
    }

    fn inbound(&self, pkt: &[u8]) -> Vec<u8> {
        let t = if pkt[0] >> 4 == 6 { 40 } else { usize::from(pkt[0] & 15) * 4 };
        let number = |p: &[u8], i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
        let mut out = moved(pkt, 8, self.back(number(pkt, t + 8)));
        // Selective acknowledgements hold such numbers as well.
        let end = t + usize::from(pkt[t + 12] >> 4) * 4;
        let mut i = t + 20;
        while i < end {
            match pkt[i] {
                0 => break,
                1 => i += 1,
                kind => {
                    let len = usize::from(pkt[i + 1]).max(2);
                    if kind == 5 {
                        for edge in (i + 2..i + len).step_by(4) {
                            out = moved(&out, edge - t, self.back(number(pkt, edge)));
                        }
                    }
                    i += len;
                }
            }
        }
        out
    }
}

/// The packet with the number at `place` in its TCP header replaced; the checksum is corrected by
/// the difference, so the cost does not depend on the length.
fn moved(pkt: &[u8], place: usize, number: u32) -> Vec<u8> {
    let t = if pkt[0] >> 4 == 6 { 40 } else { usize::from(pkt[0] & 15) * 4 };
    let mut out = pkt.to_vec();
    let at = t + place;
    let word = |p: &[u8], i: usize| u32::from(u16::from_be_bytes([p[i], p[i + 1]]));
    let mut sum = 0xFFFF - word(pkt, t + 16);
    sum += 2 * 0xFFFF - word(pkt, at) - word(pkt, at + 2);
    out[at..at + 4].copy_from_slice(&number.to_be_bytes());
    sum += word(&out, at) + word(&out, at + 2);
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    out[t + 16..t + 18].copy_from_slice(&(0xFFFF - sum as u16).to_be_bytes());
    out
}

fn cut_in_name(hello: &[u8]) -> usize {
    let sni = find_sni(hello).unwrap();
    sni.offset + sni.len / 2
}

/// The hello as it would leave: in two records, `split`: and cut there on TCP as well.
fn leaves(hello: &[u8], split: bool) -> Vec<Vec<u8>> {
    let point = cut_in_name(hello);
    let shift = Shift::new(SEQ, hello, point);
    let mut out = Vec::new();
    for from in (0..hello.len()).step_by(MSS) {
        let to = hello.len().min(from + MSS);
        for p in shift.outbound(&packet(false, from, &hello[from..to], to == hello.len())) {
            let v = view(&p).unwrap();
            // In the header of the second record, so that neither piece holds a whole one.
            let place = (SEQ.wrapping_add(point as u32 + 2)).wrapping_sub(v.seq) as i32;
            if split && place > 0 && (place as usize) < v.payload.len() {
                out.extend(build_segments(&p, &[place as usize], false).unwrap());
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Which boxes it opens, alone and together with a TCP cut.
#[test]
fn two_records_open_only_the_box_that_reads_one() {
    let boxes: [(&str, Rules); 6] = [
        ("plain (Turk Telekom)", PLAIN),
        ("superonline", SUPERONLINE),
        ("ignores low TTLs", NO_LOW_TTL),
        ("knows the window", WINDOW),
        ("no decoys", NO_DECOYS),
        ("no decoys, first record only", FIRST_RECORD),
    ];
    for (name, rules) in boxes {
        let mut row = Vec::new();
        for split in [false, true] {
            for hello in [small_hello(), large_hello()] {
                let got = through(rules, Kind::Unix, &leaves(&hello, split));
                let two = two_records(&hello, cut_in_name(&hello) - 5);
                assert!(got.as_ref().is_none_or(|read| *read == two));
                row.push(got.is_some());
            }
        }
        println!("{name:<30} alone {:?}  with a TCP cut {:?}", &row[..2], &row[2..]);
        assert_eq!(row, [rules.first_record; 4], "{name}");
    }
}

/// The numbers stay right through loss, repeats with other borders and the traffic after the hello.
#[test]
fn a_moved_connection_reads_right_at_both_ends() {
    let mut x = 0xBEEF_u64;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    for round in 0..500 {
        let hello = if round % 2 == 0 { small_hello() } else { large_hello() };
        let mut sent = hello.clone();
        sent.extend((0..4000).map(|i| (i * 7) as u8));
        let shift = Shift::new(SEQ, &hello, cut_in_name(&hello));
        let mut want = two_records(&hello, cut_in_name(&hello) - 5);
        want.extend(&sent[hello.len()..]);
        let mut server = Server::new(Kind::Unix, 12, SEQ);
        let mut from = 0;
        while from < sent.len() {
            let to = (from + 1 + next(MSS)).min(sent.len());
            for p in shift.outbound(&packet(false, from, &sent[from..to], to == sent.len())) {
                assert!(inject::checksum_ok(&p));
                assert!(p.len() <= 40 + (to - from).max(6));
                if next(5) != 0 {
                    server.packet(&view(&p).unwrap(), true);
                }
            }
            // What the server acknowledges comes back as the client counts; it goes on from there.
            let mut ack = packet(false, 0, &[], false);
            ack[28..32].copy_from_slice(&SEQ.wrapping_add(server.read.len() as u32).to_be_bytes());
            let seen = shift.inbound(&ack);
            let got = u32::from_be_bytes([seen[28], seen[29], seen[30], seen[31]]);
            let place = got.wrapping_sub(SEQ) as usize;
            assert!(place <= to, "the client never sees more acknowledged than it sent");
            from = place;
        }
        assert_eq!(server.read, want);
    }
}

/// What Disconnect does to such a connection: from then on nobody moves the numbers.
#[test]
fn a_connection_breaks_when_nobody_moves_its_numbers() {
    let hello = small_hello();
    let shift = Shift::new(SEQ, &hello, cut_in_name(&hello));
    let mut server = Server::new(Kind::Unix, 12, SEQ);
    for p in shift.outbound(&packet(false, 0, &hello, true)) {
        server.packet(&view(&p).unwrap(), true);
    }
    let before = server.read.len();
    let data = b"0123456789";
    server.packet(&view(&packet(false, hello.len(), data, true)).unwrap(), true);
    // The server takes the first five bytes for old ones: the next TLS record is damaged.
    assert_eq!(server.read[before..], data[5..]);
}

/// A TLS library accepts the hello and reads the same name from it.
#[test]
fn a_tls_server_reads_the_name_from_two_records() {
    for hello in [small_hello(), large_hello()] {
        let two = two_records(&hello, cut_in_name(&hello) - 5);
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut &two[..]).unwrap();
        let accepted = acceptor.accept().map_err(|(e, _)| e).unwrap().unwrap();
        assert_eq!(accepted.client_hello().server_name(), Some(HOST));
    }
}

/// Cost of moving the numbers, per packet of 1460 bytes. Without the driver: every packet of the
/// line would also have to come out of Windows and go back, which is not in this figure.
#[test]
#[ignore = "a measurement"]
fn moving_numbers_speed() {
    let hello = small_hello();
    let shift = Shift::new(SEQ, &hello, cut_in_name(&hello));
    let data = packet(false, 5000, &[0x17; MSS], false);
    for (name, out) in [("outbound", true), ("inbound", false)] {
        let mut best = f64::MAX;
        for _ in 0..7 {
            let start = std::time::Instant::now();
            for _ in 0..100_000 {
                let p = std::hint::black_box(&data);
                if out {
                    std::hint::black_box(shift.outbound(p));
                } else {
                    std::hint::black_box(shift.inbound(p));
                }
            }
            best = best.min(start.elapsed().as_secs_f64() / 100_000.0);
        }
        println!("{name}: {:.3} microseconds a packet", best * 1e6);
    }
}

/// Do real servers finish a handshake with a hello in two records? Ordinary connections, made here
/// in the program, no driver. First as it is, to know that the site answers at all.
#[test]
#[ignore = "live network"]
fn real_servers_accept_two_records() {
    use std::io::{Read, Write};
    let hosts = [
        "example.com", "www.microsoft.com", "www.google.com", "www.cloudflare.com",
        "www.fastly.com", "www.apple.com", "www.amazon.com", "github.com", "www.wikipedia.org",
        "www.akamai.com", "discord.com", "gateway.discord.gg", "www.roblox.com",
        "www.wattpad.com", "pastebin.com", "bit.ly", "archive.ph", "www.bing.com",
    ];
    let try_one = |host: &str, records: bool| -> Result<(), String> {
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        use rustls_platform_verifier::BuilderVerifierExt;
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .and_then(|b| b.with_platform_verifier())
            .map_err(|e| e.to_string())?
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let mut tls = rustls::ClientConnection::new(std::sync::Arc::new(config), name).map_err(|e| e.to_string())?;
        let mut hello = Vec::new();
        tls.write_tls(&mut hello).map_err(|e| e.to_string())?;
        if records {
            hello = two_records(&hello, cut_in_name(&hello) - 5);
        }
        let to = std::net::ToSocketAddrs::to_socket_addrs(&(host, 443))
            .map_err(|e| e.to_string())?
            .find(|a| a.is_ipv4())
            .ok_or("no address")?;
        let limit = std::time::Duration::from_secs(5);
        let mut sock = std::net::TcpStream::connect_timeout(&to, limit).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(limit)).map_err(|e| e.to_string())?;
        sock.write_all(&hello).map_err(|e| e.to_string())?;
        while tls.is_handshaking() {
            tls.complete_io(&mut sock).map_err(|e| e.to_string())?;
        }
        // Data in both directions after it.
        let ask = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let mut stream = rustls::Stream::new(&mut tls, &mut sock);
        stream.write_all(ask.as_bytes()).map_err(|e| e.to_string())?;
        let mut first = [0; 5];
        stream.read_exact(&mut first).map_err(|e| e.to_string())?;
        (first == *b"HTTP/").then_some(()).ok_or_else(|| "no HTTP answer".to_owned())
    };
    std::thread::scope(|s| {
        let all: Vec<_> = hosts
            .iter()
            .map(|h| (h, s.spawn(|| (try_one(h, false), try_one(h, true)))))
            .collect();
        for (host, t) in all {
            let (plain, two) = t.join().unwrap();
            println!("{host:<22} one record {plain:?}  two records {two:?}");
        }
    });
    let _ = hello_for;
}
