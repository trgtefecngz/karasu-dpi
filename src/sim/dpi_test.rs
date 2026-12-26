//! The questions of [`crate::dpi`] put to every simulated box, with the real engine code between
//! them and a server behind the box.

use super::server::{Kind, Server};
use super::{Flows, SimMode, Verdict};
use crate::auto::monitor::EngineApi;
use crate::dpi::{ask, Block, Dpi, Heard, Limits, Line, NoAnswer, ASKED, MAX_ASKED};
use crate::engine::inject;
use crate::engine::plan::{decoy_ttl, Outcome, Prepared, Processor};
use crate::engine::wire_test::{packet, syn, SEQ};
use crate::engine::{EngineOptions, StatsSnapshot, StrategyId};
use crate::proto::tls::{find_sni, is_client_hello};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const NAME: &str = "discord.com";
const CONTROLS: [&str; 2] = ["one.example", "two.example"];

#[derive(Clone)]
struct Net(Arc<State>);

struct State {
    mode: SimMode,
    /// Where the box stands, and the server behind it.
    box_at: u8,
    server_at: u8,
    way_back: u8,
    /// The last byte of the address of the control server that sends alerts only.
    alerts: Vec<u8>,
    /// The box looks at the server's address too.
    address_too: bool,
    /// The box lets the message pass and only adds a reset for us.
    injects_only: bool,
    /// The box is there for so many connections only.
    gone_after: usize,
    /// These connections meet no box; the messages of those get lost.
    away: Vec<usize>,
    lost: Vec<usize>,
    /// Cancelled when this connection begins.
    cancel_at: usize,
    cancel: AtomicBool,
    /// A blocked name stops the server for everything that follows, from this connection on.
    remembers_from: usize,
    engine: Mutex<(Prepared, Processor)>,
    /// What each connection named, and the packet life it was given.
    asked: Mutex<Vec<(String, Option<u8>)>>,
    count: AtomicUsize,
}

fn net(mode: SimMode, edit: impl FnOnce(&mut State)) -> Net {
    let mut state = State {
        mode,
        box_at: 4,
        server_at: 12,
        way_back: 12,
        alerts: Vec::new(),
        address_too: false,
        injects_only: false,
        gone_after: usize::MAX,
        away: Vec::new(),
        lost: Vec::new(),
        cancel_at: usize::MAX,
        cancel: AtomicBool::new(false),
        remembers_from: usize::MAX,
        engine: Mutex::new((Prepared::new(&EngineOptions::default()), Processor::new())),
        asked: Mutex::new(Vec::new()),
        count: AtomicUsize::new(0),
    };
    edit(&mut state);
    Net(Arc::new(state))
}

impl Line for Net {
    fn address(&self, host: &str, _: Duration) -> Option<IpAddr> {
        CONTROLS.iter().position(|c| *c == host).map(|i| IpAddr::from([198, 51, 100, i as u8 + 1]))
    }

    fn say(&self, to: IpAddr, hello: &[u8], ttl: Option<u8>, _: Duration) -> Heard {
        let s = &self.0;
        let IpAddr::V4(ip) = to else { panic!("{to}") };
        let n = s.count.fetch_add(1, Ordering::SeqCst);
        let named = super::field_test::joined_name(hello);
        s.asked.lock().unwrap().push((named, ttl));
        if n == s.cancel_at {
            s.cancel.store(true, Ordering::SeqCst);
        }
        if s.lost.contains(&n) {
            return Heard::Silence;
        }
        if n >= s.remembers_from {
            return Heard::Reset;
        }
        let port = 3000 + n as u16;
        let put = |mut p: Vec<u8>, data: &[u8]| {
            p[16..20].copy_from_slice(&ip.octets());
            p[20..22].copy_from_slice(&port.to_be_bytes());
            if let Some(ttl) = ttl.filter(|_| !data.is_empty()) {
                p[8] = ttl;
            }
            if data.is_empty() { p } else { inject::build_rewritten(&p, data).unwrap() }
        };
        let (mut flows, mut server) = (Flows::new(), Server::new(Kind::Unix, s.server_at, SEQ));
        let mut engine = s.engine.lock().unwrap();
        let (p, pr) = &mut *engine;
        let first = put(syn(false), &[]);
        pr.process(p, true, &first);
        let blocked = vec![NAME.to_owned()];
        flows.decide_at(&first, &blocked, s.mode, true);
        // The server's answer tells the engine how far away it is.
        let mut answer = first.clone();
        answer[8] = 64 - s.way_back;
        answer[12..16].copy_from_slice(&first[16..20]);
        answer[16..20].copy_from_slice(&first[12..16]);
        answer[20..22].copy_from_slice(&first[22..24]);
        answer[22..24].copy_from_slice(&first[20..22]);
        answer[33] = 0x12;
        pr.process(p, false, &answer);

        let pkt = put(packet(false, 0, hello, true), hello);
        let list = match pr.process(p, true, &pkt) {
            Outcome::Modified(list) => list,
            _ => vec![pkt],
        };
        let mut reset = false;
        for q in &list {
            let v = inject::view(q).unwrap();
            if v.ttl >= s.box_at && !s.address_too && n < s.gone_after && !s.away.contains(&n) {
                match flows.decide_at(q, &blocked, s.mode, true) {
                    Verdict::Block => {
                        let mut back = answer.clone();
                        back[33] = 0x14;
                        reset |= !p.holds_back(&back);
                        if !s.injects_only {
                            return if reset { Heard::Reset } else { Heard::Silence };
                        }
                    }
                    Verdict::Drop => return Heard::Silence,
                    Verdict::Allow => {}
                }
            }
            server.packet(&v, inject::checksum_ok(q));
        }
        if reset {
            return Heard::Reset;
        }
        if !is_client_hello(&server.read) {
            return Heard::Silence;
        }
        if s.alerts.contains(&ip.octets()[3]) {
            return Heard::Alert;
        }
        // The session id stands at the same place in one record and in two.
        Heard::Hello { echo: server.read.get(44..76) == hello.get(44..76) }
    }
}

impl EngineApi for Net {
    fn set_options(&self, opts: EngineOptions) {
        self.0.engine.lock().unwrap().0 = Prepared::new(&opts);
    }
    fn stats(&self) -> StatsSnapshot {
        StatsSnapshot::default()
    }
    fn is_running(&self) -> bool {
        true
    }
    fn packet_strategy(&self) -> Option<StrategyId> {
        None
    }
    fn decoy_reach(&self, _: IpAddr) -> Option<u8> {
        decoy_ttl(Some(self.0.way_back))
    }
}

fn limits(cancel: &AtomicBool) -> Limits<'_> {
    Limits { settle: Duration::ZERO, until: std::time::Instant::now() + Duration::from_secs(60), cancel }
}

fn answer(net: &Net) -> Result<Dpi, NoAnswer> {
    let line: Arc<dyn Line> = Arc::new(net.clone());
    let got = ask(&line, net, &EngineOptions::default(), &CONTROLS, NAME, &limits(&AtomicBool::new(false))).unwrap();
    assert!(net.0.count.load(Ordering::SeqCst) <= MAX_ASKED);
    assert!(net.0.engine.lock().unwrap().0.paused, "the engine is left paused");
    got
}

/// In the order of the questions: cut in the name, after the first byte, in reverse; decoys with a
/// short life, a wrong checksum, from before the start; two records.
fn row(d: &Dpi) -> String {
    let answers = d.passes.iter().chain([&d.two_records]);
    answers.map(|a| match a { Some(true) => 'o', Some(false) => 'x', None => '?' }).collect()
}

#[test]
fn every_box_is_known_for_what_it_is() {
    let mut seen = Vec::new();
    for (mode, want, says) in [
        (SimMode::FirstSegment, "ooooooo", "does not put a cut message together"),
        (SimMode::AnySegment, "oxoxxoo", "looks for the name in every packet"),
        (SimMode::Strict, "xxooooo", "not one in reverse order"),
        (SimMode::Drop, "ooooooo", "drops the message"),
        (SimMode::StrictDrop, "xxooooo", "drops the message"),
        (SimMode::FieldPlain, "xxxooox", "does not check checksums"),
        (SimMode::FieldSuperonline, "xoxoxox", "gives up when the first piece is very short"),
        (SimMode::FieldNoTtl, "xxxxxox", "does not believe a decoy with a short life"),
        (SimMode::FieldWindow, "xxxoxxx", "does not believe a decoy from outside"),
        (SimMode::FieldNoDecoys, "xxxxxxx", "does not believe a decoy from outside"),
        (SimMode::FieldFirstRecord, "xxxxxxo", "reads the first TLS record only"),
    ] {
        let net = net(mode, |_| {});
        let d = answer(&net).unwrap();
        assert_eq!(row(&d), want, "{mode}");
        let silent = matches!(mode, SimMode::Drop | SimMode::StrictDrop);
        assert_eq!(d.block, if silent { Block::Silence } else { Block::Reset }, "{mode}");
        // Those that notice short lives do not show where they stand, nor does a silent one.
        let hidden = matches!(mode, SimMode::FieldNoTtl | SimMode::FieldNoDecoys | SimMode::FieldFirstRecord);
        assert_eq!((d.hop, d.ignores_short_lives), ((!silent && !hidden).then_some(4), hidden), "{mode}");
        assert_eq!((d.decoy_reach, d.out_of_reach()), (Some(7), false), "{mode}");
        assert_eq!(d.first_record_only(), mode == SimMode::FieldFirstRecord, "{mode}");
        let text = d.findings().join(" ");
        assert!(text.contains(says), "{mode}: {text}");
        let key = (d.block == Block::Reset, row(&d));
        assert!(!seen.contains(&key), "{mode} looks like another one");
        seen.push(key);
    }
    assert_eq!(seen.len(), SimMode::ALL.len());
}

/// What is said of a box must be true of its rules, for every sentence and every box.
#[test]
fn no_sentence_says_something_untrue() {
    for mode in SimMode::ALL {
        let text = answer(&net(mode, |_| {})).unwrap().findings().join(" ");
        let has = |s: &str| text.contains(s);
        let Some(rules) = mode.field() else {
            assert!(!has("puts a cut message together") && !has("stream") || mode.strict(), "{mode}: {text}");
            assert!(!has("does not believe"), "{mode}: {text}");
            continue;
        };
        assert!(has("It puts a cut message together."), "{mode}: {text}");
        assert_eq!(has("does not check checksums"), !rules.checksum, "{mode}: {text}");
        assert_eq!(has("wrong checksum"), rules.checksum, "{mode}: {text}");
        assert_eq!(has("believes a decoy with a short life"), !rules.ttl, "{mode}: {text}");
        assert_eq!(has("does not believe a decoy from outside"), rules.window, "{mode}: {text}");
        assert_eq!(has("believes a decoy from outside"), !rules.window, "{mode}: {text}");
        assert_eq!(has("very short"), rules.short_first > 0, "{mode}: {text}");
        assert_eq!(has("first TLS record only"), rules.first_record, "{mode}: {text}");
    }
}

#[test]
fn the_hop_is_measured_wherever_the_box_stands() {
    for at in [1, 2, 3, 7, 8, 15, 16, 29, 30] {
        let d = answer(&net(SimMode::FieldPlain, |s| (s.box_at, s.server_at) = (at, 40))).unwrap();
        assert_eq!(d.hop, Some(at));
    }
    // Decoys to a server 12 hops away live 7 hops.
    let d = answer(&net(SimMode::FieldPlain, |s| s.box_at = 9)).unwrap();
    assert!(d.out_of_reach() && d.passes(StrategyId::FakeTtl) == Some(false));
    let text = d.findings().join(" ");
    assert!(text.contains("end before they reach it") && !text.contains("does not believe a decoy with a short"), "{text}");
}

/// A box beside the line sends resets and holds nothing up; one in the line drops the message.
#[test]
fn a_reset_for_us_alone_is_told_from_a_message_that_is_dropped() {
    for (injects_only, says) in [(true, "for you alone"), (false, "does not get the message")] {
        let net = net(SimMode::FieldPlain, |s| s.injects_only = injects_only);
        let d = answer(&net).unwrap();
        assert_eq!(d.only_us, Some(injects_only));
        assert!(d.findings().join(" ").contains(says));
        assert_eq!(net.0.engine.lock().unwrap().0.hold_resets_of, None, "resets reach Windows again");
    }
    assert_eq!(answer(&net(SimMode::Drop, |_| {})).unwrap().only_us, None);
}

/// Only resets, only from that server, only from its port 443.
#[test]
fn nothing_else_is_held_back() {
    let server = IpAddr::from([198, 51, 100, 1]);
    let p = Prepared::new(&EngineOptions { hold_resets_of: Some(server), ..EngineOptions::default() });
    let from = |last: u8, port: u16, flags: u8| {
        let mut b = packet(false, 0, &[], false);
        b[12..16].copy_from_slice(&[198, 51, 100, last]);
        b[20..22].copy_from_slice(&port.to_be_bytes());
        b[33] = flags;
        b
    };
    assert!(p.holds_back(&from(1, 443, 0x04)) && p.holds_back(&from(1, 443, 0x14)));
    assert!(!p.holds_back(&from(2, 443, 0x14)) && !p.holds_back(&from(1, 80, 0x14)) && !p.holds_back(&from(1, 443, 0x12)));
    assert!(!Prepared::new(&EngineOptions::default()).holds_back(&from(1, 443, 0x14)));
    assert!(!p.holds_back(&[]));
}

/// One connection that goes wrong, whichever it is, gives no wrong answer: the right one or none.
#[test]
fn one_bad_moment_makes_no_false_sentence() {
    for mode in [SimMode::FieldPlain, SimMode::FieldSuperonline, SimMode::FieldFirstRecord, SimMode::AnySegment, SimMode::Drop, SimMode::StrictDrop] {
        let truth = answer(&net(mode, |_| {})).unwrap();
        for n in 0..truth.asked + 2 {
            for lost in [true, false] {
                let got = answer(&net(mode, |s| *if lost { &mut s.lost } else { &mut s.away } = vec![n]));
                let Ok(d) = got else {
                    assert!(matches!(got, Err(NoAnswer::Unsteady | NoAnswer::Unclear)), "{mode} {n} {got:?}");
                    continue;
                };
                assert_eq!((d.hop, d.block), (truth.hop, truth.block), "{mode} {n} lost={lost}");
                for (a, b) in row(&d).chars().zip(row(&truth).chars()) {
                    assert!(a == b || a == '?', "{mode} {n} lost={lost}: {} for {}", row(&d), row(&truth));
                }
                assert!(d.only_us != Some(true), "{mode} {n}");
            }
        }
    }
}

#[test]
fn a_decoy_that_was_never_sent_is_not_held_against_the_box() {
    // The server is too near for a decoy.
    let d = answer(&net(SimMode::FieldPlain, |s| (s.box_at, s.server_at, s.way_back) = (1, 3, 3))).unwrap();
    assert_eq!((d.passes(StrategyId::FakeTtl), d.decoy_reach), (Some(false), None));
    assert!(!d.findings().join(" ").contains("short life"), "{:?}", d.findings());
}

#[test]
fn cancelling_at_any_question_leaves_the_engine_as_it_was() {
    for n in 0..23 {
        let net = net(SimMode::FieldPlain, |s| s.cancel_at = n);
        let line: Arc<dyn Line> = Arc::new(net.clone());
        let got = ask(&line, &net, &EngineOptions::default(), &CONTROLS, NAME, &limits(&net.0.cancel));
        assert_eq!(got, None, "{n}");
        let engine = net.0.engine.lock().unwrap();
        assert!(engine.0.paused && engine.0.hold_resets_of.is_none(), "{n}");
    }
}

#[test]
fn a_box_that_goes_by_the_address_gives_no_answer() {
    let net = net(SimMode::FieldPlain, |s| s.address_too = true);
    assert_eq!(answer(&net), Err(NoAnswer::AddressToo));
    assert!(net.0.count.load(Ordering::SeqCst) <= 4);
}

#[test]
fn answers_that_change_are_not_used() {
    for n in [10, 14, 18] {
        let got = answer(&net(SimMode::FieldPlain, |s| s.gone_after = n));
        assert_eq!(got, Err(NoAnswer::Unsteady), "gone after {n}");
        let got = answer(&net(SimMode::FieldPlain, |s| s.remembers_from = n));
        assert_eq!(got, Err(NoAnswer::Unsteady), "remembers from {n}");
    }
}

/// A server that answers foreign names with an alert will do, but one that answers them is better.
#[test]
fn servers_that_send_alerts_are_the_second_choice() {
    let first = net(SimMode::FieldSuperonline, |s| s.alerts = vec![1]);
    assert_eq!(row(&answer(&first).unwrap()), "xoxoxox");
    // An alert could be the box's own, so what passes stays open; what is cut is known.
    let both = net(SimMode::FieldSuperonline, |s| s.alerts = vec![1, 2]);
    assert_eq!(row(&answer(&both).unwrap()), "x?x?x?x");
    // Nothing is claimed about the address when only alerts come back.
    let open = net(SimMode::FieldPlain, |s| (s.alerts, s.address_too) = (vec![1, 2], true));
    assert_eq!(answer(&open), Err(NoAnswer::Unclear));
}

/// The route to the server is shorter than the way back, so its answers make it look farther away
/// than it is, and it reads the decoy: that is no success.
#[test]
fn a_decoy_that_arrives_is_not_taken_for_the_message() {
    let d = answer(&net(SimMode::FieldPlain, |s| (s.server_at, s.way_back) = (6, 20))).unwrap();
    assert_eq!(d.passes(StrategyId::FakeTtl), None);
    assert_eq!(d.passes(StrategyId::FakeBadSum), Some(true));
}

#[test]
fn the_names_told_to_a_control_server_are_these_two() {
    let net = net(SimMode::FieldPlain, |_| {});
    let d = answer(&net).unwrap();
    let asked = net.0.asked.lock().unwrap();
    assert_eq!(d.asked, asked.len());
    assert!(asked.iter().all(|(n, _)| n == NAME || n == "www.w3.org" || n.ends_with(".org")), "{asked:?}");
    assert!(d.asked <= 28, "{}", d.asked);
    assert_eq!(d.passes.len(), ASKED.len());
    let raw = d.raw();
    assert!(raw.starts_with("plain=reset split-sni=cut split1=cut") && raw.contains(" hop=4 decoy-reach=7 "), "{raw}");
}

#[test]
fn cancelling_ends_the_questions() {
    let net = net(SimMode::FieldPlain, |_| {});
    let line: Arc<dyn Line> = Arc::new(net.clone());
    let got = ask(&line, &net, &EngineOptions::default(), &CONTROLS, NAME, &limits(&AtomicBool::new(true)));
    assert_eq!(got, None);
    assert_eq!(net.0.count.load(Ordering::SeqCst), 0);
    assert!(net.0.engine.lock().unwrap().0.paused);
}

#[test]
fn a_message_in_two_records_is_still_the_same_message() {
    let hello = crate::proto::tls::short_client_hello(NAME, &[1; 32], &[2; 32], &[3; 32]);
    let sni = find_sni(&hello).unwrap();
    assert!(sni.offset > 100, "long enough for a first piece, wherever a box draws that line");
    let two = crate::proto::tls::in_two_records(&hello).unwrap();
    assert_eq!(super::field_test::joined_name(&two), NAME);
    assert_eq!(two.len(), hello.len() + 5);
}
