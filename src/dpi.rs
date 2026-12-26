//! What is the box that blocks sites like? Asked with a few connections of our own.
//!
//! A connection to an ordinary server (a control host) names a blocked site in its first message.
//! The server does not mind the foreign name and answers. When a reset or silence comes instead,
//! the box on the way did that because of the name, and one property after the other is changed to
//! see what it goes by. The engine's own methods make the changes, so nothing is put on the wire
//! here that a method does not put there anyway.
//!
//! * Only while a Scan runs, which the user starts; never by itself. At most [`MAX_ASKED`]
//!   connections and [`MAX_TIME`].
//! * The name is one of the public catalogue. A name the user has put on the list is never told to
//!   the control server.
//! * A box that looks at the server's address as well lets the name pass there, and then there is
//!   no answer; that is said, and nothing is guessed.

use crate::auto::monitor::{run_cancellable, EngineApi};
use crate::cli;
use crate::config::Mode;
use crate::engine::{EngineOptions, StrategyId};
use crate::proto::tls::{allowed_name, in_two_records, short_client_hello};
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Most connections made for all questions together.
pub const MAX_ASKED: usize = 32;
/// No question is asked after this much time.
pub const MAX_TIME: Duration = Duration::from_secs(18);
/// Longest wait for one connection to be made.
const CONNECT: Duration = Duration::from_millis(1500);
/// How long an answer may take: some times as long as the first one took, within these limits. The
/// lower one leaves Windows time to repeat a packet that got lost.
const WAIT: (Duration, Duration) = (Duration::from_millis(900), Duration::from_millis(2200));
/// The same for a packet that is not meant to reach the server.
const WAIT_SHORT: (Duration, Duration) = (Duration::from_millis(400), Duration::from_millis(1200));
/// The farthest hop that is looked at.
const FARTHEST: u8 = 30;

/// The methods asked about. Together they tell what the box does with pieces, with their order and
/// with the three kinds of decoys.
pub const ASKED: [StrategyId; 6] = [
    StrategyId::SplitSni,
    StrategyId::Split1,
    StrategyId::Disorder,
    StrategyId::FakeTtl,
    StrategyId::FakeBadSum,
    StrategyId::FakeSeq,
];

/// What came back for a first message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// The start of a server's answer. `echo`: it repeats the session id of our message, so that is
    /// the one it has read.
    Hello { echo: bool },
    /// A TLS alert. Anybody on the way could send one.
    Alert,
    Reset,
    Silence,
    /// No connection was made.
    NoConnect,
    Other,
}

/// The network, or a stand-in for tests. The sessions of the questions run through the engine like
/// those of any program.
pub trait Line: Send + Sync {
    fn address(&self, host: &str, wait: Duration) -> Option<IpAddr>;
    /// Connect, send `hello` and listen. With `ttl` it does not get farther than that many hops.
    fn say(&self, to: IpAddr, hello: &[u8], ttl: Option<u8>, wait: Duration) -> Heard;
}

/// How the box ends a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    Reset,
    Silence,
}

/// Why nothing is known about the box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnswer {
    /// No site of the catalogue is blocked.
    NothingBlocked,
    /// Only sites the user has added are blocked, and those are not named to another server.
    OnlyOwn,
    /// No control host answers a message with a foreign name.
    NoServer,
    /// The blocked name passes at an ordinary server.
    AddressToo,
    /// The same question got another answer the second time.
    Unsteady,
    /// Something came back that could be from the server or from the box.
    Unclear,
    /// There was no time for it.
    NoTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dpi {
    pub block: Block,
    /// Does the message pass with this method? In the order of [`ASKED`]; `None`: no clear answer.
    pub passes: [Option<bool>; ASKED.len()],
    /// The message in two TLS records, cut in the middle of the name.
    pub two_records: Option<bool>,
    /// How many hops away the first box is that answers with a reset. `None`: it was not asked, or
    /// no packet with a short life was answered.
    pub hop: Option<u8>,
    /// Behind the reset the server's answer still comes: the message has passed, and the server knows
    /// nothing of the reset. `Some(false)`: nothing comes, so the message was dropped or the server got a
    /// reset too; which of the two cannot be told.
    pub only_us: Option<bool>,
    /// Packets with a short life were sent, and none was answered.
    pub ignores_short_lives: bool,
    /// How far the engine lets a decoy to that server live.
    pub decoy_reach: Option<u8>,
    /// Connections made.
    pub asked: usize,
}

impl Dpi {
    pub fn passes(&self, s: StrategyId) -> Option<bool> {
        ASKED.iter().position(|a| *a == s).and_then(|i| self.passes[i])
    }

    /// It finds the name in a packet that is not the start of a message.
    pub fn reads_every_packet(&self) -> bool {
        self.passes(StrategyId::Split1) == Some(false) && self.passes(StrategyId::SplitSni) == Some(true)
    }

    /// It puts TCP pieces together but looks no farther than the first TLS record.
    pub fn first_record_only(&self) -> bool {
        self.two_records == Some(true)
            && [StrategyId::SplitSni, StrategyId::Disorder].iter().all(|s| self.passes(*s) == Some(false))
    }

    /// Decoys die before they reach it.
    pub fn out_of_reach(&self) -> bool {
        self.passes(StrategyId::FakeTtl) != Some(true)
            && matches!((self.hop, self.decoy_reach), (Some(hop), Some(reach)) if reach < hop)
    }

    /// A decoy with a short life was sent, and it got as far as the box.
    fn short_decoy_arrived(&self) -> bool {
        match (self.hop, self.decoy_reach) {
            (Some(hop), Some(reach)) => reach >= hop,
            // No packet with a short life moves the box, however far it gets.
            (None, Some(_)) => self.ignores_short_lives,
            _ => false,
        }
    }

    /// What the answers mean, one thing in each sentence. Only what was answered.
    pub fn findings(&self) -> Vec<String> {
        use StrategyId::*;
        let mut out = vec![match (self.block, self.hop) {
            (Block::Reset, Some(1)) => "It cuts the connection with a reset, 1 hop away.".to_owned(),
            (Block::Reset, Some(n)) => format!("It cuts the connection with a reset, {n} hops away."),
            (Block::Reset, None) => "It cuts the connection with a reset.".to_owned(),
            (Block::Silence, _) => "It drops the message without a word.".to_owned(),
        }];
        let mut say = |s: &str| out.push(s.to_owned());
        match self.only_us {
            Some(true) => say("The reset is for you alone: the site gets the message."),
            Some(false) => say("The site does not get the message, or is cut off as well."),
            None => {}
        }
        if self.out_of_reach() {
            say("Decoys with a short life end before they reach it.");
        }
        if self.reads_every_packet() {
            // Then a decoy says nothing: the real message is looked at as well.
            say("It looks for the name in every packet.");
        } else {
            match (self.passes(SplitSni), self.passes(Disorder)) {
                (Some(false), Some(false)) => say("It puts a cut message together."),
                (Some(false), Some(true)) => say("It stops a cut message, but not one in reverse order."),
                (Some(true), _) => say("It does not put a cut message together."),
                _ => {}
            }
            if (self.passes(Split1), self.passes(SplitSni)) == (Some(true), Some(false)) {
                say("It gives up when the first piece is very short.");
            }
            match self.passes(FakeTtl) {
                Some(true) => say("It believes a decoy with a short life."),
                Some(false) if self.short_decoy_arrived() => say("It does not believe a decoy with a short life."),
                _ => {}
            }
            match self.passes(FakeBadSum) {
                Some(true) => say("It does not check checksums."),
                Some(false) => say("It does not believe a decoy with a wrong checksum."),
                None => {}
            }
            // The method cuts the message too, so passing says something only where cutting does not help.
            match (self.passes(FakeSeq), self.passes(SplitSni)) {
                (Some(true), Some(false)) => say("It believes a decoy from outside the stream."),
                (Some(false), _) => say("It does not believe a decoy from outside the stream."),
                _ => {}
            }
        }
        if self.first_record_only() {
            say("It reads the first TLS record only.");
        }
        out
    }

    /// The answers as they came, for a report.
    pub fn raw(&self) -> String {
        let word = |a: Option<bool>| match a {
            Some(true) => "passes",
            Some(false) => "cut",
            None => "unclear",
        };
        let mut out = format!("plain={}", if self.block == Block::Reset { "reset" } else { "silence" });
        for (s, a) in ASKED.iter().zip(self.passes) {
            out += &format!(" {s}={}", word(a));
        }
        let hop = match self.hop {
            Some(n) => n.to_string(),
            None if self.ignores_short_lives => "none-answered".to_owned(),
            None => "not-asked".to_owned(),
        };
        let reach = self.decoy_reach.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
        let site = match self.only_us {
            Some(true) => "still-answers",
            Some(false) => "no-answer",
            None => "not-asked",
        };
        out + &format!(" two-records={} behind-reset={site} hop={hop} decoy-reach={reach} connections={}", word(self.two_records), self.asked)
    }
}

impl NoAnswer {
    pub fn sentence(self) -> &'static str {
        match self {
            NoAnswer::NothingBlocked => "Nothing is blocked, so there was nothing to ask.",
            NoAnswer::OnlyOwn => "Only sites you added are blocked. Their names are not used for questions.",
            NoAnswer::NoServer => "No ordinary server answered the questions.",
            NoAnswer::AddressToo => "The blocked name passes at an ordinary server: the block goes by the address too.",
            NoAnswer::Unsteady => "The answers changed while asking, so they say nothing.",
            NoAnswer::Unclear => "It could not be told who answered: the server or something on the way.",
            NoAnswer::NoTime => "There was no time for the questions.",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            NoAnswer::NothingBlocked => "nothing-blocked",
            NoAnswer::OnlyOwn => "only-own-sites",
            NoAnswer::NoServer => "no-server",
            NoAnswer::AddressToo => "address-too",
            NoAnswer::Unsteady => "unsteady",
            NoAnswer::Unclear => "unclear",
            NoAnswer::NoTime => "no-time",
        }
    }
}

/// Random bytes and a key for the messages, as any client makes them.
struct Keys {
    random: [u8; 32],
    session: [u8; 32],
    share: [u8; 32],
}

fn keys() -> Option<Keys> {
    #[allow(deprecated)] // only lacks post-quantum kx, which a question does not need
    let provider = rustls::crypto::ring::default_provider();
    let (mut random, mut session) = ([0u8; 32], [0u8; 32]);
    provider.secure_random.fill(&mut random).ok()?;
    provider.secure_random.fill(&mut session).ok()?;
    let share = rustls::crypto::ring::kx_group::X25519.start().ok()?;
    Some(Keys { random, session, share: <[u8; 32]>::try_from(share.pub_key()).ok()? })
}

fn hello(name: &str) -> Option<Vec<u8>> {
    let k = keys()?;
    Some(short_client_hello(name, &k.random, &k.session, &k.share))
}

/// A server that can be asked.
#[derive(Clone, Copy)]
struct Server {
    to: IpAddr,
    /// What it said to a harmless name. One that repeats our session id is the best: only it can have
    /// read the message.
    first: Heard,
    /// How long its answer took.
    took: Duration,
}

struct Asker<'a> {
    line: &'a Arc<dyn Line>,
    cancel: &'a AtomicBool,
    until: Instant,
    asked: Cell<usize>,
}

/// The user has cancelled, or the limits are reached.
struct Stop;

impl Asker<'_> {
    fn say(&self, to: IpAddr, hello: Vec<u8>, ttl: Option<u8>, wait: Duration) -> Result<Heard, Stop> {
        if self.cancel.load(Ordering::SeqCst) || self.asked.get() >= MAX_ASKED || Instant::now() >= self.until {
            return Err(Stop);
        }
        self.asked.set(self.asked.get() + 1);
        let line = Arc::clone(self.line);
        let longest = CONNECT + wait + Duration::from_secs(1);
        run_cancellable(self.cancel, longest, move || line.say(to, &hello, ttl, wait)).ok_or(Stop)
    }

    fn whole(&self, s: &Server, name: &str) -> Result<Heard, Stop> {
        self.say(s.to, hello(name).ok_or(Stop)?, None, s.wait())
    }

    /// Does this message pass? Silence may be a lost packet, and a message
    /// that passes may have met no box this once; both are asked about again. Two answers that differ
    /// are none.
    fn passes(&self, s: &Server, make: impl Fn() -> Option<Vec<u8>>) -> Result<Option<bool>, Stop> {
        let ask = || self.say(s.to, make().ok_or(Stop)?, None, s.wait());
        let mut heard = ask()?;
        if heard == Heard::Silence {
            heard = ask()?;
        }
        let answer = passed(heard);
        if answer == Some(true) && passed(ask()?) != answer {
            return Ok(None);
        }
        Ok(answer)
    }

    /// The nearest hop that answers a blocked name with a reset, found by halving. The second value:
    /// none did.
    fn hop(&self, s: &Server, name: &str, reset_took: Duration) -> Result<(Option<u8>, bool), Stop> {
        let wait = (reset_took * 3).clamp(WAIT_SHORT.0, WAIT_SHORT.1);
        let ask = |ttl: u8| self.say(s.to, hello(name).ok_or(Stop)?, Some(ttl), wait);
        // One lost packet would send the search far off, so only the second silence counts.
        let cut_at = |ttl: u8| Ok(ask(ttl)? == Heard::Reset || ask(ttl)? == Heard::Reset);
        // Below `from` no reset comes; at `to` one does, or it is beyond what is looked at.
        let (mut from, mut to) = (1, FARTHEST + 1);
        while from < to {
            let middle = (from + to) / 2;
            if cut_at(middle)? {
                to = middle;
            } else {
                from = middle + 1;
            }
        }
        Ok(((to <= FARTHEST).then_some(to), to > FARTHEST))
    }
}

impl Server {
    fn wait(&self) -> Duration {
        (self.took * 4).clamp(WAIT.0, WAIT.1)
    }
}

/// Did the message get to the server? `None`: this says nothing. Without our session id the server has
/// read a decoy that was not meant to arrive, and an alert can come from anybody.
fn passed(h: Heard) -> Option<bool> {
    match h {
        Heard::Hello { echo: true } => Some(true),
        Heard::Reset | Heard::Silence => Some(false),
        Heard::Hello { echo: false } | Heard::Alert | Heard::NoConnect | Heard::Other => None,
    }
}

pub struct Limits<'a> {
    /// Wait after changing the engine.
    pub settle: Duration,
    /// No question begins after this.
    pub until: Instant,
    pub cancel: &'a AtomicBool,
}

/// Ask about the box that blocks `name`, a site of the catalogue. `opts` is what the engine runs with;
/// it is paused with these when this returns. `None` when cancelled.
pub fn ask(
    line: &Arc<dyn Line>,
    engine: &dyn EngineApi,
    opts: &EngineOptions,
    controls: &[&str],
    name: &str,
    limits: &Limits<'_>,
) -> Option<Result<Dpi, NoAnswer>> {
    let Limits { settle, until, cancel } = *limits;
    let asker = Asker { line, cancel, until: until.min(Instant::now() + MAX_TIME), asked: Cell::new(0) };
    let paused = EngineOptions { paused: true, ..opts.clone() };
    let answer = questions(&asker, engine, &paused, controls, name, settle);
    // Another list than the one of the questions, so the engine forgets that the control server's
    // address had a listed name.
    engine.set_options(paused);
    if cancel.load(Ordering::SeqCst) {
        return None;
    }
    Some(answer.unwrap_or(Err(NoAnswer::NoTime)))
}

fn questions(
    a: &Asker<'_>,
    engine: &dyn EngineApi,
    paused: &EngineOptions,
    controls: &[&str],
    name: &str,
    settle: Duration,
) -> Result<Result<Dpi, NoAnswer>, Stop> {
    let harmless = allowed_name(name.len()).unwrap_or_else(|| "www.w3.org".to_owned());
    engine.set_options(paused.clone());
    std::thread::sleep(settle);

    // Which control hosts answer a foreign name at all, and how? Those that repeat the session id
    // first: with them a decoy that arrived can be told from the real message.
    let mut servers = Vec::new();
    for host in controls.iter().take(2) {
        let (line, host) = (Arc::clone(a.line), (*host).to_owned());
        let found = run_cancellable(a.cancel, CONNECT, move || line.address(&host, CONNECT)).flatten();
        let Some(to) = found else { continue };
        let start = Instant::now();
        let heard = a.say(to, hello(&harmless).ok_or(Stop)?, None, WAIT.1)?;
        let echo = heard == Heard::Hello { echo: true };
        if matches!(heard, Heard::Hello { .. } | Heard::Alert) {
            servers.push(Server { to, first: heard, took: start.elapsed() });
        }
        if echo {
            break;
        }
    }
    servers.sort_by_key(|s| s.first != Heard::Hello { echo: true });
    if servers.is_empty() {
        return Ok(Err(NoAnswer::NoServer));
    }

    let (mut found, mut gets_through) = (None, false);
    for server in &servers {
        let start = Instant::now();
        let mut heard = a.whole(server, name)?;
        let mut took = start.elapsed();
        if heard != Heard::Reset {
            // A lost packet, or a box that was away for a moment.
            let start = Instant::now();
            let again = a.whole(server, name)?;
            if again == Heard::Reset {
                (heard, took) = (again, start.elapsed());
            } else if (again == Heard::Silence) != (heard == Heard::Silence) {
                return Ok(Err(NoAnswer::Unsteady));
            }
        }
        let block = match heard {
            Heard::Reset => Block::Reset,
            Heard::Silence => Block::Silence,
            other => {
                gets_through |= passed(other) == Some(true);
                continue;
            }
        };
        found = Some((*server, block, took));
        break;
    }
    let Some((server, block, took)) = found else {
        return Ok(Err(if gets_through { NoAnswer::AddressToo } else { NoAnswer::Unclear }));
    };

    let (hop, ignores_short_lives) = match block {
        Block::Reset if server.to.is_ipv4() => a.hop(&server, name, took)?,
        // Without a reset nothing tells where it stands.
        _ => (None, false),
    };
    let whole = || hello(name);
    let two_records = a.passes(&server, || in_two_records(&hello(name)?))?;

    let mut passes = [None; ASKED.len()];
    // The blocked name alone, so the engine acts on nothing else meanwhile. The second one belongs to
    // nobody; it makes this list differ from any other.
    let targets = vec![name.to_owned(), "question.invalid".to_owned()];
    let asking = EngineOptions { mode: Mode::Targeted, targets, paused: false, ..paused.clone() };
    for (answer, strategy) in passes.iter_mut().zip(ASKED) {
        engine.set_options(EngineOptions { strategy, ..asking.clone() });
        std::thread::sleep(settle);
        *answer = a.passes(&server, whole)?;
    }
    let decoy_reach = engine.decoy_reach(server.to);

    // Without the reset, does the server's answer come?
    let only_us = if block == Block::Reset {
        engine.set_options(EngineOptions { hold_resets_of: Some(server.to), ..paused.clone() });
        std::thread::sleep(settle);
        a.passes(&server, whole)?
    } else {
        None
    };

    // The first two questions once more: some boxes stop a server for a while after a blocked name,
    // and others are not there all the time.
    engine.set_options(paused.clone());
    std::thread::sleep(settle);
    let blocked_still = passed(a.whole(&server, name)?) == Some(false);
    let mut now = a.whole(&server, &harmless)?;
    if now == Heard::Silence {
        now = a.whole(&server, &harmless)?;
    }
    let answers_still = now == server.first;
    if !blocked_still || !answers_still {
        return Ok(Err(NoAnswer::Unsteady));
    }
    Ok(Ok(Dpi { block, passes, two_records, hop, only_us, ignores_short_lives, decoy_reach, asked: a.asked.get() }))
}

/// The real network.
pub struct SystemLine;

impl Line for SystemLine {
    fn address(&self, host: &str, wait: Duration) -> Option<IpAddr> {
        let all = cli::resolve_bounded(host, wait)?;
        // The life of a packet can be set for IPv4 only.
        all.iter().find(|a| a.is_ipv4()).or(all.first()).map(SocketAddr::ip)
    }

    fn say(&self, to: IpAddr, hello: &[u8], ttl: Option<u8>, wait: Duration) -> Heard {
        let Ok(mut sock) = TcpStream::connect_timeout(&SocketAddr::new(to, 443), CONNECT) else {
            return Heard::NoConnect;
        };
        end_with_a_reset(&sock);
        if ttl.is_some_and(|ttl| sock.set_ttl(ttl.into()).is_err()) {
            return Heard::Other;
        }
        let until = Instant::now() + wait;
        let mut got = [0u8; 256];
        let mut n = 0;
        let mut talk = || -> std::io::Result<()> {
            sock.set_write_timeout(Some(wait))?;
            sock.write_all(hello)?;
            while n < 76 {
                let left = until.saturating_duration_since(Instant::now());
                sock.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
                match sock.read(&mut got[n..])? {
                    0 => break,
                    k => n += k,
                }
                if got[0] != 0x16 {
                    break;
                }
            }
            Ok(())
        };
        match talk() {
            Err(e) if n == 0 => match cli::classify_io(&e) {
                cli::ProbeResult::Reset => Heard::Reset,
                cli::ProbeResult::Timeout => Heard::Silence,
                _ => Heard::Other,
            },
            _ => what(&got[..n], hello),
        }
    }
}

/// What the start of an answer to `hello` is.
fn what(got: &[u8], hello: &[u8]) -> Heard {
    match got {
        [0x15, 3, ..] => Heard::Alert,
        [0x16, 3, _, _, _, 2, ..] => Heard::Hello { echo: got.len() >= 76 && got[43] == 32 && got[44..76] == hello[44..76] },
        _ => Heard::Other,
    }
}

/// Closing the socket ends the connection at once. Otherwise Windows would go on repeating a message
/// that the box has cut off.
pub(crate) fn end_with_a_reset(sock: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, LINGER, SOL_SOCKET, SO_LINGER};
    let at_once = LINGER { l_onoff: 1, l_linger: 0 };
    // SAFETY: the socket is open, and the value is a LINGER of the size given.
    unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_LINGER,
            std::ptr::from_ref(&at_once).cast(),
            size_of::<LINGER>() as i32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_known_by_its_start() {
        let hello = short_client_hello("a.example", &[1; 32], &[2; 32], &[3; 32]);
        let answer = |session: [u8; 32]| {
            let mut a = vec![0x16, 3, 3, 0, 122, 2, 0, 0, 118, 3, 3];
            a.extend([9; 32]);
            a.push(32);
            a.extend(session);
            a
        };
        assert_eq!(what(&answer([2; 32]), &hello), Heard::Hello { echo: true });
        assert_eq!(what(&answer([7; 32]), &hello), Heard::Hello { echo: false });
        // A decoy has no session id, and neither has the answer to it.
        assert_eq!(what(&[0x16, 3, 3, 0, 90, 2, 0], &hello), Heard::Hello { echo: false });
        assert_eq!(what(&[0x15, 3, 1, 0, 2, 2, 40], &hello), Heard::Alert);
        assert_eq!(what(b"HTTP/1.1 403", &hello), Heard::Other);
        assert_eq!(what(&[], &hello), Heard::Other);
    }

    /// `cargo test --lib -- --ignored questions_live --nocapture`: ordinary servers answer foreign
    /// names, repeat the session id, and a packet with a short life gets no answer. Needs the network.
    #[test]
    #[ignore = "live network"]
    fn questions_live() {
        let wait = Duration::from_millis(1500);
        for host in ["www.microsoft.com", "example.com"] {
            let to = SystemLine.address(host, wait).unwrap();
            for name in ["a.www.w3.org", "discord.com"] {
                let whole = hello(name).unwrap();
                let two = in_two_records(&whole).unwrap();
                let heard = [(&whole, None), (&two, None), (&whole, Some(3))].map(|(h, ttl)| SystemLine.say(to, h, ttl, wait));
                println!("{host} {name}: {heard:?}");
                assert!(heard[..2].iter().all(|h| matches!(h, Heard::Hello { echo: true } | Heard::Alert)));
                assert_eq!(heard[2], Heard::Silence);
            }
        }
    }
}
