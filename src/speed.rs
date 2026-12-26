//! "Measure my Internet": speed, delay and lost tries, once without the app and once with it.
//!
//! Only when the user asks for it. The runs go without, with, with, without: a line that gets slower
//! or faster meanwhile does so for both sides, and the engine is started once. "Without" means that no
//! engine runs, not that one lets everything pass.
//!
//! The other end is one of the public servers of LibreSpeed ([`SERVERS`]). It sees the address of the
//! PC, as every website does, and is told nothing else: no name of the app, no result.
//!
//! The servers are other people's, so there are two ways to leave them alone. [`OFFERED`] takes the
//! measurement out of a new version. For versions that are installed already, a small file of the
//! project on GitHub ([`STOP_LIST`]) is read at each start and can switch off one server or all of
//! them ([`allowed`]). It can do nothing else.
//!
//! [`Budget`] holds whatever a server does: every byte of every connection is taken from it, in both
//! directions, and when it is used up the connections end. The caller stops its own engine first and
//! connects again afterwards; nothing is chosen or saved here.

use crate::auto::monitor::{run_cancellable, EngineApi, EngineFactory};
use crate::config::{Config, Mode, StrategyChoice};
use crate::engine::{EngineOptions, StrategyId};
use crate::health::median;
use crate::sites;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Does the app offer the measurement? With `false` there is no button and no page for it, the
/// command does nothing, and the summary and the report do not speak of it.
pub const OFFERED: bool = true;
/// The servers that were stopped since this version was made; see `speed-servers.txt`.
const STOP_LIST: &str = "https://raw.githubusercontent.com/trgtefecngz/karasu-dpi/main/speed-servers.txt";
/// A list that is larger is not believed.
const LIST_MOST: u64 = 16 * 1024;
/// How long the start waits for the list. GitHub may be blocked.
const LIST_WAIT: Duration = Duration::from_secs(4);
/// What the user is told before the start, in megabytes.
pub const MOST_MB: u64 = 100;
/// Bytes on the connections, both directions together. The rest up to [`MOST_MB`] is for what the
/// packets carry around them, about 4%, and for what is still on its way when a connection is ended
/// (at most [`WINDOW`] each).
const BUDGET: u64 = 91_000_000;
/// The most a server may send ahead of what was read.
const WINDOW: i32 = 1024 * 1024;
/// Connections at the same time: one alone is slow over a long way.
const STREAMS: usize = 4;
/// What each connection of a run fetches and sends.
const DOWN: u64 = 4 * 1024 * 1024;
const UP: u64 = 5 * 256 * 1024;
/// With the app?
const RUNS: [bool; 4] = [false, true, true, false];
/// Connections made to measure the delay in one run.
const TRIES: usize = 10;
/// A try that takes longer lost a packet: Windows sends the first one again after a second.
const TRY_LIMIT: Duration = Duration::from_millis(900);
/// What an answer may hold beyond what was asked for.
const EXTRA: u64 = 64 * 1024;
/// The longest one direction of a run takes.
const TRANSFER: Duration = Duration::from_secs(6);
const CONNECT: Duration = Duration::from_secs(3);
/// No run begins after this.
const LIMIT: Duration = Duration::from_secs(75);
/// How often a waiting connection looks whether it was cancelled.
const LOOK: i32 = 50;

/// A public server of LibreSpeed that lets other programs measure.
#[derive(Debug, PartialEq, Eq)]
pub struct Server {
    pub host: &'static str,
    /// Who runs it, and where.
    pub name: &'static str,
}

/// Asked in this order; the first that answers is used for everything. From the list the project
/// publishes for its own program. Fixed here: [`STOP_LIST`] can take one out, nothing can add one.
pub const SERVERS: [Server; 3] = [
    Server { host: "speedtest.cesnet.cz", name: "CESNET, Prague" },
    Server { host: "librespeed.turris.cz", name: "Turris, Prague" },
    Server { host: "fra.speedtest.clouvider.net", name: "Clouvider, Frankfurt" },
];

/// The built-in servers that this stop list leaves, in their order. A line `off` stops all of them,
/// `stop <host>` one. `#` begins a comment, and any other line says nothing.
pub fn left_by(list: &[u8]) -> Vec<&'static Server> {
    let text = String::from_utf8_lossy(list);
    let mut left: Vec<&'static Server> = SERVERS.iter().collect();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let mut words = line.split('#').next().unwrap_or_default().split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(off), None, _) if off.eq_ignore_ascii_case("off") => left.clear(),
            (Some(stop), Some(host), None) if stop.eq_ignore_ascii_case("stop") => {
                left.retain(|s| !s.host.eq_ignore_ascii_case(host));
            }
            _ => {}
        }
    }
    left
}

/// The servers that may be contacted now. Reads the stop list; when it cannot be read in time, the
/// built-in list stands as it is. `None` when cancelled.
pub fn allowed(net: Arc<dyn Net>, cancel: &AtomicBool) -> Option<Vec<&'static Server>> {
    let list = run_cancellable(cancel, LIST_WAIT, move || net.stop_list()).flatten();
    (!cancel.load(Ordering::SeqCst)).then(|| left_by(list.as_deref().unwrap_or_default()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    Down,
    Up,
}

/// One side: all its runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Side {
    /// Kilobits a second, one for each run that could be measured.
    pub down: Vec<u32>,
    pub up: Vec<u32>,
    /// Time to open a connection, in milliseconds: all tries, and the middle one of each run.
    pub delay: Vec<u32>,
    pub delays: Vec<u32>,
    /// From one try to the next.
    pub changes: Vec<u32>,
    pub tries: usize,
    pub lost: usize,
}

fn mean(of: &[u32]) -> Option<u32> {
    (!of.is_empty()).then(|| (of.iter().map(|n| u64::from(*n)).sum::<u64>() / of.len() as u64) as u32)
}

impl Side {
    pub fn down_kbps(&self) -> Option<u32> {
        mean(&self.down)
    }
    pub fn up_kbps(&self) -> Option<u32> {
        mean(&self.up)
    }
    pub fn delay_ms(&self) -> Option<u32> {
        median(self.delay.clone())
    }
    pub fn varies_ms(&self) -> Option<u32> {
        mean(&self.changes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Running,
    Done,
    /// None of the servers answered.
    NoServer,
    /// The stop list leaves no server, so none was asked.
    Off,
    /// No try got through any more.
    LineLost,
    /// The time was up, or the data, before every run was made.
    Early,
    /// The engine did not start, or stopped.
    Engine(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Speed {
    pub server: Option<&'static Server>,
    pub without: Side,
    pub with: Side,
    /// What the engine did meanwhile: the method, if one was in use.
    pub method: Option<StrategyId>,
    pub mode: Mode,
    /// Bytes on the connections.
    pub bytes: u64,
    pub end: End,
}

impl Speed {
    /// What stands for a measurement when the stop list leaves no server.
    pub fn switched_off(mode: Mode) -> Speed {
        let (without, with) = (Side::default(), Side::default());
        Speed { server: None, without, with, method: None, mode, bytes: 0, end: End::Off }
    }

    /// Does the app slow the line? With two runs a side a line that changes by itself can look like
    /// it. So a difference is named only when it is large, when the sides lie farther apart than the
    /// runs of one side do, and never as a certainty.
    pub fn sentence(&self) -> String {
        match &self.end {
            End::Running => return "Measuring…".to_owned(),
            End::NoServer => return "No measuring server answered. Is the Internet there?".to_owned(),
            End::Off => return "The measurement is switched off at the moment.".to_owned(),
            End::LineLost => return "The Internet went away while it was measured.".to_owned(),
            End::Engine(_) => return "Measured without the app only: the engine did not run.".to_owned(),
            End::Done | End::Early => {}
        }
        let runs = |s: &Side| s.down.len().min(s.up.len()).min(s.delays.len());
        if self.end == End::Early {
            return "It ended before both sides were measured twice. Measure again.".to_owned();
        }
        if runs(&self.without) < 2 {
            return "The line answered too badly to compare.".to_owned();
        }
        if runs(&self.with) == 0 {
            return "With the app the server did not answer as it does without it.".to_owned();
        }
        if runs(&self.with) < 2 {
            return "With the app not everything could be measured. Measure again.".to_owned();
        }
        // Do all of `low` lie below all of `high`, by half as much again as either differs in itself?
        let apart = |low: &[u32], high: &[u32]| {
            let ends = |of: &[u32]| (of.iter().min().copied().unwrap_or(0), of.iter().max().copied().unwrap_or(0));
            let ((l0, l1), (h0, h1)) = (ends(low), ends(high));
            h0 > l1 && 2 * u64::from(h0 - l1) > 3 * u64::from((l1 - l0).max(h1 - h0))
        };
        let slower = |with: &[u32], without: &[u32]| {
            let (w, o) = (u64::from(mean(with)?), u64::from(mean(without)?));
            (apart(with, without) && w * 10 < o * 7).then(|| 100 - 100 * w / o)
        };
        let mut worse = Vec::new();
        if let Some(n) = slower(&self.with.down, &self.without.down) {
            worse.push(format!("download was {n}% slower"));
        }
        if let Some(n) = slower(&self.with.up, &self.without.up) {
            worse.push(format!("upload was {n}% slower"));
        }
        if let (Some(w), Some(o)) = (mean(&self.with.delays), mean(&self.without.delays)) {
            if apart(&self.without.delays, &self.with.delays) && w > o + (o * 3 / 10).max(10) {
                worse.push("the delay was longer".to_owned());
            }
        }
        // By share: at least 25 more of 100.
        let (w, o) = (&self.with, &self.without);
        if 4 * w.lost * o.tries >= 4 * o.lost * w.tries + w.tries * o.tries {
            worse.push("more tries were lost".to_owned());
        }
        match worse.pop() {
            None => "No clear slowdown by the app was measured.".to_owned(),
            Some(last) => {
                let all = if worse.is_empty() { last } else { format!("{} and {last}", worse.join(", ")) };
                format!("This time {all} with the app. Measure again to be sure.")
            }
        }
    }

    /// For the summary and the report: every run by itself, so that a restless line shows.
    pub fn report(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        let _ = writeln!(s, "Result:      {}", self.sentence());
        if self.end == End::Off {
            return s;
        }
        let _ = writeln!(s, "Server:      {}", self.server.map_or("none answered", |x| x.name));
        let method = self.method.map_or_else(|| "none".to_owned(), |m| m.to_string());
        let mode = if self.mode == Mode::General { "general" } else { "targeted" };
        let _ = writeln!(s, "With the app: method {method}, mode {mode}");
        let runs = |of: &[u32], unit: fn(u32) -> String| {
            if of.is_empty() { "-".to_owned() } else { of.iter().map(|n| unit(*n)).collect::<Vec<_>>().join(" / ") }
        };
        let mbit = |k: u32| format!("{:.1}", f64::from(k) / 1000.0);
        for (name, side) in [("without", &self.without), ("with", &self.with)] {
            let _ = writeln!(
                s,
                "{name:<12} down={} Mbit/s up={} Mbit/s delay={} ms varies={} ms lost={}/{}",
                runs(&side.down, mbit),
                runs(&side.up, mbit),
                runs(&side.delays, |ms| ms.to_string()),
                side.varies_ms().map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
                side.lost,
                side.tries,
            );
        }
        let _ = writeln!(s, "Data:        {} MB", self.bytes.div_ceil(1_000_000));
        s
    }

    /// For the log: numbers only.
    pub fn log_line(&self) -> String {
        let side = |s: &Side| {
            format!("down={:?} up={:?} kbit/s delay={:?} ms lost={}/{}", s.down, s.up, s.delay_ms(), s.lost, s.tries)
        };
        format!("{} bytes, without: {}; with: {}", self.bytes, side(&self.without), side(&self.with))
    }
}

/// Where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// From 1.
    pub step: usize,
    pub total: usize,
    pub with: bool,
    pub doing: Doing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doing {
    Server,
    Delay,
    Transfer(Way),
}

/// Before anything is known.
pub const FIRST: Step = Step { step: 1, total: 1 + 3 * RUNS.len(), with: false, doing: Doing::Server };

/// The bytes that may still go over the connections.
pub struct Budget(AtomicU64);

impl Budget {
    pub fn new(bytes: u64) -> Budget {
        Budget(AtomicU64::new(bytes))
    }
    fn left(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    /// Take up to `want` bytes.
    fn take(&self, want: usize) -> usize {
        let mut got = 0;
        let _ = self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            got = left.min(want as u64) as usize;
            Some(left - got as u64)
        });
        got
    }
    /// All of it or an error.
    #[cfg(any(test, feature = "preview"))]
    pub fn spend(&self, bytes: u64) -> io::Result<()> {
        if self.take(bytes as usize) as u64 == bytes { Ok(()) } else { Err(used_up()) }
    }
    /// Nothing may go any more.
    fn close(&self) {
        self.0.store(0, Ordering::SeqCst);
    }
    fn give_back(&self, n: usize) {
        self.0.fetch_add(n as u64, Ordering::SeqCst);
    }
}

/// When a connection has to end.
#[derive(Clone, Copy)]
pub struct Until<'a> {
    pub at: Instant,
    pub cancel: &'a AtomicBool,
}

impl Until<'_> {
    pub fn over(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || Instant::now() >= self.at
    }
}

/// What one connection carries.
#[derive(Clone, Copy)]
pub struct Load<'a> {
    pub way: Way,
    pub bytes: u64,
    /// Grows with what has arrived.
    pub moved: &'a AtomicU64,
}

/// The way to the servers.
pub trait Net: Send + Sync {
    /// The stop list, when it can be read. May take some seconds.
    fn stop_list(&self) -> Option<Vec<u8>>;
    /// The address of this server, when it takes part.
    fn find(&self, server: &'static Server, budget: &Budget, until: Until<'_>) -> Option<SocketAddr>;
    /// Open a connection and close it: how long it took. `None` also when cancelled.
    fn knock(&self, to: SocketAddr, limit: Duration, cancel: &AtomicBool) -> Option<Duration>;
    /// One connection that carries at most this load.
    fn carry(&self, server: &Server, to: SocketAddr, load: Load<'_>, budget: &Budget, until: Until<'_>) -> io::Result<()>;
}

/// What the measurement needs from the outside.
pub struct Deps {
    pub engine: Box<dyn EngineFactory>,
    pub net: Arc<dyn Net>,
    /// Wait after starting the engine before measuring.
    pub settle: Duration,
    /// Between two tries.
    pub gap: Duration,
    /// Before each run, for what the last one left in the buffers on the way: it would look like delay.
    pub calm: Duration,
    pub transfer: Duration,
    pub budget: u64,
}

impl Deps {
    pub fn real() -> Deps {
        Deps {
            engine: Box::new(crate::auto::monitor::SystemEngine),
            net: Arc::new(SystemNet::default()),
            settle: crate::auto::select::SETTLE,
            gap: Duration::from_millis(40),
            calm: Duration::from_secs(1),
            transfer: TRANSFER,
            budget: BUDGET,
        }
    }
}

/// The speed in kilobits a second from what had arrived at which time. The first quarter does not
/// count (connections begin slowly), nor the last tenth (they do not end together).
fn rate(samples: &[(Duration, u64)]) -> Option<u32> {
    let total = samples.last()?.1;
    if total < 32 * 1024 {
        return None;
    }
    let at = |part: u64| samples.iter().find(|(_, n)| *n >= part);
    let (from, to) = (at(total / 4)?, at(total - total / 10)?);
    // Too fast to tell, or all at once: then over everything.
    let (from, to) = if to.0 > from.0 { (*from, *to) } else { ((Duration::ZERO, 0), *samples.last()?) };
    let seconds = (to.0 - from.0).as_secs_f64();
    (seconds > 0.0).then(|| ((to.1 - from.1) as f64 * 8.0 / 1000.0 / seconds).min(f64::from(u32::MAX)) as u32)
}

/// Sleep, but not on after a cancel.
fn rest(how_long: Duration, cancel: &AtomicBool) {
    let end = Instant::now() + how_long;
    while !cancel.load(Ordering::SeqCst) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

struct Runner<'a> {
    net: &'a dyn Net,
    server: &'static Server,
    to: SocketAddr,
    budget: &'a Budget,
    cancel: &'a AtomicBool,
    gap: Duration,
    transfer: Duration,
}

impl Runner<'_> {
    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn delay(&self, side: &mut Side) -> bool {
        let mut last: Option<u32> = None;
        let mut answered = false;
        let before = side.delay.len();
        for _ in 0..TRIES {
            if self.stopped() {
                return false;
            }
            side.tries += 1;
            match self.net.knock(self.to, TRY_LIMIT, self.cancel) {
                Some(took) => {
                    let ms = u32::try_from(took.as_millis()).unwrap_or(u32::MAX);
                    side.delay.push(ms);
                    side.changes.extend(last.map(|l| l.abs_diff(ms)));
                    (last, answered) = (Some(ms), true);
                }
                None => {
                    side.lost += 1;
                    last = None;
                    // A line that is gone is not asked ten times.
                    if !answered && side.tries % TRIES == 4 {
                        return false;
                    }
                }
            }
            std::thread::sleep(self.gap);
        }
        side.delays.extend(median(side.delay[before..].to_vec()));
        answered
    }

    fn carry(&self, way: Way) -> Option<u32> {
        let start = Instant::now();
        let until = Until { at: start + self.transfer, cancel: self.cancel };
        let bytes = if way == Way::Down { DOWN } else { UP };
        let moved: [AtomicU64; STREAMS] = Default::default();
        let mut samples = Vec::new();
        std::thread::scope(|scope| {
            let running: Vec<_> = moved
                .iter()
                .map(|moved| {
                    scope.spawn(move || self.net.carry(self.server, self.to, Load { way, bytes, moved }, self.budget, until))
                })
                .collect();
            loop {
                let over = running.iter().all(|r| r.is_finished());
                samples.push((start.elapsed(), moved.iter().map(|m| m.load(Ordering::SeqCst)).sum()));
                if over {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            for r in running {
                if let Ok(Err(e)) = r.join() {
                    tracing::debug!("a measuring connection ended early: {}", e.kind());
                }
            }
        });
        rate(&samples)
    }
}

/// Measure with one of `servers`, as [`allowed`] gave them. `method` is the one in use before; the
/// app's side is measured with the same settings. `progress` gets each step as it starts. `None`
/// when cancelled.
pub fn run(
    mut deps: Deps,
    cfg: &Config,
    method: Option<StrategyId>,
    servers: &[&'static Server],
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Step, &Speed),
) -> Option<Speed> {
    let budget = Budget::new(deps.budget);
    let mut out = measure(&mut deps, cfg, method, servers, &budget, cancel, progress);
    out.bytes = deps.budget - budget.left();
    (!cancel.load(Ordering::SeqCst)).then_some(out)
}

fn measure(
    deps: &mut Deps,
    cfg: &Config,
    method: Option<StrategyId>,
    servers: &[&'static Server],
    budget: &Budget,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Step, &Speed),
) -> Speed {
    let method = match cfg.strategy {
        StrategyChoice::Manual(s) => Some(s),
        StrategyChoice::Auto => method,
    };
    let mut out = Speed {
        server: None,
        without: Side::default(),
        with: Side::default(),
        method,
        mode: cfg.mode,
        bytes: 0,
        end: End::Running,
    };
    let start = Instant::now();
    let stopped = || cancel.load(Ordering::SeqCst);
    progress(FIRST, &out);
    let found = servers.iter().find_map(|&server| {
        let until = Until { at: Instant::now() + 2 * CONNECT, cancel };
        (!stopped()).then(|| deps.net.find(server, budget, until)).flatten().map(|to| (server, to))
    });
    let Some((server, to)) = found else {
        out.end = End::NoServer;
        return out;
    };
    out.server = Some(server);
    let net = Arc::clone(&deps.net);
    let runner = Runner { net: &*net, server, to, budget, cancel, gap: deps.gap, transfer: deps.transfer };
    let mut engine: Option<Box<dyn EngineApi>> = None;
    for (n, with) in RUNS.into_iter().enumerate() {
        if stopped() {
            return out;
        }
        // A run that cannot be finished would look like a slow line.
        let needed = STREAMS as u64 * (DOWN + UP);
        if start.elapsed() > LIMIT || budget.left() < needed {
            out.end = End::Early;
            return out;
        }
        if with && engine.is_none() {
            let opts = EngineOptions {
                strategy: method.unwrap_or(StrategyId::SplitSni),
                mode: cfg.mode,
                targets: sites::targets(cfg),
                quic_block: cfg.quic_block,
                udp_fake: cfg.udp_fake,
                dns: cfg.dns.clone(),
                paused: method.is_none(),
                ..EngineOptions::default()
            };
            match deps.engine.start_cancellable(&opts, cancel) {
                Ok(e) => engine = Some(e),
                Err(e) => {
                    out.end = End::Engine(format!("{e:#}"));
                    return out;
                }
            }
            rest(deps.settle, cancel);
        } else if !with {
            engine = None;
        }
        let mut at = |i: usize, doing, out: &Speed| {
            progress(Step { step: 2 + 3 * n + i, total: FIRST.total, with, doing }, out);
        };
        at(0, Doing::Delay, &out);
        if n > 0 {
            rest(deps.calm, cancel);
        }
        let side = if with { &mut out.with } else { &mut out.without };
        if !runner.delay(side) {
            out.end = End::LineLost;
            return out;
        }
        for (i, way) in [Way::Down, Way::Up].into_iter().enumerate() {
            if stopped() {
                return out;
            }
            at(1 + i, Doing::Transfer(way), &out);
            let speed = runner.carry(way);
            let side = if with { &mut out.with } else { &mut out.without };
            if way == Way::Down { &mut side.down } else { &mut side.up }.extend(speed);
        }
        if with && engine.as_ref().is_some_and(|e| !e.is_running()) {
            out.with = Side::default();
            out.end = End::Engine("the engine stopped during the measurement".to_owned());
            return out;
        }
    }
    out.end = End::Done;
    out
}

// ---- the real way ----

/// A socket that never waits by itself and takes every byte from the budget.
struct Counted<'a> {
    sock: TcpStream,
    budget: &'a Budget,
    read: u64,
    /// The last thing tried was to write.
    #[cfg(test)]
    writing: bool,
}

/// What has come and was not read counts too: it went over the line.
impl Drop for Counted<'_> {
    fn drop(&mut self) {
        let unread = tcp_info(&self.sock).map_or(0, |i| i.BytesIn.saturating_sub(self.read));
        self.budget.take(usize::try_from(unread).unwrap_or(usize::MAX));
    }
}

fn used_up() -> io::Error {
    io::Error::new(ErrorKind::QuotaExceeded, "the data for this measurement is used up")
}

impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let most = self.budget.take(buf.len());
        if most == 0 && !buf.is_empty() {
            return Err(used_up());
        }
        #[cfg(test)]
        {
            self.writing = false;
        }
        let got = self.sock.read(&mut buf[..most]);
        let n = *got.as_ref().unwrap_or(&0);
        self.budget.give_back(most - n);
        self.read += n as u64;
        got
    }
}

impl Write for Counted<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let most = self.budget.take(buf.len());
        if most == 0 && !buf.is_empty() {
            return Err(used_up());
        }
        #[cfg(test)]
        {
            self.writing = true;
        }
        let put = self.sock.write(&buf[..most]);
        self.budget.give_back(most - *put.as_ref().unwrap_or(&0));
        put
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Stream<'a> {
    Tls(Box<StreamOwned<ClientConnection, Counted<'a>>>),
    #[cfg(test)]
    Plain(Counted<'a>),
}

impl Stream<'_> {
    fn sock(&self) -> &TcpStream {
        match self {
            Stream::Tls(s) => &s.sock.sock,
            #[cfg(test)]
            Stream::Plain(s) => &s.sock,
        }
    }

    /// Do something with the stream as soon as it can be done, or end with `TimedOut`.
    fn when_ready<T>(&mut self, until: Until<'_>, mut f: impl FnMut(&mut dyn ReadWrite) -> io::Result<T>) -> io::Result<T> {
        loop {
            if until.over() {
                return Err(ErrorKind::TimedOut.into());
            }
            use windows_sys::Win32::Networking::WinSock::{POLLRDNORM, POLLWRNORM};
            // Only what it waits for: an answer nobody reads yet would end every wait at once.
            let (done, events) = match self {
                Stream::Tls(s) => (f(&mut **s), if s.conn.wants_write() { POLLWRNORM } else { POLLRDNORM }),
                #[cfg(test)]
                Stream::Plain(s) => (f(s), if s.writing { POLLWRNORM } else { POLLRDNORM }),
            };
            match done {
                Err(e) if e.kind() == ErrorKind::WouldBlock => wait(self.sock(), events),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Wait for one of these events, at most [`LOOK`] ms. The time limits of blocking sockets are no
/// help: Windows does not say how much was sent when one runs out.
fn wait(sock: &TcpStream, events: i16) {
    use windows_sys::Win32::Networking::WinSock::{WSAPoll, SOCKET, WSAPOLLFD};
    let mut fd = WSAPOLLFD { fd: sock.as_raw_socket() as SOCKET, events, revents: 0 };
    // SAFETY: one valid entry, and the socket is open as long as `sock` is borrowed.
    if unsafe { WSAPoll(&mut fd, 1, LOOK) } < 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Bytes the other end has confirmed. What a program has written may still lie in Windows' buffers.
fn confirmed(sock: &TcpStream) -> Option<u64> {
    tcp_info(sock).map(|i| i.BytesOut.saturating_sub(u64::from(i.BytesInFlight)))
}

/// What Windows counts for a connection.
fn tcp_info(sock: &TcpStream) -> Option<windows_sys::Win32::Networking::WinSock::TCP_INFO_v0> {
    use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SIO_TCP_INFO, SOCKET, TCP_INFO_v0};
    let version = 0u32;
    let mut info = TCP_INFO_v0::default();
    let mut got = 0u32;
    // SAFETY: the buffers live through the call and their sizes are given.
    let failed = unsafe {
        WSAIoctl(
            sock.as_raw_socket() as SOCKET,
            SIO_TCP_INFO,
            std::ptr::from_ref(&version).cast(),
            size_of::<u32>() as u32,
            std::ptr::from_mut(&mut info).cast(),
            size_of::<TCP_INFO_v0>() as u32,
            &mut got,
            std::ptr::null_mut(),
            None,
        )
    };
    (failed == 0).then_some(info)
}

/// Hold back how much a server may send ahead. It costs no speed on a home line: four connections
/// with 1 MB each carry far more than 100 Mbit/s even to a server 100 ms away.
fn limit_ahead(sock: &TcpStream) {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET, SOL_SOCKET, SO_RCVBUF};
    // SAFETY: the socket is open, and the value is an i32 of the size given.
    unsafe {
        setsockopt(sock.as_raw_socket() as SOCKET, SOL_SOCKET, SO_RCVBUF, std::ptr::from_ref(&WINDOW).cast(), size_of::<i32>() as i32);
    }
}

#[derive(Default)]
pub struct SystemNet {
    /// Tests speak to a server of their own, without TLS.
    #[cfg(test)]
    plain: bool,
}

impl SystemNet {
    /// The file at this address: https only, no redirect, and nothing but a whole answer of a
    /// sensible size. No name of the app is sent along.
    fn read_list(&self, url: &str) -> Option<Vec<u8>> {
        crate::dns::doh::install_crypto_provider();
        #[cfg(not(test))]
        let https = true;
        #[cfg(test)]
        let https = !self.plain;
        let answer = reqwest::blocking::Client::builder()
            .https_only(https)
            .timeout(LIST_WAIT)
            .connect_timeout(LIST_WAIT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?
            .get(url)
            .send()
            .ok()?;
        if answer.status() != reqwest::StatusCode::OK {
            return None;
        }
        let mut body = Vec::new();
        answer.take(LIST_MOST + 1).read_to_end(&mut body).ok()?;
        (body.len() as u64 <= LIST_MOST).then_some(body)
    }

    fn open<'a>(&self, host: &str, to: SocketAddr, budget: &'a Budget, until: Until<'_>) -> io::Result<Stream<'a>> {
        let left = until.at.saturating_duration_since(Instant::now()).min(CONNECT);
        if left.is_zero() || until.over() {
            return Err(ErrorKind::TimedOut.into());
        }
        let sock = run_cancellable(until.cancel, left, move || TcpStream::connect_timeout(&to, left))
            .unwrap_or_else(|| Err(ErrorKind::TimedOut.into()))?;
        limit_ahead(&sock);
        sock.set_nodelay(true)?;
        sock.set_nonblocking(true)?;
        let sock = Counted {
            sock,
            budget,
            read: 0,
            #[cfg(test)]
            writing: false,
        };
        #[cfg(test)]
        if self.plain {
            return Ok(Stream::Plain(sock));
        }
        let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let cfg = crate::cli::tls_config().map_err(io::Error::other)?;
        let conn = ClientConnection::new(cfg, name).map_err(io::Error::other)?;
        let mut stream = Stream::Tls(Box::new(StreamOwned::new(conn, sock)));
        // Writing nothing makes it finish the handshake.
        stream.when_ready(until, |s| s.flush())?;
        Ok(stream)
    }

    /// Send the head of a request. No name of the app goes along: it would tie the address to it.
    fn ask(stream: &mut Stream<'_>, host: &str, what: &str, length: Option<u64>, until: Until<'_>) -> io::Result<()> {
        let body = length.map_or_else(String::new, |n| {
            format!("Content-Type: application/octet-stream\r\nContent-Length: {n}\r\n")
        });
        let head = format!("{what} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\n{body}Connection: close\r\n\r\n");
        send(stream, head.as_bytes(), until, &mut |_| {})
    }
}

fn send(stream: &mut Stream<'_>, mut data: &[u8], until: Until<'_>, sent: &mut dyn FnMut(&Stream<'_>)) -> io::Result<()> {
    while !data.is_empty() {
        let n = stream.when_ready(until, |s| s.write(data))?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        data = &data[n..];
        sent(stream);
    }
    stream.when_ready(until, |s| s.flush())
}

/// Read up to the end of the head of an answer; what follows it already is returned. Only 200 is taken.
fn answer(stream: &mut Stream<'_>, until: Until<'_>, waiting: &mut dyn FnMut(&Stream<'_>)) -> io::Result<u64> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // In short pieces, so that what is confirmed meanwhile is seen.
        let slice = Until { at: until.at.min(Instant::now() + Duration::from_millis(20)), ..until };
        match stream.when_ready(slice, |s| s.read(&mut buf)) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => head.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::TimedOut && !until.over() => {
                waiting(stream);
                continue;
            }
            Err(e) => return Err(e),
        }
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let ok = head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200");
            return if ok { Ok((head.len() - end - 4) as u64) } else { Err(io::Error::other("the server refused")) };
        }
        if head.len() > 16 * 1024 {
            return Err(ErrorKind::InvalidData.into());
        }
    }
}

impl Net for SystemNet {
    fn stop_list(&self) -> Option<Vec<u8>> {
        self.read_list(STOP_LIST)
    }

    fn find(&self, server: &'static Server, budget: &Budget, until: Until<'_>) -> Option<SocketAddr> {
        let all = run_cancellable(until.cancel, CONNECT, || crate::cli::resolve_bounded(server.host, CONNECT))??;
        let to = *all.iter().find(|a| a.is_ipv4()).or(all.first())?;
        let mut stream = self.open(server.host, to, budget, until).ok()?;
        SystemNet::ask(&mut stream, server.host, "GET /backend/empty.php", None, until).ok()?;
        answer(&mut stream, until, &mut |_| {}).ok().map(|_| to)
    }

    fn knock(&self, to: SocketAddr, limit: Duration, cancel: &AtomicBool) -> Option<Duration> {
        run_cancellable(cancel, 2 * limit, move || {
            let start = Instant::now();
            TcpStream::connect_timeout(&to, limit).ok()?;
            Some(start.elapsed())
        })?
    }

    fn carry(&self, server: &Server, to: SocketAddr, load: Load<'_>, budget: &Budget, until: Until<'_>) -> io::Result<()> {
        let Load { way, bytes, moved } = load;
        let mut stream = self.open(server.host, to, budget, until)?;
        // However it ends, nothing goes on after it: neither what Windows still has to send, nor what
        // the server would.
        crate::dpi::end_with_a_reset(stream.sock());
        match way {
            Way::Down => {
                let what = format!("GET /backend/garbage.php?ckSize={}", bytes / (1024 * 1024));
                SystemNet::ask(&mut stream, server.host, &what, None, until)?;
                let mut have = answer(&mut stream, until, &mut |_| {})?;
                let mut buf = vec![0u8; 64 * 1024];
                // A little more than was asked for: the marks between the pieces of the answer.
                while have <= bytes + EXTRA {
                    moved.store(have.min(bytes), Ordering::SeqCst);
                    match stream.when_ready(until, |s| s.read(&mut buf)) {
                        Ok(0) => break,
                        Ok(n) => have += n as u64,
                        // Some servers close without saying so.
                        Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(e),
                    }
                }
                if have > bytes + EXTRA {
                    // It does not keep to what it is asked for, so nothing more is asked of it.
                    budget.close();
                    return Err(used_up());
                }
                moved.store(have.min(bytes), Ordering::SeqCst);
            }
            Way::Up => {
                SystemNet::ask(&mut stream, server.host, "POST /backend/empty.php", Some(bytes), until)?;
                let before = confirmed(stream.sock());
                let mut sent = 0;
                let note = |s: &Stream<'_>, sent: u64| {
                    if let (Some(now), Some(before)) = (confirmed(s.sock()), before) {
                        moved.fetch_max(now.saturating_sub(before).min(sent), Ordering::SeqCst);
                    }
                };
                let piece = noise();
                while sent < bytes {
                    let n = (bytes - sent).min(piece.len() as u64);
                    sent += n;
                    send(&mut stream, &piece[..n as usize], until, &mut |s| note(s, sent))?;
                }
                answer(&mut stream, until, &mut |s| note(s, sent))?;
                moved.store(bytes, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

/// 16 KB that nothing on the way can make smaller.
fn noise() -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..2048)
        .flat_map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fake::World;
    use std::net::TcpListener;

    /// A server on this PC. `serve` gets each connection after the head of the request was read.
    fn server(serve: impl Fn(TcpStream, String) + Send + Sync + 'static) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let serve = Arc::new(serve);
        std::thread::spawn(move || {
            for sock in listener.incoming().map_while(Result::ok) {
                let serve = Arc::clone(&serve);
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut byte = [0u8];
                    while !head.ends_with(b"\r\n\r\n") {
                        match (&sock).read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    serve(sock, String::from_utf8(head).unwrap());
                });
            }
        });
        at
    }

    const NET: SystemNet = SystemNet { plain: true };
    const ALL: [&Server; 3] = [&SERVERS[0], &SERVERS[1], &SERVERS[2]];

    fn carry(to: SocketAddr, way: Way, bytes: u64, budget: &Budget, limit: Duration, cancel: &AtomicBool) -> (io::Result<()>, u64) {
        let moved = AtomicU64::new(0);
        let until = Until { at: Instant::now() + limit, cancel };
        let end = NET.carry(&SERVERS[0], to, Load { way, bytes, moved: &moved }, budget, until);
        (end, moved.into_inner())
    }

    #[test]
    fn a_server_that_never_stops_sending_cannot_use_more_than_the_budget() {
        let to = server(|mut sock, _| {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            while sock.write_all(&[7; 65536]).is_ok() {}
        });
        let budget = Budget::new(3_000_000);
        // It asks for more than the budget holds, on four connections at once.
        std::thread::scope(|s| {
            let all: Vec<_> = (0..4)
                .map(|_| s.spawn(|| carry(to, Way::Down, 4 * 1024 * 1024, &budget, Duration::from_secs(10), &AtomicBool::new(false))))
                .collect();
            let got: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(got.iter().all(|(end, _)| end.as_ref().is_err_and(|e| e.kind() == ErrorKind::QuotaExceeded)));
            assert!(got.iter().map(|(_, n)| n).sum::<u64>() <= 3_000_000);
        });
        assert_eq!(budget.left(), 0);
        // When there is enough, a server that sends more than it was asked for is not asked again.
        let budget = Budget::new(30_000_000);
        let (end, _) = carry(to, Way::Down, 1024 * 1024, &budget, Duration::from_secs(10), &AtomicBool::new(false));
        assert!(end.is_err());
        assert_eq!(budget.left(), 0);
    }

    #[test]
    fn what_came_and_was_not_read_counts() {
        let to = server(|mut sock, _| {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let _ = sock.write_all(&[7; 300_000]);
            std::thread::sleep(Duration::from_secs(2));
        });
        let budget = Budget::new(10_000_000);
        let cancel = AtomicBool::new(false);
        let until = Until { at: Instant::now() + Duration::from_secs(5), cancel: &cancel };
        let mut stream = NET.open("x", to, &budget, until).unwrap();
        SystemNet::ask(&mut stream, "x", "GET /", None, until).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(10_000_000 - budget.left() < 1_000);
        drop(stream);
        assert!(10_000_000 - budget.left() > 300_000);
        // An honest answer is taken whole.
        let to = server(|mut sock, _| {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let _ = sock.write_all(&vec![7; 1024 * 1024]);
        });
        let (end, moved) = carry(to, Way::Down, 1024 * 1024, &budget, Duration::from_secs(5), &cancel);
        assert!(end.is_ok(), "{end:?}");
        assert_eq!(moved, 1024 * 1024);
    }

    #[test]
    fn an_upload_counts_what_has_arrived() {
        let to = server(|mut sock, head| {
            let length: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
            let mut left = length;
            let mut buf = vec![0; 65536];
            while left > 0 {
                left -= sock.read(&mut buf).unwrap();
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let budget = Budget::new(10_000_000);
        let (end, moved) = carry(to, Way::Up, UP, &budget, Duration::from_secs(10), &AtomicBool::new(false));
        assert!(end.is_ok(), "{end:?}");
        assert_eq!(moved, UP);
        // A server that reads nothing: what lies in buffers here is not what has arrived there.
        let to = server(|sock, _| {
            std::thread::sleep(Duration::from_secs(3));
            drop(sock);
        });
        let (end, moved) = carry(to, Way::Up, 40_000_000, &Budget::new(60_000_000), Duration::from_millis(600), &AtomicBool::new(false));
        assert_eq!(end.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(moved < 40_000_000, "{moved}");
    }

    #[test]
    fn cancelling_ends_a_connection_on_which_nothing_moves() {
        // It answers nothing, or stops in the middle; it does not read either.
        let silent = server(|sock, _| {
            std::thread::sleep(Duration::from_secs(5));
            drop(sock);
        });
        let stalls = server(|mut sock, _| {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\nsome");
            std::thread::sleep(Duration::from_secs(5));
        });
        for (to, way) in [(silent, Way::Down), (stalls, Way::Down), (silent, Way::Up)] {
            let cancel = AtomicBool::new(false);
            std::thread::scope(|s| {
                let job = s.spawn(|| carry(to, way, 40_000_000, &Budget::new(100_000_000), Duration::from_secs(20), &cancel));
                std::thread::sleep(Duration::from_millis(300));
                let at = Instant::now();
                cancel.store(true, Ordering::SeqCst);
                assert!(job.join().unwrap().0.is_err());
                assert!(at.elapsed() < Duration::from_millis(500), "{:?}", at.elapsed());
            });
        }
    }

    #[test]
    fn a_refusal_is_no_measurement_and_the_server_is_told_nothing() {
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&heads);
        let to = server(move |mut sock, head| {
            seen.lock().unwrap().push(head);
            let _ = sock.write_all(b"HTTP/1.1 429 Too Many Requests\r\n\r\nplease stop");
        });
        let budget = Budget::new(1_000_000);
        let (end, moved) = carry(to, Way::Down, 1024 * 1024, &budget, Duration::from_secs(5), &AtomicBool::new(false));
        assert!(end.is_err());
        assert_eq!(moved, 0);
        let head = heads.lock().unwrap()[0].to_lowercase();
        assert!(!head.contains("karasu") && !head.contains("user-agent"), "{head}");
    }

    #[test]
    fn the_numbers_fit_what_the_user_is_told() {
        const PLANNED: u64 = RUNS.len() as u64 * STREAMS as u64 * (DOWN + UP);
        // Room for the handshakes and for the frames of TLS and HTTP.
        const { assert!(PLANNED + PLANNED / 100 + 500_000 < BUDGET) };
        // 40 bytes of addresses for every 1448, and as much again for the answers to them. And what a
        // server that keeps to nothing has sent ahead on the last connections.
        const { assert!(MOST_MB * 1_000_000 > BUDGET * 104 / 100 + STREAMS as u64 * WINDOW as u64) };
    }

    #[test]
    fn the_speed_is_that_of_the_middle() {
        let ms = Duration::from_millis;
        // 1 MB in 0.1 s steps, after half a second in which nothing came.
        let steady: Vec<_> = (0..=20).map(|n| (ms(500 + n * 100), n * 100_000)).collect();
        assert_eq!(rate(&steady), Some(8000));
        // The last connection drags on: it does not count.
        let mut tail = steady.clone();
        tail.push((ms(6000), 2_050_000));
        assert_eq!(rate(&tail), Some(8000));
        assert_eq!(rate(&[(ms(0), 0), (ms(6000), 9_000)]), None, "next to nothing came");
        assert_eq!(rate(&[]), None);
        assert_eq!(rate(&[(ms(0), 0), (ms(1000), 1_000_000)]), Some(8000), "all at once");
    }

    fn done(with: Side, without: Side) -> String {
        Speed { server: None, without, with, method: None, mode: Mode::Targeted, bytes: 0, end: End::Done }.sentence()
    }

    #[test]
    fn a_difference_is_named_only_when_it_is_one() {
        let side = |down: [u32; 2], up: [u32; 2], delay: u32| Side {
            down: down.into(),
            up: up.into(),
            delay: vec![delay; 20],
            delays: vec![delay; 2],
            changes: vec![1; 18],
            tries: 20,
            lost: 0,
        };
        let line = || side([50_000, 60_000], [9_000, 10_000], 60);
        const FINE: &str = "No clear slowdown by the app was measured.";
        assert_eq!(done(line(), line()), FINE);
        // Slower on average, but the runs overlap, or differ as much among themselves: the line does
        // that by itself.
        assert_eq!(done(side([40_000, 52_000], [9_000, 9_500], 62), line()), FINE);
        assert_eq!(done(side([30_000, 45_000], [9_000, 9_500], 62), line()), FINE);
        let one = done(side([20_000, 24_000], [9_000, 9_500], 60), line());
        assert_eq!(one, "This time download was 60% slower with the app. Measure again to be sure.");
        let bad = done(side([20_000, 24_000], [900, 950], 90), line());
        assert!(bad.contains("download was 60% slower, upload was 91% slower and the delay was longer with"), "{bad}");
        assert!(done(Side { tries: 20, lost: 20, ..Side::default() }, line()).contains("did not answer"));
        assert!(done(line(), Side::default()).contains("too badly"));
        // The share counts, not the number.
        assert!(done(Side { lost: 5, ..line() }, line()).contains("lost"));
        assert_eq!(done(Side { lost: 6, ..line() }, Side { tries: 10, lost: 3, ..line() }), FINE);
        // One run says nothing, neither good nor bad.
        for with in [Side { down: vec![5_000], ..line() }, Side { up: vec![9_000], ..line() }] {
            assert!(done(with, line()).contains("not everything"));
        }
        assert!(done(line(), Side { down: vec![50_000], ..line() }).contains("too badly"));
    }

    /// Is the number right? A server that is held to a known speed, for all connections together.
    #[test]
    fn a_line_of_a_known_speed_is_measured_as_that() {
        /// Everybody waits for the time at which the bytes so far may have gone.
        fn held(start: Instant, total: &AtomicU64, bytes: u64, mbit: u64) {
            let sum = total.fetch_add(bytes, Ordering::SeqCst) + bytes;
            let due = Duration::from_micros(sum * 8 / mbit);
            std::thread::sleep(due.saturating_sub(start.elapsed()));
        }
        let measure = |way: Way, mbit: u64| {
            let clock = std::sync::OnceLock::new();
            let total = AtomicU64::new(0);
            let to = server(move |mut sock, head| {
                let start = *clock.get_or_init(Instant::now);
                const PIECE: usize = 8 * 1024;
                if way == Way::Down {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                    for _ in 0..DOWN as usize / PIECE {
                        held(start, &total, PIECE as u64, mbit);
                        if sock.write_all(&[7; PIECE]).is_err() {
                            return;
                        }
                    }
                } else {
                    let mut left: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    let mut buf = vec![0; PIECE];
                    while left > 0 {
                        let Ok(n) = sock.read(&mut buf) else { return };
                        if n == 0 {
                            return;
                        }
                        left -= n;
                        held(start, &total, n as u64, mbit);
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                }
            });
            let (budget, cancel) = (Budget::new(BUDGET), AtomicBool::new(false));
            let gap = Duration::ZERO;
            let r = Runner { net: &NET, server: &SERVERS[0], to, budget: &budget, cancel: &cancel, gap, transfer: TRANSFER };
            r.carry(way).unwrap()
        };
        std::thread::scope(|s| {
            // The last two are cut off by the time limit. What has arrived of an upload is only known
            // in steps, as the other end confirms it, so a slow one is less exact. In percent.
            for (way, mbit, off) in [(Way::Down, 100, 5), (Way::Down, 40, 5), (Way::Up, 20, 10), (Way::Down, 8, 5), (Way::Up, 4, 20)] {
                let measure = &measure;
                s.spawn(move || {
                    let got = measure(way, mbit);
                    println!("{way:?} {mbit} Mbit/s: measured {got} kbit/s");
                    assert!(u64::from(got).abs_diff(mbit * 1000) <= mbit * 10 * off, "{way:?}: {got} kbit/s of {mbit} Mbit/s");
                });
            }
        });
    }

    #[test]
    fn the_report_shows_every_run() {
        let world = World::new(Duration::ZERO);
        let mut s = measured(&world, &AtomicBool::new(false), &mut |_, _| {}).unwrap();
        (s.without.down, s.with.down) = (vec![24_960, 26_000], vec![25_100]);
        let text = s.report();
        assert!(text.contains("without      down=25.0 / 26.0 Mbit/s") && text.contains("with         down=25.1 Mbit/s"), "{text}");
        assert!(text.contains("method disorder, mode targeted") && text.contains("Server:      CESNET, Prague"), "{text}");
        assert!(!text.contains("203.0.113"), "no address: {text}");
    }

    /// A line that changes by a quarter up and down all by itself.
    #[test]
    fn a_restless_line_is_seldom_blamed_on_the_app() {
        let mut x = 0x1234_5678_9ABC_DEF1u64;
        let mut speed = |around: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            around * 3 / 4 + (x % u64::from(around / 2)) as u32
        };
        // The delay changes as well, and one try in ten is lost.
        let mut side = || Side {
            down: vec![speed(50_000), speed(50_000)],
            up: vec![speed(10_000), speed(10_000)],
            delay: vec![60; 20],
            delays: vec![speed(60), speed(60)],
            changes: Vec::new(),
            tries: 20,
            lost: (0..20).filter(|_| speed(100) < 80).count(),
        };
        let blamed = (0..10_000).filter(|_| done(side(), side()).starts_with("This time")).count();
        assert!(blamed < 500, "{blamed} of 10000");
    }

    #[test]
    fn cancelling_does_not_wait_for_a_connection_that_does_not_come() {
        // An address kept for documentation: nobody answers there.
        let nowhere = SocketAddr::from(([192, 0, 2, 1], 443));
        let cancel = AtomicBool::new(false);
        std::thread::scope(|s| {
            let carry = s.spawn(|| carry(nowhere, Way::Down, DOWN, &Budget::new(BUDGET), Duration::from_secs(6), &cancel));
            let knock = s.spawn(|| NET.knock(nowhere, CONNECT, &cancel));
            std::thread::sleep(Duration::from_millis(100));
            let at = Instant::now();
            cancel.store(true, Ordering::SeqCst);
            assert!(carry.join().unwrap().0.is_err());
            assert!(knock.join().unwrap().is_none());
            assert!(at.elapsed() < Duration::from_millis(500), "{:?}", at.elapsed());
        });
    }

    fn measured(world: &World, cancel: &AtomicBool, seen: &mut dyn FnMut(Step, usize)) -> Option<Speed> {
        let method = Some(StrategyId::Disorder);
        run(world.speed_deps(), &Config::default(), method, &ALL, cancel, &mut |s, _| seen(s, world.engines()))
    }

    #[test]
    fn the_app_runs_only_on_its_own_side() {
        let world = World::new(Duration::ZERO);
        let mut steps = Vec::new();
        let out = measured(&world, &AtomicBool::new(false), &mut |s, engines| steps.push((s, engines))).unwrap();
        assert_eq!(out.end, End::Done);
        assert_eq!((out.without.down.len(), out.with.up.len(), out.with.tries), (2, 2, 20));
        assert_eq!(steps.len(), FIRST.total);
        assert_eq!(steps.iter().map(|s| s.0.step).collect::<Vec<_>>(), (1..=FIRST.total).collect::<Vec<_>>());
        assert!(steps.iter().all(|(s, engines)| *engines == usize::from(s.with)), "{steps:?}");
        assert_eq!((world.starts(), world.engines()), (1, 0));
        assert!(out.bytes > 0 && out.bytes <= BUDGET);
    }

    #[test]
    fn whatever_ends_it_leaves_no_engine_behind() {
        // The line goes away while the engine runs.
        let world = World::new(Duration::ZERO);
        let cancel = AtomicBool::new(false);
        let gone = world.clone();
        let out = measured(&world, &cancel, &mut |s, _| {
            if s.with {
                gone.edit(|w| w.offline = true);
            }
        });
        assert_eq!((out.unwrap().end, world.engines()), (End::LineLost, 0));
        // Never there.
        assert_eq!(measured(&world, &cancel, &mut |_, _| {}).unwrap().end, End::NoServer);
        // The engine does not start: the side without the app stands.
        let world = World::new(Duration::ZERO);
        world.edit(|w| w.start_error = Some(1275));
        let out = measured(&world, &cancel, &mut |_, _| {}).unwrap();
        assert!(matches!(&out.end, End::Engine(e) if e.contains("1275")));
        assert!(!out.without.down.is_empty() && out.with == Side::default());
        // Cancelled at every step.
        for at in 1..=FIRST.total {
            let world = World::new(Duration::ZERO);
            let cancel = AtomicBool::new(false);
            let out = measured(&world, &cancel, &mut |s, _| {
                if s.step == at {
                    cancel.store(true, Ordering::SeqCst);
                }
            });
            assert!(out.is_none(), "step {at}");
            assert_eq!(world.engines(), 0);
        }
    }

    #[test]
    fn it_stops_when_the_data_is_used_up() {
        let world = World::new(Duration::ZERO);
        let deps = Deps { budget: BUDGET / 2, ..world.speed_deps() };
        let out = run(deps, &Config::default(), None, &ALL, &AtomicBool::new(false), &mut |_, _| {}).unwrap();
        assert_eq!(out.end, End::Early);
        assert!(out.bytes <= BUDGET / 2);
    }

    #[test]
    fn the_stop_list_can_only_switch_off() {
        let left = |list: &str| left_by(list.as_bytes()).iter().map(|s| s.host).collect::<Vec<_>>();
        let [cesnet, turris, clouvider] = ALL.map(|s| s.host);
        let all = vec![cesnet, turris, clouvider];
        assert_eq!(left(""), all);
        assert!(left("off\n").is_empty());
        assert!(left("  OFF   # until we have asked\n").is_empty());
        // Nothing brings a server back after it.
        assert!(left("off\nstop librespeed.turris.cz\non\n").is_empty());
        assert_eq!(left("stop librespeed.turris.cz\n"), [cesnet, clouvider]);
        assert_eq!(left("Stop Speedtest.CESNET.cz # they asked\n"), [turris, clouvider]);
        assert!(left(&all.iter().map(|h| format!("stop {h}\n")).collect::<String>()).is_empty());
        // Windows line ends, and the mark some editors put first.
        assert_eq!(left("# a comment\r\nstop speedtest.cesnet.cz\r\n"), [turris, clouvider]);
        assert!(left("\u{feff}off\r\n").is_empty());
        // What it does not know says nothing: an unknown host, another server, a changed limit.
        for junk in [
            "stop example.com",
            "stop",
            "stop speedtest.cesnet.cz librespeed.turris.cz",
            "add evil.example",
            "server evil.example",
            "budget 900000000",
            "off please",
            "# off",
            "<html>\n<body>404: off</body>\n</html>",
            "\0\u{1}\u{2}",
        ] {
            assert_eq!(left(junk), all, "{junk:?}");
        }
        assert_eq!(left_by(&[0xff, 0xfe, 0x00, 0x80]).len(), 3);
    }

    /// The file may stop servers at any time; what it says must be understood.
    #[test]
    fn every_line_of_the_file_in_the_project_is_understood() {
        let shipped = include_str!("../speed-servers.txt");
        assert!(shipped.len() as u64 <= LIST_MOST);
        for line in shipped.trim_start_matches('\u{feff}').lines() {
            if !line.split('#').next().unwrap_or_default().trim().is_empty() {
                assert!(left_by(line.as_bytes()).len() < SERVERS.len(), "this line stops nothing: {line}");
            }
        }
        for server in ALL {
            assert!(shipped.contains(server.host), "{} is not named in the file", server.host);
        }
        assert!(STOP_LIST.ends_with("/main/speed-servers.txt"));
    }

    /// The real way to GitHub, with a small file of the project that is public already.
    #[test]
    #[ignore = "live network"]
    fn read_a_public_file_live() {
        let file = STOP_LIST.replace("speed-servers.txt", ".gitattributes");
        let got = SystemNet::default().read_list(&file);
        assert!(got.is_some_and(|b| !b.is_empty()), "{file} was not read");
    }

    #[test]
    fn the_list_is_taken_only_whole_small_and_from_where_it_was_asked() {
        fn served(head: &'static str, body: &'static [u8]) -> (Option<Vec<u8>>, String) {
            let heads = Arc::new(std::sync::Mutex::new(String::new()));
            let seen = Arc::clone(&heads);
            let to = server(move |mut sock, request| {
                *seen.lock().unwrap() = request;
                let _ = write!(sock, "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = sock.write_all(body);
            });
            let got = NET.read_list(&format!("http://{to}/speed-servers.txt"));
            let asked = heads.lock().unwrap().to_lowercase();
            (got, asked)
        }
        const LARGE: &[u8] = &[b'#'; LIST_MOST as usize + 1];
        let (got, asked) = served("200 OK", b"off\n");
        assert_eq!(got.as_deref(), Some(&b"off\n"[..]));
        assert!(asked.starts_with("get /speed-servers.txt "), "{asked}");
        assert!(!asked.contains("user-agent") && !asked.contains("karasu"), "{asked}");
        assert!(served("200 OK", &LARGE[1..]).0.is_some(), "just small enough");
        assert_eq!(served("200 OK", LARGE).0, None);
        assert_eq!(served("404 Not Found", b"off\n").0, None);
        assert_eq!(served("500 Internal Server Error", b"off\n").0, None);
        assert_eq!(served("302 Found\r\nLocation: http://127.0.0.1:1/other", b"off\n").0, None);
        // Nothing listens.
        assert_eq!(NET.read_list("http://127.0.0.1:1/speed-servers.txt"), None);
        // The real way takes no plain address.
        let to = server(|mut sock, _| {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\noff");
        });
        assert_eq!(SystemNet::default().read_list(&format!("http://{to}/")), None);
    }

    #[test]
    fn without_the_list_the_built_in_servers_stand() {
        let world = World::new(Duration::ZERO);
        let ask = |world: &World| allowed(Arc::new(world.clone()), &AtomicBool::new(false)).unwrap();
        assert_eq!(ask(&world), ALL);
        world.edit(|w| w.stop_list = Some("off".to_owned()));
        assert!(ask(&world).is_empty());
        // One that does not come in time is as good as none.
        world.edit(|w| w.list_time = 3 * LIST_WAIT);
        let at = Instant::now();
        assert_eq!(ask(&world), ALL);
        assert!(at.elapsed() < 2 * LIST_WAIT, "{:?}", at.elapsed());
    }

    #[test]
    fn cancelling_does_not_wait_for_the_list() {
        let world = World::new(Duration::ZERO);
        world.edit(|w| w.list_time = LIST_WAIT);
        let cancel = AtomicBool::new(false);
        std::thread::scope(|s| {
            let asked = s.spawn(|| allowed(Arc::new(world.clone()), &cancel));
            std::thread::sleep(Duration::from_millis(100));
            let at = Instant::now();
            cancel.store(true, Ordering::SeqCst);
            assert_eq!(asked.join().unwrap(), None);
            assert!(at.elapsed() < Duration::from_millis(500), "{:?}", at.elapsed());
        });
    }

    #[test]
    fn a_stopped_server_is_never_asked() {
        let world = World::new(Duration::ZERO);
        // Nobody answers, so every server that may be asked is.
        world.edit(|w| w.offline = true);
        let servers = left_by(b"stop librespeed.turris.cz");
        let cancel = AtomicBool::new(false);
        let out = run(world.speed_deps(), &Config::default(), None, &servers, &cancel, &mut |_, _| {}).unwrap();
        assert_eq!(out.end, End::NoServer);
        assert_eq!(world.finds(), ["speedtest.cesnet.cz", "fra.speedtest.clouvider.net"]);
    }

    #[test]
    fn a_switched_off_measurement_claims_nothing() {
        let off = Speed::switched_off(Mode::Targeted);
        assert_eq!(off.report(), "Result:      The measurement is switched off at the moment.\n");
        assert_eq!((off.bytes, off.server), (0, None));
    }

    /// `cargo test --lib speed_of_this_line -- --ignored --nocapture`: the side without the app, for
    /// real. Uses about 25 MB for each server.
    #[test]
    #[ignore = "goes to the Internet"]
    fn speed_of_this_line() {
        let cancel = AtomicBool::new(false);
        for server in &SERVERS {
            let budget = Budget::new(BUDGET);
            let net = SystemNet::default();
            let to = net.find(server, &budget, Until { at: Instant::now() + CONNECT * 2, cancel: &cancel });
            let Some(to) = to else {
                println!("{}: no answer", server.name);
                continue;
            };
            let r = Runner { net: &net, server, to, budget: &budget, cancel: &cancel, gap: Duration::from_millis(40), transfer: TRANSFER };
            let mut side = Side::default();
            r.delay(&mut side);
            let start = Instant::now();
            let down = r.carry(Way::Down);
            let took = start.elapsed();
            let up = r.carry(Way::Up);
            println!(
                "{}: down {down:?} kbit/s ({took:?}), up {up:?} ({:?}), delay {:?} ms, varies {:?}, lost {}/{}, {} bytes",
                server.name, start.elapsed() - took, side.delay_ms(), side.varies_ms(), side.lost, side.tries, BUDGET - budget.left(),
            );
        }
    }
}
