//! Outage simulation: the supervisor on a line that comes and goes, with virtual time.
//!
//! Only for tests. Checks take virtual time, so an outage can begin and end in the middle of a
//! search; the scenarios move its beginning and its length over a whole range. The rule:
//!
//! * After an outage that was not declared a loss, two minutes of good line are enough to be
//!   connected with the right method, and nothing said "Offline" meanwhile.
//! * A loss that was declared stays one: no engine, no start, until the user connects.

use super::*;
use crate::engine::StrategyId::{FakeTtl, SplitSni};
use crate::net::isp::KnownIsp;

const HOME: &str = "0123456789abcdef";
const CAFE: &str = "fedcba9876543210";
const GOOD: Duration = Duration::from_secs(120);

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// What happens on the line. All times are seconds or durations since the start.
#[derive(Clone)]
struct Line {
    /// No Internet at all in these spans.
    down: Vec<(Duration, Duration)>,
    /// Secure DNS answers nothing in these spans; the rest works.
    doh_down: Vec<(Duration, Duration)>,
    /// Only IP connections work in these spans: a wrong clock, or dead DNS.
    names_down: Vec<(Duration, Duration)>,
    /// The PC sleeps at this time, this long.
    sleep: Option<(Duration, Duration)>,
    /// Does the monotonic clock run on during sleep?
    mono_sleeps: bool,
    /// The gateway's address is unknown for this long after each return of the line.
    mac_late: Duration,
    /// From this time on the PC is on another network.
    moves: Option<Duration>,
    blocked: bool,
    /// Ordinary sites fail while the engine runs, whatever it does, until this time.
    engine_harms: Duration,
    /// This method breaks ordinary sites.
    breaks: Option<StrategyId>,
    /// The fixed IPs are blocked.
    ips_blocked: bool,
    /// The system's own DNS is dead from this time on; names work only over Secure DNS.
    system_dns_dies: Duration,
}

impl Line {
    fn good() -> Line {
        Line {
            down: Vec::new(),
            doh_down: Vec::new(),
            names_down: Vec::new(),
            sleep: None,
            mono_sleeps: false,
            mac_late: Duration::ZERO,
            moves: None,
            blocked: true,
            engine_harms: Duration::ZERO,
            breaks: None,
            ips_blocked: false,
            system_dns_dies: Duration::MAX,
        }
    }

    fn down(from: Duration, length: Duration) -> Line {
        Line { down: vec![(from, from + length)], ..Line::good() }
    }
}

struct Sim {
    line: Line,
    /// Time as the line sees it: awake and asleep.
    now: Duration,
    mono: Duration,
    wall: Duration,
    slept: bool,
    // The engine.
    running: bool,
    strategy: StrategyId,
    paused: bool,
    doh_ready: bool,
    starts: usize,
    pauses: usize,
}

fn within(spans: &[(Duration, Duration)], t: Duration) -> bool {
    spans.iter().any(|(a, b)| *a <= t && t < *b)
}

impl Sim {
    fn pass(&mut self, d: Duration) {
        self.now += d;
        self.mono += d;
        self.wall += d;
        if let Some((_, length)) = self.line.sleep.filter(|(at, _)| !self.slept && self.now >= *at) {
            self.slept = true;
            self.now += length;
            self.wall += length;
            if self.line.mono_sleeps {
                self.mono += length;
            }
        }
    }

    fn up(&self) -> bool {
        !within(&self.line.down, self.now)
    }

    fn names(&self) -> bool {
        self.up() && !within(&self.line.names_down, self.now)
    }

    /// Can an ordinary site be opened the way things are set up now?
    fn ordinary(&self) -> bool {
        let harmed = self.running && (self.now < self.line.engine_harms || !self.paused && self.line.breaks == Some(self.strategy));
        let dns = self.now < self.line.system_dns_dies || self.running && self.doh_ready;
        self.names() && !harmed && dns
    }

    fn doh(&self) -> bool {
        self.names() && !within(&self.line.doh_down, self.now)
    }
}

#[derive(Clone)]
struct World(Arc<Mutex<Sim>>);

impl World {
    fn with<R>(&self, f: impl FnOnce(&mut Sim) -> R) -> R {
        f(&mut lock(&self.0))
    }
}

struct SimEngine(World);

impl EngineApi for SimEngine {
    fn set_options(&self, o: EngineOptions) {
        self.0.with(|w| {
            w.pauses += usize::from(o.paused && !w.paused);
            (w.strategy, w.paused) = (o.strategy, o.paused);
            w.pass(ms(150));
        });
    }
    fn stats(&self) -> StatsSnapshot {
        StatsSnapshot::default()
    }
    fn is_running(&self) -> bool {
        self.0.with(|w| w.running)
    }
    fn packet_strategy(&self) -> Option<StrategyId> {
        self.0.with(|w| (!w.paused).then_some(w.strategy))
    }
    fn poll_dns(&self) {
        self.0.with(|w| w.doh_ready = w.doh());
    }
    fn dns_stats(&self) -> Option<DnsStats> {
        self.0.with(|w| {
            Some(DnsStats {
                provider: "cloudflare",
                readiness: if w.doh_ready { ResolverReadiness::Ready { latency_ms: 20 } } else { ResolverReadiness::Failed },
                ..DnsStats::default()
            })
        })
    }
}

impl Drop for SimEngine {
    fn drop(&mut self) {
        self.0.with(|w| w.running = false);
    }
}

impl EngineFactory for World {
    fn start(&mut self, o: &EngineOptions) -> anyhow::Result<Box<dyn EngineApi>> {
        self.with(|w| {
            w.pass(if w.doh() { ms(200) } else { s(3) });
            w.starts += 1;
            w.running = true;
            w.doh_ready = w.doh();
            (w.strategy, w.paused) = (o.strategy, o.paused);
        });
        Ok(Box::new(SimEngine(self.clone())))
    }
}

impl Prober for World {
    fn probe(&self, host: &str, timeout: Duration) -> ProbeResult {
        self.with(|w| {
            let control = host == "example.com" || host == "www.microsoft.com";
            // The probes of a batch run side by side: one of them stands for the time of all.
            if host == "example.com" {
                let reached = w.ordinary();
                w.pass(if reached { ms(100) } else { timeout });
                if !reached {
                    return ProbeResult::Timeout;
                }
            }
            if !w.names() || control && !w.ordinary() {
                return ProbeResult::Timeout;
            }
            let treated = w.running && !w.paused && w.strategy == FakeTtl;
            // Without Secure DNS the provider's own DNS gives a wrong address.
            if control || !w.line.blocked || treated && w.doh_ready {
                ProbeResult::Ok
            } else {
                ProbeResult::TlsError
            }
        })
    }

    fn probe_large(&self, host: &str, timeout: Duration) -> ProbeResult {
        if host == "example.com" { ProbeResult::Ok } else { self.probe(host, timeout) }
    }

    fn internet_transport_ok(&self, timeout: Duration) -> bool {
        self.with(|w| {
            let up = w.up() && !w.line.ips_blocked;
            w.pass(if up { ms(50) } else { timeout });
            up
        })
    }
}

impl Clock for World {
    fn mono(&self) -> Duration {
        self.with(|w| w.mono)
    }
    fn wall(&self) -> Duration {
        self.with(|w| w.wall)
    }
    fn wait(&self, _wake: &Wake, d: Duration) {
        self.with(|w| w.pass(d));
    }
}

impl NetIdSource for World {
    fn current(&self, asn: Option<u32>) -> NetId {
        self.with(|w| {
            let late = w.line.down.iter().any(|(_, end)| *end <= w.now && w.now < *end + w.line.mac_late);
            if w.up() && !late {
                let id = if w.line.moves.is_some_and(|t| w.now >= t) { CAFE } else { HOME };
                NetId { id: id.to_owned(), kind: NetIdKind::Mac }
            } else {
                netid::net_id_from(None, asn)
            }
        })
    }
}

impl IspLookup for World {
    fn lookup(&self, _: &IspChoice) -> anyhow::Result<IspInfo> {
        self.with(|w| {
            let up = w.names();
            w.pass(if up { ms(300) } else { s(2) });
            anyhow::ensure!(up, "no network");
            Ok(IspInfo { asn: 64500, org: "Example Net".into(), known: Some(KnownIsp::Other), https_asn: true })
        })
    }
}

/// The comparison of providers is not the subject here.
impl Lab for World {
    fn lookup(&self, _: DnsProvider, _: &str) -> Option<Vec<std::net::IpAddr>> {
        None
    }
    fn open(&self, _: &str, _: &[std::net::IpAddr], _: Duration) -> dns_rounds::Shot {
        dns_rounds::Shot { result: ProbeResult::Timeout, connect_ms: 0, flows: Vec::new() }
    }
}

struct Run {
    w: World,
    core: Core,
    shared: Arc<Shared>,
    /// Every state in which a tick ended, with the time.
    seen: Vec<(Duration, State)>,
}

impl Run {
    fn new(cfg: Config, line: Line) -> Run {
        let w = World(Arc::new(Mutex::new(Sim {
            line,
            now: Duration::ZERO,
            mono: s(1000),
            wall: s(1_700_000_000),
            slept: false,
            running: false,
            strategy: SplitSni,
            paused: true,
            doh_ready: false,
            starts: 0,
            pauses: 0,
        })));
        let shared = Arc::new(Shared::new(Status {
            state: State::Starting,
            strategy: None,
            sites: Vec::new(),
            isp: String::new(),
            mode: cfg.mode,
            since: 0,
            dns_quiet: false,
            names_dead: false,
        }));
        let deps = Deps {
            engine: Box::new(w.clone()),
            prober: Arc::new(w.clone()),
            clock: Arc::new(w.clone()),
            netid: Arc::new(w.clone()),
            isp: Arc::new(w.clone()),
            lab: Arc::new(w.clone()),
            cache: Cache::in_memory(),
            probe_timeout: s(1),
            settle: Duration::ZERO,
        };
        let targets = crate::sites::targets(&cfg);
        let core = Core::new(deps, cfg, targets, Arc::clone(&shared));
        Run { w, core, shared, seen: Vec::new() }
    }

    fn now(&self) -> Duration {
        self.w.with(|w| w.now)
    }

    fn state(&self) -> State {
        lock(&self.shared.status).state.clone()
    }

    /// Connect, or go on, until this time.
    fn until(&mut self, end: Duration) -> &mut Run {
        if self.seen.is_empty() {
            self.core.startup();
            self.seen.push((self.now(), self.state()));
        }
        while self.now() < end {
            self.core.cycle();
            self.seen.push((self.now(), self.state()));
        }
        self
    }

    fn was(&self, state: &State) -> bool {
        self.seen.iter().any(|(_, s)| s == state)
    }

    fn assert_connected(&self, what: &str) {
        let story = || format!("{what}: {:?}", self.seen);
        assert_eq!(self.state(), State::Active, "{}", story());
        assert_eq!(lock(&self.shared.status).strategy, Some(FakeTtl), "{}", story());
        assert!(self.w.with(|w| w.running && !w.paused && w.strategy == FakeTtl), "{}", story());
        assert!(!self.was(&State::Offline), "{}", story());
    }

    /// The loss was declared, everything is off, and stays so on a good line.
    fn assert_lost(&mut self, what: &str) {
        assert_eq!(self.state(), State::Offline, "{what}: {:?}", self.seen);
        assert!(!self.w.with(|w| w.running), "{what}");
        let starts = self.w.with(|w| w.starts);
        let end = self.now() + s(900);
        self.until(end);
        assert_eq!(self.state(), State::Offline, "{what}: came back by itself");
        assert_eq!(self.w.with(|w| w.starts), starts, "{what}");
    }
}

fn manual() -> Config {
    Config { strategy: StrategyChoice::Manual(FakeTtl), ..Config::default() }
}

/// Collect what goes wrong over many scenarios instead of stopping at the first.
fn all_hold<T: Clone + Send + std::fmt::Debug + 'static>(cases: Vec<T>, check: impl Fn(T) + Send + Sync + 'static) {
    let check = Arc::new(check);
    let total = cases.len();
    let mut bad = Vec::new();
    for batch in cases.chunks(8) {
        let runs: Vec<_> = batch
            .iter()
            .cloned()
            .map(|case| {
                let check = Arc::clone(&check);
                std::thread::spawn(move || check(case))
            })
            .collect();
        for (run, case) in runs.into_iter().zip(batch) {
            if let Err(e) = run.join() {
                bad.push(format!("{case:?}: {}", e.downcast_ref::<String>().map_or("?", |s| &s[..s.len().min(700)])));
            }
        }
    }
    assert!(bad.is_empty(), "{} of {total} scenarios fail, for example\n{}", bad.len(), bad[..bad.len().min(3)].join("\n"));
}

#[test]
fn short_outages_while_connected() {
    let mut cases = Vec::new();
    for from in (60_000..122_000).step_by(3_100) {
        for length in [1_000, 6_000, 20_000, 45_000, 80_000] {
            cases.push((from, length));
        }
    }
    all_hold(cases, |(from, length)| {
        let end = ms(from + length);
        let mut r = Run::new(Config::default(), Line::down(ms(from), ms(length)));
        r.until(end + GOOD).assert_connected("auto");
        assert!(r.w.with(|w| w.starts) <= 3, "engine starts");
    });
}

#[test]
fn short_outages_with_a_chosen_method() {
    let mut cases = Vec::new();
    for from in (0..75_000).step_by(6_700) {
        for length in [1_000, 20_000, 80_000] {
            cases.push((from, length));
        }
    }
    all_hold(cases, |(from, length)| {
        let mut r = Run::new(manual(), Line::down(ms(from), ms(length)));
        r.until(ms(from + length) + GOOD).assert_connected("manual");
    });
}

/// The first search takes a few seconds: the outage begins and ends in each part of it.
#[test]
fn outages_during_the_first_search() {
    let mut cases = Vec::new();
    for from in (0..9_000).step_by(450) {
        for length in [400, 1_500, 5_000, 30_000] {
            cases.push((from, length));
        }
    }
    all_hold(cases, |(from, length)| {
        let mut r = Run::new(Config::default(), Line::down(ms(from), ms(length)));
        r.until(ms(from + length) + GOOD).assert_connected("first search");
    });
}

#[test]
fn the_network_comes_late_after_windows_starts() {
    let mut cases = Vec::new();
    for length in [3, 20, 61, 100, 170, 240] {
        for (names, mac) in [(0, 0), (15, 0), (0, 20), (15, 20)] {
            cases.push((length, names, mac));
        }
    }
    all_hold(cases, |(length, names, mac)| {
        let line = Line {
            names_down: vec![(Duration::ZERO, s(length + names))],
            mac_late: s(mac),
            ..Line::down(Duration::ZERO, s(length))
        };
        Run::new(Config::default(), line).until(s(length + names.max(mac)) + GOOD).assert_connected("late network");
    });
}

#[test]
fn sleep_and_wake() {
    let mut cases = Vec::new();
    for at in [70, 77, 83, 90, 101, 118] {
        for back in [0, 8, 40, 200] {
            for mono_sleeps in [false, true] {
                for (names, mac) in [(0, 0), (12, 20)] {
                    cases.push((at, back, mono_sleeps, names, mac));
                }
            }
        }
    }
    all_hold(cases, |(at, back, mono_sleeps, names, mac)| {
        let (asleep, wake) = (s(at), s(at + 3600));
        let line = Line {
            sleep: Some((asleep, s(3600))),
            mono_sleeps,
            names_down: vec![(asleep, wake + s(back + names))],
            mac_late: s(mac),
            ..Line::down(asleep, s(3600 + back))
        };
        Run::new(Config::default(), line).until(wake + s(back + names.max(mac)) + GOOD).assert_connected("sleep");
    });
}

/// Asleep at home, awake somewhere else.
#[test]
fn waking_up_on_another_network() {
    all_hold(vec![0, 5, 30, 120], |back| {
        let wake = s(80 + 3600);
        let line = Line {
            sleep: Some((s(80), s(3600))),
            moves: Some(s(81)),
            ..Line::down(s(80), s(3600 + back))
        };
        let mut r = Run::new(Config::default(), line);
        r.until(wake + s(back) + GOOD).assert_connected("another network");
        assert_eq!(r.core.netid, CAFE);
    });
}

#[test]
fn a_line_that_comes_and_goes() {
    all_hold((60..75).step_by(2).collect(), |from| {
        let down: Vec<_> = (0..6).map(|i| (s(from + 19 * i), s(from + 19 * i + 9))).collect();
        let end = down[5].1;
        let mut r = Run::new(Config::default(), Line { down, ..Line::good() });
        r.until(end + GOOD).assert_connected("flapping");
    });
}

#[test]
fn a_long_loss_is_declared_and_stays() {
    let cases = vec![(Config::default(), 70, 300), (Config::default(), 97, 400), (manual(), 70, 300), (Config::default(), 0, 900)];
    all_hold(cases, |(cfg, from, length)| {
        let mut r = Run::new(cfg, Line::down(s(from), s(length)));
        r.until(s(from + length)).assert_lost("long loss");
    });
}

/// The wait has the length it is meant to have.
#[test]
fn the_wait_for_the_internet_has_its_length() {
    let lost_at = |line: Line| {
        let mut r = Run::new(Config::default(), line);
        r.until(s(700));
        r.seen.iter().find(|(_, state)| *state == State::Offline).map(|(t, _)| t.as_secs()).expect("declared")
    };
    // Noticed within a minute and a tick.
    let connected = lost_at(Line::down(s(70), s(9000)));
    assert!((70 + 90..=70 + 75 + 90 + 20).contains(&connected), "{connected}");
    let start = lost_at(Line::down(Duration::ZERO, s(9000)));
    assert!((300..=330).contains(&start), "{start}");
}

/// Each loss has the whole wait: what was used up by an earlier one does not count.
#[test]
fn two_losses_are_two() {
    let down = vec![(s(70), s(145)), (s(300), s(375)), (s(530), s(605))];
    Run::new(Config::default(), Line { down, ..Line::good() }).until(s(605) + GOOD).assert_connected("three losses");
}

/// Asleep while it waits: the wait starts over, and is the long one.
#[test]
fn sleep_during_the_wait() {
    all_hold(vec![(false, 30), (true, 30), (false, 280), (true, 280)], |(mono_sleeps, back)| {
        let wake = s(140 + 3600);
        let line = Line { sleep: Some((s(140), s(3600))), mono_sleeps, ..Line::down(s(62), s(78 + 3600 + back)) };
        Run::new(Config::default(), line).until(wake + s(back) + GOOD).assert_connected("sleep during the wait");
    });
}

/// Something on the PC does not get along with the engine: no ordinary site opens while it runs.
/// It must not be started again and again, and the panel must not blame the Internet.
#[test]
fn an_engine_that_is_in_the_way_is_left_off() {
    all_hold(vec![Config::default(), manual()], |cfg| {
        let end = s(3600);
        let mut r = Run::new(cfg, Line { engine_harms: end, ..Line::good() });
        r.until(end);
        let starts = r.w.with(|w| w.starts);
        assert!(starts <= 30, "{starts} engine starts in an hour");
        assert!(matches!(r.state(), State::Failed(m) if m == ENGINE_IN_THE_WAY));
        assert!(!r.w.with(|w| w.running), "the Internet works meanwhile");
        r.until(end + BACKOFF[3] + GOOD).assert_connected("the other program is gone");
    });
}

/// The other program stayed behind on the old network: no need to sit out the pause.
#[test]
fn an_engine_left_off_is_tried_on_another_network() {
    let t = s(3600);
    let mut r = Run::new(Config::default(), Line { engine_harms: t, moves: Some(t), ..Line::good() });
    r.until(t - s(20));
    let story: Vec<_> = r.seen.iter().rev().take(6).collect();
    assert!(matches!(r.state(), State::Failed(_)), "{story:?}");
    r.until(t + s(60)).assert_connected("another network");
}

/// The method chosen by hand breaks ordinary sites, and the fixed IPs are blocked as well.
#[test]
fn a_chosen_method_that_breaks_things_is_no_loss() {
    let cfg = Config { strategy: StrategyChoice::Manual(SplitSni), ..Config::default() };
    let mut r = Run::new(cfg, Line { breaks: Some(SplitSni), ips_blocked: true, ..Line::good() });
    r.until(s(3600));
    assert_eq!(r.state(), State::NoneWorks);
    assert!(!r.was(&State::Waiting) && !r.was(&State::Offline));
    let (starts, pauses) = r.w.with(|w| (w.starts, w.pauses));
    assert_eq!(starts, 1);
    assert!(pauses <= 80, "{pauses} pauses in an hour");
}

/// Only Secure DNS works: the looks without the engine cannot see that the line is back.
#[test]
fn the_systems_dns_is_dead() {
    all_hold(vec![5, 40, 75], |length| {
        let line = Line { system_dns_dies: s(65), ..Line::down(s(70), s(length)) };
        let mut r = Run::new(Config::default(), line);
        r.until(s(70 + length) + s(60)).assert_connected("only Secure DNS");
    });
}

/// One lost check must not take the method away for a moment.
#[test]
fn a_blip_costs_nothing() {
    all_hold((60_000..80_000).step_by(350).collect(), |from| {
        let mut r = Run::new(Config::default(), Line::good());
        r.until(s(50));
        let before = r.w.with(|w| {
            w.line.down = vec![(ms(from), ms(from + 700))];
            (w.starts, w.pauses)
        });
        r.until(ms(from) + GOOD).assert_connected("blip");
        assert_eq!(r.w.with(|w| (w.starts, w.pauses)), before, "protection was interrupted");
    });
}

/// Secure DNS fails for a while and comes back with the same provider: the sites went on opening.
#[test]
fn a_secure_dns_failure_does_not_pause_the_method() {
    all_hold(vec![(65, 10), (70, 40), (75, 14)], |(from, length)| {
        let mut r = Run::new(Config::default(), Line { doh_down: vec![(s(from), s(from + length))], ..Line::good() });
        r.until(s(50));
        let before = r.w.with(|w| w.pauses);
        r.until(s(from + length) + GOOD).assert_connected("Secure DNS");
        assert_eq!(r.w.with(|w| w.pauses), before, "the method was paused");
    });
}

/// Secure DNS was not there when the sites were judged: they are judged again with it.
#[test]
fn secure_dns_that_comes_late_is_used() {
    all_hold(vec![5, 40, 200], |length| {
        let mut r = Run::new(Config::default(), Line { doh_down: vec![(Duration::ZERO, s(length))], ..Line::good() });
        r.until(s(length) + GOOD).assert_connected("late Secure DNS");
    });
}

/// IP connections work, but no secure page opens: a wrong clock, or dead DNS. The pauses between
/// searches hold, and the end of it is noticed soon.
#[test]
fn no_names_for_an_hour() {
    all_hold(vec![Config::default(), manual()], |cfg| {
        let end = s(70 + 3600);
        let mut r = Run::new(cfg, Line { names_down: vec![(s(70), end)], ..Line::good() });
        r.until(s(60));
        let before = r.w.with(|w| w.starts);
        r.until(end);
        assert_eq!(r.state(), State::NoneWorks);
        let starts = r.w.with(|w| w.starts) - before;
        assert!(starts <= 12, "{starts} engine starts in an hour");
        r.until(end + GOOD).assert_connected("names are back");
    });
}
