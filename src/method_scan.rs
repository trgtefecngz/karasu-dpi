//! The Scan: every method on the enabled sites, side by side.
//!
//! 1. The sites without a method, twice: which are blocked, and which cannot be reached at all.
//! 2. A few questions about the box that blocks them ([`crate::dpi`]).
//! 3. Every method once, then every method again in reverse order. One try on a line that changes
//!    says little, and with two rounds a method is not judged by one bad moment.
//!
//! The small message (as many programs send it) and the browser-sized one are counted apart, because
//! some methods open only one of them.
//!
//! The caller stops its own engine first and connects again afterwards. Nothing is chosen, saved or
//! remembered here, and no engine is left behind. [`LIMIT`] holds whatever the network does; what
//! did not fit is said.

use crate::auto::monitor::{CancelProber, EngineApi, EngineFactory};
use crate::auto::probe::{answering, control_list, Prober};
use crate::auto::select::{self, candidate_order};
use crate::cli::ProbeResult;
use crate::compare::ComparedSite;
use crate::config::{Config, DnsChoice, IspChoice};
use crate::diag::{probe_batch, Asked, Cell};
use crate::dpi::{self, Dpi, NoAnswer};
use crate::engine::{EngineOptions, StrategyId};
use crate::net::isp::KnownIsp;
use crate::sites;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Longest time for the whole Scan, stopping the engine included.
pub const LIMIT: Duration = Duration::from_secs(113);
/// How often each thing is measured.
pub const TRIES: usize = 2;
/// Hosts asked at once. All of them fit one round, so a round takes one timeout at most.
const MAX_HOSTS: usize = 28;
/// What a round takes beyond its timeout.
const EXTRA: Duration = Duration::from_millis(700);
/// The longest a round can take: every message up to its timeout, no control host answers until it is
/// asked once more without the method, and then again with it and without it.
fn longest_round(timeout: Duration, settle: Duration) -> Duration {
    (timeout + settle) * 5 + SECOND_LOOK.min(settle * 5) + EXTRA
}

/// Kept free for stopping the engine.
const LEAVE: Duration = Duration::from_secs(4);
/// Pause before the control hosts are asked once more after none answered.
const SECOND_LOOK: Duration = Duration::from_millis(1500);

/// How one message to a site did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Open { ms: u32 },
    Blocked,
    /// No name or no connection; no method changes that.
    Unreachable,
}

impl Reply {
    fn is_open(self) -> bool {
        matches!(self, Reply::Open { .. })
    }
}

/// One site in one round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteTry {
    pub small: Reply,
    pub large: Reply,
}

/// One round over all sites.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Round {
    /// In the order of [`MethodScan::sites`].
    pub sites: Vec<SiteTry>,
    /// Connections the method changed, and those of them whose message Windows sent again.
    pub connections: u64,
    pub again: u64,
    /// Browser-sized messages that began unchanged, because the address was not known.
    pub late: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub method: StrategyId,
    /// None: there was no time.
    pub rounds: Vec<Round>,
    /// An ordinary site answered without the method and not with it.
    pub disturbs: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Running,
    Done,
    /// No ordinary site answered any more, with and without a method.
    LineLost,
    /// The time was up before everything was measured twice.
    TimeUp,
    /// The engine did not start, or stopped.
    Engine(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodScan {
    /// Unix seconds.
    pub at: u64,
    pub sites: Vec<ComparedSite>,
    /// Sites that did not fit.
    pub left_out: usize,
    /// Without a method.
    pub without: Vec<Round>,
    /// What is known about the box; `None` while it was not asked.
    pub dpi: Option<Result<Dpi, NoAnswer>>,
    /// In the order they were tried.
    pub rows: Vec<Row>,
    pub end: End,
}

/// Which of the two messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    Small,
    Large,
}

/// How many sites opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Opened {
    /// In every round.
    pub always: usize,
    /// In one round and not in another.
    pub sometimes: usize,
}

impl MethodScan {
    /// Can this site be reached at all? Those that cannot are not counted.
    fn counts(&self, site: usize) -> bool {
        self.without.iter().any(|r| r.sites.get(site).is_some_and(|s| s.small != Reply::Unreachable))
    }

    /// Sites that can be reached.
    pub fn reachable(&self) -> usize {
        (0..self.sites.len()).filter(|i| self.counts(*i)).count()
    }

    fn opened_by(&self, rounds: &[Round], open: impl Fn(&SiteTry) -> bool) -> Opened {
        let mut out = Opened::default();
        for site in (0..self.sites.len()).filter(|i| self.counts(*i)) {
            let hits = rounds.iter().filter(|r| r.sites.get(site).is_some_and(&open)).count();
            if hits == rounds.len() && hits > 0 {
                out.always += 1;
            } else if hits > 0 {
                out.sometimes += 1;
            }
        }
        out
    }

    pub fn opened(&self, rounds: &[Round], size: Size) -> Opened {
        self.opened_by(rounds, |s| if size == Size::Small { s.small } else { s.large }.is_open())
    }

    /// Sites a browser and any other program can open.
    pub fn fully_open(&self, rounds: &[Round]) -> usize {
        self.opened_by(rounds, |s| s.small.is_open() && s.large.is_open()).always
    }

    /// Reachable sites that never open without a method. One that opened once is not blocked: the line
    /// had a bad moment the other time.
    pub fn blocked(&self) -> usize {
        self.reachable() - self.open_without()
    }

    fn open_without(&self) -> usize {
        let open = self.opened_by(&self.without, |s| s.small.is_open() && s.large.is_open());
        open.always + open.sometimes
    }

    /// Mean time to open a site, over the sites that opened.
    pub fn ms(&self, rounds: &[Round]) -> Option<u32> {
        let times: Vec<u64> = rounds
            .iter()
            .flat_map(|r| &r.sites)
            .filter_map(|s| match s.small {
                Reply::Open { ms } => Some(u64::from(ms)),
                _ => None,
            })
            .collect();
        (!times.is_empty()).then(|| (times.iter().sum::<u64>() / times.len() as u64) as u32)
    }

    /// Does the method keep a site closed that opens without it?
    fn closes_a_site(&self, row: &Row) -> bool {
        let open = |rounds: &[Round], i: usize| {
            rounds.iter().all(|r| r.sites.get(i).is_some_and(|s| s.small.is_open() && s.large.is_open()))
        };
        (0..self.sites.len()).any(|i| open(&self.without, i) && !open(&row.rounds, i))
    }

    /// The method to use: the one that opens the most. Of equals the first in Auto's order that is
    /// not clearly slower than the fastest. `None` when none is needed, or none helps.
    pub fn best(&self) -> Option<StrategyId> {
        if !matches!(self.end, End::Done | End::TimeUp) || self.without.is_empty() || self.blocked() == 0 {
            return None;
        }
        let good = self.rows.iter().filter(|r| !r.rounds.is_empty() && !r.disturbs && !self.closes_a_site(r));
        let rated: Vec<(usize, u32, StrategyId)> = good
            .map(|r| (self.fully_open(&r.rounds), self.ms(&r.rounds).unwrap_or(u32::MAX), r.method))
            .collect();
        let most = rated.iter().map(|r| r.0).max().filter(|n| *n > self.open_without())?;
        let fastest = rated.iter().filter(|r| r.0 == most).map(|r| r.1).min()?;
        let slow = fastest.saturating_add(fastest / 4).saturating_add(50);
        rated.iter().find(|r| r.0 == most && r.1 <= slow).map(|r| r.2)
    }

    /// What came out of it, in one sentence.
    pub fn sentence(&self) -> String {
        let measured = self.rows.iter().any(|r| !r.rounds.is_empty());
        match &self.end {
            End::Running => return "Measuring…".to_owned(),
            End::LineLost => return "The Internet went away during the Scan.".to_owned(),
            End::Engine(_) => return "The engine did not run.".to_owned(),
            End::Done | End::TimeUp if self.reachable() == 0 => {
                return "None of your sites could be reached.".to_owned();
            }
            End::TimeUp if !measured => return "There was no time to try a method.".to_owned(),
            End::Done | End::TimeUp => {}
        }
        let all = self.reachable();
        match self.best() {
            _ if self.blocked() == 0 => "Your sites open without a method.".to_owned(),
            Some(m) => {
                let row = self.rows.iter().find(|r| r.method == m);
                format!("Best: {m} opens {} of {all} sites.", row.map_or(0, |r| self.fully_open(&r.rounds)))
            }
            None if self.end == End::TimeUp => "None of the methods tried opened more sites.".to_owned(),
            None => "No method opened more sites than without one.".to_owned(),
        }
    }

    /// For the summary and the report. Sites the user has added are numbered, not named. `now`: unix
    /// seconds.
    pub fn report(&self, now: u64) -> String {
        let mut s = String::new();
        let minutes = now.saturating_sub(self.at) / 60;
        let _ = writeln!(s, "Made:        {minutes} minutes before this report");
        let end = match &self.end {
            End::Running => "still running".to_owned(),
            End::Done => "complete".to_owned(),
            End::LineLost => "stopped, the Internet went away".to_owned(),
            End::TimeUp => "time was up, not everything was measured twice".to_owned(),
            End::Engine(e) => format!("engine error: {e}"),
        };
        let _ = writeln!(s, "Ended:       {end}");
        let _ = writeln!(s, "Result:      {}", self.sentence());
        match &self.dpi {
            Some(Ok(d)) => {
                let _ = writeln!(s, "Box:         {}", d.raw());
                for f in d.findings() {
                    let _ = writeln!(s, "             {f}");
                }
                if self.needs_records() {
                    let _ = writeln!(s, "             No method opened a site, but a message in two TLS records passes.");
                }
            }
            Some(Err(why)) => {
                let _ = writeln!(s, "Box:         no-answer={}", why.id());
                let _ = writeln!(s, "             {}", why.sentence());
            }
            None => s.push_str("Box:         not asked\n"),
        }
        let _ = writeln!(s, "Sites:       {} reachable of {}, {} blocked", self.reachable(), self.sites.len(), self.blocked());
        if self.left_out > 0 {
            let _ = writeln!(s, "             {} more were not measured", self.left_out);
        }
        s.push_str("Each cell: rounds in which the site opened, for the small and the browser-sized message.\n");
        let mut line = |label: String, rounds: &[Round], note: &str| {
            if rounds.is_empty() {
                let _ = writeln!(s, "{label:<17} not measured");
                return;
            }
            let count = |size| self.opened(rounds, size).always;
            let sum = |f: fn(&Round) -> u64| rounds.iter().map(f).sum::<u64>();
            let ms = self.ms(rounds).map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
            let _ = writeln!(
                s,
                "{label:<17} rounds={} small={} browser={} mean={ms} connections={} again={} late={}{note}",
                rounds.len(), count(Size::Small), count(Size::Large),
                sum(|r| r.connections), sum(|r| r.again), sum(|r| r.late),
            );
            let mut own = 0;
            for (i, site) in self.sites.iter().enumerate() {
                own += usize::from(site.own);
                let name = if site.own { format!("own site {own}") } else { site.name.clone() };
                let hits = |large: bool| {
                    let of = |r: &&Round| r.sites.get(i).is_some_and(|t| if large { t.large } else { t.small }.is_open());
                    rounds.iter().filter(of).count()
                };
                let reached = self.counts(i);
                let cell = if reached { format!("{}/{}", hits(false), hits(true)) } else { "unreachable".to_owned() };
                let _ = writeln!(s, "    {name:<20} {cell}");
            }
        };
        line("without".to_owned(), &self.without, "");
        for row in &self.rows {
            line(row.method.to_string(), &row.rounds, if row.disturbs { " disturbs-ordinary-sites" } else { "" });
        }
        s
    }

    /// For the log: numbers only.
    pub fn log_line(&self) -> String {
        let end = match &self.end {
            End::Running => "running",
            End::Done => "complete",
            End::LineLost => "line lost",
            End::TimeUp => "time up",
            End::Engine(_) => "engine error",
        };
        let best = self.best().map_or("none", |m| m.as_str());
        format!("{end}, {} of {} sites blocked, best method {best}", self.blocked(), self.reachable())
    }

    /// The box can be passed, but only in a way the app does not have.
    fn needs_records(&self) -> bool {
        matches!(&self.dpi, Some(Ok(d)) if d.first_record_only())
            && self.best().is_none()
            && self.blocked() > 0
            && self.rows.iter().all(|r| !r.rounds.is_empty())
    }
}

/// What the Scan needs from the outside.
pub struct Deps {
    pub engine: Box<dyn EngineFactory>,
    pub prober: Arc<dyn Prober + Send + Sync>,
    pub line: Arc<dyn dpi::Line>,
    pub timeout: Duration,
    /// Wait after changing the engine before measuring.
    pub settle: Duration,
    pub limit: Duration,
    /// Empty the system's DNS cache.
    pub flush_dns: Box<dyn Fn()>,
}

impl Deps {
    pub fn real() -> Deps {
        Deps {
            engine: Box::new(crate::auto::monitor::SystemEngine),
            prober: Arc::new(crate::auto::probe::NetProber),
            line: Arc::new(dpi::SystemLine),
            timeout: crate::auto::monitor::PROBE_TIMEOUT,
            settle: select::SETTLE,
            limit: LIMIT,
            flush_dns: Box::new(|| {
                let _ = crate::dns::flush_resolver_cache();
            }),
        }
    }
}

/// Where the Scan is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// From 1.
    pub step: usize,
    pub total: usize,
    pub doing: Doing,
}

/// Before anything is known.
pub const FIRST: Step = Step { step: 1, total: TRIES + 1 + TRIES * StrategyId::all().len(), doing: Doing::Without };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doing {
    Without,
    Asking,
    Method(StrategyId),
}

/// A round over all hosts, or why there was none.
enum Measured {
    Round(Vec<Cell>, Vec<bool>),
    LineLost,
}

struct Runner<'a> {
    engine: &'a dyn EngineApi,
    prober: &'a CancelProber<'a>,
    opts: EngineOptions,
    hosts: Vec<Asked>,
    controls: Vec<String>,
    timeout: Duration,
    settle: Duration,
}

impl Runner<'_> {
    /// Many sites answer only as `www.`. A host that cannot be reached is asked under that name, and
    /// goes by it from here on when that can be reached.
    fn names_that_answer(&mut self, cells: &mut [Cell]) {
        let missing: Vec<usize> = (0..cells.len())
            .filter(|i| cells[*i].result.unreachable() && !self.hosts[*i].host.starts_with("www."))
            .collect();
        if missing.is_empty() {
            return;
        }
        let of = |i: &usize| {
            let h = &self.hosts[*i];
            Asked { host: format!("www.{}", h.host), label: h.label.clone(), own: h.own }
        };
        let www: Vec<Asked> = missing.iter().map(of).collect();
        let answers = self.ask(&www, &[]);
        for ((i, host), cell) in missing.into_iter().zip(www).zip(answers) {
            if !cell.result.unreachable() {
                self.hosts[i] = host;
                cells[i] = cell;
            }
        }
    }

    fn run(&self, method: Option<StrategyId>) {
        let mut opts = self.opts.clone();
        opts.paused = method.is_none();
        opts.strategy = method.unwrap_or(opts.strategy);
        self.engine.set_options(opts);
        std::thread::sleep(self.settle);
    }

    fn round(&self) -> Measured {
        let mut cells = self.ask(&self.hosts, &self.controls);
        let controls: Vec<bool> = cells.split_off(self.hosts.len()).iter().map(|c| c.result == ProbeResult::Ok).collect();
        if !controls.contains(&true) && !self.line_there() {
            return Measured::LineLost;
        }
        Measured::Round(cells, controls)
    }

    fn ask(&self, hosts: &[Asked], controls: &[String]) -> Vec<Cell> {
        probe_batch(self.prober, hosts, controls, self.timeout)
    }

    /// Does an ordinary site answer without a method? Leaves the engine paused.
    fn line_there(&self) -> bool {
        self.run(None);
        let ask = || !answering(self.prober, &self.controls, self.timeout).is_empty();
        ask() || {
            if !self.prober.cancelled() {
                std::thread::sleep(SECOND_LOOK.min(self.settle * 5));
            }
            ask()
        }
    }

    /// Of the control hosts that did not answer now but did before: does one fail again with the
    /// method, and answer without it? Then the method is what keeps it away. Leaves the engine paused.
    fn disturbed(&self, method: StrategyId, before: &[bool], now: &[bool]) -> bool {
        let mut lost: Vec<String> = self
            .controls
            .iter()
            .zip(before.iter().zip(now))
            .filter(|(_, (b, n))| **b && !**n)
            .map(|(h, _)| h.clone())
            .collect();
        if !lost.is_empty() {
            self.run(Some(method));
            let there = answering(self.prober, &lost, self.timeout);
            lost.retain(|h| !there.contains(h));
        }
        if lost.is_empty() {
            return false;
        }
        self.run(None);
        !answering(self.prober, &lost, self.timeout).is_empty()
    }
}

fn reply(result: ProbeResult, ms: u128) -> Reply {
    match result {
        ProbeResult::Ok => Reply::Open { ms: u32::try_from(ms).unwrap_or(u32::MAX) },
        r if r.unreachable() => Reply::Unreachable,
        _ => Reply::Blocked,
    }
}

/// A site opens when all its hosts do; its time is their mean.
fn together(replies: &[Reply]) -> Reply {
    if replies.contains(&Reply::Blocked) {
        return Reply::Blocked;
    }
    let mut sum = 0u64;
    for r in replies {
        match r {
            Reply::Open { ms } => sum += u64::from(*ms),
            _ => return Reply::Unreachable,
        }
    }
    Reply::Open { ms: (sum / replies.len().max(1) as u64) as u32 }
}

/// Run the Scan. `progress` gets each step as it starts, with what is known so far. `None` when
/// cancelled.
pub fn run(
    mut deps: Deps,
    cfg: &Config,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Step, &MethodScan),
) -> Option<MethodScan> {
    let out = measure(&mut deps, cfg, cancel, progress);
    crate::cli::log_refused_certificates();
    out.filter(|_| !cancel.load(Ordering::SeqCst))
}

fn measure(
    deps: &mut Deps,
    cfg: &Config,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Step, &MethodScan),
) -> Option<MethodScan> {
    let until = Instant::now() + deps.limit.saturating_sub(LEAVE.min(deps.limit / 4));
    let mut exam = sites::exam(cfg);
    let mut fit = 0;
    let mut hosts = 0;
    while fit < exam.len() && hosts + exam[fit].hosts.len() <= MAX_HOSTS {
        hosts += exam[fit].hosts.len();
        fit += 1;
    }
    let left_out = exam.len() - fit;
    exam.truncate(fit);

    let known = match &cfg.isp {
        IspChoice::Manual(name) => KnownIsp::from_name(name),
        IspChoice::Auto => None,
    };
    let order = candidate_order(None, known);
    let mut out = MethodScan {
        at: crate::auto::cache::now_secs(),
        sites: exam.iter().map(|e| ComparedSite { id: e.id.clone(), name: e.name.clone(), own: e.own }).collect(),
        left_out,
        without: Vec::new(),
        dpi: None,
        rows: order.iter().map(|m| Row { method: *m, rounds: Vec::new(), disturbs: false }).collect(),
        end: End::Running,
    };
    let total = TRIES + 1 + TRIES * order.len();
    let at = |step, doing| Step { step, total, doing };
    progress(at(1, Doing::Without), &out);

    let opts = EngineOptions {
        strategy: StrategyId::SplitSni,
        mode: cfg.mode,
        targets: sites::targets(cfg),
        quic_block: cfg.quic_block,
        udp_fake: cfg.udp_fake,
        dns: cfg.dns.clone(),
        paused: true,
        ..EngineOptions::default()
    };
    let engine = match deps.engine.start_cancellable(&opts, cancel) {
        Ok(engine) => engine,
        Err(_) if cancel.load(Ordering::SeqCst) => return None,
        Err(e) => {
            out.end = End::Engine(format!("{e:#}"));
            return Some(out);
        }
    };
    if cfg.dns != DnsChoice::Off {
        // Names Windows knows already would never reach Secure DNS, as they do in a real connection.
        (deps.flush_dns)();
    }
    let prober = CancelProber { inner: &deps.prober, cancel };
    let mut runner = Runner {
        engine: engine.as_ref(),
        prober: &prober,
        opts: opts.clone(),
        hosts: exam
            .iter()
            .flat_map(|e| e.hosts.iter().map(|h| Asked { host: h.clone(), label: String::new(), own: e.own }))
            .collect(),
        controls: control_list(cfg).into_iter().map(str::to_owned).collect(),
        timeout: deps.timeout,
        settle: deps.settle,
    };
    let stopped = || cancel.load(Ordering::SeqCst);
    let per_site = |cells: &[Cell]| -> Vec<SiteTry> {
        let mut left = cells.iter();
        exam.iter()
            .map(|e| {
                let of: Vec<&Cell> = left.by_ref().take(e.hosts.len()).collect();
                let small: Vec<Reply> = of.iter().map(|c| reply(c.result, c.ms)).collect();
                let large: Vec<Reply> =
                    of.iter().filter_map(|c| c.large).map(|(r, ms)| reply(r, ms)).collect();
                SiteTry { small: together(&small), large: together(&large) }
            })
            .collect()
    };

    // 1. Without a method.
    runner.run(None);
    let mut controls = vec![false; runner.controls.len()];
    let mut cut: Vec<bool> = Vec::new();
    for n in 0..TRIES {
        progress(at(1 + n, Doing::Without), &out);
        let Measured::Round(mut cells, answered) = runner.round() else {
            out.end = End::LineLost;
            return Some(out);
        };
        if stopped() {
            return None;
        }
        if n == 0 {
            runner.names_that_answer(&mut cells);
        }
        for (c, now) in controls.iter_mut().zip(answered) {
            *c |= now;
        }
        // Cut off by a reset or by silence, each time: what a method is for, and what can be asked
        // about. Someone else's certificate is another kind of block.
        let now: Vec<bool> = cells.iter().map(|c| matches!(c.result, ProbeResult::Reset | ProbeResult::Timeout)).collect();
        if n == 0 {
            cut = now;
        } else {
            cut.iter_mut().zip(now).for_each(|(c, n)| *c &= n);
        }
        out.without.push(Round { sites: per_site(&cells), ..Round::default() });
    }

    // 2. The box.
    progress(at(TRIES + 1, Doing::Asking), &out);
    let name = runner.hosts.iter().zip(&cut).find(|(h, cut)| **cut && !h.own).map(|(h, _)| h.host.clone());
    out.dpi = Some(match name {
        Some(name) => {
            let controls: Vec<&str> =
                runner.controls.iter().zip(&controls).filter(|(_, ok)| **ok).map(|(h, _)| h.as_str()).collect();
            dpi::ask(&deps.line, engine.as_ref(), &opts, &controls, &name, &dpi::Limits { settle: deps.settle, until, cancel })?
        }
        None if cut.contains(&true) => Err(NoAnswer::OnlyOwn),
        None => Err(NoAnswer::NothingBlocked),
    });

    // 3. The methods, forwards and then backwards.
    let forwards = 0..order.len();
    for (n, i) in forwards.clone().chain(forwards.rev()).enumerate() {
        if stopped() {
            return None;
        }
        if Instant::now() + longest_round(deps.timeout, deps.settle) > until {
            out.end = End::TimeUp;
            break;
        }
        progress(at(TRIES + 2 + n, Doing::Method(order[i])), &out);
        runner.run(Some(order[i]));
        let before = engine.stats();
        let round = runner.round();
        let after = engine.stats();
        if stopped() {
            return None;
        }
        if !engine.is_running() {
            out.end = End::Engine("the engine stopped during the Scan".to_owned());
            break;
        }
        let Measured::Round(cells, answered) = round else {
            out.end = End::LineLost;
            break;
        };
        let row = &mut out.rows[i];
        row.disturbs |= runner.disturbed(order[i], &controls, &answered);
        row.rounds.push(Round {
            sites: per_site(&cells),
            connections: after.connections.saturating_sub(before.connections),
            again: after.hello_retransmits.saturating_sub(before.hello_retransmits),
            late: after.late_starts.saturating_sub(before.late_starts),
        });
    }
    if out.end == End::Running {
        out.end = End::Done;
    }
    runner.run(None);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fake::{Rule, World, WorldState};
    use crate::dpi::Block;
    use StrategyId::*;

    fn world(edit: impl FnOnce(&mut WorldState)) -> World {
        let world = World::new(Duration::ZERO);
        world.edit(edit);
        world
    }

    fn scan(world: &World, cfg: &Config) -> MethodScan {
        let mut steps = Vec::new();
        let s = run(world.method_scan_deps(), cfg, &AtomicBool::new(false), &mut |s, _| steps.push(s)).unwrap();
        assert_eq!(world.engines(), 0, "no engine is left");
        assert_eq!(steps[0], FIRST);
        assert!(steps[1..].windows(2).all(|w| w[1].step == w[0].step + 1) && steps.iter().all(|s| s.step <= s.total));
        s
    }

    fn row(s: &MethodScan, m: StrategyId) -> &Row {
        s.rows.iter().find(|r| r.method == m).unwrap()
    }

    #[test]
    fn small_and_browser_sized_messages_are_counted_apart_and_twice() {
        let w = world(|w| {
            w.working = vec![Split1, FakeTtl, FakeCopy];
            w.small_only = vec![Split1];
            w.flaky = vec![FakeCopy];
            w.repeats = vec![FakeTtl];
        });
        let s = scan(&w, &Config::default());
        assert_eq!((s.end.clone(), s.reachable(), s.blocked(), w.starts()), (End::Done, 6, 6, 1));
        assert!(s.rows.iter().all(|r| r.rounds.len() == TRIES) && s.without.len() == TRIES);
        let of = |m, size| {
            let o = s.opened(&row(&s, m).rounds, size);
            (o.always, o.sometimes)
        };
        assert_eq!((of(Split1, Size::Small), of(Split1, Size::Large)), ((6, 0), (0, 0)));
        assert_eq!((of(FakeTtl, Size::Small), of(FakeTtl, Size::Large)), ((6, 0), (6, 0)));
        // A line that changes: open in one round, not in the other.
        assert_eq!((of(FakeCopy, Size::Small), of(FakeCopy, Size::Large)), ((0, 6), (0, 6)));
        assert_eq!(s.best(), Some(FakeTtl));
        let r = &row(&s, FakeTtl).rounds[0];
        assert!(r.connections > 0 && r.again * 2 == r.connections, "{r:?}");
        assert!(matches!(&s.dpi, Some(Ok(d)) if d.block == Block::Reset && d.hop == Some(4)));
    }

    #[test]
    fn a_method_that_keeps_ordinary_sites_away_is_never_the_best() {
        let w = world(|w| {
            w.working = vec![FakeTtlSplit, Overlap];
            w.harmful = vec![FakeTtlSplit];
        });
        let s = scan(&w, &Config::default());
        assert!(row(&s, FakeTtlSplit).disturbs && !row(&s, Overlap).disturbs);
        assert_eq!((s.end.clone(), s.best()), (End::Done, Some(Overlap)));
        // One control host that is dead anyway is held against nobody.
        let s = scan(&world(|w| w.dead_control = Some("example.com")), &Config::default());
        assert!(s.rows.iter().all(|r| !r.disturbs));
    }

    /// The questions keep to the time of the Scan, too.
    #[test]
    fn slow_questions_do_not_outlast_the_scan() {
        let w = world(|w| {
            w.scan_limit = Duration::from_millis(2500);
            w.probe_time = Duration::from_millis(300);
        });
        let start = Instant::now();
        let s = run(w.method_scan_deps(), &Config::default(), &AtomicBool::new(false), &mut |_, _| {}).unwrap();
        assert!(start.elapsed() < Duration::from_millis(2500), "{:?}", start.elapsed());
        assert_eq!((s.end, s.dpi), (End::TimeUp, Some(Err(NoAnswer::NoTime))));
    }

    /// Lost once is no proof: neither against a method nor for a block.
    #[test]
    fn one_bad_moment_condemns_no_method_and_blocks_no_site() {
        for n in 0..23 {
            let s = scan(&world(|w| w.lose_control_once_in = Some(n)), &Config::default());
            assert!(s.rows.iter().all(|r| !r.disturbs), "{n}");
        }
        let mut s = scan(&world(|w| w.blocked = false), &Config::default());
        s.without[0].sites[2] = SiteTry { small: Reply::Unreachable, large: Reply::Unreachable };
        s.without[1].sites[3].large = Reply::Blocked;
        assert_eq!((s.blocked(), s.best()), (0, None));
    }

    #[test]
    fn a_site_that_answers_only_as_www_is_open_and_not_blocked() {
        let s = scan(&world(|w| (w.blocked, w.rules) = (false, vec![("www.pastebin.com", Rule::Open), ("pastebin.com", Rule::Dead)])), &Config::default());
        assert_eq!((s.reachable(), s.blocked(), s.best()), (6, 0, None));
        assert_eq!(s.fully_open(&s.without), 6);
        // Dead under both names: not counted.
        let s = scan(&world(|w| (w.blocked, w.rules) = (false, vec![("pastebin.com", Rule::Dead)])), &Config::default());
        assert_eq!((s.reachable(), s.blocked()), (5, 0));
    }

    #[test]
    fn a_method_that_closes_an_open_site_is_not_the_best() {
        let w = world(|w| {
            w.working = vec![FakeTtlSplit, Overlap];
            w.rules = vec![("pastebin.com", Rule::Needs(vec![Overlap]))];
        });
        let mut s = scan(&w, &Config::default());
        let i = s.sites.iter().position(|x| x.name == "Pastebin").unwrap();
        for r in &mut s.without {
            r.sites[i] = SiteTry { small: Reply::Open { ms: 5 }, large: Reply::Open { ms: 5 } };
        }
        assert_eq!(s.best(), Some(Overlap));
    }

    #[test]
    fn of_equals_a_clearly_slower_one_is_passed_over() {
        let mut s = scan(&world(|w| w.working = vec![FakeTtlSplit, FakeTtl, Overlap]), &Config::default());
        let mut slow = |m, ms| {
            for r in s.rows.iter_mut().filter(|r| r.method == m).flat_map(|r| &mut r.rounds) {
                r.sites.iter_mut().for_each(|t| t.small = Reply::Open { ms });
            }
        };
        slow(FakeTtlSplit, 540);
        slow(FakeTtl, 260);
        slow(Overlap, 239);
        assert_eq!(s.best(), Some(FakeTtl), "nearly as fast, and it comes first");
    }

    #[test]
    fn a_line_that_goes_away_ends_it_and_keeps_what_is_known() {
        let s = scan(&world(|w| (w.working, w.ends_at) = (vec![FakeTtl], Some(Overlap))), &Config::default());
        assert_eq!(s.end, End::LineLost);
        assert_eq!((row(&s, FakeTtl).rounds.len(), row(&s, Overlap).rounds.len()), (1, 0));
        assert!(!row(&s, Overlap).disturbs, "the line is not the method's fault");
        assert!(s.sentence().contains("went away") && s.best().is_none());
        let s = scan(&world(|w| w.offline = true), &Config::default());
        assert_eq!((s.end.clone(), s.without.len(), s.best()), (End::LineLost, 0, None));
    }

    #[test]
    fn it_ends_in_time_and_says_what_is_missing() {
        let w = world(|w| {
            w.scan_limit = Duration::from_millis(5500);
            w.probe_time = Duration::from_millis(200);
            // No questions, so the time goes to the methods.
            w.blocked = false;
        });
        let mut deps = w.method_scan_deps();
        deps.timeout = Duration::from_millis(50);
        let start = Instant::now();
        let s = run(deps, &Config::default(), &AtomicBool::new(false), &mut |_, _| {}).unwrap();
        assert!(start.elapsed() < Duration::from_millis(5500), "{:?}", start.elapsed());
        assert_eq!(s.end, End::TimeUp);
        // Forwards first, so every method had its turn before any has a second one.
        let rounds: Vec<usize> = s.rows.iter().map(|r| r.rounds.len()).collect();
        assert!(rounds.windows(2).all(|w| w[0] <= w[1]) && rounds.contains(&1), "{rounds:?}");
        assert!(s.report(s.at).contains("time was up"));
    }

    /// The longest it can take: silence everywhere, each round up to its timeout.
    #[test]
    fn two_minutes_hold_for_two_rounds_of_every_method() {
        let round = select::SETTLE + crate::auto::monitor::PROBE_TIMEOUT;
        let rounds = (TRIES * (1 + StrategyId::all().len())) as u32;
        let last_begins = round * (rounds - 1) + dpi::MAX_TIME;
        let longest = longest_round(crate::auto::monitor::PROBE_TIMEOUT, select::SETTLE);
        assert!(last_begins + longest + LEAVE < LIMIT, "{:?}", last_begins + longest + LEAVE);
        assert!(LIMIT + crate::auto::monitor::STOP_JOIN <= Duration::from_secs(120));
    }

    #[test]
    fn cancelling_leaves_no_engine_and_no_result() {
        for after in [1, 3, 5, 14] {
            let w = world(|w| w.probe_time = Duration::from_millis(5));
            let cancel = AtomicBool::new(false);
            let start = Instant::now();
            let r = run(w.method_scan_deps(), &Config::default(), &cancel, &mut |s, _| {
                if s.step == after {
                    w.edit(|w| w.probe_time = Duration::from_secs(3));
                    cancel.store(true, Ordering::SeqCst);
                }
            });
            assert_eq!((r, w.engines()), (None, 0));
            assert!(start.elapsed() < Duration::from_secs(2), "{after}: {:?}", start.elapsed());
        }
    }

    #[test]
    fn an_engine_that_does_not_start_is_said() {
        let s = scan(&world(|w| w.start_error = Some(1275)), &Config::default());
        assert!(matches!(&s.end, End::Engine(e) if e.contains("1275")));
        assert!(s.report(s.at).contains("engine error"));
    }

    #[test]
    fn with_nothing_blocked_nothing_is_recommended_and_nobody_asked() {
        let s = scan(&world(|w| w.blocked = false), &Config::default());
        assert_eq!((s.best(), s.dpi.clone()), (None, Some(Err(NoAnswer::NothingBlocked))));
        assert_eq!(s.sentence(), "Your sites open without a method.");
        assert_eq!(s.reachable(), 6);
    }

    #[test]
    fn a_name_of_the_user_goes_to_no_other_server_and_into_no_report() {
        let mut cfg = Config::default();
        for s in ["private.example", "imgur.com"] {
            sites::add(&mut cfg.sites, s).unwrap();
        }
        cfg.sites[0].set_label("My clinic");
        // Only the user's own sites are blocked: then there are no questions at all.
        let w = world(|w| {
            w.blocked = false;
            w.rules = vec![("private.example", Rule::Needs(vec![FakeTtl])), ("imgur.com", Rule::Needs(vec![FakeTtl]))];
        });
        let s = scan(&w, &cfg);
        assert_eq!((s.dpi.clone(), s.best()), (Some(Err(NoAnswer::OnlyOwn)), Some(FakeTtl)));
        // Theirs and others: the question is about another one.
        let both = scan(&world(|w| w.working = vec![FakeTtl]), &cfg);
        assert!(matches!(both.dpi, Some(Ok(_))));
        for s in [&s, &both] {
            let text = s.report(s.at) + &s.log_line() + &crate::compare::report(&cfg, None, Some(s), None, "Connected", "Windows 11", None);
            for private in ["private", "imgur", "clinic"] {
                assert!(!text.contains(private), "{private} in:\n{text}");
            }
            assert!(text.contains("own site 1") && text.contains("own site 2") && text.contains("Discord"), "{text}");
        }
    }

    /// scripts/verify-scan.ps1 goes by this: a prefilled site stays public when it is typed.
    #[test]
    fn a_prefilled_site_that_was_typed_may_be_asked_about() {
        let mut cfg = Config::default();
        cfg.sites.clear();
        sites::add(&mut cfg.sites, "pastebin.com").unwrap();
        let s = scan(&world(|_| {}), &cfg);
        assert!(matches!(s.dpi, Some(Ok(_))) && !s.sites[0].own, "{:?}", s.sites);
    }

    #[test]
    fn a_long_list_fits_one_round() {
        let mut cfg = Config::default();
        for i in 0..60 {
            sites::add(&mut cfg.sites, &format!("site{i}.example")).unwrap();
        }
        let s = scan(&world(|_| {}), &cfg);
        assert_eq!((s.sites.len(), s.left_out), (MAX_HOSTS, 66 - MAX_HOSTS));
        assert!(s.report(s.at).contains("38 more were not measured"));
    }
}
