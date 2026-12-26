//! The connection test: the same sites and the same control hosts, measured three times.
//!
//! 1. [`Stage::PassThrough`]: nothing of the app runs.
//! 2. [`Stage::DnsOnly`]: the engine runs with Secure DNS, and every packet passes unchanged.
//! 3. [`Stage::DnsDpi`]: the same engine with the DPI method.
//!
//! The Windows DNS cache is emptied before every stage; an answer from Secure DNS left in it would
//! make the stage without it look better than it is. A stage in which no control host answers says
//! nothing about the sites, so they are left without a verdict instead of being called blocked.
//!
//! The caller stops its own engine first and connects again afterwards. This module leaves no
//! engine behind, also when it is cancelled, and writes nothing to the strategy cache.

use crate::auto::cache::Cache;
use crate::auto::monitor::{CancelProber, EngineApi, EngineFactory};
use crate::auto::probe::{control_list, Prober};
use crate::auto::select::{self, Ask, EngineControl, SelectOutcome};
use crate::cli::ProbeResult;
use crate::config::{Config, DnsChoice, Mode, StrategyChoice};
use crate::dns::intercept::ResolverReadiness;
use crate::engine::{EngineOptions, StrategyId};
use crate::method_scan::MethodScan;
use crate::health::{self, DnsSeen, Internet, Line};
use crate::net::isp::{self, IspInfo};
use crate::sites::{self, Exam};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Most sites one test measures; the user's own come first. It bounds the length of a stage.
pub const MAX_SITES: usize = 48;
/// Hosts measured at the same time.
const HOSTS_PER_BATCH: usize = 16;
/// Pause between two rounds of the look at the Internet connection.
pub const ROUND_GAP: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    PassThrough,
    DnsOnly,
    DnsDpi,
}

impl Stage {
    pub const ALL: [Stage; 3] = [Stage::PassThrough, Stage::DnsOnly, Stage::DnsDpi];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        match self {
            Stage::PassThrough => "Pass-through",
            Stage::DnsOnly => "DNS only",
            Stage::DnsDpi => "DNS + DPI",
        }
    }
}

/// How one site did in one stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every host of the site finished a handshake; the mean time, name lookup included.
    Open { ms: u32 },
    /// A host was reached, but the handshake was cut off or answered by someone else.
    Blocked,
    /// No host name was resolved or no connection was made, or no control host answered.
    Unjudged,
}

/// Why a stage was not measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// Secure DNS is switched off, and a test does not switch it on.
    DnsOff,
    /// No Secure DNS provider answered, so names went to the system's DNS.
    DnsUnavailable,
    /// Nothing is blocked without a method.
    NoMethodNeeded,
    /// No ordinary host answered, so no method could be looked for.
    NoNetwork,
    /// Auto found no method that opens a blocked site.
    NoMethodFound,
    /// The engine did not start; see [`Comparison::engine_error`].
    Engine,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StageResult {
    #[default]
    Pending,
    Skipped(Skip),
    Measured {
        /// In the order of [`Comparison::sites`].
        sites: Vec<Verdict>,
        /// In the order of the control list.
        controls: Vec<bool>,
        /// Blocked sites of which nothing is known but a certificate that is not theirs.
        wrong_certs: usize,
    },
}

impl StageResult {
    /// Open sites, all sites and the mean time of the open ones.
    pub fn summary(&self) -> Option<(usize, usize, Option<u32>)> {
        let StageResult::Measured { sites, .. } = self else {
            return None;
        };
        let times: Vec<u64> = sites
            .iter()
            .filter_map(|v| match v {
                Verdict::Open { ms } => Some(u64::from(*ms)),
                _ => None,
            })
            .collect();
        let mean = (times.iter().sum::<u64>() / times.len().max(1) as u64) as u32;
        Some((times.len(), sites.len(), (!times.is_empty()).then_some(mean)))
    }

    /// Did an ordinary host answer?
    pub fn network_ok(&self) -> bool {
        matches!(self, StageResult::Measured { controls, .. } if controls.contains(&true))
    }

    /// Sites that look blocked. One wrong certificate may be a fault of that site; the same on
    /// several, while the ordinary sites are fine, is not.
    fn look_blocked(&self) -> Option<usize> {
        let StageResult::Measured { sites, wrong_certs, .. } = self else {
            return None;
        };
        let blocked = sites.iter().filter(|v| **v == Verdict::Blocked).count();
        Some(if (blocked, *wrong_certs) == (1, 1) { 0 } else { blocked })
    }

    /// Sites open, and none is blocked. Sites that did not answer at all prove nothing.
    fn needs_nothing(&self) -> bool {
        matches!(self, StageResult::Measured { sites, .. }
            if sites.iter().any(|v| matches!(v, Verdict::Open { .. })) && !sites.contains(&Verdict::Blocked))
    }
}

/// What Secure DNS did during the test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsOutcome {
    Off,
    Unknown,
    Ready { provider: &'static str, latency_ms: u64 },
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparedSite {
    pub id: sites::SiteId,
    /// Private when `own`.
    pub name: String,
    pub own: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// The connection itself, measured before everything else.
    pub internet: Option<Internet>,
    /// What Secure DNS saw during the test.
    pub dns_seen: Option<DnsSeen>,
    pub sites: Vec<ComparedSite>,
    /// Sites on the list that did not fit in the test.
    pub left_out: usize,
    /// By [`Stage::index`].
    pub stages: [StageResult; 3],
    /// The method of the last stage.
    pub method: Option<StrategyId>,
    pub dns: DnsOutcome,
    /// Why the engine did not start, or that it stopped.
    pub engine_error: Option<String>,
}

impl Comparison {
    pub fn stage(&self, s: Stage) -> &StageResult {
        &self.stages[s.index()]
    }

    /// The state of the Internet connection in one sentence.
    pub fn internet_sentence(&self) -> Option<String> {
        self.internet.as_ref().map(|i| i.sentence(self.stages[0].look_blocked()))
    }

    /// An ordinary host answered without a method but not with it.
    pub fn method_breaks_a_control(&self) -> bool {
        let before = self
            .stages
            .iter()
            .take(2)
            .rev()
            .find_map(|s| match s {
                StageResult::Measured { controls, .. } => Some(controls),
                _ => None,
            });
        match (before, &self.stages[2]) {
            (Some(before), StageResult::Measured { controls, .. }) => {
                before.iter().zip(controls).any(|(b, now)| *b && !now)
            }
            _ => false,
        }
    }
}

/// What the test needs from the outside.
pub struct Deps {
    pub engine: Box<dyn EngineFactory>,
    pub prober: Arc<dyn Prober + Send + Sync>,
    pub line: Arc<dyn Line>,
    /// See [`ROUND_GAP`].
    pub round_gap: Duration,
    pub timeout: Duration,
    /// Wait after changing the engine before measuring.
    pub settle: Duration,
    /// Empty the system's DNS cache.
    pub flush_dns: Box<dyn Fn()>,
}

impl Deps {
    pub fn real() -> Deps {
        Deps {
            engine: Box::new(crate::auto::monitor::SystemEngine),
            prober: Arc::new(crate::auto::probe::NetProber),
            line: Arc::new(health::SystemLine),
            round_gap: ROUND_GAP,
            timeout: crate::auto::monitor::PROBE_TIMEOUT,
            settle: select::SETTLE,
            flush_dns: Box::new(|| {
                let _ = crate::dns::flush_resolver_cache();
            }),
        }
    }
}

struct Control<'a> {
    engine: &'a dyn EngineApi,
    opts: EngineOptions,
}

impl EngineControl for Control<'_> {
    fn set_strategy(&mut self, s: StrategyId) {
        self.opts.strategy = s;
        self.engine.set_options(self.opts.clone());
    }

    fn set_paused(&mut self, paused: bool) {
        self.opts.paused = paused;
        self.engine.set_options(self.opts.clone());
    }
}

/// Measure all stages. `known` is the method that was in use before; without one Auto looks for
/// it here. `progress` gets the stage that starts and what is known so far. `None` when cancelled.
pub fn run(
    deps: Deps,
    cfg: &Config,
    known: Option<StrategyId>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Stage, &Comparison),
) -> Option<Comparison> {
    let out = measure_all(deps, cfg, known, cancel, progress);
    crate::cli::log_refused_certificates();
    out
}

fn measure_all(
    mut deps: Deps,
    cfg: &Config,
    known: Option<StrategyId>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Stage, &Comparison),
) -> Option<Comparison> {
    let mut exam = sites::exam(cfg);
    let left_out = exam.len().saturating_sub(MAX_SITES);
    exam.truncate(MAX_SITES);
    let mut out = Comparison {
        internet: None,
        dns_seen: None,
        sites: exam
            .iter()
            .map(|e| ComparedSite {
                id: e.id.clone(),
                name: e.name.clone(),
                own: e.own,
            })
            .collect(),
        left_out,
        stages: Default::default(),
        method: None,
        dns: if cfg.dns == DnsChoice::Off {
            DnsOutcome::Off
        } else {
            DnsOutcome::Unknown
        },
        engine_error: None,
    };
    let prober = CancelProber {
        inner: &deps.prober,
        cancel,
    };
    let stopped = || cancel.load(Ordering::SeqCst);
    let measure = |engine_settles: bool| {
        if engine_settles {
            std::thread::sleep(deps.settle);
        }
        (deps.flush_dns)();
        measure(&prober, &exam, &control_list(cfg), deps.timeout)
    };

    progress(Stage::PassThrough, &out);
    out.internet = Some(health::measure(&deps.line, &prober, &control_list(cfg), deps.round_gap, cancel)?);
    progress(Stage::PassThrough, &out);
    out.stages[0] = measure(false);
    if stopped() {
        return None;
    }

    progress(Stage::DnsOnly, &out);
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
        Err(_) if stopped() => return None,
        Err(e) => {
            out.engine_error = Some(format!("{e:#}"));
            out.stages[1] = StageResult::Skipped(Skip::Engine);
            out.stages[2] = StageResult::Skipped(Skip::Engine);
            return Some(out);
        }
    };
    let started = Instant::now();
    let dns_now = || match engine.dns_stats() {
        _ if cfg.dns == DnsChoice::Off => DnsOutcome::Off,
        Some(d) => match d.readiness {
            ResolverReadiness::Ready { latency_ms } => DnsOutcome::Ready {
                provider: d.provider,
                latency_ms,
            },
            ResolverReadiness::Failed => DnsOutcome::Failed,
            _ => DnsOutcome::Unknown,
        },
        None => DnsOutcome::Failed,
    };
    out.dns = dns_now();
    out.stages[1] = match out.dns {
        DnsOutcome::Off => StageResult::Skipped(Skip::DnsOff),
        DnsOutcome::Failed => StageResult::Skipped(Skip::DnsUnavailable),
        _ => {
            let result = measure(true);
            out.dns = dns_now();
            // It gave up on the way: names went to the system's DNS.
            if out.dns == DnsOutcome::Failed {
                StageResult::Skipped(Skip::DnsUnavailable)
            } else {
                result
            }
        }
    };
    if stopped() {
        return None;
    }

    progress(Stage::DnsDpi, &out);
    let mut control = Control {
        engine: engine.as_ref(),
        opts,
    };
    let without = match &out.stages[1] {
        s @ StageResult::Measured { .. } => s,
        _ => &out.stages[0],
    };
    let method = match cfg.strategy {
        StrategyChoice::Manual(s) => Ok(s),
        StrategyChoice::Auto => match known {
            Some(s) => Ok(s),
            None if without.needs_nothing() => Err(Skip::NoMethodNeeded),
            None => {
                let found = select::run(
                    &mut control,
                    &prober,
                    &Ask {
                        cfg,
                        isp: &hinted_isp(cfg),
                        netid: "unknown",
                        timeout: deps.timeout,
                        cancel,
                        settle: deps.settle,
                        fresh: true,
                        // The same sites as the stages, or their results would not fit together.
                        only: Some(&exam),
                        now: 0,
                        same_network: &|| true,
                    },
                    &mut Cache::in_memory(),
                );
                match found.outcome {
                    SelectOutcome::Chosen(s) => Ok(s),
                    SelectOutcome::NotBlocked => Err(Skip::NoMethodNeeded),
                    SelectOutcome::Offline => Err(Skip::NoNetwork),
                    _ => Err(Skip::NoMethodFound),
                }
            }
        },
    };
    if stopped() {
        return None;
    }
    out.stages[2] = match method {
        Err(why) => StageResult::Skipped(why),
        Ok(s) => {
            out.method = Some(s);
            control.set_strategy(s);
            control.set_paused(false);
            let result = measure(true);
            out.dns = dns_now();
            result
        }
    };
    if stopped() {
        return None;
    }
    out.dns_seen = engine.dns_stats().map(|d| DnsSeen {
        seen: d.seen,
        answered: d.answered,
        passed: d.passed,
        watched: started.elapsed(),
        // The test itself looked every site up, with an empty cache.
        quiet: d.seen == 0 && matches!(d.readiness, ResolverReadiness::Ready { .. }),
    });
    if !engine.is_running() {
        out.engine_error = Some("the engine stopped during the test".to_owned());
    }
    Some(out)
}

/// The ISP only when the user named it: a test does not look it up.
fn hinted_isp(cfg: &Config) -> IspInfo {
    isp::resolve_with(&cfg.isp, || anyhow::bail!("not looked up")).unwrap_or(IspInfo {
        asn: 0,
        org: String::new(),
        known: None,
        https_asn: false,
    })
}

/// The result of one host: the plain and the browser-sized handshake, and the time of the first.
#[derive(Clone, Copy)]
struct HostResult {
    result: ProbeResult,
    ms: u32,
}

impl HostResult {
    const NONE: HostResult = HostResult {
        result: ProbeResult::Timeout,
        ms: 0,
    };
}

/// Ask every host once and the ones that failed once more, all stages by the same rules. A host
/// that cannot be reached under its own name is asked as `www.` in the second round.
fn measure(prober: &dyn Prober, exam: &[Exam], controls: &[&str], timeout: Duration) -> StageResult {
    let hosts: Vec<&str> = exam
        .iter()
        .flat_map(|e| e.hosts.iter().map(String::as_str))
        .collect();
    let mut asked: Vec<(String, bool)> = controls.iter().map(|c| ((*c).to_owned(), false)).collect();
    asked.extend(hosts.iter().map(|h| ((*h).to_owned(), true)));
    let mut results = ask_all(prober, &asked, timeout);
    let again: Vec<usize> = (0..asked.len())
        .filter(|i| results[*i].result != ProbeResult::Ok)
        .collect();
    let second: Vec<(String, bool)> = again
        .iter()
        .map(|i| {
            let (host, large) = &asked[*i];
            let www = *large && results[*i].result.unreachable() && !host.starts_with("www.");
            (if www { format!("www.{host}") } else { host.clone() }, *large)
        })
        .collect();
    for (i, r) in again.into_iter().zip(ask_all(prober, &second, timeout)) {
        // A missing `www.` name says nothing about the host itself.
        if !r.result.unreachable() || results[i].result.unreachable() {
            results[i] = r;
        }
    }
    let controls: Vec<bool> = results[..controls.len()]
        .iter()
        .map(|r| r.result == ProbeResult::Ok)
        .collect();
    let mut left = results[controls.len()..].iter();
    let mut wrong_certs = 0;
    let sites = exam
        .iter()
        .map(|e| {
            let of: Vec<_> = left.by_ref().take(e.hosts.len()).copied().collect();
            if !controls.contains(&true) {
                Verdict::Unjudged
            } else if of.iter().all(|r| r.result == ProbeResult::Ok) {
                let sum: u64 = of.iter().map(|r| u64::from(r.ms)).sum();
                Verdict::Open {
                    ms: (sum / of.len().max(1) as u64) as u32,
                }
            } else if of
                .iter()
                .any(|r| r.result != ProbeResult::Ok && !r.result.unreachable())
            {
                let only_certs = of.iter().all(|r| {
                    matches!(r.result, ProbeResult::Ok | ProbeResult::BadCert) || r.result.unreachable()
                });
                wrong_certs += usize::from(only_certs);
                Verdict::Blocked
            } else {
                Verdict::Unjudged
            }
        })
        .collect();
    StageResult::Measured { sites, controls, wrong_certs }
}

fn ask_all(prober: &dyn Prober, hosts: &[(String, bool)], timeout: Duration) -> Vec<HostResult> {
    let mut out = Vec::with_capacity(hosts.len());
    for batch in hosts.chunks(HOSTS_PER_BATCH) {
        if prober.cancelled() {
            break;
        }
        std::thread::scope(|scope| {
            let running: Vec<_> = batch
                .iter()
                .map(|(host, large)| {
                    let plain = scope.spawn(move || {
                        let start = Instant::now();
                        let result = prober.probe(host, timeout);
                        let ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                        HostResult { result, ms }
                    });
                    let large = large.then(|| scope.spawn(move || prober.probe_large(host, timeout)));
                    (plain, large)
                })
                .collect();
            out.extend(running.into_iter().map(|(plain, large)| {
                let mut r = plain.join().unwrap_or(HostResult::NONE);
                if let Some(large) = large {
                    let large = large.join().unwrap_or(ProbeResult::Timeout);
                    if r.result == ProbeResult::Ok {
                        r.result = large;
                    }
                }
                r
            }));
        });
    }
    out.resize(hosts.len(), HostResult::NONE);
    out
}

/// The short report the user can paste into a message. The sites the user put on the list are
/// numbered instead of named, and everything goes through the same masking as the full report.
/// `code` is the [report code](crate::report_code).
pub fn report(
    cfg: &Config,
    c: Option<&Comparison>,
    scan: Option<&MethodScan>,
    speed: Option<Option<&crate::speed::Speed>>,
    state: &str,
    windows: &str,
    code: Option<&str>,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "Karasu DPI {} connection report", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(s, "Report code: {} (random; links reports from the same PC)", code.unwrap_or(crate::report_code::NONE));
    let _ = writeln!(s, "Windows:     {windows}");
    let _ = writeln!(s, "State:       {state}");
    let mode = match cfg.mode {
        Mode::Targeted => "targeted",
        Mode::General => "general",
    };
    let method = match cfg.strategy {
        StrategyChoice::Auto => "auto".to_owned(),
        StrategyChoice::Manual(m) => format!("manual ({m})"),
    };
    let dns = match &cfg.dns {
        DnsChoice::Off => "off",
        DnsChoice::Auto => "auto",
        DnsChoice::Cloudflare => "cloudflare",
        DnsChoice::Google => "google",
        DnsChoice::Quad9 => "quad9",
        DnsChoice::Custom(_) => "custom",
    };
    let _ = writeln!(s, "Settings:    mode {mode}, method {method}, secure DNS {dns}, QUIC block {}, Discord UDP {}",
        if cfg.quic_block { "on" } else { "off" },
        if cfg.udp_fake { "on" } else { "off" },
    );
    if let Some(text) = c.and_then(Comparison::internet_sentence) {
        let _ = writeln!(s, "Internet:    {text}");
    }
    match c {
        Some(c) => comparison(&mut s, c),
        None => s.push_str("Connection test: not run\n"),
    }
    match scan {
        Some(scan) => {
            let _ = write!(s, "\nScan of the methods\n{}", scan.report(crate::auto::cache::now_secs()));
        }
        None => s.push_str("\nScan of the methods: not run\n"),
    }
    // `None`: the build does not offer it, and the summary says nothing of it.
    match speed {
        Some(Some(speed)) => {
            let _ = write!(s, "\nMeasure my Internet\n{}", speed.report());
        }
        Some(None) => s.push_str("\nMeasure my Internet: not run\n"),
        None => {}
    }
    crate::diag::redact(&s)
}

fn comparison(s: &mut String, c: &Comparison) {
    let _ = match c.dns {
        DnsOutcome::Off => writeln!(s, "Secure DNS:  off"),
        DnsOutcome::Unknown => writeln!(s, "Secure DNS:  no result"),
        DnsOutcome::Failed => writeln!(s, "Secure DNS:  no provider answered"),
        DnsOutcome::Ready { provider, latency_ms } => {
            writeln!(s, "Secure DNS:  {provider}, {latency_ms} ms")
        }
    };
    if let Some(d) = &c.dns_seen {
        let _ = writeln!(s, "DNS lookups: {}", d.line());
        if d.quiet {
            let _ = writeln!(s, "             {}", health::QUIET);
        }
    }
    let _ = match &c.engine_error {
        Some(e) => writeln!(s, "Engine:      error: {e}"),
        None => writeln!(s, "Engine:      healthy, method {}", c.method.map_or_else(|| "none".to_owned(), |m| m.to_string())),
    };
    if let Some(i) = &c.internet {
        let _ = write!(s, "\nInternet connection without the app\n{}", i.details());
    }
    s.push_str("\nConnection test (same sites and control hosts in every stage)\n");
    for stage in Stage::ALL {
        let r = c.stage(stage);
        let _ = match (r, r.summary()) {
            (StageResult::Measured { controls, .. }, Some((open, all, ms))) => writeln!(
                s,
                "{:<13} {open} / {all} open{}, control hosts {} / {}",
                stage.name(),
                ms.map_or_else(String::new, |ms| format!(", mean {ms} ms")),
                controls.iter().filter(|c| **c).count(),
                controls.len(),
            ),
            (StageResult::Skipped(why), _) => writeln!(s, "{:<13} not measured: {}", stage.name(), skip_reason(why)),
            _ => writeln!(s, "{:<13} not measured", stage.name()),
        };
    }
    if c.method_breaks_a_control() {
        s.push_str("An ordinary control host stopped answering with this method.\n");
    }
    let _ = writeln!(s, "\n{:<20} {:<13} {:<13} {:<13}", "Site", "Pass-through", "DNS only", "DNS + DPI");
    let mut own = 0;
    for (i, site) in c.sites.iter().enumerate() {
        let name = if site.own {
            own += 1;
            format!("[custom-domain-{own}]")
        } else {
            site.name.clone()
        };
        let cell = |stage: Stage| match c.stage(stage) {
            StageResult::Measured { sites, .. } => match sites.get(i) {
                Some(Verdict::Open { ms }) => format!("{ms} ms"),
                Some(Verdict::Blocked) => "blocked".to_owned(),
                _ => "no verdict".to_owned(),
            },
            _ => "-".to_owned(),
        };
        let line = format!("{name:<20} {:<13} {:<13} {:<13}", cell(Stage::PassThrough), cell(Stage::DnsOnly), cell(Stage::DnsDpi));
        let _ = writeln!(s, "{}", line.trim_end());
    }
    if c.left_out > 0 {
        let _ = writeln!(s, "{} more sites were not measured.", c.left_out);
    }
}

pub fn skip_reason(why: &Skip) -> &'static str {
    match why {
        Skip::DnsOff => "Secure DNS is off",
        Skip::DnsUnavailable => "Secure DNS did not answer",
        Skip::NoMethodNeeded => "no method is needed",
        Skip::NoNetwork => "no ordinary host answered",
        Skip::NoMethodFound => "no method opened a blocked site",
        Skip::Engine => "the engine did not start",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fake::{Rule, World, WorldState};

    fn go(edit: impl FnOnce(&mut WorldState), cfg: &Config, known: Option<StrategyId>) -> (Comparison, World) {
        let world = World::new(Duration::ZERO);
        world.edit(edit);
        let mut stages = Vec::new();
        let c = run(world.compare_deps(), cfg, known, &AtomicBool::new(false), &mut |s, _| stages.push(s)).unwrap();
        assert_eq!(stages[0], Stage::PassThrough);
        assert_eq!(world.engines(), 0, "no engine is left");
        (c, world)
    }

    fn opened(c: &Comparison) -> [Option<usize>; 3] {
        Stage::ALL.map(|s| c.stage(s).summary().map(|(open, ..)| open))
    }

    #[test]
    fn the_three_stages_differ_only_in_what_runs() {
        let rules = |w: &mut WorldState| {
            w.rules = vec![
                ("wattpad.com", Rule::Open),
                ("pastebin.com", Rule::NeedsDns),
                ("archive.ph", Rule::Dead),
            ];
        };
        let cfg = Config::default();
        // Known, and found by the test itself: the same result.
        for known in [Some(StrategyId::Disorder), None] {
            let (c, world) = go(rules, &cfg, known);
            assert_eq!(opened(&c), [Some(1), Some(2), Some(5)]);
            assert_eq!(c.method, Some(StrategyId::Disorder));
            assert_eq!(c.dns, DnsOutcome::Ready { provider: "cloudflare", latency_ms: 14 });
            assert_eq!((world.starts(), c.left_out), (1, 0));
            let of = |site: &str| {
                let i = c.sites.iter().position(|s| s.name == site).unwrap();
                Stage::ALL.map(|s| match c.stage(s) {
                    StageResult::Measured { sites, .. } => sites[i],
                    _ => unreachable!(),
                })
            };
            assert!(matches!(of("Discord"), [Verdict::Blocked, Verdict::Blocked, Verdict::Open { .. }]));
            assert!(matches!(of("Pastebin"), [Verdict::Blocked, Verdict::Open { .. }, Verdict::Open { .. }]));
            // Unreachable is not blocked.
            assert_eq!(of("archive.today"), [Verdict::Unjudged; 3]);
            assert!(!c.method_breaks_a_control());
        }
    }

    #[test]
    fn a_manual_method_is_measured_as_it_is() {
        let cfg = Config {
            strategy: StrategyChoice::Manual(StrategyId::Split1),
            ..Config::default()
        };
        let (c, _) = go(|_| {}, &cfg, None);
        assert_eq!((opened(&c), c.method), ([Some(0), Some(0), Some(0)], Some(StrategyId::Split1)));
    }

    #[test]
    fn stages_that_say_nothing_are_not_measured() {
        let off = Config {
            dns: DnsChoice::Off,
            ..Config::default()
        };
        let (c, _) = go(|_| {}, &off, None);
        assert_eq!(c.stages[1], StageResult::Skipped(Skip::DnsOff));
        assert_eq!((opened(&c)[2], c.dns), (Some(6), DnsOutcome::Off));

        let cfg = Config::default();
        let (c, _) = go(|w| w.dns_down = true, &cfg, None);
        assert_eq!(c.stages[1], StageResult::Skipped(Skip::DnsUnavailable));
        assert_eq!((opened(&c)[2], c.dns), (Some(6), DnsOutcome::Failed));

        let (c, _) = go(|w| w.blocked = false, &cfg, None);
        assert_eq!(opened(&c), [Some(6), Some(6), None]);
        assert_eq!(c.stages[2], StageResult::Skipped(Skip::NoMethodNeeded));

        // Nothing answers: that is not the same as nothing being blocked.
        let hosts = ["discord.com", "discord.gg", "roblox.com", "wattpad.com", "pastebin.com", "bit.ly", "archive.ph"];
        let (c, _) = go(|w| w.rules = hosts.map(|h| (h, Rule::Dead)).to_vec(), &cfg, None);
        assert_eq!(opened(&c)[..2], [Some(0), Some(0)]);
        assert_eq!(c.stages[2], StageResult::Skipped(Skip::NoMethodFound));

        let (c, _) = go(|w| w.working.clear(), &cfg, None);
        assert_eq!((&c.stages[2], c.method), (&StageResult::Skipped(Skip::NoMethodFound), None));

        let (c, _) = go(|w| w.start_error = Some(1275), &cfg, None);
        assert_eq!(opened(&c), [Some(0), None, None]);
        assert!(c.engine_error.unwrap().contains("1275"));
    }

    #[test]
    fn without_a_network_nothing_is_called_blocked() {
        let (c, _) = go(|w| w.offline = true, &Config::default(), Some(StrategyId::Disorder));
        for s in Stage::ALL {
            let StageResult::Measured { sites, .. } = c.stage(s) else {
                panic!("{s:?}");
            };
            assert!(sites.iter().all(|v| *v == Verdict::Unjudged) && !c.stage(s).network_ok());
        }
    }

    #[test]
    fn the_internet_is_judged_before_the_sites() {
        let cfg = Config::default();
        let (c, _) = go(|_| {}, &cfg, Some(StrategyId::Disorder));
        assert_eq!(c.internet_sentence().unwrap(), "Your Internet works. 6 sites look blocked.");
        let (c, _) = go(|w| w.blocked = false, &cfg, None);
        assert_eq!(c.internet_sentence().unwrap(), "Your Internet works.");
        let (c, _) = go(|w| w.offline = true, &cfg, None);
        assert!(c.internet_sentence().unwrap().contains("nothing answered"));
        let text = report(&cfg, Some(&c), None, Some(None), "Not connected", "Windows 11", None);
        assert!(text.contains("Internet:    There is a problem with your Internet"), "{text}");
    }

    #[test]
    fn one_wrong_certificate_proves_no_block() {
        let cert = |hosts: &'static [&'static str]| {
            move |w: &mut WorldState| {
                w.blocked = false;
                w.rules = hosts.iter().map(|h| (*h, Rule::WrongCert)).collect();
            }
        };
        let cfg = Config::default();
        let (c, _) = go(cert(&["pastebin.com"]), &cfg, Some(StrategyId::Disorder));
        assert_eq!(c.internet_sentence().unwrap(), "Your Internet works.");
        let (c, _) = go(cert(&["pastebin.com", "bit.ly"]), &cfg, Some(StrategyId::Disorder));
        assert_eq!(c.internet_sentence().unwrap(), "Your Internet works. 2 sites look blocked.");
    }

    #[test]
    fn secure_dns_without_lookups_is_said_in_the_summary() {
        let cfg = Config::default();
        let (c, _) = go(|w| w.dns_quiet = true, &cfg, Some(StrategyId::Disorder));
        assert!(report(&cfg, Some(&c), None, Some(None), "Connected", "Windows 11", None).contains(health::QUIET));
        let (c, _) = go(|_| {}, &cfg, Some(StrategyId::Disorder));
        let text = report(&cfg, Some(&c), None, Some(None), "Connected", "Windows 11", None);
        assert!(!text.contains(health::QUIET) && text.contains("DNS lookups: seen 40, answered 38, passed on to the system 2"), "{text}");
    }

    #[test]
    fn no_network_is_not_a_failed_method() {
        let (c, _) = go(|w| w.offline = true, &Config::default(), None);
        assert_eq!(c.stages[2], StageResult::Skipped(Skip::NoNetwork));
    }

    #[test]
    fn dns_that_gives_up_during_a_stage_spoils_it() {
        let world = World::new(Duration::ZERO);
        world.edit(|w| w.probe_time = Duration::from_millis(100));
        let breaker = world.clone();
        let c = run(world.compare_deps(), &Config::default(), Some(StrategyId::Disorder), &AtomicBool::new(false), &mut |s, _| {
            if s == Stage::DnsOnly {
                let w = breaker.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    w.edit(|w| w.dns_down = true);
                });
            }
        })
        .unwrap();
        assert_eq!((&c.stages[1], c.dns), (&StageResult::Skipped(Skip::DnsUnavailable), DnsOutcome::Failed));
    }

    #[test]
    fn cancelling_ends_it_soon_and_leaves_no_engine() {
        for after in Stage::ALL {
            let world = World::new(Duration::ZERO);
            world.edit(|w| w.probe_time = Duration::from_millis(if after == Stage::PassThrough { 3000 } else { 5 }));
            let cancel = AtomicBool::new(false);
            let start = Instant::now();
            let r = run(world.compare_deps(), &Config::default(), None, &cancel, &mut |s, _| {
                if s == after {
                    cancel.store(true, Ordering::SeqCst);
                }
            });
            assert_eq!(r, None);
            assert_eq!(world.engines(), 0);
            assert!(start.elapsed() < Duration::from_secs(2), "{after:?}: {:?}", start.elapsed());
        }
    }

    #[test]
    fn long_lists_are_bounded_and_say_so() {
        let mut cfg = Config::default();
        for i in 0..60 {
            sites::add(&mut cfg.sites, &format!("site{i}.example")).unwrap();
        }
        let (c, _) = go(|_| {}, &cfg, Some(StrategyId::Disorder));
        assert_eq!((c.sites.len(), c.left_out), (MAX_SITES, 66 - MAX_SITES));
        assert!(c.sites.iter().all(|s| s.own));

        // The search inside the test looks at the same sites, not at those that were left out.
        let one_blocked = |w: &mut WorldState| {
            w.rules = vec![("site59.example", Rule::Needs(vec![StrategyId::FakeTtl])), ("example", Rule::Open)];
        };
        let (c, world) = go(one_blocked, &cfg, None);
        assert_eq!((c.sites.len(), c.method), (MAX_SITES, Some(StrategyId::FakeTtl)));
        let others = ["discord", "roblox", "site0.example"];
        assert!(!world.asked().iter().any(|h| others.iter().any(|o| h.contains(o))), "{:?}", world.asked());
    }

    #[test]
    fn the_report_names_no_site_of_the_user() {
        let mut cfg = Config {
            dns: DnsChoice::Custom("https://secret.example/token".into()),
            ..Config::default()
        };
        for s in ["private.example", "imgur.com"] {
            sites::add(&mut cfg.sites, s).unwrap();
        }
        cfg.sites[0].set_label("My clinic");
        let (c, _) = go(|_| {}, &cfg, Some(StrategyId::Disorder));
        let text = report(&cfg, Some(&c), None, Some(None), "Connected", "Windows 11", Some("K7F3-Q2MD"));
        assert!(text.contains("\nReport code: K7F3-Q2MD (random"), "{text}");
        for private in ["private.example", "imgur", "clinic", "secret.example", "token"] {
            assert!(!text.contains(private), "{private} in:\n{text}");
        }
        for part in ["[custom-domain-1]", "[custom-domain-2]", "Discord", "8 / 8 open", "disorder", "secure DNS custom"] {
            assert!(text.contains(part), "{part} not in:\n{text}");
        }
        let text = report(&cfg, None, None, Some(None), "Not connected", "Windows 11", None);
        assert!(text.contains("not run") && text.contains("Report code: none"), "{text}");
        assert!(text.contains("Measure my Internet: not run"), "{text}");
        // A build that does not offer the measurement does not speak of it, even with a result.
        let speed = crate::speed::Speed::switched_off(Mode::Targeted);
        let with = report(&cfg, None, None, Some(Some(&speed)), "Not connected", "Windows 11", None);
        assert!(with.contains("Measure my Internet\nResult:"), "{with}");
        let without = report(&cfg, None, None, None, "Not connected", "Windows 11", None);
        assert!(!without.contains("Measure") && !without.contains("measurement"), "{without}");
    }
}
