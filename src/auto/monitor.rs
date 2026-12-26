//! Self-healing supervisor: detect the ISP, select a strategy, watch it, and select again when it
//! stops working. The tray app drives the engine only through [`Supervisor`].
//!
//! # Shape
//!
//! * [`trigger`], [`SymptomWindow`], [`clock_jumped`], [`backoff_delay`] and
//!   [`worst_case_recovery_ms`] and [`worst_case_recovery_common_ms`] are pure and table-tested.
//! * `Core` is the whole decision logic. One call of `Core::tick` is one iteration; the
//!   tests drive it directly with a fake clock and mocks, with no thread and no sleeping.
//! * [`Supervisor`] is a thin shell: one worker thread that waits [`TICK`] (or until stop or
//!   recheck) and calls `Core::tick`. A panic in the worker is caught, logged, the engine is
//!   stopped and the state becomes `Failed` (which then retries by itself).
//! * The engine, prober, clock, network id and ISP lookup come in through traits ([`Deps`]), so
//!   nothing here needs WinDivert, the network or real sleeping to be tested.
//!
//! # What happens on a tick
//!
//! | situation                          | action                                                    |
//! |------------------------------------|-----------------------------------------------------------|
//! | engine (or its DNS part) died      | one restart; the budget comes back after 10 healthy minutes, a second death in between is `Failed` |
//! | `Failed`                           | try again by itself every 10 minutes (or at once on "try again") |
//! | network id changed                 | re-detect the ISP, reselect, backoff and cooldown reset   |
//! | user pressed "try again"           | reselect (manual: check), backoff reset                   |
//! | no Internet (`Waiting`)            | engine and DNS stopped; look every 3 s, go on when it is back |
//! | `Offline`                          | the wait was over; only an explicit new connection restarts |
//! | idle connectivity check (60 s)     | control hosts only; one that fails twice leads to a confirming check, or to `Waiting` |
//! | `NoneWorks` (auto)                 | reselect only when the backoff has run out (or the engine was restarted) |
//! | Partial selection                  | fresh search after 24 hours |
//! | other trigger (see [`trigger`])    | one confirming check; `Works` changes nothing, `Blocked` or `Broken` reselects |
//!
//! A confirming check asks the sites that opened in the last search, and the control hosts. A site
//! that never opened, or that died, is out of it after one search, so it cannot cause the next
//! one. Sites that could not be reached at all are asked again every 10 minutes; one that
//! becomes reachable then gets one new search, once per network.
//!
//! The check has no baseline, so a control that fails is reported
//! as `Broken` (never `Offline`) and leads to a reselect; the baseline step of the selection
//! (engine paused) can discover that no control answers.
//!
//! # No Internet
//!
//! Then the engine and DNS are stopped and the state is `Waiting`. Every [`LOOK`] the control hosts
//! are asked, and fixed IPs over TCP. An Internet that is back within [`LOSS_LIMIT`] continues the
//! same connection: the method that worked is tried first. After that the loss is declared
//! (`Offline`), and only the user connects again. A PC that has just started or woken up gets
//! [`WAKE_LIMIT`], and time asleep does not count.
//!
//! When only the IPs answer, names or certificates are the trouble (dead DNS, a wrong clock). No
//! search helps against that: the engine runs in pass-through (`NoneWorks`, [`Status::names_dead`]),
//! and nothing is searched until a control host answers again.
//!
//! Auto rests in packet pass-through, with DNS interception retained, in NotBlocked and NoneWorks.
//!
//! # Symptoms
//!
//! `rst_after_hello + hello_retransmits` growth is summed over a rolling [`SYMPTOM_WINDOW`]
//! (60 s); [`SYMPTOM_THRESHOLD`] (3) inside it is a trigger. The first burst is checked at once.
//! After a confirming check that returned `Works`, symptom triggers are ignored for 1 minute,
//! the next time for 2 minutes (the cap). The cooldown starts over after 10 minutes without
//! symptoms, after a new selection (`Chosen`) and on a network change. A window total of
//! [`SYMPTOM_BYPASS`] (9) or more is a heavy burst and bypasses the cooldown, at most once per
//! [`BYPASS_GAP`] (30 s).
//!
//! # Network id
//!
//! A change from a MAC-based id to an `asn:`/`unknown` fallback is usually a neighbour cache
//! that is empty for a moment, so it counts only when it persists for 2 ticks. A change from
//! one MAC to another counts at once.
//!
//! # Recovery time
//!
//! Probes run in bounded batches, so duration grows with the access list. The budget helpers
//! estimate a short-list recovery using a single parallel batch per round. The supervisor
//! caps each individual probe at [`PROBE_TIMEOUT`] to keep these rounds responsive. Network
//! changes additionally reopen the engine when Secure DNS is enabled to verify the new network.
//! The selection budget figures exclude engine shutdown, startup and DNS readiness checks.
//!
//! # Secure DNS on Auto
//!
//! A quiet tick may run one round of the comparison in [`dns_rounds`]; three rounds make one. It
//! runs on this thread, so the method cannot change in the middle of a round. It is due once per
//! network and day, and when the sites or the method changed, never sooner than
//! [`DNS_COMPARE_GAP`] after the last one.
//!
//! # Checks are rate-limited by construction
//!
//! Everything runs on one thread, so two checks never run in parallel (each probe may hold a DNS
//! thread until the OS resolver gives up). At most one trigger is handled per tick (15 s), a selection
//! that ends in `NoneWorks` backs off 1, 2, 5, 10 minutes, and symptom triggers have a cooldown.
//!
//! # Stop
//!
//! `Supervisor::stop` sets a cancel flag, takes the engine out of its slot and stops it (the
//! engine's own bound is [`crate::engine::runtime`]'s 3 s) and joins the worker for at most
//! [`STOP_JOIN`]. Probes and the ISP lookup run on helper threads that the worker abandons the
//! moment the flag is raised, so a check in flight (up to about `2T`) never delays stop.

use crate::auto::cache::{age_secs, Cache};
use crate::auto::dns_rounds::{self, Decision, Lab, Round, Seen, Why};
use crate::auto::probe::{check_full, control_ok, Baseline, NetProber, ProbeVerdict, Prober};
use crate::auto::select::{
    self, watched, Ask, EngineControl, SelectOutcome, Selection, SiteResult, SiteState,
};
use crate::cli::ProbeResult;
use crate::config::{Config, DnsChoice, DnsProvider, IspChoice, Mode, StrategyChoice};
use crate::dns::intercept::{DnsStats, ResolverReadiness};
use crate::engine::{Engine, EngineOptions, StatsSnapshot, StrategyId};
use crate::health::DnsSeen;
use crate::net::isp::{self, IspInfo};
use crate::net::netid::{self, NetId, NetIdKind};
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Time between two looks at the network id and the engine counters.
pub const TICK: Duration = Duration::from_secs(15);
/// A confirming check happens at least this often while things look fine.
pub const PERIODIC_CHECK: Duration = Duration::from_secs(10 * 60);
/// A low-cost control-host check detects an idle PC losing its Internet connection.
const CONNECTIVITY_CHECK: Duration = Duration::from_secs(60);
/// Time between two looks while there is no Internet.
pub const LOOK: Duration = Duration::from_secs(3);
/// An Internet that is gone this long is a loss: the user has to connect again.
pub const LOSS_LIMIT: Duration = Duration::from_secs(90);
/// The same right after the start and after sleep, when the network is still coming up.
pub const WAKE_LIMIT: Duration = Duration::from_secs(5 * 60);
/// One look counts at most this much towards the limits: a longer one was sleep.
const LOOK_CAP: Duration = Duration::from_secs(15);
/// This many looks in a row at which only IP connections work are more than a slow start.
const NAMELESS_LOOKS: u32 = 5;
/// So many times in a row the Internet came back only while the engine was off: then it is the
/// engine, or something that does not get along with it, and not the line.
const ENGINE_BLAMED: u32 = 4;
/// Work that takes longer than this was interrupted by sleep.
const LONGEST_WORK: Duration = Duration::from_secs(5 * 60);
/// `rst_after_hello + hello_retransmits` must grow by this much inside [`SYMPTOM_WINDOW`] to
/// count as symptoms.
pub const SYMPTOM_THRESHOLD: u64 = 3;
/// Length of the rolling window in which symptoms are summed.
pub const SYMPTOM_WINDOW: Duration = Duration::from_secs(60);
/// Symptom triggers are ignored this long after a confirming check that returned `Works`:
/// first time, then the repeated value (the cap).
pub const SYMPTOM_COOLDOWN: [Duration; 2] = [Duration::from_secs(60), Duration::from_secs(120)];
/// A window total of this many symptoms (a heavy burst) bypasses the cooldown, at most once per
/// [`BYPASS_GAP`].
pub const SYMPTOM_BYPASS: u64 = 9;
/// Minimum time between two cooldown bypasses.
pub const BYPASS_GAP: Duration = Duration::from_secs(30);
/// Without symptoms for this long, the cooldown starts over.
pub const COOLDOWN_RESET: Duration = Duration::from_secs(10 * 60);
/// A tick that comes later than `TICK + CLOCK_JUMP_MARGIN` means the PC was asleep.
pub const CLOCK_JUMP_MARGIN: Duration = Duration::from_secs(30);
/// Wait before the next selection after one ended in `NoneWorks`; the last value repeats.
pub const BACKOFF: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(2 * 60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(10 * 60),
];
/// An engine that ran this long without dying gets its restart budget back.
pub const HEALTHY_RESET: Duration = Duration::from_secs(10 * 60);
/// In `Failed` the supervisor tries again by itself this often.
pub const FAILED_RETRY: Duration = Duration::from_secs(10 * 60);
/// A drop from a MAC-based network id to a fallback id must last this many ticks to count.
pub const NET_FALLBACK_TICKS: u32 = 2;
/// Longest probe timeout the supervisor uses (see the arithmetic in the module docs).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long `stop` waits for the worker: the engine's 3 s stop bound plus a margin.
pub const STOP_JOIN: Duration = Duration::from_secs(5);
/// Secure DNS that saw no lookup during this much time with other traffic is reported.
pub const DNS_QUIET_AFTER: Duration = Duration::from_secs(60);
/// Captured packets in one tick that count as other traffic.
const DNS_TRAFFIC: u64 = 5;
/// A comparison of the Secure DNS providers is repeated after this long (seconds).
pub const DNS_COMPARE_SECS: u64 = 24 * 60 * 60;
/// Least time between two comparisons, also when sites, method or network change.
pub const DNS_COMPARE_GAP: Duration = Duration::from_secs(10 * 60);
/// Rounds further apart than this do not belong together.
const DNS_COMPARE_LIMIT: Duration = Duration::from_secs(10 * 60);
/// The same after one that led to nothing.
const DNS_UNCLEAR_GAP: Duration = Duration::from_secs(60 * 60);
/// Longest wait for an ISP lookup (two HTTP requests of up to 4 s each, plus a margin).
const ISP_WAIT: Duration = Duration::from_secs(10);
/// A probe helper gets this much time beyond the probe's own timeout.
const PROBE_GRACE: Duration = Duration::from_secs(2);
/// Poll interval while waiting for a helper thread (it only checks the cancel flag).
const POLL: Duration = Duration::from_millis(20);

// ---------------------------------------------------------------------------------------------
// Pure decision functions
// ---------------------------------------------------------------------------------------------

/// Why the supervisor wants to look at the strategy again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The network id changed (other Wi-Fi, cable, VPN, ...).
    NetworkChanged,
    /// The PC was asleep (the wall or monotonic clock jumped past a tick).
    ClockJump,
    /// Resets and hello retransmits on modified flows reached [`SYMPTOM_THRESHOLD`] inside
    /// [`SYMPTOM_WINDOW`].
    Symptoms,
    /// [`PERIODIC_CHECK`] since the last check.
    Periodic,
}

impl fmt::Display for Trigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Trigger::NetworkChanged => "network changed",
            Trigger::ClockJump => "clock jump (resume from sleep)",
            Trigger::Symptoms => "blocking symptoms",
            Trigger::Periodic => "periodic check",
        })
    }
}

/// Growth of the two blocking counters between two snapshots. A counter that went down (new
/// engine) counts as no growth.
pub fn symptoms(prev: &StatsSnapshot, now: &StatsSnapshot) -> u64 {
    now.rst_after_hello
        .saturating_sub(prev.rst_after_hello)
        .saturating_add(now.hello_retransmits.saturating_sub(prev.hello_retransmits))
}

/// Symptoms summed over a rolling window: one entry per tick that saw growth.
#[derive(Debug, Default)]
pub struct SymptomWindow {
    entries: VecDeque<(Duration, u64)>,
}

impl SymptomWindow {
    /// Record `n` symptoms seen at monotonic time `at`, and forget what is older than
    /// [`SYMPTOM_WINDOW`].
    pub fn add(&mut self, at: Duration, n: u64) {
        self.expire(at);
        if n > 0 {
            self.entries.push_back((at, n));
        }
    }

    /// Symptoms inside the window that ends at `now`.
    pub fn total(&mut self, now: Duration) -> u64 {
        self.expire(now);
        self.entries
            .iter()
            .fold(0u64, |acc, (_, n)| acc.saturating_add(*n))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn expire(&mut self, now: Duration) {
        while let Some((t, _)) = self.entries.front() {
            if now.saturating_sub(*t) >= SYMPTOM_WINDOW {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Watches whether lookups reach Secure DNS at all. Only time with other traffic counts: an idle
/// PC looks nothing up. The app's own checks look names up too, so on a PC where interception
/// sees anything, the count is above zero almost at once.
#[derive(Debug, Default)]
pub struct DnsWatch {
    last: Option<(Duration, u64)>,
    busy: Duration,
}

impl DnsWatch {
    /// One look at monotonic time `at`: is Secure DNS ready, and how many packets were captured
    /// and lookups seen since the engine started? Returns whether to say that none comes.
    pub fn look(&mut self, at: Duration, ready: bool, packets: u64, lookups: u64) -> bool {
        if let Some((before, old)) = self.last.replace((at, packets)) {
            if ready && packets.saturating_sub(old) >= DNS_TRAFFIC {
                // A longer gap was sleep, not traffic.
                self.busy += at.saturating_sub(before).min(TICK);
            }
        }
        lookups == 0 && self.busy >= DNS_QUIET_AFTER
    }
}

/// Pure trigger decision, in priority order: network change, clock jump, symptoms, periodic.
/// `window_symptoms` is the sum over the rolling window (0 while a cooldown ignores symptoms).
pub fn trigger(
    window_symptoms: u64,
    netid_changed: bool,
    clock_jump: bool,
    since_last_check: Duration,
) -> Option<Trigger> {
    if netid_changed {
        Some(Trigger::NetworkChanged)
    } else if clock_jump {
        Some(Trigger::ClockJump)
    } else if window_symptoms >= SYMPTOM_THRESHOLD {
        Some(Trigger::Symptoms)
    } else if since_last_check >= PERIODIC_CHECK {
        Some(Trigger::Periodic)
    } else {
        None
    }
}

/// Whether the PC slept: either clock advanced by more than a tick plus [`CLOCK_JUMP_MARGIN`]
/// across one wait. `wall_gap` is `None` when the wall clock went backwards. Which clock stops
/// during sleep differs between systems, so either one counts.
pub fn clock_jumped(mono_gap: Duration, wall_gap: Option<Duration>) -> bool {
    let limit = TICK + CLOCK_JUMP_MARGIN;
    mono_gap > limit || wall_gap.is_some_and(|w| w > limit)
}

/// Wait before the next selection after the `step`-th (0-based) one ended in `NoneWorks`.
pub fn backoff_delay(step: usize) -> Duration {
    BACKOFF[step.min(BACKOFF.len() - 1)]
}

/// Ignore time for symptom triggers after the `step`-th (0-based) confirming `Works`.
pub fn cooldown_delay(step: usize) -> Duration {
    SYMPTOM_COOLDOWN[step.min(SYMPTOM_COOLDOWN.len() - 1)]
}

/// Checks of a search in which no method opens anything: the baseline and each method once. A
/// method that also breaks an ordinary site takes one more; when every one of them does, a search
/// takes about twice as long and does not fit in two minutes, nor do the figures below hold then.
const SEARCH_CHECKS: u64 = 1 + StrategyId::all().len() as u64;

/// Longest time (milliseconds) from the first trigger condition to a new working strategy, for a
/// probe timeout and settle time in milliseconds: the worst case, a change from a MAC-based
/// network id to a fallback id, which needs [`NET_FALLBACK_TICKS`] ticks to be believed.
/// [`worst_case_recovery_common_ms`] is the figure for every other trigger.
pub const fn worst_case_recovery_ms(timeout_ms: u64, settle_ms: u64) -> u64 {
    let selection = SEARCH_CHECKS * (settle_ms + 2 * timeout_ms);
    let ticks = TICK.as_secs() * 1000 * NET_FALLBACK_TICKS as u64;
    ticks + ISP_WAIT.as_millis() as u64 + selection
}

/// Longest time (milliseconds) for symptoms, a MAC to MAC network change and the other triggers:
/// one tick, then a check or the ISP lookup, then a selection.
pub const fn worst_case_recovery_common_ms(timeout_ms: u64, settle_ms: u64) -> u64 {
    let check = settle_ms + 2 * timeout_ms;
    let selection = SEARCH_CHECKS * check;
    let tick = TICK.as_secs() * 1000;
    let isp_lookup = ISP_WAIT.as_millis() as u64;
    let lead = if check > isp_lookup {
        check
    } else {
        isp_lookup
    };
    tick + lead + selection
}

/// The reason of a [`State::Failed`] in which the engine itself is fine.
pub const ENGINE_IN_THE_WAY: &str = "the Internet works only while the engine is off";

// ---------------------------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------------------------

/// What the supervisor is doing, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Engine and ISP detection are starting.
    Starting,
    /// A selection (or the first check of a manual strategy) is running.
    Searching,
    /// A network change or DNS failure is being evaluated.
    Reconnecting,
    /// A strategy works.
    Active,
    /// No reachable site of the list needs a strategy; packets pass through unchanged.
    NotBlocked,
    /// No strategy opens any blocked site (auto), or the chosen strategy does not (manual).
    NoneWorks,
    /// No Internet at the moment: all engine handles are closed, and the connection goes on when
    /// it is back in time.
    Waiting,
    /// The Internet stayed away: all engine handles are closed. Wait for an explicit connect.
    Offline,
    /// The engine cannot start, died twice in a short time, or the worker panicked. It is
    /// retried every [`FAILED_RETRY`]; "try again" restarts at once.
    Failed(String),
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            State::Starting => f.write_str("starting"),
            State::Searching => f.write_str("searching"),
            State::Reconnecting => f.write_str("reconnecting"),
            State::Active => f.write_str("active"),
            State::NotBlocked => f.write_str("not-blocked"),
            State::NoneWorks => f.write_str("none-works"),
            State::Waiting => f.write_str("waiting for the Internet"),
            State::Offline => f.write_str("offline"),
            State::Failed(m) => write!(f, "failed ({m})"),
        }
    }
}

/// Snapshot read by the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// The strategy now applied, when there is one to show.
    pub strategy: Option<StrategyId>,
    /// What the last search found for each site it looked at. The names can be private.
    pub sites: Vec<SiteResult>,
    /// Human readable ISP, for example `Example Org (AS64500)`, or `unknown`.
    pub isp: String,
    pub mode: Mode,
    /// Unix seconds when the state or strategy last changed.
    pub since: u64,
    /// Secure DNS is ready and there is traffic, but no lookup reaches it.
    pub dns_quiet: bool,
    /// The Internet answers, but no ordinary secure page opens: a wrong clock, or dead DNS.
    pub names_dead: bool,
}

/// Actual packet processing, independent of the selection or connection phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacketActivity {
    #[default]
    Stopped,
    PassThrough,
    Dpi(StrategyId),
}

/// DNS interception state. An installed interceptor does not imply resolver readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsActivity {
    #[default]
    Off,
    Inactive,
    Starting,
    Ready { provider: &'static str, latency_ms: u64 },
    ProviderChanged { provider: &'static str },
    Failed { provider: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuntimeStatus {
    pub packets: PacketActivity,
    pub dns: DnsActivity,
    /// Secure DNS is ready and there is traffic, but no lookup reaches it.
    pub dns_quiet: bool,
    /// See [`Status::names_dead`].
    pub names_dead: bool,
}

impl RuntimeStatus {
    pub fn inactive(dns_wanted: bool) -> Self {
        Self {
            packets: PacketActivity::Stopped,
            dns: if dns_wanted {
                DnsActivity::Inactive
            } else {
                DnsActivity::Off
            },
            dns_quiet: false,
            names_dead: false,
        }
    }
}

fn isp_label(info: &IspInfo, failed: bool) -> String {
    if failed {
        return "unknown".to_owned();
    }
    match (info.org.is_empty(), info.asn) {
        (false, 0) => info.org.clone(),
        (false, asn) => format!("{} (AS{asn})", info.org),
        (true, 0) => "unknown".to_owned(),
        (true, asn) => format!("AS{asn}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Injected dependencies
// ---------------------------------------------------------------------------------------------

/// What the supervisor needs from a running engine. Dropping it stops the engine.
pub trait EngineApi: Send {
    fn set_options(&self, opts: EngineOptions);
    fn stats(&self) -> StatsSnapshot;
    /// False once the packet loop thread has exited.
    fn is_running(&self) -> bool;
    fn packet_strategy(&self) -> Option<StrategyId>;
    fn packet_loop_running(&self) -> bool {
        self.is_running()
    }
    fn dns_loop_running(&self) -> bool {
        self.dns_stats().is_some()
    }
    fn poll_dns(&self) {}
    /// See [`Engine::poll_udp`].
    fn poll_udp(&self) {}
    /// See [`Engine::rewrote`].
    fn rewrote(&self, _local_port: u16, _to: SocketAddr, _since: Instant) -> Option<StrategyId> {
        None
    }
    /// See [`Engine::learn_targets`].
    fn learn_targets(&self, _addresses: &[std::net::IpAddr]) {}
    /// See [`Engine::decoy_reach`].
    fn decoy_reach(&self, _to: std::net::IpAddr) -> Option<u8> {
        None
    }
    /// See [`Engine::prefer_dns`].
    fn prefer_dns(&self, _provider: DnsProvider, _latency_ms: u64) -> bool {
        false
    }
    fn refresh_dns_targets(&self, _targets: &[String]) {}
    /// Counters of the DNS interceptor, if it is running.
    fn dns_stats(&self) -> Option<DnsStats> {
        None
    }
}

impl EngineApi for Engine {
    fn set_options(&self, opts: EngineOptions) {
        Engine::set_options(self, opts);
    }
    fn stats(&self) -> StatsSnapshot {
        Engine::stats(self)
    }
    fn is_running(&self) -> bool {
        Engine::is_running(self)
    }
    fn packet_strategy(&self) -> Option<StrategyId> {
        Engine::packet_strategy(self)
    }
    fn packet_loop_running(&self) -> bool {
        Engine::packet_loop_running(self)
    }
    fn dns_loop_running(&self) -> bool {
        Engine::dns_loop_running(self)
    }
    fn poll_dns(&self) {
        Engine::poll_dns(self)
    }
    fn poll_udp(&self) {
        Engine::poll_udp(self)
    }
    fn rewrote(&self, local_port: u16, to: SocketAddr, since: Instant) -> Option<StrategyId> {
        Engine::rewrote(self, local_port, to, since)
    }
    fn learn_targets(&self, addresses: &[std::net::IpAddr]) {
        Engine::learn_targets(self, addresses)
    }
    fn decoy_reach(&self, to: std::net::IpAddr) -> Option<u8> {
        Engine::decoy_reach(self, to)
    }
    fn prefer_dns(&self, provider: DnsProvider, latency_ms: u64) -> bool {
        Engine::prefer_dns(self, provider, latency_ms)
    }
    fn refresh_dns_targets(&self, targets: &[String]) {
        Engine::refresh_dns_targets(self, targets)
    }
    fn dns_stats(&self) -> Option<DnsStats> {
        Engine::dns_stats(self)
    }
}

/// Starts engines (the first one, and the restarts after a crash).
pub trait EngineFactory: Send {
    fn start(&mut self, opts: &EngineOptions) -> anyhow::Result<Box<dyn EngineApi>>;
    fn start_cancellable(&mut self, opts: &EngineOptions, _cancel: &AtomicBool) -> anyhow::Result<Box<dyn EngineApi>> {
        self.start(opts)
    }
}

/// Starts the real WinDivert engine.
pub struct SystemEngine;

impl EngineFactory for SystemEngine {
    fn start(&mut self, opts: &EngineOptions) -> anyhow::Result<Box<dyn EngineApi>> {
        Ok(Box::new(Engine::start(opts.clone())?))
    }
    fn start_cancellable(&mut self, opts: &EngineOptions, cancel: &AtomicBool) -> anyhow::Result<Box<dyn EngineApi>> {
        Ok(Box::new(Engine::start_cancellable(opts.clone(), cancel)?))
    }
}

/// Shared wake-up flags: stop, recheck and new targets. The worker sleeps on this.
#[derive(Default)]
pub struct Wake {
    flags: Mutex<WakeFlags>,
    cv: Condvar,
}

#[derive(Default, Clone, Copy)]
struct WakeFlags {
    stop: bool,
    recheck: bool,
    targets: bool,
}

impl Wake {
    fn lock(&self) -> MutexGuard<'_, WakeFlags> {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn notify_stop(&self) {
        self.lock().stop = true;
        self.cv.notify_all();
    }

    fn notify_recheck(&self) {
        self.lock().recheck = true;
        self.cv.notify_all();
    }

    fn notify_targets(&self) {
        self.lock().targets = true;
        self.cv.notify_all();
    }

    /// Consume the note that there are new targets.
    fn take_targets(&self) -> bool {
        std::mem::take(&mut self.lock().targets)
    }

    fn stop_requested(&self) -> bool {
        self.lock().stop
    }

    /// Consume a pending recheck request.
    fn take_recheck(&self) -> bool {
        std::mem::take(&mut self.lock().recheck)
    }

    /// Sleep for up to `d`; returns early on stop, recheck or new targets.
    pub fn wait(&self, d: Duration) {
        let deadline = Instant::now() + d;
        let mut g = self.lock();
        loop {
            if g.stop || g.recheck || g.targets {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            g = self
                .cv
                .wait_timeout(g, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Time source and sleeping, injectable so tests never really sleep.
pub trait Clock: Send + Sync {
    /// Monotonic time since an arbitrary origin.
    fn mono(&self) -> Duration;
    /// Wall clock time since the unix epoch (can jump).
    fn wall(&self) -> Duration;
    /// Sleep for up to `d`, or until `wake` is notified.
    fn wait(&self, wake: &Wake, d: Duration);
}

/// The real clock.
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> SystemClock {
        SystemClock {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        SystemClock::new()
    }
}

impl Clock for SystemClock {
    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }
    fn wall(&self) -> Duration {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    }
    fn wait(&self, wake: &Wake, d: Duration) {
        wake.wait(d);
    }
}

/// Source of the network id.
pub trait NetIdSource: Send + Sync {
    fn current(&self, https_asn: Option<u32>) -> NetId;
    /// See [`netid::way`].
    fn way(&self) -> Option<u64> {
        None
    }
}

/// The real network id (gateway MAC, else ASN).
pub struct SystemNetId;

impl NetIdSource for SystemNetId {
    fn current(&self, https_asn: Option<u32>) -> NetId {
        netid::current_id(https_asn)
    }
    fn way(&self) -> Option<u64> {
        netid::way()
    }
}

/// ISP lookup.
pub trait IspLookup: Send + Sync {
    fn lookup(&self, choice: &IspChoice) -> anyhow::Result<IspInfo>;
}

/// The real lookup (HTTPS, then a plain HTTP fallback).
pub struct SystemIsp;

impl IspLookup for SystemIsp {
    fn lookup(&self, choice: &IspChoice) -> anyhow::Result<IspInfo> {
        isp::resolve(choice, Duration::from_secs(4))
    }
}

/// Everything injected into the supervisor.
pub struct Deps {
    pub engine: Box<dyn EngineFactory>,
    pub prober: Arc<dyn Prober + Send + Sync>,
    pub clock: Arc<dyn Clock>,
    pub netid: Arc<dyn NetIdSource>,
    pub isp: Arc<dyn IspLookup>,
    /// Compares the Secure DNS providers.
    pub lab: Arc<dyn Lab>,
    pub cache: Cache,
    /// Per-probe timeout; the supervisor never uses more than [`PROBE_TIMEOUT`].
    pub probe_timeout: Duration,
    /// Wait after changing the engine before probing (`select::SETTLE` in production).
    pub settle: Duration,
}

impl Deps {
    /// The real thing: WinDivert engine, TLS probes, system clock, gateway-based network id.
    pub fn real(cache: Cache, probe_timeout: Duration) -> Deps {
        Deps {
            engine: Box::new(SystemEngine),
            prober: Arc::new(NetProber),
            clock: Arc::new(SystemClock::new()),
            netid: Arc::new(SystemNetId),
            isp: Arc::new(SystemIsp),
            lab: Arc::new(dns_rounds::SystemLab::default()),
            cache,
            probe_timeout,
            settle: select::SETTLE,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cancellable helpers
// ---------------------------------------------------------------------------------------------

/// Run `f` on a helper thread and wait for it, but give up (returning `None`) as soon as `cancel`
/// is raised or `max_wait` passes. The helper is not killed: it finishes by itself and its result
/// is dropped. That is what makes `stop` prompt while a probe or a lookup is in flight.
pub(crate) fn run_cancellable<T: Send + 'static>(
    cancel: &AtomicBool,
    max_wait: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("karasu-helper".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    let deadline = Instant::now() + max_wait;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return None;
        }
        match rx.recv_timeout(POLL) {
            Ok(v) => return Some(v),
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
            Err(_) => return None,
        }
    }
}

/// A [`Prober`] that stops waiting when the supervisor is stopped (the answer is then `Timeout`).
pub(crate) struct CancelProber<'a> {
    pub(crate) inner: &'a Arc<dyn Prober + Send + Sync>,
    pub(crate) cancel: &'a AtomicBool,
}

impl Prober for CancelProber<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn probe(&self, host: &str, timeout: Duration) -> ProbeResult {
        if self.cancelled() {
            return ProbeResult::Timeout;
        }
        let inner = Arc::clone(self.inner);
        let host = host.to_owned();
        run_cancellable(self.cancel, timeout + PROBE_GRACE, move || {
            inner.probe(&host, timeout)
        })
        .unwrap_or(ProbeResult::Timeout)
    }

    fn probe_large(&self, host: &str, timeout: Duration) -> ProbeResult {
        if self.cancelled() {
            return ProbeResult::Timeout;
        }
        let inner = Arc::clone(self.inner);
        let host = host.to_owned();
        run_cancellable(self.cancel, timeout + PROBE_GRACE, move || {
            inner.probe_large(&host, timeout)
        })
        .unwrap_or(ProbeResult::Timeout)
    }

    fn internet_transport_ok(&self, timeout: Duration) -> bool {
        if self.cancelled() { return false; }
        let inner = Arc::clone(self.inner);
        run_cancellable(self.cancel, timeout + PROBE_GRACE, move || inner.internet_transport_ok(timeout))
            .unwrap_or(false)
    }
}

/// The same for the comparison of Secure DNS providers.
struct CancelLab<'a> {
    inner: &'a Arc<dyn Lab>,
    shared: &'a Shared,
}

impl Lab for CancelLab<'_> {
    fn lookup(&self, provider: DnsProvider, host: &str) -> Option<Vec<std::net::IpAddr>> {
        let (inner, host) = (Arc::clone(self.inner), host.to_owned());
        run_cancellable(&self.shared.cancel, PROBE_TIMEOUT + PROBE_GRACE, move || inner.lookup(provider, &host)).flatten()
    }

    fn open(&self, host: &str, addresses: &[std::net::IpAddr], timeout: Duration) -> dns_rounds::Shot {
        // The first part of a browser-sized hello has no name in it, and the engine goes by the
        // address. It knows those of the provider in use; the others must not be worse off.
        if let Some(engine) = lock(&self.shared.engine).as_deref() {
            engine.learn_targets(addresses);
        }
        let (inner, name, to) = (Arc::clone(self.inner), host.to_owned(), addresses.to_vec());
        // Two addresses to try, and two connections to the one that answers.
        run_cancellable(&self.shared.cancel, 4 * timeout + PROBE_GRACE, move || inner.open(&name, &to, timeout)).unwrap_or(
            dns_rounds::Shot { result: ProbeResult::Timeout, connect_ms: 0, flows: Vec::new() },
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Shared state and the core
// ---------------------------------------------------------------------------------------------

type EngineSlot = Mutex<Option<Box<dyn EngineApi>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// State shared between the handle and the worker.
struct Shared {
    status: Mutex<Status>,
    wake: Wake,
    /// Raised by `stop`; unlike the recheck flag it ends everything.
    cancel: AtomicBool,
    /// The engine. The worker locks it only for one short call at a time, never across a check,
    /// so `stop` can always take it out.
    engine: EngineSlot,
    /// When the running engine was started.
    engine_since: Mutex<Option<Instant>>,
    /// Targets that the worker has not applied yet.
    new_targets: Mutex<Option<Vec<String>>>,
}

impl Shared {
    fn new(initial: Status) -> Shared {
        Shared {
            status: Mutex::new(initial),
            wake: Wake::default(),
            cancel: AtomicBool::new(false),
            engine: Mutex::new(None),
            engine_since: Mutex::new(None),
            new_targets: Mutex::new(None),
        }
    }

    fn stopping(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Take the engine out of its slot and stop it (its `Drop` does that, within its own bound).
    fn drop_engine(&self) {
        let engine = lock(&self.engine).take();
        drop(engine);
    }
}

/// `EngineControl` for `select::run` over the engine slot; `opts` stays the source of truth.
struct Ctl<'a> {
    shared: &'a Shared,
    opts: &'a mut EngineOptions,
}

impl Ctl<'_> {
    fn push(&self) {
        if let Some(e) = lock(&self.shared.engine).as_deref() {
            e.set_options(self.opts.clone());
        }
    }
}

impl EngineControl for Ctl<'_> {
    fn set_strategy(&mut self, s: StrategyId) {
        self.opts.strategy = s;
        self.push();
    }

    fn set_paused(&mut self, paused: bool) {
        self.opts.paused = paused;
        self.push();
    }
}

/// A comparison of Secure DNS providers (see [`dns_rounds`]). It stands for one situation; when
/// that changes, what was measured is worth nothing.
struct DnsTrial {
    of: DnsSituation,
    /// Monotonic time of the first round.
    since: Duration,
    rounds: Vec<Round>,
}

#[derive(Clone, PartialEq, Eq)]
struct DnsSituation {
    netid: String,
    /// The provider in use.
    provider: DnsProvider,
    /// `None` while packets pass unchanged.
    strategy: Option<StrategyId>,
    /// The hosts of each site, and the card it is.
    sites: Vec<(Option<crate::sites::SiteId>, Vec<String>)>,
}

impl DnsSituation {
    /// A number for the sites and the method, for the cache.
    fn key(&self) -> u64 {
        use sha2::{Digest, Sha256};
        let sites: Vec<String> = self.sites.iter().map(|(_, hosts)| hosts.join(" ")).collect();
        let hash = Sha256::digest(format!("{:?}\n{}", self.strategy, sites.join("\n")).as_bytes());
        // A TOML number has 63 bits; zero means "none".
        (hash.iter().take(8).fold(0u64, |n, b| n << 8 | u64::from(*b)) >> 1).max(1)
    }
}

/// The Internet is away.
struct Loss {
    /// How long already, without sleep.
    waited: Duration,
    limit: Duration,
    /// Monotonic time of the last look.
    looked: Duration,
    /// Looks in a row at which only IP connections worked.
    nameless: u32,
    /// How often it came back without a check that passed after it.
    returns: u32,
}

/// The decision logic; see the module docs.
struct Core {
    shared: Arc<Shared>,
    factory: Box<dyn EngineFactory>,
    prober: Arc<dyn Prober + Send + Sync>,
    clock: Arc<dyn Clock>,
    netid_src: Arc<dyn NetIdSource>,
    isp_src: Arc<dyn IspLookup>,
    lab: Arc<dyn Lab>,
    /// The comparison of Secure DNS providers that is under way.
    dns_trial: Option<DnsTrial>,
    /// No new comparison before this monotonic time.
    dns_trial_after: Duration,
    cache: Cache,
    timeout: Duration,
    settle: Duration,
    cfg: Config,
    /// What the engine runs with now; the source of truth for strategy and pause.
    opts: EngineOptions,
    state: State,
    isp: IspInfo,
    /// The ISP lookup failed; it is repeated on the next reselect.
    isp_failed: bool,
    /// The network id the current strategy was chosen for, and what kind of id it is.
    netid: String,
    netid_kind: NetIdKind,
    /// A fallback id (asn/unknown) seen instead of a MAC-based one, and for how many ticks.
    net_pending: Option<(String, u32)>,
    /// The way out of this network, and another one that was seen once. It tells networks apart
    /// that have the same fallback id.
    way: Option<u64>,
    way_pending: Option<u64>,
    loss: Option<Loss>,
    /// How often in a row the engine was found to be in the way of the Internet.
    blamed: usize,
    /// How long `Failed` lasts before the next attempt.
    failed_for: Duration,
    /// The PC has just started or woken up, and no check has passed since.
    fresh_start: bool,
    /// The PC slept while there was work.
    slept: bool,
    names_dead: bool,
    /// Secure DNS was ready (or is off) when the sites were judged.
    judged_with_dns: bool,
    last_dns_ready: Option<&'static str>,
    dns_needs_baseline: bool,
    /// Index into [`BACKOFF`] for the next selection that ends in `NoneWorks`.
    backoff_step: usize,
    /// When the backoff after a `NoneWorks` runs out.
    next_retry: Option<Duration>,
    /// Monotonic time of the end of the last check or selection.
    last_check: Duration,
    last_connectivity_check: Duration,
    /// Counters at the last tick (or after the last check/selection).
    prev_stats: StatsSnapshot,
    /// Clock readings just before the last wait, to measure how long the wait really took.
    wait_mono: Duration,
    wait_wall: Duration,
    /// The same just after it.
    woke_mono: Duration,
    woke_wall: Duration,
    /// The one restart after an engine death has been used (comes back after [`HEALTHY_RESET`]).
    restart_used: bool,
    /// Monotonic time the current engine was started.
    engine_started: Duration,
    /// Monotonic time of the last `Failed`.
    failed_at: Duration,
    dns_watch: DnsWatch,
    /// Symptoms of the last [`SYMPTOM_WINDOW`].
    window: SymptomWindow,
    /// How many times a confirming check after symptoms returned `Works` (cooldown step).
    cooldown_step: usize,
    /// Symptom triggers are ignored until this monotonic time.
    cooldown_until: Option<Duration>,
    /// Monotonic time symptoms were last seen (or the start).
    last_symptom: Duration,
    /// Monotonic time of the last cooldown bypass.
    last_bypass: Option<Duration>,
    /// When an incomplete selection should be measured from scratch again.
    next_partial_retry: Option<Duration>,
    /// What the last search found. A confirming check asks only the sites that opened.
    sites: Vec<SiteResult>,
    /// Sites without a verdict that have cost a new search already (see `ask_unjudged`).
    asked_again: HashSet<String>,
    /// When the sites without a verdict were last asked. Not `last_check`: with symptoms all the
    /// time there are checks, but never a periodic one.
    unjudged_asked: Duration,
}

fn unknown_isp() -> IspInfo {
    IspInfo {
        asn: 0,
        org: String::new(),
        known: None,
        https_asn: false,
    }
}

impl Core {
    fn new(deps: Deps, cfg: Config, targets: Vec<String>, shared: Arc<Shared>) -> Core {
        let strategy = match cfg.strategy {
            StrategyChoice::Manual(s) => s,
            StrategyChoice::Auto => StrategyId::SplitSni,
        };
        let opts = EngineOptions {
            strategy,
            mode: cfg.mode,
            targets,
            quic_block: cfg.quic_block,
            udp_fake: cfg.udp_fake,
            dns: cfg.dns.clone(),
            paused: matches!(cfg.strategy, StrategyChoice::Auto),
            ..EngineOptions::default()
        };
        let now = deps.clock.mono();
        let wall = deps.clock.wall();
        Core {
            shared,
            factory: deps.engine,
            prober: deps.prober,
            clock: deps.clock,
            netid_src: deps.netid,
            isp_src: deps.isp,
            lab: deps.lab,
            dns_trial: None,
            dns_trial_after: Duration::ZERO,
            cache: deps.cache,
            timeout: deps.probe_timeout.min(PROBE_TIMEOUT),
            settle: deps.settle,
            cfg,
            opts,
            state: State::Starting,
            isp: unknown_isp(),
            isp_failed: false,
            netid: String::new(),
            netid_kind: NetIdKind::Unknown,
            net_pending: None,
            way: None,
            way_pending: None,
            loss: None,
            blamed: 0,
            failed_for: FAILED_RETRY,
            fresh_start: true,
            slept: false,
            names_dead: false,
            judged_with_dns: false,
            last_dns_ready: None,
            dns_needs_baseline: false,
            backoff_step: 0,
            next_retry: None,
            last_check: now,
            last_connectivity_check: now,
            prev_stats: StatsSnapshot::default(),
            wait_mono: now,
            wait_wall: wall,
            woke_mono: now,
            woke_wall: wall,
            restart_used: false,
            engine_started: now,
            failed_at: now,
            dns_watch: DnsWatch::default(),
            window: SymptomWindow::default(),
            cooldown_step: 0,
            cooldown_until: None,
            last_symptom: now,
            last_bypass: None,
            next_partial_retry: None,
            sites: Vec::new(),
            asked_again: HashSet::new(),
            unjudged_asked: now,
        }
    }

    fn auto(&self) -> bool {
        matches!(self.cfg.strategy, StrategyChoice::Auto)
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    // ---- status ----

    fn status_strategy(&self) -> Option<StrategyId> {
        match (&self.state, self.cfg.strategy) {
            (State::Starting | State::Reconnecting | State::Waiting | State::Offline | State::Failed(_), _) => None,
            (_, StrategyChoice::Manual(s)) => Some(s),
            (State::Active, _) if !self.opts.paused => Some(self.opts.strategy),
            _ => None,
        }
    }

    /// Publish state, strategy and ISP label; `since` moves only when state or strategy changed.
    fn publish(&self) {
        let strategy = self.status_strategy();
        let label = isp_label(&self.isp, self.isp_failed);
        let changed = {
            let mut st = lock(&self.shared.status);
            let changed = st.state != self.state || st.strategy != strategy;
            if changed {
                st.since = self.clock.wall().as_secs();
            }
            st.state = self.state.clone();
            st.strategy = strategy;
            st.sites.clone_from(&self.sites);
            st.names_dead = self.names_dead;
            st.isp = label;
            changed
        };
        if changed {
            match strategy {
                Some(s) => tracing::info!("supervisor: {} (strategy {s})", self.state),
                None => tracing::info!("supervisor: {}", self.state),
            }
        }
    }

    fn set_state(&mut self, state: State) {
        self.state = state;
        self.publish();
    }

    fn fail(&mut self, msg: String) {
        tracing::error!("supervisor failed: {msg}");
        self.shared.drop_engine();
        self.failed_at = self.clock.mono();
        self.failed_for = FAILED_RETRY;
        self.set_state(State::Failed(msg));
    }

    // ---- engine ----

    fn engine_stats(&self) -> StatsSnapshot {
        lock(&self.shared.engine)
            .as_deref()
            .map_or(self.prev_stats, |e| e.stats())
    }

    fn engine_alive(&self) -> bool {
        lock(&self.shared.engine)
            .as_deref()
            .is_some_and(|e| e.is_running())
    }

    fn apply_opts(&self) {
        if let Some(e) = lock(&self.shared.engine).as_deref() {
            e.set_options(self.opts.clone());
        }
    }

    fn set_paused(&mut self, paused: bool) {
        self.opts.paused = paused;
        self.apply_opts();
    }

    /// Start an engine with the current options and put it in the slot. On failure the state
    /// becomes `Failed`.
    fn start_engine(&mut self) -> bool {
        if self.stopping() { return false; }
        let net = self.netid_src.current(self.isp.https_asn());
        self.opts.dns_preferred = if self.cfg.dns == DnsChoice::Auto { self.cache.dns_provider(&net.id) } else { None };
        match self.factory.start_cancellable(&self.opts, &self.shared.cancel) {
            Ok(engine) => {
                let mut slot = lock(&self.shared.engine);
                // Checked under the slot lock: `stop` raises the flag first and then takes the
                // slot, so an engine can never be stored after stop took it.
                if self.shared.stopping() {
                    drop(slot);
                    drop(engine);
                    return false;
                }
                *slot = Some(engine);
                drop(slot);
                *lock(&self.shared.engine_since) = Some(Instant::now());
                self.dns_watch = DnsWatch::default();
                lock(&self.shared.status).dns_quiet = false;
                self.engine_started = self.clock.mono();
                self.prev_stats = self.engine_stats();
                self.last_dns_ready = self.ready_dns_provider();
                true
            }
            Err(e) => {
                if !self.stopping() { self.fail(format!("cannot start the engine: {e:#}")); }
                false
            }
        }
    }

    /// The engine (or its DNS part) died: one restart, then `Failed` if it dies again before
    /// [`HEALTHY_RESET`] of healthy running gave the budget back. Returns whether a new engine
    /// is running.
    fn restart_engine(&mut self) -> bool {
        if self.restart_used {
            self.fail("the engine stopped again after a restart".to_owned());
            return false;
        }
        self.restart_used = true;
        tracing::warn!("the engine stopped unexpectedly; restarting it");
        self.shared.drop_engine();
        self.start_engine()
    }

    // ---- network ----

    /// Does any control host answer? (They are probed in parallel.)
    fn control_probe(&self) -> bool {
        let p = CancelProber {
            inner: &self.prober,
            cancel: &self.shared.cancel,
        };
        control_ok(&p, &self.cfg, self.timeout)
    }

    /// Does the network reach the Internet at all, whatever DNS and certificates do?
    fn transport_probe(&self) -> bool {
        CancelProber { inner: &self.prober, cancel: &self.shared.cancel }.internet_transport_ok(self.timeout)
    }

    fn wall_secs(&self) -> u64 {
        self.clock.wall().as_secs()
    }

    fn ready_dns_provider(&self) -> Option<&'static str> {
        if self.cfg.dns == DnsChoice::Off { return None; }
        let slot = lock(&self.shared.engine);
        let stats = slot.as_deref()?.dns_stats()?;
        matches!(stats.readiness, ResolverReadiness::Ready { .. }).then_some(stats.provider)
    }

    fn observe_dns(&mut self) -> bool {
        let ready = self.ready_dns_provider();
        let changed = ready.is_some() && ready != self.last_dns_ready;
        self.last_dns_ready = ready;
        if self.cfg.dns == DnsChoice::Auto {
            if let Some(provider) = ready.and_then(DnsProvider::from_name) {
                self.dns_needs_baseline |= self.cache.dns_provider(&self.netid).is_some_and(|old| old != provider);
                if self.cache.remember_dns(&self.netid, provider, self.clock.wall().as_secs()) {
                    if let Err(e) = self.cache.save() {
                        tracing::warn!("cannot save DNS provider preference: {e:#}");
                    }
                }
            }
        }
        changed
    }

    fn watch_dns(&mut self, mono: Duration, packets: u64) {
        let lookups = lock(&self.shared.engine).as_deref().and_then(|e| e.dns_stats()).map_or(0, |d| d.seen);
        let ready = self.ready_dns_provider().is_some();
        let quiet = self.dns_watch.look(mono, ready, packets, lookups);
        let before = std::mem::replace(&mut lock(&self.shared.status).dns_quiet, quiet);
        if quiet && !before {
            tracing::info!("Secure DNS is ready, but no lookup has reached it");
        }
    }

    /// What a comparison of the providers would be about now. `None` when there is nothing to
    /// compare: only Auto may change the provider, only on a network that can be recognised, and
    /// only while the sites open.
    fn dns_situation(&self) -> Option<DnsSituation> {
        let settled = match self.state {
            State::Active => !self.opts.paused,
            State::NotBlocked => self.opts.paused,
            _ => false,
        };
        if self.cfg.dns != DnsChoice::Auto || self.netid_kind != NetIdKind::Mac || !settled {
            return None;
        }
        let provider = self.ready_dns_provider().and_then(DnsProvider::from_name)?;
        let mut left = dns_rounds::MAX_HOSTS;
        let mut sites = Vec::new();
        for site in &self.sites {
            let local = |h: &String| crate::dns::intercept::local_name(h);
            if site.hosts.is_empty() || site.hosts.len() > left || site.hosts.iter().any(local) {
                continue;
            }
            left -= site.hosts.len();
            sites.push((site.id.clone(), site.hosts.clone()));
        }
        (!sites.is_empty()).then(|| DnsSituation {
            netid: self.netid.clone(),
            provider,
            strategy: (!self.opts.paused).then_some(self.opts.strategy),
            sites,
        })
    }

    /// At the end of a quiet tick: one round of the comparison, when one is due or under way.
    fn compare_dns(&mut self) {
        let mono = self.clock.mono();
        let now = self.dns_situation();
        let stale = |t: &DnsTrial| Some(&t.of) != now.as_ref() || mono.saturating_sub(t.since) > DNS_COMPARE_LIMIT;
        if self.dns_trial.as_ref().is_some_and(stale) {
            tracing::info!("the comparison of Secure DNS providers was dropped: something changed");
            self.dns_trial = None;
            self.dns_trial_after = mono + DNS_COMPARE_GAP;
        }
        let Some(of) = now else {
            return;
        };
        // Signs of trouble: a later tick goes on. One or two are normal on many lines.
        if self.window.total(mono) >= SYMPTOM_THRESHOLD {
            return;
        }
        if self.dns_trial.is_none() {
            let age = |at: u64| age_secs(self.wall_secs(), at);
            let due = self.cache.dns_comparison(&of.netid).is_none_or(|(at, with)| {
                age(at) >= DNS_COMPARE_SECS || with != of.key() && age(at) >= DNS_COMPARE_GAP.as_secs()
            });
            if !due || mono < self.dns_trial_after {
                return;
            }
            self.dns_trial = Some(DnsTrial { of: of.clone(), since: mono, rounds: Vec::new() });
        }
        // Without an ordinary site the line is not steady enough to compare anything.
        if !self.control_probe() {
            self.dns_trial = None;
            self.dns_trial_after = mono + DNS_COMPARE_GAP;
            return;
        }
        let hosts: Vec<Vec<String>> = of.sites.iter().map(|(_, hosts)| hosts.clone()).collect();
        let started = Instant::now();
        let round = {
            let shared = &self.shared;
            let treated = |port: u16, to: SocketAddr| {
                // The record is written right after the packets went out.
                (0..5).any(|i| {
                    if i > 0 {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    let slot = lock(&shared.engine);
                    slot.as_deref().and_then(|e| e.rewrote(port, to, started)) == of.strategy
                })
            };
            let lab = CancelLab { inner: &self.lab, shared };
            let proof: Option<&(dyn Fn(u16, SocketAddr) -> bool + Sync)> = of.strategy.map(|_| &treated as _);
            dns_rounds::round(&lab, &hosts, self.timeout, proof, &|| shared.stopping())
        };
        if self.stopping() {
            return;
        }
        // Our own failed connections are no sign of trouble.
        self.prev_stats = self.engine_stats();
        crate::cli::log_refused_certificates();
        let Some(trial) = &mut self.dns_trial else {
            return;
        };
        trial.rounds.push(round);
        if trial.rounds.len() >= dns_rounds::ROUNDS {
            self.finish_dns_comparison();
        }
    }

    fn finish_dns_comparison(&mut self) {
        let Some(DnsTrial { of, rounds, .. }) = self.dns_trial.take() else {
            return;
        };
        let mono = self.clock.mono();
        self.dns_trial_after = mono + DNS_COMPARE_GAP;
        // The last round took time; its result must not reach another network.
        if self.netid_src.current(self.isp.https_asn()).id != of.netid || self.dns_situation().as_ref() != Some(&of) {
            tracing::info!("the comparison of Secure DNS providers was dropped: something changed");
            return;
        }
        tracing::info!("Secure DNS providers compared: {}", dns_rounds::summary(&rounds));
        let provider = match dns_rounds::decide(of.provider, &rounds) {
            Decision::Unclear => {
                tracing::info!("the comparison is not clear; Secure DNS stays with {}", of.provider.name());
                self.dns_trial_after = mono + DNS_UNCLEAR_GAP;
                return;
            }
            Decision::Keep => {
                tracing::info!("Secure DNS stays with {}", of.provider.name());
                of.provider
            }
            Decision::Switch(to, why) => {
                let row = dns_rounds::PROVIDERS.iter().position(|p| *p == to).unwrap_or(0);
                let ms = crate::health::median(rounds.iter().filter_map(|r| r[row].doh_ms).collect());
                let switched = lock(&self.shared.engine)
                    .as_deref()
                    .is_some_and(|e| e.prefer_dns(to, u64::from(ms.unwrap_or(0))));
                if !switched {
                    return;
                }
                tracing::info!(
                    "Secure DNS changes from {} to {}: {}",
                    of.provider.name(),
                    to.name(),
                    match why {
                        Why::Access => "it opens more sites",
                        Why::Speed => "its addresses connect faster",
                    }
                );
                // Our own change, and measured with the method in use: no new search.
                self.last_dns_ready = Some(to.name());
                if let Some(engine) = lock(&self.shared.engine).as_deref() {
                    engine.refresh_dns_targets(&self.opts.targets);
                }
                self.take_opened(&of, &rounds, row);
                to
            }
        };
        self.cache.compared_dns(&of.netid, provider, of.key(), self.clock.wall().as_secs());
        if let Err(e) = self.cache.save() {
            tracing::warn!("cannot save DNS provider preference: {e:#}");
        }
    }

    /// Sites that the new provider opens in most rounds, and that were closed before, count as open.
    fn take_opened(&mut self, of: &DnsSituation, rounds: &[Round], row: usize) {
        let opened = !self.opts.paused;
        for (i, (id, _)) in of.sites.iter().enumerate() {
            let open = rounds.iter().filter(|r| matches!(r[row].sites[i], Seen::Open { .. })).count();
            if open * 2 <= rounds.len() {
                continue;
            }
            if let Some(site) = self.sites.iter_mut().find(|s| s.id == *id) {
                if site.open_hosts.len() < site.hosts.len() {
                    site.open_hosts.clone_from(&site.hosts);
                    site.unjudged_hosts.clear();
                    site.update_state(opened);
                }
            }
        }
        if opened && self.cache.update_sites(&of.netid, self.opts.strategy, &self.sites) {
            // Everything opens: there is nothing left to look for tomorrow.
            self.next_partial_retry = None;
        }
        self.publish();
    }

    /// (Re-)detect the ISP and recompute the network id from it; the new id becomes the
    /// reference, so the next tick does not see a second change.
    fn detect_isp(&mut self) {
        let choice = self.cfg.isp.clone();
        let src = Arc::clone(&self.isp_src);
        let found = run_cancellable(&self.shared.cancel, ISP_WAIT, move || src.lookup(&choice));
        if self.stopping() {
            return;
        }
        match found {
            Some(Ok(info)) => {
                self.isp = info;
                self.isp_failed = false;
            }
            _ => {
                tracing::warn!("ISP detection failed; continuing without it");
                self.isp = unknown_isp();
                self.isp_failed = true;
            }
        }
        let id = self.netid_src.current(self.isp.https_asn());
        self.netid = id.id;
        self.netid_kind = id.kind;
        self.net_pending = None;
        self.way = self.netid_src.way();
        self.way_pending = None;
        self.observe_dns();
        self.publish();
    }

    /// With no gateway identity, an Auto DNS connection needs the trusted ASN before it
    /// can reuse a network preference. The usual MAC-based path still starts DNS first.
    fn detect_before_dns_if_needed(&mut self) -> bool {
        if self.cfg.dns == DnsChoice::Auto && self.netid_src.current(None).kind == NetIdKind::Unknown {
            self.detect_isp();
            true
        } else {
            false
        }
    }

    // ---- work ----

    /// Bookkeeping after any check or selection: the next look starts from here. Counters moved
    /// by our own probing must not count as symptoms.
    fn after_work(&mut self) {
        crate::cli::log_refused_certificates();
        self.last_check = self.clock.mono();
        self.last_connectivity_check = self.last_check;
        self.prev_stats = self.engine_stats();
        // The symptoms that led here are answered by this work.
        self.window.clear();
    }

    /// Full selection (auto mode).
    fn reselect(&mut self, redetect: bool) {
        self.search(redetect, false);
    }

    /// [`Core::reselect`]; `fresh` measures everything anew instead of trying the cached strategy
    /// on the sites it opened before.
    fn search(&mut self, redetect: bool, fresh: bool) {
        // Keep packets flowing normally until a candidate is actually ready to test.
        self.set_paused(true);
        if redetect {
            self.detect_isp();
        }
        if self.stopping() {
            return;
        }
        self.names_dead = false;
        let dns_changed = std::mem::take(&mut self.dns_needs_baseline);
        let fresh = fresh || dns_changed;
        if self.state != State::Reconnecting { self.set_state(State::Searching); }
        let found = self.with_select(fresh, |ctl, prober, ask, cache| {
            select::run(ctl, prober, ask, cache)
        });
        if !self.stopping() {
            self.take_sites(&found);
            self.apply_outcome(found.outcome);
        }
        self.after_work();
    }

    fn with_select(
        &mut self,
        fresh: bool,
        f: impl FnOnce(&mut Ctl<'_>, &CancelProber<'_>, &Ask<'_>, &mut Cache) -> Selection,
    ) -> Selection {
        let prober = CancelProber {
            inner: &self.prober,
            cancel: &self.shared.cancel,
        };
        let mut ctl = Ctl {
            shared: &self.shared,
            opts: &mut self.opts,
        };
        let same_network = || self.netid_src.current(self.isp.https_asn()).id == self.netid;
        let ask = Ask {
            cfg: &self.cfg,
            isp: &self.isp,
            netid: &self.netid,
            timeout: self.timeout,
            cancel: &self.shared.cancel,
            settle: self.settle,
            fresh,
            only: None,
            now: self.clock.wall().as_secs(),
            same_network: &same_network,
        };
        f(&mut ctl, &prober, &ask, &mut self.cache)
    }

    /// Keep what a search found; without a network the last findings stay.
    fn take_sites(&mut self, found: &Selection) {
        if !matches!(
            found.outcome,
            SelectOutcome::Offline | SelectOutcome::Cancelled
        ) {
            self.sites.clone_from(&found.sites);
            self.unjudged_asked = self.clock.mono();
            self.judged_with_dns = self.cfg.dns == DnsChoice::Off || self.ready_dns_provider().is_some();
            self.settled();
        }
    }

    fn apply_outcome(&mut self, outcome: SelectOutcome) {
        match outcome {
            SelectOutcome::Chosen(_) => {
                self.backoff_step = 0;
                self.next_retry = None;
                self.reset_cooldown();
                self.next_partial_retry = self
                    .sites
                    .iter()
                    .any(|site| {
                        matches!(
                            site.state,
                            SiteState::NotOpened | SiteState::Partial | SiteState::Unjudged
                        )
                    })
                    .then(|| {
                        let age = self.cache.get(&self.netid).map_or(0, |e| {
                            age_secs(self.wall_secs(), e.searched_at)
                        });
                        self.clock.mono()
                            + Duration::from_secs(select::TRY_AGAIN_SECS.saturating_sub(age))
                    });
                self.set_state(State::Active);
            }
            SelectOutcome::NotBlocked => {
                self.next_partial_retry = None;
                self.backoff_step = 0;
                self.next_retry = None;
                self.set_state(State::NotBlocked);
            }
            SelectOutcome::NoneWorks => {
                self.next_partial_retry = None;
                let delay = backoff_delay(self.backoff_step);
                self.backoff_step = self.backoff_step.saturating_add(1);
                self.next_retry = Some(self.clock.mono() + delay);
                tracing::info!("no strategy works; next try in {} s", delay.as_secs());
                self.set_state(State::NoneWorks);
            }
            SelectOutcome::Offline => self.go_offline(),
            SelectOutcome::Cancelled => {}
        }
    }

    /// The Internet looks gone. Remove all interception and wait for it; the looks that follow,
    /// one per tick, tell whether it is (see [`Core::look_for_network`]).
    fn go_offline(&mut self) {
        self.opts.paused = true;
        self.next_partial_retry = None;
        self.names_dead = false;
        let too_often = if self.blamed > 0 { 1 } else { ENGINE_BLAMED };
        if self.loss.as_ref().is_some_and(|l| l.returns >= too_often) {
            // Starting it again and again would not end. Leave the Internet alone for a while.
            self.loss = None;
            let pause = backoff_delay(self.blamed);
            self.blamed += 1;
            self.fail(ENGINE_IN_THE_WAY.to_owned());
            self.failed_for = pause;
            return;
        }
        let looked = self.clock.mono();
        let limit = if self.fresh_start { WAKE_LIMIT } else { LOSS_LIMIT };
        // A wait that is still on goes on: the Internet did not really come back.
        self.loss.get_or_insert(Loss { waited: Duration::ZERO, limit, looked, nameless: 0, returns: 0 }).looked = looked;
        self.set_state(State::Waiting);
        self.shared.drop_engine();
    }

    /// A check has passed: whatever was wrong with the network is over.
    fn settled(&mut self) {
        self.loss = None;
        self.blamed = 0;
        self.fresh_start = false;
    }

    /// One look while there is no Internet, with all interception removed.
    fn look_for_network(&mut self, woke: bool, recheck: bool) {
        let mono = self.clock.mono();
        let Some(loss) = &mut self.loss else {
            return self.go_offline();
        };
        loss.waited += mono.saturating_sub(loss.looked).min(LOOK_CAP);
        loss.looked = mono;
        if woke {
            loss.limit = WAKE_LIMIT;
        }
        if woke || recheck {
            loss.waited = Duration::ZERO;
        }
        let expired = loss.waited >= loss.limit;
        if self.control_probe() {
            if let Some(loss) = &mut self.loss {
                loss.returns += 1;
            }
            return self.back_online();
        }
        let transport = self.transport_probe();
        if self.stopping() {
            return;
        }
        let Some(loss) = &mut self.loss else {
            return;
        };
        if transport {
            loss.nameless += 1;
            if loss.nameless >= NAMELESS_LOOKS {
                self.without_names();
            } else if loss.nameless == 2 && self.cfg.dns != DnsChoice::Off {
                // Perhaps only the system's DNS is dead, and Secure DNS is what is missing.
                self.back_online();
            }
            return;
        }
        loss.nameless = 0;
        if expired {
            self.loss = None;
            self.set_state(State::Offline);
            tracing::info!("the Internet stayed away; the user has to connect again");
        }
    }

    /// An ordinary site answers again. The connection goes on where it was: on the same network
    /// the search begins with the method that worked, and nothing is granted a new budget.
    fn back_online(&mut self) {
        tracing::info!("the Internet is back");
        self.set_state(State::Reconnecting);
        let now = self.netid_src.current(self.isp.https_asn());
        if self.netid_kind == NetIdKind::Mac && now.kind == NetIdKind::Mac && now.id != self.netid {
            return self.network_changed();
        }
        self.opts.paused = self.auto();
        let mut known = !self.isp_failed && self.netid_kind == NetIdKind::Mac;
        if !known {
            known = self.detect_before_dns_if_needed();
        }
        if !self.start_engine() {
            return;
        }
        if known { self.observe_dns(); } else { self.detect_isp(); }
        self.first_run();
    }

    /// The Internet answers, but no ordinary site opens, whatever the engine does.
    fn without_names(&mut self) {
        tracing::warn!("IP connections work, but no ordinary site opens; is the clock right, does DNS work?");
        self.loss = None;
        self.opts.paused = self.auto();
        if self.start_engine() {
            self.names_dead = true;
            self.after_work();
            self.apply_outcome(SelectOutcome::NoneWorks);
        }
    }

    /// The look at the control hosts every [`CONNECTIVITY_CHECK`], on an idle PC too.
    fn check_connectivity(&mut self) {
        self.last_connectivity_check = self.clock.mono();
        let names = self.control_probe();
        if self.names_dead {
            if names {
                tracing::info!("ordinary sites open again");
                self.backoff_step = 0;
                self.next_retry = None;
                self.retry(false);
            } else if !self.transport_probe() && !self.stopping() {
                self.go_offline();
            }
            return;
        }
        // One lost packet is no reason to touch anything.
        if names || self.control_probe() || self.stopping() {
            return;
        }
        if !self.opts.paused {
            self.set_paused(true);
            std::thread::sleep(self.settle);
            let answer = self.control_probe();
            self.set_paused(false);
            if answer {
                // The line is fine, the method breaks ordinary sites. The user who chose it by hand
                // has been told.
                if self.auto() || self.state != State::NoneWorks {
                    self.check_again();
                }
                return;
            }
        }
        if !self.transport_probe() {
            if !self.stopping() {
                self.go_offline();
            }
        } else if self.auto() && self.state == State::NoneWorks {
            // Searching would not help, and the pause between searches holds.
            self.names_dead = true;
            self.publish();
        } else {
            self.check_again();
        }
    }

    /// Check what is in use, without a trigger of its own; search only if it fails.
    fn check_again(&mut self) {
        if self.auto() {
            self.confirm(None);
        } else {
            self.manual_check(Some(Trigger::Periodic));
        }
    }

    /// The symptom cooldown starts over.
    fn reset_cooldown(&mut self) {
        self.cooldown_step = 0;
        self.cooldown_until = None;
        self.last_bypass = None;
    }

    /// A check after symptoms passed: ignore symptom triggers for a while (1 min, then 2 min).
    fn start_cooldown(&mut self) {
        let until = self.clock.mono() + cooldown_delay(self.cooldown_step);
        self.cooldown_step = self.cooldown_step.saturating_add(1);
        self.cooldown_until = Some(until);
    }

    fn in_cooldown(&self, mono: Duration) -> bool {
        self.cooldown_until.is_some_and(|u| mono < u)
    }

    /// Check the strategy that runs now on the sites that opened. There is no baseline: no control host answering is
    /// `Broken`; a control host that fails while another answers is asked again with the engine
    /// paused (see [`Baseline::Unknown`]), and one that answers then means `Broken` too.
    fn checked_verdict(&mut self) -> ProbeVerdict {
        let hosts = watched(&self.sites);
        if self.opts.paused {
            let prober = CancelProber {
                inner: &self.prober,
                cancel: &self.shared.cancel,
            };
            check_full(&prober, &hosts, &self.cfg, &Baseline::Paused, self.timeout).verdict
        } else {
            self.check_active_hosts(&hosts).verdict
        }
    }

    fn check_active_hosts(&mut self, hosts: &[String]) -> crate::auto::probe::Checked {
        let prober = CancelProber {
            inner: &self.prober,
            cancel: &self.shared.cancel,
        };
        let mut ctl = Ctl {
            shared: &self.shared,
            opts: &mut self.opts,
        };
        let ask = Ask {
            cfg: &self.cfg,
            isp: &self.isp,
            netid: &self.netid,
            timeout: self.timeout,
            cancel: &self.shared.cancel,
            settle: self.settle,
            fresh: false,
            only: None,
            now: 0,
            same_network: &|| true,
        };
        select::check_active(&mut ctl, &prober, &ask, hosts)
    }

    /// One check of the strategy that is applied now (auto mode, after a trigger).
    fn confirm(&mut self, why: Option<Trigger>) {
        let verdict = self.checked_verdict();
        if self.stopping() {
            return;
        }
        match verdict {
            ProbeVerdict::Works => {
                tracing::info!("confirming check passed; nothing to do");
                self.settled();
                self.dns_needs_baseline = false;
                if why == Some(Trigger::Symptoms) {
                    self.start_cooldown();
                }
                if self.ask_unjudged() {
                    tracing::info!("a site can be judged now; selecting again");
                    self.search(false, true);
                    return;
                }
                self.after_work();
            }
            ProbeVerdict::Blocked | ProbeVerdict::Broken => {
                tracing::info!("confirming check failed ({verdict:?}); selecting again");
                self.reselect(false);
            }
            ProbeVerdict::Offline => {
                // Not reachable with `baseline_control_ok = true`, kept for completeness.
                self.go_offline();
                self.after_work();
            }
        }
    }

    /// Retry unresolved members, at most one recovery-triggered baseline per card on a network.
    /// Active success alone cannot tell whether the strategy is responsible for recovery.
    fn ask_unjudged(&mut self) -> bool {
        let late: Vec<usize> = (0..self.sites.len())
            .filter(|i| !self.sites[*i].unjudged_hosts.is_empty())
            .filter(|i| !self.asked_again.contains(&self.sites[*i].name))
            .collect();
        let now = self.clock.mono();
        let due = now.saturating_sub(self.unjudged_asked) >= PERIODIC_CHECK;
        if !due || late.is_empty() || self.stopping() {
            return false;
        }
        self.unjudged_asked = now;
        let mut hosts: Vec<String> = late
            .iter()
            .flat_map(|i| {
                let site = &self.sites[*i];
                // Paused checks can retry the original name and its www fallback.
                site.hosts
                    .iter()
                    .zip(&site.probes)
                    .filter(|(h, _)| site.unjudged_hosts.contains(h))
                    .map(|(_, p)| p.clone())
            })
            .collect();
        if !self.opts.paused {
            // Unlike a baseline, an active check does not substitute www automatically.
            let aliases: Vec<_> = hosts
                .iter()
                .filter(|h| !h.starts_with("www."))
                .map(|h| format!("www.{h}"))
                .collect();
            hosts.extend(aliases);
        }
        let checked = if self.opts.paused {
            let prober = CancelProber {
                inner: &self.prober,
                cancel: &self.shared.cancel,
            };
            check_full(&prober, &hosts, &self.cfg, &Baseline::Paused, self.timeout)
        } else {
            self.check_active_hosts(&hosts)
        };
        if self.stopping() {
            return false;
        }
        if matches!(
            checked.verdict,
            ProbeVerdict::Broken | ProbeVerdict::Offline
        ) {
            return true;
        }
        if !self.opts.paused {
            let reachable: HashSet<&str> = checked
                .hosts
                .iter()
                .filter(|(_, result)| !result.unreachable())
                .map(|(h, _)| h.as_str())
                .collect();
            let mut remeasure = false;
            for i in late {
                let site = &self.sites[i];
                if site.hosts.iter().zip(&site.probes).any(|(h, original)| {
                    site.unjudged_hosts.contains(h)
                        && (reachable.contains(original.as_str())
                            || (!original.starts_with("www.")
                                && reachable.contains(format!("www.{original}").as_str())))
                }) {
                    self.asked_again.insert(site.name.clone());
                    remeasure = true;
                }
            }
            return remeasure;
        }
        let mut remeasure = false;
        let mut answers = checked.hosts.into_iter();
        for i in late {
            let site = &mut self.sites[i];
            let unresolved = site.unjudged_hosts.clone();
            for host in &mut site.hosts {
                if !unresolved.contains(host) {
                    continue;
                }
                let Some((actual, result)) = answers.next() else {
                    break;
                };
                if result.unreachable() {
                    continue;
                }
                if result == ProbeResult::Ok {
                    site.unjudged_hosts.retain(|h| h != host);
                    *host = actual;
                    site.open_hosts.push(host.clone());
                } else {
                    self.asked_again.insert(site.name.clone());
                    remeasure = true;
                }
            }
            site.update_state(false);
        }
        self.publish();
        remeasure
    }

    /// Check the manual strategy and report whether it works; never switches. While it works only
    /// the sites that opened are asked, as in auto mode; otherwise the whole list is measured.
    fn manual_check(&mut self, why: Option<Trigger>) {
        let works = why.is_some()
            && self.state == State::Active
            && self.checked_verdict() == ProbeVerdict::Works;
        if self.stopping() {
            return;
        }
        if works {
            self.settled();
        } else {
            self.names_dead = false;
            let strategy = self.opts.strategy;
            let found = self.with_select(false, |ctl, prober, ask, _| {
                select::judge(ctl, prober, ask, strategy)
            });
            if self.stopping() {
                return;
            }
            self.take_sites(&found);
            if found.outcome == SelectOutcome::Offline {
                self.go_offline();
            } else { self.set_state(match found.outcome {
                SelectOutcome::Chosen(_) | SelectOutcome::NotBlocked => State::Active,
                SelectOutcome::Offline => unreachable!(),
                SelectOutcome::NoneWorks | SelectOutcome::Cancelled => State::NoneWorks,
            }); }
        }
        if why == Some(Trigger::Symptoms) {
            self.start_cooldown();
        }
        self.after_work();
    }

    fn network_changed(&mut self) {
        tracing::info!("trigger: {}", Trigger::NetworkChanged);
        self.backoff_step = 0;
        self.next_retry = None;
        self.reset_cooldown();
        self.window.clear();
        self.names_dead = false;
        self.on_network_changed();
    }

    fn on_network_changed(&mut self) {
        // A line that is down looks like another network; wait for it before asking around.
        if self.loss.is_none() && !self.control_probe() && !self.transport_probe() {
            if !self.stopping() {
                self.go_offline();
            }
            return;
        }
        self.asked_again.clear();
        self.set_state(State::Reconnecting);
        let mut detected = false;
        // A resolver verified on the old network is no longer evidence. Reopen the engine
        // once, also discarding stale target IPs learned on the previous network.
        if self.cfg.dns != DnsChoice::Off || !self.engine_alive() {
            self.opts.paused = self.auto();
            self.shared.drop_engine();
            self.isp = unknown_isp();
            detected = self.detect_before_dns_if_needed();
            if !self.start_engine() { return; }
            if detected { self.observe_dns(); }
        }
        if self.auto() {
            self.reselect(!detected);
        } else {
            if !detected { self.detect_isp(); }
            if !self.stopping() {
                self.manual_check(None);
            }
        }
    }

    /// The user asked to try again (`fresh`), or the network is back.
    fn retry(&mut self, fresh: bool) {
        if self.auto() {
            self.search(self.isp_failed, fresh);
        } else {
            if self.isp_failed {
                self.detect_isp();
            }
            if !self.stopping() {
                self.manual_check(None);
            }
        }
    }

    // ---- life cycle ----

    /// First run: engine, ISP, then the first selection (or check of the manual strategy).
    fn startup(&mut self) {
        self.set_state(State::Starting);
        let detected = self.detect_before_dns_if_needed();
        if !self.start_engine() {
            return;
        }
        if detected { self.observe_dns(); } else { self.detect_isp(); }
        self.first_run();
    }

    fn first_run(&mut self) {
        if self.stopping() {
            return;
        }
        if self.auto() {
            self.reselect(false);
        } else {
            self.set_state(State::Searching);
            self.manual_check(None);
        }
    }

    /// A fresh start after `Failed` (the user asked, or [`FAILED_RETRY`] passed).
    fn recover(&mut self) {
        tracing::info!("trying again after a failure");
        self.restart_used = false;
        self.opts.paused = self.auto();
        self.backoff_step = 0;
        self.next_retry = None;
        self.names_dead = false;
        self.loss = None;
        self.fresh_start = true;
        self.reset_cooldown();
        self.window.clear();
        self.net_pending = None;
        self.set_state(State::Starting);
        let detected = self.detect_before_dns_if_needed();
        if !self.start_engine() {
            return;
        }
        if detected { self.observe_dns(); } else { self.detect_isp(); }
        self.first_run();
    }

    /// Remember the clocks just before waiting.
    fn begin_wait(&mut self) {
        let (mono, wall) = (self.clock.mono(), self.clock.wall());
        // Sleep in the middle of the work since the last wait.
        let worked = wall.saturating_sub(self.woke_wall);
        self.slept |= worked > LONGEST_WORK || worked > mono.saturating_sub(self.woke_mono) + CLOCK_JUMP_MARGIN;
        (self.wait_mono, self.wait_wall) = (mono, wall);
    }

    /// Does the network id (just read) count as a change? A drop from a MAC-based id to a
    /// fallback (`asn:`/`unknown`) must last [`NET_FALLBACK_TICKS`] ticks, because the gateway
    /// MAC can be missing from the neighbour cache for a moment; anything else counts at once.
    fn net_changed(&mut self, now: &NetId) -> bool {
        let way = self.netid_src.way();
        if now.id == self.netid {
            self.net_pending = None;
            let other = way.filter(|w| self.way.is_some_and(|old| old != *w));
            if now.kind == NetIdKind::Mac || other.is_none() {
                self.way = way.or(self.way);
                self.way_pending = None;
                return false;
            }
            // Two looks, because a VPN that is coming up changes the way back and forth.
            return std::mem::replace(&mut self.way_pending, other) == other;
        }
        if self.netid_kind == NetIdKind::Mac && now.kind != NetIdKind::Mac {
            let seen = match &self.net_pending {
                Some((id, n)) if *id == now.id => n.saturating_add(1),
                _ => 1,
            };
            self.net_pending = Some((now.id.clone(), seen));
            return seen >= NET_FALLBACK_TICKS;
        }
        self.net_pending = None;
        true
    }

    /// One iteration; see the module docs for the table of what happens.
    fn tick(&mut self) {
        if self.stopping() {
            return;
        }
        let mono = self.clock.mono();
        let wall_gap = self.clock.wall().checked_sub(self.wait_wall);
        let clock_jump = clock_jumped(mono.saturating_sub(self.wait_mono), wall_gap) | std::mem::take(&mut self.slept);
        (self.woke_mono, self.woke_wall) = (mono, self.clock.wall());
        let recheck = self.shared.wake.take_recheck();

        if matches!(self.state, State::Failed(_)) {
            // What was in the way of the engine may not be there after sleep or on another network.
            let elsewhere = self.blamed > 0 && {
                let now = self.netid_src.current(self.isp.https_asn());
                clock_jump || now.kind == NetIdKind::Mac && now.id != self.netid
            };
            if elsewhere || recheck {
                self.blamed = 0;
            }
            if elsewhere || recheck || mono.saturating_sub(self.failed_at) >= self.failed_for {
                self.recover();
            }
            return;
        }
        if self.state == State::Offline {
            if recheck { self.recover(); }
            return;
        }
        if self.state == State::Waiting {
            self.look_for_network(clock_jump, recheck);
            return;
        }
        if clock_jump {
            self.fresh_start = true;
            // The network may need a while; nothing can be judged before that.
            if !self.control_probe() && !self.control_probe() {
                if !self.stopping() {
                    self.go_offline();
                }
                return;
            }
        }

        let id_now = self.netid_src.current(self.isp.https_asn());
        if self.net_changed(&id_now) {
            self.network_changed();
            return;
        }

        let restarted = !self.engine_alive();
        if restarted {
            if !self.restart_engine() {
                return;
            }
        } else if self.restart_used && mono.saturating_sub(self.engine_started) >= HEALTHY_RESET {
            tracing::info!("the engine ran fine for a while; the restart budget is back");
            self.restart_used = false;
        }

        let now_stats = self.engine_stats();
        self.watch_dns(mono, now_stats.seen);
        let prev_stats = std::mem::replace(&mut self.prev_stats, now_stats);
        let grown = symptoms(&prev_stats, &now_stats);
        if grown > 0 {
            self.last_symptom = mono;
        } else if mono.saturating_sub(self.last_symptom) >= COOLDOWN_RESET {
            self.reset_cooldown();
        }
        self.window.add(mono, grown);

        if recheck {
            tracing::info!("trigger: the user asked to try again");
            self.backoff_step = 0;
            self.next_retry = None;
            self.retry(true);
            return;
        }
        if let Some(engine) = lock(&self.shared.engine).as_deref() {
            engine.poll_dns();
            engine.poll_udp();
        }
        if self.observe_dns() {
            if let Some(engine) = lock(&self.shared.engine).as_deref() {
                engine.refresh_dns_targets(&self.opts.targets);
            }
            if self.names_dead {
                // The next look at the control hosts tells.
            } else if self.judged_with_dns && self.state != State::NoneWorks {
                tracing::info!("Secure DNS is ready after a change; checking");
                self.check_again();
                return;
            } else {
                tracing::info!("Secure DNS was not there when the sites were judged; measuring again");
                self.retry(true);
                return;
            }
        }

        if self.auto() && self.next_partial_retry.is_some_and(|due| mono >= due) {
            tracing::info!("partial selection expired; measuring all sites again");
            self.retry(true);
            return;
        }

        let checked_before = self.last_check;
        match self.state {
            // No check says anything now but the one of the control hosts.
            _ if self.names_dead => {}
            State::NoneWorks if self.auto() => {
                if restarted {
                    // A new engine may behave differently: start over on the next tick.
                    tracing::info!("engine restarted while nothing worked; selecting again soon");
                    self.backoff_step = 0;
                    self.next_retry = Some(mono);
                } else if self.next_retry.is_some_and(|t| mono >= t) {
                    // Triggers never bypass the backoff; only a network change, the user or
                    // an engine restart does.
                    tracing::info!("backoff over; selecting again");
                    self.search(self.isp_failed, true);
                }
            }
            _ => {
                let since = mono.saturating_sub(self.last_check);
                let total = self.window.total(mono);
                let bypass = self.in_cooldown(mono)
                    && total >= SYMPTOM_BYPASS
                    && self
                        .last_bypass
                        .is_none_or(|t| mono.saturating_sub(t) >= BYPASS_GAP);
                let in_window = if self.in_cooldown(mono) && !bypass {
                    0
                } else {
                    total
                };
                let trig = trigger(in_window, false, clock_jump, since);
                if bypass && trig == Some(Trigger::Symptoms) {
                    tracing::info!("heavy symptoms bypass the cooldown");
                    self.last_bypass = Some(mono);
                }
                if let Some(t) = trig {
                    tracing::info!("trigger: {t}");
                }
                if trig.is_some() || restarted {
                    if self.auto() {
                        self.confirm(trig);
                    } else {
                        self.manual_check(trig);
                    }
                }
            }
        }

        if !self.stopping()
            && matches!(self.state, State::Active | State::NotBlocked | State::NoneWorks)
            && self.clock.mono().saturating_sub(self.last_connectivity_check) >= CONNECTIVITY_CHECK
        {
            self.check_connectivity();
        }
        // Not in a tick that had something to check.
        if !self.stopping() && self.last_check == checked_before {
            self.compare_dns();
        }
    }

    /// One wait and one tick. Returns false when the worker should end.
    fn cycle(&mut self) -> bool {
        self.begin_wait();
        let clock = Arc::clone(&self.clock);
        clock.wait(&self.shared.wake, if self.state == State::Waiting { LOOK } else { TICK });
        if self.stopping() || self.shared.wake.stop_requested() {
            return false;
        }
        if self.shared.wake.take_targets() {
            if let Some(t) = lock(&self.shared.new_targets).take() {
                self.opts.targets = t;
                self.apply_opts();
            }
            // Not a tick: the wait was cut short, so nothing is due.
            return true;
        }
        self.tick();
        true
    }

    /// Run one step; a panic is logged, the engine is stopped cleanly and the state becomes
    /// `Failed` (which retries by itself after [`FAILED_RETRY`]).
    fn guarded(&mut self, f: impl FnOnce(&mut Core)) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| f(self))) {
            let what = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_owned());
            tracing::error!("the supervisor worker panicked: {what}");
            // Stopping the engine must not take the worker down a second time.
            let shared = Arc::clone(&self.shared);
            if catch_unwind(AssertUnwindSafe(|| shared.drop_engine())).is_err() {
                tracing::error!("stopping the engine panicked too");
            }
            self.failed_at = self.clock.mono();
            self.failed_for = FAILED_RETRY;
            self.state = State::Failed("internal error (the supervisor panicked)".to_owned());
            self.publish();
        }
    }

    /// The worker thread body.
    fn run(mut self) {
        self.guarded(|c| c.startup());
        while !self.stopping() {
            let mut go_on = true;
            self.guarded(|c| go_on = c.cycle());
            if !go_on {
                break;
            }
        }
        // `stop` normally took the engine already; this covers a worker that ends by itself.
        self.shared.drop_engine();
    }
}

// ---------------------------------------------------------------------------------------------
// Public handle
// ---------------------------------------------------------------------------------------------

/// Runs auto (or a fixed strategy) unattended: detect, select, monitor, reselect.
pub struct Supervisor {
    shared: Arc<Shared>,
    /// Secure DNS is switched on in the config this supervisor runs with.
    dns_wanted: bool,
    thread: Option<JoinHandle<()>>,
}

impl Supervisor {
    /// Start the worker thread. `targets` are the host suffixes the engine acts on (see
    /// `sites::targets`). The engine itself is started by the worker; failures show
    /// up as [`State::Failed`].
    pub fn start(deps: Deps, cfg: Config, targets: Vec<String>) -> Supervisor {
        let initial = Status {
            state: State::Starting,
            strategy: None,
            sites: Vec::new(),
            isp: "unknown".to_owned(),
            mode: cfg.mode,
            since: deps.clock.wall().as_secs(),
            dns_quiet: false,
            names_dead: false,
        };
        let dns_wanted = cfg.dns != DnsChoice::Off;
        let shared = Arc::new(Shared::new(initial));
        let core = Core::new(deps, cfg, targets, Arc::clone(&shared));
        let spawned = std::thread::Builder::new()
            .name("karasu-supervisor".into())
            .spawn(move || core.run());
        let thread = match spawned {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::error!("cannot start the supervisor thread: {e}");
                lock(&shared.status).state = State::Failed("cannot start the supervisor".into());
                None
            }
        };
        Supervisor {
            shared,
            dns_wanted,
            thread,
        }
    }

    /// The current status (a copy).
    pub fn status(&self) -> Status {
        lock(&self.shared.status).clone()
    }

    /// Packet and DNS state from the engine slot. Read from the controller worker.
    pub fn runtime_status(&self) -> RuntimeStatus {
        let slot = lock(&self.shared.engine);
        let Some(engine) = slot.as_deref() else {
            let mut status = RuntimeStatus::inactive(self.dns_wanted);
            if self.dns_wanted && matches!(lock(&self.shared.status).state, State::Starting | State::Reconnecting) {
                status.dns = DnsActivity::Starting;
            }
            return status;
        };
        let packets = if engine.packet_loop_running() {
            engine.packet_strategy().map_or(PacketActivity::PassThrough, PacketActivity::Dpi)
        } else {
            PacketActivity::Stopped
        };
        let dns = if self.dns_wanted {
            match engine.dns_stats() {
                Some(stats) if engine.dns_loop_running() => match stats.readiness {
                    ResolverReadiness::Starting => DnsActivity::Starting,
                    ResolverReadiness::Ready { latency_ms } => DnsActivity::Ready { provider: stats.provider, latency_ms },
                    ResolverReadiness::ProviderChanged => DnsActivity::ProviderChanged { provider: stats.provider },
                    ResolverReadiness::Failed => DnsActivity::Failed { provider: stats.provider },
                },
                _ => DnsActivity::Failed { provider: "" },
            }
        } else {
            DnsActivity::Off
        };
        let status = lock(&self.shared.status);
        let dns_quiet = matches!(dns, DnsActivity::Ready { .. }) && status.dns_quiet;
        RuntimeStatus { packets, dns, dns_quiet, names_dead: status.names_dead }
    }

    /// What Secure DNS has seen since the engine started.
    pub fn dns_seen(&self) -> Option<DnsSeen> {
        let stats = lock(&self.shared.engine).as_deref()?.dns_stats()?;
        let watched = lock(&self.shared.engine_since).map_or(Duration::ZERO, |t| t.elapsed());
        Some(DnsSeen {
            seen: stats.seen,
            answered: stats.answered,
            passed: stats.passed,
            watched,
            quiet: self.runtime_status().dns_quiet,
        })
    }

    /// The user's "try again": select again now (backoff reset), or restart after a failure.
    /// Ignored while a search is already running.
    pub fn recheck(&self) {
        self.shared.wake.notify_recheck();
    }

    /// Act on these host suffixes from now on, without a new search. Applied by the worker as soon
    /// as it is idle.
    pub fn set_targets(&self, targets: Vec<String>) {
        *lock(&self.shared.new_targets) = Some(targets);
        self.shared.wake.notify_targets();
    }

    /// Stop everything: cancels a running selection, stops the engine and joins the worker for at
    /// most [`STOP_JOIN`]. Never hangs.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.shared.cancel.store(true, Ordering::SeqCst);
        self.shared.wake.notify_stop();
        // The engine first: traffic is back to normal even if the worker were stuck.
        self.shared.drop_engine();
        let Some(thread) = self.thread.take() else {
            return;
        };
        let deadline = Instant::now() + STOP_JOIN;
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        if thread.is_finished() {
            let _ = thread.join();
        } else {
            tracing::error!(
                "the supervisor thread did not stop within {STOP_JOIN:?}; detaching it"
            );
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
#[path = "outage.rs"]
mod outage;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::StrategyId::{Disorder, FakeTtl, Split1, SplitSni};
    use crate::net::isp::KnownIsp;
    use std::sync::atomic::AtomicUsize;

    const NET_A: &str = "0123456789abcdef";
    const NET_B: &str = "fedcba9876543210";
    const OK: ProbeResult = ProbeResult::Ok;

    fn s(rst: u64, retx: u64) -> StatsSnapshot {
        StatsSnapshot {
            rst_after_hello: rst,
            hello_retransmits: retx,
            ..StatsSnapshot::default()
        }
    }

    const SEC: Duration = Duration::from_secs(1);
    /// Probes of one check: the seven hosts of the prefilled sites and two control hosts.
    const CHECK: usize = 9;
    /// Probes of one control measurement (the default control hosts).

    // ---- pure functions ----

    #[test]
    fn trigger_table() {
        use Trigger::*;
        let z = Duration::ZERO;
        let min = |m: u64| Duration::from_secs(60 * m);
        // (name, symptoms in the window, network changed, clock jump, since last check, want)
        #[allow(clippy::type_complexity)]
        let cases: Vec<(&str, u64, bool, bool, Duration, Option<Trigger>)> = vec![
            ("quiet", 0, false, false, z, None),
            ("two", 2, false, false, z, None),
            ("three", 3, false, false, z, Some(Symptoms)),
            ("many", 50, false, false, z, Some(Symptoms)),
            ("network changed", 0, true, false, z, Some(NetworkChanged)),
            (
                "network beats all",
                9,
                true,
                true,
                min(11),
                Some(NetworkChanged),
            ),
            ("clock jump", 0, false, true, z, Some(ClockJump)),
            ("clock beats symptoms", 9, false, true, z, Some(ClockJump)),
            ("periodic just before", 0, false, false, min(10) - SEC, None),
            ("periodic", 0, false, false, min(10), Some(Periodic)),
            (
                "periodic long overdue",
                0,
                false,
                false,
                min(60),
                Some(Periodic),
            ),
            (
                "symptoms beat periodic",
                3,
                false,
                false,
                min(10),
                Some(Symptoms),
            ),
            (
                "ignored symptoms leave periodic",
                0,
                false,
                false,
                min(10),
                Some(Periodic),
            ),
        ];
        for (name, n, net, jump, since, want) in cases {
            assert_eq!(trigger(n, net, jump, since), want, "{name}");
        }
    }

    #[test]
    fn symptoms_between_snapshots() {
        assert_eq!(symptoms(&s(0, 0), &s(0, 0)), 0);
        assert_eq!(symptoms(&s(0, 0), &s(1, 2)), 3, "mixed 1 + 2");
        assert_eq!(symptoms(&s(5, 5), &s(7, 5)), 2, "old counts do not matter");
        assert_eq!(
            symptoms(&s(10, 10), &s(0, 0)),
            0,
            "counters reset (new engine)"
        );
        assert_eq!(symptoms(&s(10, 0), &s(0, 3)), 3, "one reset, other grows");
    }

    #[test]
    fn symptom_window_rolls() {
        let mut w = SymptomWindow::default();
        let t = |s: u64| Duration::from_secs(s);
        w.add(t(100), 1);
        w.add(t(115), 1);
        assert_eq!(w.total(t(115)), 2);
        w.add(t(130), 1);
        assert_eq!(w.total(t(130)), 3);
        // The first entry is exactly 60 s old at 160: out.
        assert_eq!(w.total(t(159)), 3);
        assert_eq!(w.total(t(160)), 2);
        assert_eq!(w.total(t(176)), 1);
        assert_eq!(w.total(t(1000)), 0);
        w.add(t(1000), 2);
        w.clear();
        assert_eq!(w.total(t(1000)), 0);
    }

    #[test]
    fn dns_without_lookups_is_reported_only_with_other_traffic() {
        let mut w = DnsWatch::default();
        let mut at = Duration::ZERO;
        let mut look = |w: &mut DnsWatch, step: u64, ready, packets, lookups| {
            at += Duration::from_secs(step);
            w.look(at, ready, packets, lookups)
        };
        // An idle PC, and Secure DNS that is not ready.
        assert!((0..20).all(|_| !look(&mut w, 15, true, 100, 0)));
        assert!((0..20).all(|i| !look(&mut w, 15, false, 200 + 50 * i, 0)));
        // Traffic: after a minute of it. One long gap is not a minute.
        assert!(!look(&mut w, 15, true, 5000, 0));
        assert!(!look(&mut w, 3600, true, 6000, 0));
        assert!(!look(&mut w, 15, true, 7000, 0));
        assert!(look(&mut w, 15, true, 8000, 0));
        assert!(look(&mut w, 15, true, 8000, 0), "quiet times do not take it back");
        assert!(!look(&mut w, 15, true, 9000, 1), "a lookup does");
    }

    #[test]
    fn cooldown_table() {
        assert_eq!(cooldown_delay(0), MIN);
        assert_eq!(cooldown_delay(1), 2 * MIN);
        assert_eq!(cooldown_delay(2), 2 * MIN);
        assert_eq!(cooldown_delay(usize::MAX), 2 * MIN);
    }

    #[test]
    fn clock_jumped_table() {
        let d = Duration::from_secs;
        assert!(!clock_jumped(d(15), Some(d(15))));
        assert!(!clock_jumped(d(45), Some(d(45))), "exactly at the limit");
        assert!(clock_jumped(d(46), Some(d(15))), "monotonic clock jumped");
        assert!(clock_jumped(d(15), Some(d(46))), "wall clock jumped");
        assert!(!clock_jumped(d(15), None), "wall clock went backwards");
        assert!(clock_jumped(d(600), None));
    }

    #[test]
    fn backoff_table() {
        let want = [60, 120, 300, 600, 600, 600];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(backoff_delay(i), Duration::from_secs(*w), "step {i}");
        }
        assert_eq!(backoff_delay(usize::MAX), Duration::from_secs(600));
    }

    #[test]
    fn recovery_budget_figures() {
        let t = PROBE_TIMEOUT.as_millis() as u64;
        let settle = select::SETTLE.as_millis() as u64;
        // Symptoms and every trigger but one fit in two minutes (with the capped timeout).
        let common = worst_case_recovery_common_ms(t, settle);
        assert_eq!(common, 94_300);
        assert!(common < 120_000);
        assert!(
            worst_case_recovery_common_ms(5000, settle) > 120_000,
            "why the cap exists"
        );
        // A MAC to fallback id change needs one more tick.
        let worst = worst_case_recovery_ms(t, settle);
        assert_eq!(worst, 109_300);
        assert_eq!(worst - common, 15_000, "one extra tick");
    }

    // ---- mocks ----

    #[derive(Default)]
    struct W {
        strategy: Option<StrategyId>,
        paused: bool,
        /// Every `set_options` the engine received: (strategy, paused).
        calls: Vec<(StrategyId, bool)>,
        /// How often the engine went from running to paused.
        pauses: usize,
        /// Number of normal Discord probes during a paused baseline.
        baseline_probes: usize,
        blocked: bool,
        working: Vec<StrategyId>,
        broken: Vec<StrategyId>,
        /// Strategies that break only `example.com`, not the other control host.
        breaks_example: Vec<StrategyId>,
        offline: bool,
        transport_reachable: bool,
        dns_provider: Option<&'static str>,
        dns_readiness: ResolverReadiness,
        preferred_dns_starts: Vec<Option<DnsProvider>>,
        stats: StatsSnapshot,
        running: bool,
        starts: usize,
        fail_start: bool,
        engine_drops: usize,
        probes: usize,
        netid: String,
        panic_netid: bool,
        way: Option<u64>,
        /// Hosts that never answer (a dead control host, say).
        dead: Vec<String>,
        /// Hosts that cannot be connected to at all.
        unreachable: Vec<String>,
        /// Hosts that cannot be connected to while a search measures, and are blocked otherwise.
        moody: Vec<String>,
        /// Hosts that no strategy opens.
        closed: Vec<String>,
        isp_lookups: usize,
        isp_fail: bool,
        /// Failed probes of a blocked host leave a reset behind, as a real DPI would.
        rst_on_block: bool,
        /// Providers whose address for `pastebin.com` takes no connection.
        bad_address: Vec<DnsProvider>,
        /// Time to connect to the addresses of each provider.
        connect_ms: [u32; 3],
        /// The engine does not treat the connections of the comparison.
        untreated: bool,
        /// The network changes during this many-th round from now.
        leave_after: usize,
        lookups: Vec<(DnsProvider, String)>,
        shots: usize,
        /// Addresses the engine was told of, and connections to others.
        learned: Vec<std::net::IpAddr>,
        unlearned: usize,
    }

    type World = Arc<Mutex<W>>;

    struct MockEngine(World);

    impl EngineApi for MockEngine {
        fn set_options(&self, opts: EngineOptions) {
            let mut w = lock(&self.0);
            w.strategy = Some(opts.strategy);
            if opts.paused && !w.paused {
                w.pauses += 1;
            }
            w.paused = opts.paused;
            w.calls.push((opts.strategy, opts.paused));
        }
        fn stats(&self) -> StatsSnapshot {
            lock(&self.0).stats
        }
        fn is_running(&self) -> bool {
            lock(&self.0).running
        }
        fn packet_strategy(&self) -> Option<StrategyId> {
            let w = lock(&self.0);
            if w.paused { None } else { w.strategy }
        }
        fn rewrote(&self, _port: u16, _to: SocketAddr, _since: Instant) -> Option<StrategyId> {
            let w = lock(&self.0);
            if w.paused || w.untreated { None } else { w.strategy }
        }
        fn learn_targets(&self, addresses: &[std::net::IpAddr]) {
            lock(&self.0).learned.extend(addresses);
        }
        fn prefer_dns(&self, provider: DnsProvider, latency_ms: u64) -> bool {
            let mut w = lock(&self.0);
            w.dns_provider = Some(provider.name());
            w.dns_readiness = ResolverReadiness::Ready { latency_ms };
            true
        }
        fn dns_stats(&self) -> Option<DnsStats> {
            let w = lock(&self.0);
            Some(DnsStats {
                provider: w.dns_provider?,
                readiness: w.dns_readiness,
                breaker_open: w.dns_readiness == ResolverReadiness::Failed,
                ..DnsStats::default()
            })
        }
    }

    impl Drop for MockEngine {
        fn drop(&mut self) {
            let mut w = lock(&self.0);
            w.engine_drops += 1;
            w.running = false;
        }
    }

    /// Provider number n answers with 203.0.114.n.
    struct MockLab(World);

    impl Lab for MockLab {
        fn lookup(&self, provider: DnsProvider, host: &str) -> Option<Vec<std::net::IpAddr>> {
            let mut w = lock(&self.0);
            if w.leave_after > 0 && w.lookups.iter().filter(|(p, h)| *p == provider && h == host).count() + 1 == w.leave_after {
                w.netid = NET_B.to_owned();
            }
            w.lookups.push((provider, host.to_owned()));
            let n = dns_rounds::PROVIDERS.iter().position(|p| *p == provider).unwrap();
            Some(vec![std::net::IpAddr::from([203, 0, 114, n as u8])])
        }

        fn open(&self, host: &str, addresses: &[std::net::IpAddr], _t: Duration) -> dns_rounds::Shot {
            let mut w = lock(&self.0);
            w.shots += 1;
            w.unlearned += addresses.iter().filter(|ip| !w.learned.contains(ip)).count();
            let std::net::IpAddr::V4(ip) = addresses[0] else { unreachable!() };
            let n = usize::from(ip.octets()[3]);
            // Whatever fails here leaves the signs of a block behind.
            w.stats.rst_after_hello += 3;
            let bad = host == "pastebin.com" && w.bad_address.contains(&dns_rounds::PROVIDERS[n]);
            dns_rounds::Shot {
                result: if bad { ProbeResult::NoConnect } else { OK },
                connect_ms: w.connect_ms[n],
                flows: if bad { Vec::new() } else { vec![(1, SocketAddr::new(addresses[0], 443))] },
            }
        }
    }

    struct MockFactory(World);

    impl EngineFactory for MockFactory {
        fn start(&mut self, opts: &EngineOptions) -> anyhow::Result<Box<dyn EngineApi>> {
            let mut w = lock(&self.0);
            w.starts += 1;
            w.preferred_dns_starts.push(opts.dns_preferred);
            if w.fail_start {
                anyhow::bail!("boom");
            }
            w.running = true;
            w.strategy = Some(opts.strategy);
            w.paused = opts.paused;
            Ok(Box::new(MockEngine(Arc::clone(&self.0))))
        }
    }

    struct MockProber(World);

    impl MockProber {
        /// The answer for `host`; `count` says whether this probe is counted in the stats (the
        /// large-hello probe answers the same but is not counted, so the counts stay per check).
        fn answer(&self, host: &str, count: bool) -> ProbeResult {
            let mut w = lock(&self.0);
            if count {
                w.probes += 1;
                if w.paused && host == "discord.com" {
                    w.baseline_probes += 1;
                }
            }
            if w.offline || w.dead.iter().any(|d| d == host) {
                return ProbeResult::Timeout;
            }
            let bare = host.strip_prefix("www.").unwrap_or(host);
            let moody = w.paused && w.moody.iter().any(|d| d == bare);
            if moody || w.unreachable.iter().any(|d| d == bare) {
                return ProbeResult::NoConnect;
            }
            if w.closed.iter().chain(&w.moody).any(|d| d == bare) {
                return ProbeResult::TlsError;
            }
            let strat = w.strategy.unwrap_or(SplitSni);
            if host == "example.com" || host == "www.microsoft.com" {
                let breaks = w.broken.contains(&strat)
                    || (host == "example.com" && w.breaks_example.contains(&strat));
                return if w.running && !w.paused && breaks {
                    ProbeResult::Timeout
                } else {
                    OK
                };
            }
            let open = if w.paused {
                !w.blocked
            } else {
                !w.blocked || w.working.contains(&strat)
            };
            if open {
                OK
            } else {
                if w.rst_on_block && count {
                    w.stats.rst_after_hello += 1;
                }
                ProbeResult::TlsError
            }
        }
    }

    impl Prober for MockProber {
        fn probe(&self, host: &str, _t: Duration) -> ProbeResult {
            self.answer(host, true)
        }

        fn probe_large(&self, host: &str, _t: Duration) -> ProbeResult {
            self.answer(host, false)
        }

        fn internet_transport_ok(&self, _timeout: Duration) -> bool {
            lock(&self.0).transport_reachable
        }
    }

    struct MockNet(World);

    impl NetIdSource for MockNet {
        fn current(&self, _asn: Option<u32>) -> NetId {
            let (id, boom) = {
                let w = lock(&self.0);
                (w.netid.clone(), w.panic_netid)
            };
            assert!(!boom, "boom in the network id source");
            let kind = if id.starts_with("asn:") {
                NetIdKind::Asn
            } else if id == "unknown" {
                NetIdKind::Unknown
            } else {
                NetIdKind::Mac
            };
            NetId { id, kind }
        }
        fn way(&self) -> Option<u64> {
            lock(&self.0).way
        }
    }

    struct MockIsp(World);

    impl IspLookup for MockIsp {
        fn lookup(&self, _c: &IspChoice) -> anyhow::Result<IspInfo> {
            let mut w = lock(&self.0);
            w.isp_lookups += 1;
            if w.isp_fail {
                anyhow::bail!("no network");
            }
            Ok(IspInfo {
                asn: 13335,
                org: "Example Net".into(),
                known: Some(KnownIsp::Other),
                https_asn: true,
            })
        }
    }

    /// Virtual time: it moves only when the test says so.
    struct FakeClock(Mutex<(Duration, Duration)>);

    impl FakeClock {
        fn new() -> FakeClock {
            FakeClock(Mutex::new((
                Duration::from_secs(100),
                Duration::from_secs(1_700_000_000),
            )))
        }
        fn advance(&self, d: Duration) {
            let mut t = lock(&self.0);
            t.0 += d;
            t.1 += d;
        }
    }

    impl Clock for FakeClock {
        fn mono(&self) -> Duration {
            lock(&self.0).0
        }
        fn wall(&self) -> Duration {
            lock(&self.0).1
        }
        fn wait(&self, wake: &Wake, d: Duration) {
            wake.wait(Duration::from_millis(1));
            self.advance(d);
        }
    }

    fn world(setup: impl FnOnce(&mut W)) -> World {
        let w: World = Arc::default();
        {
            let mut g = lock(&w);
            g.netid = NET_A.to_owned();
            setup(&mut g);
        }
        w
    }

    fn deps(w: &World, clock: Arc<dyn Clock>) -> Deps {
        Deps {
            engine: Box::new(MockFactory(Arc::clone(w))),
            prober: Arc::new(MockProber(Arc::clone(w))),
            clock,
            netid: Arc::new(MockNet(Arc::clone(w))),
            isp: Arc::new(MockIsp(Arc::clone(w))),
            lab: Arc::new(MockLab(Arc::clone(w))),
            cache: Cache::in_memory(),
            probe_timeout: Duration::from_secs(1),
            settle: Duration::ZERO,
        }
    }

    fn initial_status(cfg: &Config) -> Status {
        Status {
            state: State::Starting,
            strategy: None,
            sites: Vec::new(),
            isp: "unknown".into(),
            mode: cfg.mode,
            since: 0,
            dns_quiet: false,
            names_dead: false,
        }
    }

    /// A core driven by hand: no thread, a clock that only moves when asked.
    struct Rig {
        w: World,
        clock: Arc<FakeClock>,
        shared: Arc<Shared>,
        core: Core,
    }

    impl Rig {
        fn new(cfg: Config, setup: impl FnOnce(&mut W)) -> Rig {
            let w = world(setup);
            let clock = Arc::new(FakeClock::new());
            let shared = Arc::new(Shared::new(initial_status(&cfg)));
            let core = Core::new(
                deps(&w, clock.clone()),
                cfg,
                crate::sites::targets(&Config::default()),
                Arc::clone(&shared),
            );
            Rig {
                w,
                clock,
                shared,
                core,
            }
        }

        /// A rig whose network blocks the probe hosts unless one of `working` is applied, already
        /// started and settled.
        fn blocked(working: &[StrategyId]) -> Rig {
            let working = working.to_vec();
            let mut r = Rig::new(Config::default(), move |w| {
                w.blocked = true;
                w.working = working;
            });
            r.core.startup();
            r
        }

        fn step(&mut self, d: Duration) {
            self.core.begin_wait();
            self.clock.advance(d);
            self.core.tick();
        }

        fn tick(&mut self) {
            self.step(TICK);
        }

        /// Look every few seconds until the wait for the Internet is over, one way or the other.
        fn wait_out(&mut self) {
            assert_eq!(self.state(), State::Waiting);
            assert!(lock(&self.shared.engine).is_none(), "no handles while waiting");
            for _ in 0..200 {
                if self.state() != State::Waiting {
                    return;
                }
                self.step(LOOK);
            }
            panic!("still waiting");
        }

        fn status(&self) -> Status {
            lock(&self.shared.status).clone()
        }

        fn state(&self) -> State {
            self.status().state
        }

        fn with<R>(&self, f: impl FnOnce(&mut W) -> R) -> R {
            f(&mut lock(&self.w))
        }

        fn bump(&self, rst: u64, retx: u64) {
            self.with(|w| {
                w.stats.rst_after_hello += rst;
                w.stats.hello_retransmits += retx;
            });
        }
    }

    // ---- behaviour ----

    #[test]
    fn startup_picks_a_strategy_and_reports_status() {
        let r = Rig::blocked(&[FakeTtl]);
        let st = r.status();
        assert_eq!(st.state, State::Active);
        assert_eq!(st.strategy, Some(FakeTtl));
        assert_eq!(st.isp, "Example Net (AS13335)");
        assert_eq!(st.mode, Mode::Targeted);
        assert_eq!(r.core.cache.get(NET_A).map(|e| e.strategy), Some(FakeTtl));
        assert!(!r.with(|w| w.paused));
    }

    #[test]
    fn confirming_check_prevents_needless_reselect() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let (calls0, probes0, since0) = r.with(|w| (w.calls.len(), w.probes, 0));
        let _ = since0;
        let since_before = r.status().since;
        // Below the threshold nothing happens, not even a probe.
        r.bump(1, 1);
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes0);
        // Three symptoms: exactly one check (three hosts, all fine at the first try), no reselect.
        r.bump(0, 3);
        r.tick();
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.with(|w| w.probes), probes0 + CHECK);
        assert_eq!(
            r.with(|w| w.calls.len()),
            calls0,
            "the engine was not touched"
        );
        assert_eq!(r.status().strategy, Some(FakeTtl));
        assert_eq!(r.status().since, since_before, "nothing changed");
        // The symptoms were taken as the new baseline: the next tick is quiet.
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes0 + CHECK);
    }

    #[test]
    fn reselect_when_blocked() {
        let mut r = Rig::blocked(&[FakeTtl]);
        assert_eq!(r.status().strategy, Some(FakeTtl));
        // The DPI changes: FakeTtl stops working, Disorder works now.
        r.with(|w| w.working = vec![Disorder]);
        r.bump(3, 0);
        r.tick();
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.status().strategy, Some(Disorder));
        assert_eq!(r.core.cache.get(NET_A).map(|e| e.strategy), Some(Disorder));
        assert!(!r.with(|w| w.paused));
    }

    #[test]
    fn reselect_when_the_strategy_breaks_the_control_host() {
        let mut r = Rig::blocked(&[FakeTtl, Disorder]);
        r.with(|w| w.broken = vec![r_strategy(w)]);
        r.bump(0, 3);
        r.tick();
        assert_eq!(r.state(), State::Active);
        let now = r.status().strategy;
        assert!(now.is_some());
        assert_ne!(now, r.with(|w| w.broken.first().copied()));
    }

    fn r_strategy(w: &W) -> StrategyId {
        w.strategy.unwrap_or(SplitSni)
    }

    #[test]
    fn reselect_when_the_strategy_breaks_only_one_control_host() {
        // The probe hosts and the other control host are fine, so the check used to pass.
        let mut r = Rig::blocked(&[FakeTtl, Disorder]);
        let now = r.status().strategy.expect("a strategy");
        r.with(|w| w.breaks_example = vec![now]);
        let pauses = r.with(|w| w.pauses);
        r.bump(0, 3);
        r.tick();
        assert_eq!(r.state(), State::Active);
        let after = r.status().strategy.expect("a strategy");
        assert_ne!(
            after, now,
            "the strategy that breaks example.com was dropped"
        );
        assert!(
            r.with(|w| w.pauses) > pauses,
            "the control host was asked paused"
        );
        assert!(!r.with(|w| w.paused));
    }

    #[test]
    fn a_control_host_that_is_dead_anyway_does_not_cost_the_strategy() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let now = r.status().strategy.expect("a strategy");
        r.with(|w| w.dead = vec!["example.com".to_owned()]);
        r.bump(0, 3);
        r.tick();
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.status().strategy, Some(now));
        assert!(!r.with(|w| w.paused));
    }
    #[test]
    fn network_change_reselects() {
        let mut r = Rig::blocked(&[FakeTtl]);
        assert_eq!(r.with(|w| w.isp_lookups), 1);
        r.with(|w| w.netid = NET_B.to_owned());
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 2, "ISP detected again");
        assert_eq!(r.core.netid, NET_B);
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.core.cache.get(NET_B).map(|e| e.strategy), Some(FakeTtl));
        // The new id is the reference: no second change on the next tick.
        let probes = r.with(|w| w.probes);
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 2);
        assert_eq!(r.with(|w| w.probes), probes);
    }

    #[test]
    fn auto_dns_rechecks_the_preference_on_each_network() {
        let cfg = Config { dns: DnsChoice::Auto, ..Config::default() };
        let mut r = Rig::new(cfg, |w| {
            w.blocked = true;
            w.working = vec![FakeTtl];
            w.dns_provider = Some("google");
            w.dns_readiness = ResolverReadiness::Ready { latency_ms: 14 };
        });
        r.core.cache.remember_dns(NET_A, DnsProvider::Google, 1);
        r.core.cache.remember_dns(NET_B, DnsProvider::Quad9, 2);
        r.core.startup();
        assert_eq!(r.with(|w| w.preferred_dns_starts.clone()), [Some(DnsProvider::Google)]);
        r.with(|w| {
            w.netid = NET_B.to_owned();
            w.dns_provider = Some("quad9");
        });
        r.tick();
        assert_eq!(r.with(|w| w.preferred_dns_starts.clone()), [Some(DnsProvider::Google), Some(DnsProvider::Quad9)]);
        assert_eq!(r.state(), State::Active);
        r.with(|w| w.dns_readiness = ResolverReadiness::Failed);
        r.tick();
        let baselines = r.with(|w| w.baseline_probes);
        let probes = r.with(|w| w.probes);
        r.with(|w| {
            w.dns_provider = Some("cloudflare");
            w.dns_readiness = ResolverReadiness::Ready { latency_ms: 21 };
        });
        r.tick();
        assert_eq!(r.core.cache.dns_provider(NET_B), Some(DnsProvider::Cloudflare));
        assert!(r.with(|w| w.probes) > probes, "the sites are checked with the new provider");
        assert_eq!(r.with(|w| w.baseline_probes), baselines, "without taking the method away");
        // They do not open with this one: now it searches.
        r.with(|w| w.dns_readiness = ResolverReadiness::Failed);
        r.tick();
        r.with(|w| {
            w.working = vec![Disorder];
            w.dns_readiness = ResolverReadiness::Ready { latency_ms: 21 };
        });
        r.tick();
        assert_eq!(r.status().strategy, Some(Disorder));
    }

    /// Connected with Secure DNS on Auto and Cloudflare in use.
    fn auto_dns(dns: DnsChoice, setup: impl FnOnce(&mut W)) -> Rig {
        let mut r = Rig::new(Config { dns, ..Config::default() }, |w| {
            w.blocked = true;
            w.working = vec![FakeTtl];
            w.dns_provider = Some("cloudflare");
            w.dns_readiness = ResolverReadiness::Ready { latency_ms: 14 };
            w.connect_ms = [40, 40, 40];
            setup(w);
        });
        r.core.startup();
        r
    }

    fn provider(r: &Rig) -> &'static str {
        r.with(|w| w.dns_provider.unwrap())
    }

    #[test]
    fn auto_dns_goes_to_the_provider_that_opens_more_without_a_new_search() {
        let mut r = auto_dns(DnsChoice::Auto, |w| {
            w.bad_address = vec![DnsProvider::Cloudflare, DnsProvider::Quad9];
            w.closed = vec!["pastebin.com".into()];
            w.connect_ms = [10, 900, 10];
        });
        let site = |r: &Rig| r.status().sites.iter().find(|s| s.name == "Pastebin").unwrap().state;
        assert_eq!(site(&r), SiteState::NotOpened);
        assert_eq!(r.with(|w| w.lookups.len()), 0, "the connection does not wait for it");
        let before = r.with(|w| (w.calls.len(), w.pauses, w.baseline_probes));
        r.tick();
        r.tick();
        assert_eq!(provider(&r), "cloudflare", "two rounds decide nothing");
        r.tick();
        assert_eq!(provider(&r), "google", "slower, but it opens more");
        assert_eq!(r.with(|w| w.unlearned), 0, "the engine knew every address before it was used");
        assert_eq!(site(&r), SiteState::Opened);
        assert_eq!(r.core.cache.dns_provider(NET_A), Some(DnsProvider::Google));
        // Neither the change nor the failures of our own measurement start a search or a check.
        r.with(|w| w.closed.clear());
        for _ in 0..8 {
            r.tick();
        }
        assert_eq!(r.with(|w| (w.calls.len(), w.pauses, w.baseline_probes)), before);
        assert_eq!((r.state(), r.with(|w| w.shots)), (State::Active, 3 * 3 * 7), "and it is not repeated");
    }

    #[test]
    fn signs_of_trouble_delay_a_comparison_but_do_not_end_it() {
        let faster = |w: &mut W| w.connect_ms = [400, 10, 400];
        let mut r = auto_dns(DnsChoice::Auto, faster);
        for _ in 0..3 {
            // One lost packet per tick, as on a normal line.
            r.bump(0, 1);
            r.tick();
        }
        // The third one leads to a check; a later tick has the last round.
        for _ in 0..6 {
            r.tick();
        }
        assert_eq!((provider(&r), r.with(|w| w.shots)), ("google", 3 * 3 * 7));

        // Trouble that does not end: the rounds would lie too far apart.
        let mut r = auto_dns(DnsChoice::Auto, faster);
        r.tick();
        for _ in 0..45 {
            r.bump(0, 5);
            r.tick();
        }
        assert_eq!((provider(&r), r.with(|w| w.shots)), ("cloudflare", 3 * 7));
        assert!(r.core.dns_trial.is_none());
    }

    #[test]
    fn only_auto_compares_providers() {
        for dns in [DnsChoice::Cloudflare, DnsChoice::Off, DnsChoice::Custom("https://dns.example/q".into())] {
            let mut r = auto_dns(dns, |w| w.connect_ms = [400, 10, 10]);
            for _ in 0..8 {
                r.tick();
            }
            assert_eq!((provider(&r), r.with(|w| w.lookups.len())), ("cloudflare", 0));
        }
    }

    #[test]
    fn untreated_connections_change_nothing_and_are_no_failure() {
        let mut r = auto_dns(DnsChoice::Auto, |w| {
            w.untreated = true;
            w.connect_ms = [400, 10, 10];
        });
        for _ in 0..20 {
            r.tick();
        }
        assert_eq!((provider(&r), r.state()), ("cloudflare", State::Active));
        assert_eq!(r.core.cache.dns_comparison(NET_A), None, "nothing was found out");
        assert_eq!(r.with(|w| w.shots), 3 * 3 * 7, "and it waits before the next try");
    }

    #[test]
    fn sites_that_need_no_method_are_compared_without_one() {
        let mut r = auto_dns(DnsChoice::Auto, |w| {
            w.blocked = false;
            w.connect_ms = [100, 100, 30];
        });
        assert_eq!(r.state(), State::NotBlocked);
        for _ in 0..3 {
            r.tick();
        }
        assert_eq!((provider(&r), r.state()), ("quad9", State::NotBlocked));
    }

    #[test]
    fn a_comparison_does_not_outlive_its_network() {
        for round in [2, 3] {
            let mut r = auto_dns(DnsChoice::Auto, |w| {
                w.connect_ms = [400, 10, 400];
                w.leave_after = round;
            });
            for _ in 0..round {
                r.tick();
            }
            assert_eq!(provider(&r), "cloudflare", "left in round {round}");
            assert_eq!(r.core.cache.dns_comparison(NET_A), None);
            assert_eq!(r.core.cache.dns_comparison(NET_B), None);
        }
    }

    #[test]
    fn a_comparison_is_repeated_for_other_sites_and_after_a_day() {
        let mut r = auto_dns(DnsChoice::Auto, |_| {});
        for _ in 0..3 {
            r.tick();
        }
        let (at, with) = r.core.cache.dns_comparison(NET_A).unwrap();
        let shots = |r: &Rig| r.with(|w| w.shots);
        let once = shots(&r);
        let more = |r: &mut Rig| {
            // Past the gap between two comparisons.
            for _ in 0..45 {
                r.tick();
            }
        };
        more(&mut r);
        assert_eq!(shots(&r), once, "a day has not passed");
        r.core.cache.compared_dns(NET_A, DnsProvider::Cloudflare, with, at - DNS_COMPARE_SECS);
        more(&mut r);
        assert_eq!(shots(&r), 2 * once);
        r.core.cache.compared_dns(NET_A, DnsProvider::Cloudflare, with + 1, r.clock.wall().as_secs());
        for _ in 0..38 {
            r.tick();
        }
        assert_eq!(shots(&r), 2 * once, "other sites, but too soon");
        r.core.cache.compared_dns(NET_A, DnsProvider::Cloudflare, with + 1, at - 700);
        more(&mut r);
        assert_eq!(shots(&r), 3 * once);
    }

    #[test]
    fn local_names_are_not_sent_to_the_providers() {
        let mut cfg = Config { dns: DnsChoice::Auto, ..Config::default() };
        crate::sites::add(&mut cfg.sites, "nas.home.arpa").unwrap();
        crate::sites::add(&mut cfg.sites, "a.example").unwrap();
        let mut r = Rig::new(cfg, |w| {
            w.blocked = true;
            w.working = vec![FakeTtl];
            w.dns_provider = Some("cloudflare");
            w.dns_readiness = ResolverReadiness::Ready { latency_ms: 14 };
        });
        r.core.startup();
        r.tick();
        let asked = r.with(|w| w.lookups.clone());
        assert!(asked.iter().any(|(_, h)| h == "a.example"));
        assert!(!asked.iter().any(|(_, h)| h.contains("home.arpa")), "{asked:?}");
    }

    #[test]
    fn network_change_resets_the_backoff() {
        let mut r = Rig::blocked(&[]);
        assert_eq!(r.state(), State::NoneWorks);
        assert_eq!(r.core.backoff_step, 1);
        let before = r.with(|w| w.pauses);
        // Triggers other than a network change never bypass the backoff.
        r.bump(5, 5);
        r.tick();
        assert_eq!(r.with(|w| w.pauses), before);
        r.with(|w| w.netid = NET_B.to_owned());
        r.tick();
        assert!(r.with(|w| w.pauses) > before, "reselected at once");
        assert_eq!(r.core.backoff_step, 1, "reset to 0, then one NoneWorks");
        let due = r.core.next_retry.unwrap_or_default();
        assert_eq!(due, r.clock.mono() + Duration::from_secs(60));
    }

    #[test]
    fn confirmed_offline_stops_and_waits_for_explicit_retry() {
        let mut r = Rig::blocked(&[FakeTtl]);
        assert_eq!(r.status().strategy, Some(FakeTtl));
        // The network dies; the symptoms bring us to look.
        r.with(|w| w.offline = true);
        r.bump(3, 0);
        r.tick();
        r.wait_out();
        assert_eq!(r.state(), State::Offline);
        assert!(lock(&r.shared.engine).is_none());
        let (starts, probes) = r.with(|w| (w.starts, w.probes));
        for _ in 1..=3 {
            r.tick();
            assert_eq!(r.state(), State::Offline);
            assert_eq!(r.with(|w| w.probes), probes);
            assert_eq!(r.with(|w| w.starts), starts);
        }
        r.with(|w| w.offline = false);
        r.tick();
        assert_eq!(r.state(), State::Offline);
        r.shared.wake.notify_recheck();
        r.tick();
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.status().strategy, Some(FakeTtl));
        assert!(!r.with(|w| w.paused), "the engine must not stay paused");
        assert_eq!(r.with(|w| w.starts), starts + 1);
    }

    #[test]
    fn idle_connection_loss_is_detected_by_control_heartbeat() {
        let mut r = Rig::blocked(&[FakeTtl]);
        r.with(|w| w.offline = true);
        for _ in 0..4 { r.tick(); }
        r.wait_out();
        assert_eq!(r.state(), State::Offline);
        assert!(lock(&r.shared.engine).is_none());
    }

    #[test]
    fn backoff_on_none_works() {
        let mut r = Rig::blocked(&[]);
        assert_eq!(r.state(), State::NoneWorks);
        let t0 = r.clock.mono();
        let mut seen = r.with(|w| w.pauses);
        assert!(seen > 0);
        let mut at = vec![0u64];
        for _ in 0..130 {
            r.tick();
            let p = r.with(|w| w.pauses);
            if p > seen {
                seen = p;
                at.push((r.clock.mono() - t0).as_secs());
            }
            assert_eq!(r.state(), State::NoneWorks);
        }
        // 1, 2, 5, 10 minutes, then 10 again.
        assert_eq!(at, vec![0, 60, 180, 480, 1080, 1680]);
        // The safe resting state keeps all packets in pass-through.
        assert_eq!(r.status().strategy, None);
        assert!(r.with(|w| w.paused));
    }

    #[test]
    fn backoff_resets_on_success() {
        let mut r = Rig::blocked(&[]);
        r.step(Duration::from_secs(60));
        assert_eq!(r.core.backoff_step, 2);
        r.with(|w| w.working = vec![Split1, FakeTtl, Disorder]);
        r.step(Duration::from_secs(120));
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.core.backoff_step, 0);
        assert!(r.core.next_retry.is_none());
    }

    #[test]
    fn periodic_check_runs_every_ten_minutes() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let probes = r.with(|w| w.probes);
        for _ in 0..39 {
            r.tick();
        }
        let heartbeats = 9 * 2; // two control hosts at each completed minute
        assert_eq!(r.with(|w| w.probes), probes + heartbeats, "585 s: only controls");
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes + heartbeats + CHECK, "600 s: one full check");
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes + heartbeats + CHECK);
    }

    #[test]
    fn resume_from_sleep_triggers_a_check() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let probes = r.with(|w| w.probes);
        // The PC slept for 8 minutes: both clocks moved far past a tick.
        r.step(Duration::from_secs(8 * 60));
        assert_eq!(r.with(|w| w.probes), probes + 2 + CHECK, "is there a network, then one check");
        assert_eq!(r.state(), State::Active);
        // A selection that takes long is not "sleep": the wait is measured on its own.
        r.core.begin_wait();
        r.clock.advance(Duration::from_secs(100)); // pretend a slow selection
        r.core.begin_wait();
        r.clock.advance(TICK);
        let probes = r.with(|w| w.probes);
        r.core.tick();
        assert_eq!(r.with(|w| w.probes), probes + 2, "only the connectivity heartbeat");
    }

    /// One hour of ticks with symptoms all the time; returns how often a search measured.
    fn searches_in_an_hour(r: &mut Rig) -> usize {
        let before = r.with(|w| w.baseline_probes);
        for _ in 0..240 {
            r.bump(1, 1);
            r.tick();
        }
        assert_eq!(r.state(), State::Active);
        (r.with(|w| w.baseline_probes) - before) / 2
    }

    #[test]
    fn a_site_that_never_opens_starts_no_new_search() {
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.closed = vec!["wattpad.com".into(), "bit.ly".into()];
        });
        r.core.startup();
        assert_eq!(r.status().strategy, Some(Disorder));
        let state = |r: &Rig, host: &str| {
            let sites = r.status().sites;
            let of = |s: &&SiteResult| s.hosts.iter().any(|h| h == host);
            sites.iter().find(of).expect(host).state
        };
        assert_eq!(state(&r, "www.wattpad.com"), SiteState::NotOpened);
        assert_eq!(state(&r, "discord.com"), SiteState::Opened);
        assert_eq!(searches_in_an_hour(&mut r), 0);
        // One that stops working costs one search, then it is out as well.
        r.with(|w| w.closed.push("pastebin.com".into()));
        assert_eq!(searches_in_an_hour(&mut r), 1);
        assert_eq!(r.status().strategy, Some(Disorder));
        assert_eq!(state(&r, "pastebin.com"), SiteState::NotOpened);
        // The same when its server disappears.
        r.with(|w| w.unreachable.push("roblox.com".into()));
        assert_eq!(searches_in_an_hour(&mut r), 1);
        assert_eq!(state(&r, "www.roblox.com"), SiteState::Unjudged);
    }

    #[test]
    fn partial_result_is_retried_after_one_day_on_the_same_connection() {
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.closed = vec!["bit.ly".into()];
        });
        r.core.startup();
        assert_eq!(r.state(), State::Active);
        assert!(r.core.next_partial_retry.is_some());
        let due = r.core.next_partial_retry.unwrap();
        r.with(|w| w.closed.clear());
        r.step(due.saturating_sub(r.clock.mono()));
        assert_eq!(r.state(), State::Active);
        assert!(r
            .status()
            .sites
            .iter()
            .all(|s| s.state == SiteState::Opened));
        assert!(r.core.next_partial_retry.is_none());
    }

    #[test]
    fn a_site_that_can_be_reached_later_is_judged_then() {
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.unreachable = vec!["wattpad.com".into(), "bit.ly".into()];
        });
        r.core.startup();
        assert_eq!(watched(&r.status().sites).len(), 5);
        // Wattpad is back and opens; nothing is blocked for Bitly's new answer.
        r.with(|w| {
            w.unreachable.clear();
            w.closed = vec!["bit.ly".into()];
        });
        assert_eq!(searches_in_an_hour(&mut r), 1, "one search for Bitly");
        let sites = r.status().sites;
        assert_eq!(watched(&sites).len(), 6);
        assert!(sites.iter().all(|s| s.state != SiteState::Unjudged));
    }

    #[test]
    fn a_site_that_comes_and_goes_costs_one_search() {
        // Without a verdict in every search, and blocked whenever it is asked again later.
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.moody = vec!["bit.ly".into()];
        });
        r.core.startup();
        assert_eq!(searches_in_an_hour(&mut r), 1);
        assert_eq!(searches_in_an_hour(&mut r), 0);
    }

    #[test]
    fn an_empty_list_rests() {
        let cfg = Config {
            sites: Vec::new(),
            ..Config::default()
        };
        let mut r = Rig::new(cfg, |w| w.blocked = true);
        r.core.startup();
        assert_eq!(r.state(), State::NotBlocked);
        let pauses = r.with(|w| w.pauses);
        for _ in 0..240 {
            r.tick();
        }
        assert_eq!(r.state(), State::NotBlocked);
        assert_eq!(r.with(|w| w.pauses), pauses);
    }

    #[test]
    fn not_blocked_notices_later_blocking() {
        let mut r = Rig::new(Config::default(), |_| {});
        r.core.startup();
        assert_eq!(r.state(), State::NotBlocked);
        assert_eq!(r.status().strategy, None);
        assert!(r.with(|w| w.paused));
        // The block starts later; the periodic check finds it.
        r.with(|w| {
            w.blocked = true;
            w.working = vec![Disorder];
        });
        r.step(Duration::from_secs(10 * 60));
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.status().strategy, Some(Disorder));
    }

    #[test]
    fn manual_never_switches() {
        let cfg = Config {
            strategy: StrategyChoice::Manual(FakeTtl),
            ..Config::default()
        };
        let mut r = Rig::new(cfg, |w| {
            w.blocked = true;
            w.working = vec![Disorder];
        });
        r.core.startup();
        // FakeTtl does not work: reported, never replaced.
        assert_eq!(r.state(), State::NoneWorks);
        assert_eq!(r.status().strategy, Some(FakeTtl));
        r.bump(5, 0);
        r.tick();
        r.with(|w| w.netid = NET_B.to_owned());
        r.tick();
        r.step(Duration::from_secs(11 * 60));
        assert_eq!(r.state(), State::NoneWorks);
        assert_eq!(r.with(|w| w.pauses), 4, "each check measures once");
        // It starts to work: reported.
        r.with(|w| w.working = vec![FakeTtl]);
        r.bump(3, 0);
        r.tick();
        assert_eq!(r.state(), State::Active);
        // It breaks the control host: told apart from "offline" by a paused measurement.
        r.with(|w| w.broken = vec![FakeTtl]);
        r.bump(3, 0);
        r.step(MIN); // past the cooldown after the last passed check, and long enough for sleep
        r.wait_out();
        assert_eq!(r.state(), State::NoneWorks);
        assert!(!r.with(|w| w.paused));
        // The network dies.
        r.with(|w| w.offline = true);
        r.bump(3, 0);
        r.tick();
        r.wait_out();
        assert_eq!(r.state(), State::Offline);
        assert!(lock(&r.shared.engine).is_none());
        r.with(|w| w.offline = false);
        r.shared.wake.notify_recheck();
        r.tick();
        assert_eq!(
            r.state(),
            State::NoneWorks,
            "back online, strategy still breaks"
        );
        // Through all of this the engine only ever saw the manual strategy.
        assert!(r.with(|w| w.calls.iter().all(|(s, _)| *s == FakeTtl)));
        assert_eq!(r.with(|w| w.strategy), Some(FakeTtl));
    }

    #[test]
    fn engine_death_restarts_once() {
        let mut r = Rig::blocked(&[Disorder]);
        assert_eq!(r.with(|w| w.starts), 1);
        r.with(|w| w.running = false);
        r.tick();
        assert_eq!(r.with(|w| w.starts), 2, "restarted");
        assert_eq!(
            r.with(|w| w.engine_drops),
            1,
            "the dead engine was released"
        );
        assert_eq!(r.state(), State::Active);
        assert_eq!(
            r.status().strategy,
            Some(Disorder),
            "same strategy re-applied"
        );
        assert!(r.with(|w| w.running));
        // A second death is not repaired.
        r.with(|w| w.running = false);
        r.tick();
        assert_eq!(r.with(|w| w.starts), 2);
        assert!(matches!(r.state(), State::Failed(_)), "{:?}", r.state());
        assert_eq!(r.with(|w| w.engine_drops), 2);
        // Failed stays idle ...
        let probes = r.with(|w| w.probes);
        r.tick();
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes);
        assert_eq!(r.with(|w| w.starts), 2);
        // ... until the user asks again.
        r.shared.wake.notify_recheck();
        r.tick();
        assert_eq!(r.with(|w| w.starts), 3);
        assert_eq!(r.state(), State::Active);
    }

    #[test]
    fn engine_restart_that_fails_is_failed() {
        let mut r = Rig::blocked(&[Disorder]);
        r.with(|w| {
            w.running = false;
            w.fail_start = true;
        });
        r.tick();
        let State::Failed(msg) = r.state() else {
            panic!("expected Failed, got {:?}", r.state());
        };
        assert!(msg.contains("cannot start the engine"), "{msg}");
        assert_eq!(r.with(|w| w.starts), 2);
    }

    #[test]
    fn engine_that_cannot_start_is_failed_at_once() {
        let mut r = Rig::new(Config::default(), |w| w.fail_start = true);
        r.core.startup();
        assert!(matches!(r.state(), State::Failed(_)));
        assert_eq!(r.with(|w| w.isp_lookups), 0);
    }

    #[test]
    fn failed_isp_lookup_does_not_block_and_is_retried() {
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.isp_fail = true;
        });
        r.core.startup();
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.status().isp, "unknown");
        r.with(|w| w.isp_fail = false);
        r.shared.wake.notify_recheck();
        r.tick();
        assert_eq!(r.status().isp, "Example Net (AS13335)");
    }

    #[test]
    fn status_since_moves_only_when_something_changes() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let a = r.status().since;
        r.tick();
        r.tick();
        assert_eq!(r.status().since, a);
        r.with(|w| w.working = vec![Disorder]);
        r.bump(3, 0);
        r.tick();
        assert!(r.status().since > a);
    }

    #[test]
    fn own_probing_does_not_count_as_symptoms() {
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.rst_on_block = true;
        });
        r.core.startup();
        assert_eq!(r.state(), State::Active);
        assert!(
            r.with(|w| w.stats.rst_after_hello) >= 3,
            "the search left resets behind"
        );
        let probes = r.with(|w| w.probes);
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes, "no check on our own resets");
    }

    // ---- hardening after the audit ----

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn restart_budget_comes_back_after_ten_healthy_minutes() {
        let mut r = Rig::blocked(&[Disorder]);
        r.with(|w| w.running = false);
        r.tick();
        assert_eq!(r.with(|w| w.starts), 2);
        // Healthy for ten minutes: the budget is back, a later death is repaired again.
        r.step(11 * MIN);
        r.with(|w| w.running = false);
        r.tick();
        assert_eq!(r.with(|w| w.starts), 3, "second restart, much later");
        assert_eq!(r.state(), State::Active);
        // A death soon after a restart is still `Failed`.
        r.with(|w| w.running = false);
        r.tick();
        assert!(matches!(r.state(), State::Failed(_)), "{:?}", r.state());
    }

    #[test]
    fn failed_retries_by_itself_every_ten_minutes() {
        let mut r = Rig::blocked(&[Disorder]);
        r.with(|w| w.running = false);
        r.tick();
        r.with(|w| w.running = false);
        r.tick();
        assert!(matches!(r.state(), State::Failed(_)));
        let starts = r.with(|w| w.starts);
        r.step(9 * MIN);
        assert!(matches!(r.state(), State::Failed(_)), "not yet");
        assert_eq!(r.with(|w| w.starts), starts);
        r.step(MIN);
        assert_eq!(r.with(|w| w.starts), starts + 1, "retried at ten minutes");
        assert_eq!(r.state(), State::Active);
    }

    #[test]
    fn failed_start_keeps_retrying() {
        let mut r = Rig::new(Config::default(), |w| w.fail_start = true);
        r.core.startup();
        assert!(matches!(r.state(), State::Failed(_)));
        r.step(10 * MIN);
        assert_eq!(r.with(|w| w.starts), 2);
        r.with(|w| w.fail_start = false);
        r.step(10 * MIN);
        assert_eq!(r.with(|w| w.starts), 3);
        assert_eq!(r.state(), State::NotBlocked);
    }

    #[test]
    fn symptoms_are_counted_over_a_rolling_minute() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let probes = r.with(|w| w.probes);
        // One per tick: no check for the first two, the third makes three within 60 s.
        r.bump(1, 0);
        r.tick();
        r.bump(0, 1);
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes);
        r.bump(1, 0);
        r.tick();
        assert_eq!(
            r.with(|w| w.probes),
            probes + CHECK,
            "three within a minute"
        );
    }

    #[test]
    fn old_symptoms_drop_out_of_the_window() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let probes = r.with(|w| w.probes);
        r.bump(2, 0);
        r.tick();
        for _ in 0..4 {
            r.tick();
        }
        r.bump(1, 0);
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes + 2, "only the heartbeat; the first two symptoms are 75 s old");
    }

    #[test]
    fn symptom_cooldown_grows_to_two_minutes_and_resets() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let checks = |r: &Rig, p0: usize| (r.with(|w| w.probes) - p0) / CHECK;
        let p0 = r.with(|w| w.probes);
        // The first burst is checked at once.
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r, p0), 1);
        // 1 minute of silence for symptoms (a loud one, but under the bypass total of 9).
        for _ in 0..3 {
            r.bump(2, 0);
            r.tick();
        }
        assert_eq!(checks(&r, p0), 1, "ignored during the first minute");
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r, p0), 2, "after one minute");
        // Then two minutes.
        for _ in 0..7 {
            r.bump(2, 0);
            r.tick();
        }
        assert_eq!(checks(&r, p0), 2, "ignored for two minutes");
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r, p0), 3);
        // The cap is two minutes.
        for _ in 0..7 {
            r.bump(2, 0);
            r.tick();
        }
        assert_eq!(checks(&r, p0), 3);
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r, p0), 4, "still two minutes, not more");
        // Ten quiet minutes: the next burst is checked at once again.
        r.step(10 * MIN);
        let p1 = r.with(|w| w.probes);
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r, p1), 1);
    }

    #[test]
    fn heavy_symptoms_bypass_the_cooldown_once_per_30_seconds() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let p0 = r.with(|w| w.probes);
        let checks = |r: &Rig| (r.with(|w| w.probes) - p0) / CHECK;
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r), 1, "first burst, then a cooldown");
        r.bump(3, 0);
        r.tick();
        assert_eq!(checks(&r), 1, "a small burst is ignored in the cooldown");
        // The window now holds 3; 6 more reach the bypass total of 9.
        r.bump(6, 0);
        r.tick();
        assert_eq!(checks(&r), 2, "9 in the window bypass the cooldown");
        r.bump(9, 0);
        r.tick();
        assert_eq!(checks(&r), 2, "15 s after a bypass: not again");
        r.bump(9, 0);
        r.tick();
        assert_eq!(checks(&r), 3, "30 s after a bypass: allowed");
    }

    #[test]
    fn eight_symptoms_do_not_bypass_the_cooldown() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let p0 = r.with(|w| w.probes);
        r.bump(3, 0);
        r.tick();
        r.bump(8, 0);
        r.tick();
        assert_eq!((r.with(|w| w.probes) - p0) / CHECK, 1);
    }
    #[test]
    fn cooldown_resets_on_a_network_change() {
        let mut r = Rig::blocked(&[FakeTtl]);
        r.bump(3, 0);
        r.tick(); // check, now in cooldown
        r.with(|w| w.netid = NET_B.to_owned());
        r.tick(); // network change: reselect
        let probes = r.with(|w| w.probes);
        r.bump(3, 0);
        r.tick();
        assert_eq!(r.with(|w| w.probes), probes + CHECK, "checked at once");
    }

    #[test]
    fn engine_restart_in_none_works_reselects_on_the_next_tick() {
        let mut r = Rig::blocked(&[]);
        assert_eq!(r.state(), State::NoneWorks);
        assert_eq!(r.core.backoff_step, 1);
        let pauses = r.with(|w| w.pauses);
        r.with(|w| w.running = false);
        r.tick();
        assert_eq!(r.with(|w| w.starts), 2);
        assert_eq!(r.core.backoff_step, 0, "backoff reset");
        r.tick();
        assert!(r.with(|w| w.pauses) > pauses, "reselected at once");
    }

    #[test]
    fn offline_stops_all_handles_without_background_probes() {
        let mut r = Rig::blocked(&[FakeTtl]);
        r.with(|w| w.offline = true);
        r.bump(3, 0);
        r.tick();
        r.wait_out();
        assert_eq!(r.state(), State::Offline);
        assert!(lock(&r.shared.engine).is_none());
        assert_eq!(r.with(|w| w.strategy), Some(FakeTtl), "last known strategy");
        // Confirmed offline is idle; no more probes or starts until requested.
        let (pauses, probes) = r.with(|w| (w.pauses, w.probes));
        r.tick();
        assert_eq!(r.with(|w| w.pauses), pauses);
        assert_eq!(r.with(|w| w.probes), probes);
    }

    #[test]
    fn offline_without_a_known_strategy_stops_engine() {
        let mut r = Rig::new(Config::default(), |w| w.offline = true);
        r.core.startup();
        r.wait_out();
        assert_eq!(r.state(), State::Offline);
        assert!(lock(&r.shared.engine).is_none());
        assert_eq!(r.status().strategy, None);
    }

    #[test]
    fn one_dead_control_host_does_not_look_offline() {
        let mut r = Rig::new(Config::default(), |w| {
            w.blocked = true;
            w.working = vec![Disorder];
            w.dead = vec!["example.com".into()];
        });
        r.core.startup();
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.status().strategy, Some(Disorder));
        r.bump(3, 0);
        r.tick();
        assert_eq!(
            r.state(),
            State::Active,
            "the check passes on one control host"
        );
        // Both dead: now it is the network.
        r.with(|w| w.dead.push("www.microsoft.com".into()));
        r.step(10 * MIN);
        r.wait_out();
        assert_eq!(r.state(), State::Offline);
    }

    #[test]
    fn reachable_ip_transport_prevents_a_dns_failure_from_looking_offline() {
        let mut r = Rig::blocked(&[FakeTtl]);
        r.with(|w| {
            w.dead = vec!["example.com".into(), "www.microsoft.com".into()];
            w.transport_reachable = true;
        });
        r.bump(3, 0);
        r.tick();
        r.wait_out();
        assert_eq!(r.state(), State::NoneWorks);
        assert!(r.status().names_dead, "the panel says what is wrong");
        assert!(lock(&r.shared.engine).is_some());
        assert!(r.with(|w| w.paused));
        r.with(|w| w.dead.clear());
        for _ in 0..4 { r.tick(); }
        assert_eq!(r.state(), State::Active);
        assert!(!r.status().names_dead);
    }

    /// Two networks without a gateway address look the same but for the way out.
    #[test]
    fn another_way_out_is_another_network() {
        let mut r = Rig::new(Config::default(), |w| {
            w.netid = "asn:13335".to_owned();
            w.way = Some(1);
        });
        r.core.startup();
        let lookups = r.with(|w| w.isp_lookups);
        // Seen once: a VPN that is coming up.
        r.with(|w| w.way = Some(2));
        r.tick();
        r.with(|w| w.way = Some(1));
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), lookups);
        r.with(|w| w.way = Some(2));
        r.tick();
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), lookups + 1, "asked again who the provider is");
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), lookups + 1);
        // With a gateway address, that alone counts.
        r.with(|w| w.netid = NET_A.to_owned());
        r.tick();
        let lookups = r.with(|w| w.isp_lookups);
        r.with(|w| w.way = Some(3));
        for _ in 0..3 { r.tick(); }
        assert_eq!(r.with(|w| w.isp_lookups), lookups);
    }

    /// Sites that a new provider opens are known as open after a restart too.
    #[test]
    fn what_a_new_provider_opens_is_remembered() {
        let mut r = Rig::blocked(&[FakeTtl]);
        let mut sites = r.core.sites.clone();
        let (last, all) = (sites.len() - 1, sites[0].hosts.clone());
        assert!(!all.is_empty());
        sites[last].open_hosts.clear();
        sites[last].update_state(true);
        assert!(!r.core.cache.update_sites(NET_A, FakeTtl, &sites));
        r.core.sites = sites;
        let of = DnsSituation {
            netid: NET_A.to_owned(),
            provider: DnsProvider::Cloudflare,
            strategy: Some(FakeTtl),
            sites: r.core.sites.iter().map(|s| (s.id.clone(), s.hosts.clone())).collect(),
        };
        let row = || dns_rounds::Row { sites: vec![Seen::Open { connect_ms: 9 }; of.sites.len()], doh_ms: None };
        let rounds: Vec<Round> = (0..3).map(|_| [row(), row(), row()]).collect();
        r.core.next_partial_retry = Some(Duration::MAX);
        r.core.take_opened(&of, &rounds, 1);
        let entry = r.core.cache.get(NET_A).unwrap();
        assert!(entry.complete);
        assert_eq!(entry.sites, r.core.sites);
        assert_eq!(r.core.next_partial_retry, None);
    }

    #[test]
    fn mac_to_fallback_id_counts_only_after_two_ticks() {
        let mut r = Rig::blocked(&[FakeTtl]);
        assert_eq!(r.with(|w| w.isp_lookups), 1);
        r.with(|w| w.netid = "asn:13335".to_owned());
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 1, "one tick is not enough");
        assert_eq!(r.state(), State::Active);
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 2, "second tick: a real change");
        assert_eq!(r.core.netid, "asn:13335");
        // Coming back to a MAC counts at once.
        r.with(|w| w.netid = NET_B.to_owned());
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 3);
    }

    #[test]
    fn a_blip_to_a_fallback_id_is_forgotten() {
        let mut r = Rig::blocked(&[FakeTtl]);
        r.with(|w| w.netid = "unknown".to_owned());
        r.tick();
        r.with(|w| w.netid = NET_A.to_owned());
        r.tick();
        r.with(|w| w.netid = "unknown".to_owned());
        r.tick();
        r.with(|w| w.netid = NET_A.to_owned());
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 1, "never two in a row");
        // A different fallback id in between does not add up either.
        r.with(|w| w.netid = "unknown".to_owned());
        r.tick();
        r.with(|w| w.netid = "asn:1".to_owned());
        r.tick();
        assert_eq!(r.with(|w| w.isp_lookups), 1);
    }

    #[test]
    fn a_panic_in_the_worker_is_failed_and_recovers() {
        let mut r = Rig::blocked(&[Disorder]);
        r.with(|w| w.panic_netid = true);
        r.core.begin_wait();
        r.clock.advance(TICK);
        r.core.guarded(|c| c.tick());
        assert!(matches!(r.state(), State::Failed(_)), "{:?}", r.state());
        assert_eq!(r.with(|w| w.engine_drops), 1, "the engine was stopped");
        // Failed retries by itself after ten minutes.
        r.with(|w| w.panic_netid = false);
        r.core.begin_wait();
        r.clock.advance(9 * MIN);
        r.core.guarded(|c| c.tick());
        assert!(matches!(r.state(), State::Failed(_)));
        r.core.begin_wait();
        r.clock.advance(MIN);
        r.core.guarded(|c| c.tick());
        assert_eq!(r.state(), State::Active);
        assert_eq!(r.with(|w| w.starts), 2);
    }

    // ---- helpers and the real thread ----

    #[test]
    fn run_cancellable_returns_or_gives_up() {
        let flag = AtomicBool::new(false);
        assert_eq!(run_cancellable(&flag, SEC, || 7), Some(7));
        // Gives up at the deadline.
        let t = Instant::now();
        let r = run_cancellable(&flag, Duration::from_millis(60), || {
            std::thread::sleep(Duration::from_millis(400));
            1
        });
        assert_eq!(r, None);
        assert!(t.elapsed() < Duration::from_millis(300));
        // Gives up at once when cancelled.
        flag.store(true, Ordering::SeqCst);
        assert_eq!(run_cancellable(&flag, SEC, || 7), None);
    }

    struct Gated {
        entered: AtomicUsize,
        open: Mutex<bool>,
        cv: Condvar,
    }

    impl Gated {
        fn new() -> Arc<Gated> {
            Arc::new(Gated {
                entered: AtomicUsize::new(0),
                open: Mutex::new(false),
                cv: Condvar::new(),
            })
        }
        fn release(&self) {
            *lock(&self.open) = true;
            self.cv.notify_all();
        }
    }

    impl Prober for Gated {
        fn probe(&self, _host: &str, _t: Duration) -> ProbeResult {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let mut g = lock(&self.open);
            while !*g {
                g = self.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
            }
            OK
        }

        fn probe_large(&self, _host: &str, _t: Duration) -> ProbeResult {
            OK
        }
    }

    fn wait_for(mut f: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn stop_during_select_is_prompt() {
        let w = world(|w| {
            w.blocked = true;
            w.working = vec![Disorder];
        });
        let gate = Gated::new();
        let mut d = deps(&w, Arc::new(SystemClock::new()));
        d.prober = gate.clone();
        let sup = Supervisor::start(d, Config::default(), vec!["discord.com".into()]);
        // The selection is now blocked inside a probe that will not answer.
        assert!(wait_for(|| gate.entered.load(Ordering::SeqCst) > 0));
        assert!(wait_for(|| sup.status().state == State::Searching));
        let t = Instant::now();
        sup.stop();
        let took = t.elapsed();
        assert!(took < Duration::from_secs(2), "stop took {took:?}");
        assert_eq!(lock(&w).engine_drops, 1, "the engine was stopped");
        // Let the abandoned helper threads finish.
        gate.release();
    }

    #[test]
    fn supervisor_thread_runs_and_stops() {
        let w = world(|w| {
            w.blocked = true;
            w.working = vec![Disorder];
        });
        let sup = Supervisor::start(
            deps(&w, Arc::new(SystemClock::new())),
            Config::default(),
            vec!["discord.com".into()],
        );
        assert!(wait_for(|| sup.status().state == State::Active));
        assert_eq!(sup.status().strategy, Some(Disorder));
        // "Try again" is answered without waiting for the next tick.
        let probes = lock(&w).probes;
        sup.recheck();
        assert!(wait_for(|| lock(&w).probes > probes));
        assert!(wait_for(|| sup.status().state == State::Active));
        let t = Instant::now();
        sup.stop();
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(lock(&w).engine_drops, 1);
    }

    #[test]
    fn dropping_the_supervisor_stops_the_engine() {
        let w = world(|_| {});
        let sup = Supervisor::start(
            deps(&w, Arc::new(SystemClock::new())),
            Config::default(),
            vec![],
        );
        assert!(wait_for(|| sup.status().state == State::NotBlocked));
        drop(sup);
        assert_eq!(lock(&w).engine_drops, 1);
    }

    /// A prober that blocks (and counts the callers) while `hold` is set.
    struct Hold {
        inner: MockProber,
        hold: AtomicBool,
        entered: AtomicUsize,
    }

    impl Hold {
        fn new(w: &World) -> Arc<Hold> {
            Arc::new(Hold {
                inner: MockProber(Arc::clone(w)),
                hold: AtomicBool::new(false),
                entered: AtomicUsize::new(0),
            })
        }
    }

    impl Prober for Hold {
        fn probe(&self, host: &str, t: Duration) -> ProbeResult {
            if self.hold.load(Ordering::SeqCst) {
                self.entered.fetch_add(1, Ordering::SeqCst);
                while self.hold.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            self.inner.probe(host, t)
        }

        fn probe_large(&self, host: &str, t: Duration) -> ProbeResult {
            self.inner.probe_large(host, t)
        }
    }

    /// An ISP lookup that blocks while `hold` is set.
    struct HoldIsp {
        hold: AtomicBool,
        entered: AtomicUsize,
    }

    impl IspLookup for HoldIsp {
        fn lookup(&self, _c: &IspChoice) -> anyhow::Result<IspInfo> {
            self.entered.fetch_add(1, Ordering::SeqCst);
            while self.hold.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            anyhow::bail!("no network")
        }
    }

    fn blocked_world() -> World {
        world(|w| {
            w.blocked = true;
            w.working = vec![Disorder];
        })
    }

    /// A supervisor on a thread whose clock runs fast (a tick every millisecond of real time).
    fn fast_supervisor(w: &World, prober: Arc<dyn Prober + Send + Sync>) -> Supervisor {
        let mut d = deps(w, Arc::new(FakeClock::new()));
        d.prober = prober;
        Supervisor::start(d, Config::default(), vec!["discord.com".into()])
    }

    fn assert_stops_promptly(sup: Supervisor) {
        let t = Instant::now();
        sup.stop();
        let took = t.elapsed();
        assert!(took < Duration::from_secs(2), "stop took {took:?}");
    }

    #[test]
    fn stop_during_the_isp_lookup_is_prompt() {
        let w = blocked_world();
        let isp = Arc::new(HoldIsp {
            hold: AtomicBool::new(true),
            entered: AtomicUsize::new(0),
        });
        let mut d = deps(&w, Arc::new(SystemClock::new()));
        d.isp = isp.clone();
        let sup = Supervisor::start(d, Config::default(), vec!["discord.com".into()]);
        assert!(wait_for(|| isp.entered.load(Ordering::SeqCst) > 0));
        assert_eq!(sup.status().state, State::Starting);
        assert_stops_promptly(sup);
        assert_eq!(lock(&w).engine_drops, 1, "the engine was stopped");
        isp.hold.store(false, Ordering::SeqCst);
    }

    #[test]
    fn stop_during_a_confirming_check_is_prompt() {
        let w = blocked_world();
        let hold = Hold::new(&w);
        let sup = fast_supervisor(&w, hold.clone());
        assert!(wait_for(|| sup.status().state == State::Active));
        // The next periodic check (a few virtual minutes away) hangs inside its probes.
        hold.hold.store(true, Ordering::SeqCst);
        assert!(wait_for(|| hold.entered.load(Ordering::SeqCst) > 0));
        assert_stops_promptly(sup);
        assert_eq!(lock(&w).engine_drops, 1);
        hold.hold.store(false, Ordering::SeqCst);
    }

    #[test]
    fn stop_while_offline_is_prompt() {
        let w = blocked_world();
        let hold = Hold::new(&w);
        let sup = fast_supervisor(&w, hold.clone());
        assert!(wait_for(|| sup.status().state == State::Active));
        lock(&w).offline = true;
        assert!(wait_for(|| sup.status().state == State::Offline));
        // Confirmed loss has already dropped the engine and no new probe is scheduled.
        assert_stops_promptly(sup);
        assert_eq!(lock(&w).engine_drops, 1);
        hold.hold.store(false, Ordering::SeqCst);
    }

    #[test]
    fn a_panic_on_the_worker_thread_does_not_kill_it() {
        let w = blocked_world();
        let sup = fast_supervisor(&w, Arc::new(MockProber(Arc::clone(&w))));
        assert!(wait_for(|| sup.status().state == State::Active));
        lock(&w).panic_netid = true;
        assert!(wait_for(|| matches!(sup.status().state, State::Failed(_))));
        assert!(wait_for(|| lock(&w).engine_drops >= 1));
        // Ten virtual minutes later it tries again by itself.
        lock(&w).panic_netid = false;
        assert!(wait_for(|| sup.status().state == State::Active));
        assert!(lock(&w).starts >= 2);
        assert_stops_promptly(sup);
    }
}
