//! The worker between the panel and the engine: it owns the [`Supervisor`] and runs everything
//! that can block (start, stop, diagnostics) on one thread, so the UI thread never waits.
//!
//! The panel sends [`Cmd`]s and gets a [`View`] back whenever something changed. Commands only
//! change what is *wanted*; the worker then takes one step at a time towards it and looks at the
//! commands again after every step, so quick clicks collapse into the last wish.
//!
//! A supervisor cannot change its config, so a changed choice means stop and start again. While
//! connected that waits for [`Cmd::Apply`]: a choice is saved at once, and the connection goes on with
//! the settings it was made with (`Worker::applied`). What differs between the two is [`Waiting`].

use crate::auto::monitor::{self, RuntimeStatus, State, Supervisor};
use crate::auto::select::SiteResult;
use crate::compare::{Comparison, Stage};
use crate::config::{Config, DnsChoice, IspChoice, Mode, NetworkSettings, Preferences, StrategyChoice, ThemeChoice, Trouble};
use crate::diag;
use crate::engine::StrategyId;
use crate::health::DnsSeen;
use crate::method_scan::{self, MethodScan};
use crate::net::netid::{Link, LinkKind};
use crate::platform::autostart::NotInstalled;
use crate::scan::Found;
use crate::sites::{self, Site, SiteId};
use crate::speed::{self, Speed};
use crate::targets::SuffixSet;
use anyhow::Result;
use std::collections::{HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often a running supervisor is asked for its status.
const POLL: Duration = Duration::from_millis(500);
/// How often the network is looked at while profiles follow it.
pub const NETWORK_POLL: Duration = Duration::from_secs(5);

/// How often Windows is asked in a row whether the app starts with it when it does not say.
const AUTOSTART_TRIES: u32 = 5;

type OnEvent = dyn Fn(Event) + Send + Sync;
type OnProgress<'a> = &'a mut dyn FnMut(&diag::Progress);
type StartDeps = dyn Fn(&Config) -> (monitor::Deps, Vec<String>) + Send;
type Scan = dyn Fn(&str) -> Option<Vec<Found>> + Send + Sync;
type Compare = dyn Fn(
        &Config,
        Option<StrategyId>,
        &AtomicBool,
        &mut dyn FnMut(Stage, &Comparison),
    ) -> Option<Comparison>
    + Send;
type ScanMethods =
    dyn Fn(&Config, &AtomicBool, &mut dyn FnMut(method_scan::Step, &MethodScan)) -> Option<MethodScan> + Send;
type Measure = dyn Fn(
        &Config,
        Option<StrategyId>,
        &[&'static speed::Server],
        &AtomicBool,
        &mut dyn FnMut(speed::Step, &Speed),
    ) -> Option<Speed>
    + Send;
type SpeedServers = dyn Fn(&AtomicBool) -> Option<Vec<&'static speed::Server>> + Send;
type RunDiag = dyn Fn(&Config, Before, Arc<AtomicBool>, OnProgress<'_>) -> Result<PathBuf> + Send;

/// What a report tells about the time before it.
#[derive(Default)]
pub struct Before {
    /// What Secure DNS saw while connected.
    pub dns: Option<DnsSeen>,
    pub scan: Option<Arc<MethodScan>>,
    pub speed: Option<Arc<Speed>>,
}

/// What the worker needs from the outside: the real machine, or the preview's fakes.
pub struct Backend {
    /// Dependencies and target list for a new supervisor.
    pub start: Box<StartDeps>,
    /// Write a diagnostics report; must return soon after the flag is raised.
    pub diag: Box<RunDiag>,
    /// The connection test with the method that was in use, if any. `None` when the flag was raised.
    pub compare: Box<Compare>,
    /// Try every method on the enabled sites. `None` when the flag was raised.
    pub scan_methods: Box<ScanMethods>,
    /// Is "Measure my Internet" part of this build? See [`speed::OFFERED`].
    pub speed_offered: bool,
    /// Which measuring servers may be contacted now. Asked at each start of a measurement, while the
    /// connection is still as it was. May take some seconds; `None` when the flag was raised.
    pub speed_servers: Box<SpeedServers>,
    /// "Measure my Internet" with one of these servers and the method that was in use, if any. `None`
    /// when the flag was raised.
    pub measure: Box<Measure>,
    /// Ask a site which other addresses belong to it. May take some seconds.
    pub scan: Arc<Scan>,
    /// The network the PC is on, from local tables only.
    pub network: Box<dyn Fn() -> Option<Link> + Send>,
    /// How often [`Backend::network`] is asked.
    pub network_poll: Duration,
    pub config_path: PathBuf,
    /// Does the app start with Windows? Asked at the start and after a change that failed.
    pub autostart: Box<dyn Fn() -> Result<bool> + Send>,
    pub set_autostart: Box<dyn Fn(bool) -> Result<()> + Send>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Connect,
    Disconnect,
    /// Look for a working method again now.
    Retry,
    SetMode(Mode),
    SetMethod(StrategyChoice),
    SetDns(DnsChoice),
    SetNetworkSettings(NetworkSettings),
    SetPreferences(Preferences),
    SetTheme(ThemeChoice),
    SetCheckUpdates(bool),
    SetIsp(IspChoice),
    SetQuicBlock(bool),
    SetUdpFake(bool),
    UseProfile(String),
    /// A new profile with the settings in use.
    CreateProfile(String),
    /// Give the active profile this name.
    RenameProfile(String),
    /// Store the settings in use in the active profile.
    SaveProfile,
    /// Delete the active profile and go back to Default.
    DeleteProfile,
    /// Switch profiles with the network.
    SetAutoProfile(bool),
    /// The user's sites, the whole list.
    SetSites(Vec<Site>),
    /// Ask this site now which other addresses belong to it.
    Discover(SiteId),
    /// Start with Windows.
    SetAutostart(bool),
    /// Reconnect with everything that was changed since the connection was made.
    Apply,
    /// Go back to the settings the connection was made with.
    Discard,
    /// Compare the connection without the app, with Secure DNS, and with the method as well.
    Test,
    /// Try every method and show what each opens.
    ScanMethods,
    /// Measure speed, delay and lost tries without the app and with it.
    Measure,
    /// Write the full diagnostics report.
    Diagnose,
    Exit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Nothing runs.
    Off,
    /// Confirmed Internet loss stopped the engine and DNS. A new Connect is required.
    InternetLost,
    /// A supervisor runs.
    On(State),
    /// Stopping; `restart` when it starts again right after with new choices.
    Stopping { restart: bool },
    /// Diagnostics are running.
    Diag { step: usize, total: usize },
    /// The connection test is at this stage.
    Testing(Stage),
    /// The methods are being tried.
    Scanning(method_scan::Step),
    /// The Internet is being measured.
    Measuring(speed::Step),
}

/// A one-line message from the last action, shown until the next command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    TestDone,
    TestCancelled,
    ScanDone,
    ScanCancelled,
    /// It ended before everything was measured; the page says why.
    ScanStopped,
    MeasureDone,
    MeasureCancelled,
    /// It ended before both sides were measured; the page says why.
    MeasureStopped,
    /// Every measuring server has been stopped; nothing was contacted.
    MeasureOff,
    ReportSaved,
    ReportCancelled,
    ReportFailed(String),
    NotSaved,
    /// The settings file could not be used, or not all of it.
    Settings(Trouble),
    InvalidDns,
    /// A site was asked for more addresses; this many new ones wait for review.
    Discovered(usize),
    /// The site did not answer.
    DiscoverFailed,
    /// "Start with Windows" could not be changed.
    AutostartFailed,
    /// Start with Windows was asked of a copy that is not installed.
    NotInstalled,
    Profile(ProfileNews, String),
    ProfileRefused(&'static str),
    /// Connected again with this many changes.
    Applied(usize),
    /// The user connected and a method is at work: connections made before stay blocked.
    Reopen,
}

/// The changes that wait for [`Cmd::Apply`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Waiting {
    pub mode: bool,
    pub method: bool,
    pub isp: bool,
    pub dns: bool,
    pub quic: bool,
    pub udp: bool,
    /// Sites that were switched, added, removed, or lost an address.
    pub sites: Vec<SiteId>,
}

impl Waiting {
    fn between(old: &Config, new: &Config) -> Waiting {
        let mut sites = Vec::new();
        if old.sites != new.sites {
            let find = |list: &'_ [Site], id: &SiteId| list.iter().position(|s| s.id() == *id);
            for site in &new.sites {
                let before = find(&old.sites, &site.id()).map(|i| &old.sites[i]);
                if needs_reconnect(before, Some(site)) {
                    sites.push(site.id());
                }
            }
            for site in &old.sites {
                if find(&new.sites, &site.id()).is_none() && needs_reconnect(Some(site), None) {
                    sites.push(site.id());
                }
            }
        }
        Waiting {
            mode: old.mode != new.mode,
            method: old.strategy != new.strategy,
            isp: old.isp != new.isp,
            dns: old.dns != new.dns,
            quic: old.quic_block != new.quic_block,
            udp: old.udp_fake != new.udp_fake,
            sites,
        }
    }

    pub fn count(&self) -> usize {
        [self.mode, self.method, self.isp, self.dns, self.quic, self.udp].into_iter().filter(|b| *b).count()
            + self.sites.len()
    }
}

/// What happened to the profile of a [`Note::Profile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileNews {
    Used,
    /// Switched to because the PC is on its network.
    Detected,
    Created,
    Renamed,
    Saved,
    Deleted,
}

/// Everything the panel shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub phase: Phase,
    pub network: NetworkSettings,
    pub preferences: Preferences,
    pub sites: Vec<Site>,
    /// How many [`Cmd::SetSites`] this list has taken over. Fewer than were sent means that it is
    /// older than what the user sees.
    pub lists_taken: u32,
    /// What the last search found for each site; empty while there is nothing valid to show.
    pub results: Vec<SiteResult>,
    /// The site that is being asked for more addresses on the user's wish.
    pub discovering: Option<SiteId>,
    pub autostart: bool,
    /// How many [`Cmd::SetAutostart`] have been dealt with. Fewer than were sent means that
    /// `autostart` is older than what the user chose.
    pub autostart_taken: u32,
    /// The strategy in use, when there is one to show.
    pub strategy: Option<StrategyId>,
    pub runtime: RuntimeStatus,
    /// The last connection test; while one runs, what it has found so far. Gone when a choice
    /// changed that it depends on.
    pub comparison: Option<Arc<Comparison>>,
    /// The last Scan; while one runs, what it has found so far. It stays when the method changes,
    /// and goes when the sites, the mode, Secure DNS or the network do.
    pub method_scan: Option<Arc<MethodScan>>,
    /// The last "Measure my Internet"; while it runs, what it has found so far. Gone with the
    /// settings and the network it was made with.
    pub speed: Option<Arc<Speed>>,
    pub note: Option<Note>,
    /// Goes up with every note, so the same one twice is news twice.
    pub note_count: u32,
    pub profiles: Vec<String>,
    pub active_profile: String,
    /// The settings in use are not what the active profile holds.
    pub profile_changed: bool,
    pub auto_profile: bool,
    /// The network the PC is on; known only while profiles follow it.
    pub link: Option<LinkKind>,
    /// The last custom DNS address.
    pub custom_dns: Option<String>,
    pub waiting: Waiting,
    /// What the connection runs with, while something waits.
    pub used: Option<(NetworkSettings, Vec<Site>)>,
    /// The changes are being applied now.
    pub applying: bool,
}

impl View {
    /// The same with the settings the connection runs with: what is said about the connection must
    /// not go by a choice that is not in use yet.
    pub fn running(&self) -> std::borrow::Cow<'_, View> {
        match &self.used {
            None => std::borrow::Cow::Borrowed(self),
            Some((network, sites)) => {
                std::borrow::Cow::Owned(View { network: network.clone(), sites: sites.clone(), ..self.clone() })
            }
        }
    }
}

/// What the worker tells the UI. Sent from the worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Changed(Box<View>),
    /// The diagnostics report is ready.
    Report(PathBuf),
    /// Everything is stopped; the process may exit.
    Stopped,
    /// The worker panicked. Its engine is stopped, and no command works any more.
    Crashed,
}

/// Handle used by the UI thread. No call blocks.
pub struct Controller {
    tx: mpsc::Sender<Request>,
    /// The flags of the last test or report that was asked for.
    job: Mutex<Option<Arc<JobFlags>>>,
    speed_offered: bool,
}

#[derive(Default)]
struct JobFlags {
    cancel: Arc<AtomicBool>,
    done: AtomicBool,
}

/// The worker's side of a job. Dropping it, for whatever reason, marks the job as done.
struct Ticket(Arc<JobFlags>);

impl Ticket {
    fn cancelled(&self) -> bool {
        self.0.cancel.load(Ordering::SeqCst)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.0.done.store(true, Ordering::SeqCst);
    }
}

enum Request {
    Command(Cmd),
    Job(Job, Ticket),
}

/// Work that needs the engine stopped. The connection comes back after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Job {
    Report,
    Test,
    Scan,
    Measure,
}

impl Controller {
    pub fn start(
        backend: Backend,
        on_event: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Controller> {
        let (tx, rx) = mpsc::channel();
        let on_event: Arc<OnEvent> = Arc::new(on_event);
        let on_crash = Arc::clone(&on_event);
        let (mut cfg, trouble) = Config::load(&backend.config_path);
        cfg.prepare_profiles();
        let worker = Worker {
            cfg,
            trouble,
            backend,
            on_event,
            sup: None,
            scan: None,
            asked: HashSet::new(),
            discover: VecDeque::new(),
            want: false,
            restart: false,
            applied: None,
            keep_sites: None,
            applying: None,
            remind: false,
            job: None,
            speed_servers: None,
            last_method: None,
            last_dns: None,
            comparison: None,
            method_scan: None,
            speed: None,
            network_looked: None,
            phase: Phase::Off,
            note: None,
            note_count: 0,
            lists_taken: 0,
            link: None,
            link_seen: None,
            link_asked: None,
            shown: None,
            worked: false,
            autostart: false,
            autostart_unknown: None,
            autostart_silent: 0,
            autostart_taken: 0,
        };
        let speed_offered = worker.backend.speed_offered;
        std::thread::Builder::new()
            .name("karasu-control".into())
            .spawn(move || {
                // Unwinding drops the worker and with it the supervisor, which stops the engine.
                // The receiver goes too, so later commands are refused instead of lost.
                if catch_unwind(AssertUnwindSafe(move || worker.run(&rx))).is_err() {
                    on_crash(Event::Crashed);
                }
            })?;
        Ok(Controller { tx, job: Mutex::new(None), speed_offered })
    }

    /// Returns false when the worker is gone (it crashed); its engine is stopped then.
    ///
    /// A test or report asked for while another one runs changes nothing: the buttons are off
    /// then, but a second click can be faster than the panel. One that was cancelled and is still
    /// ending does not count.
    pub fn send(&self, cmd: Cmd) -> bool {
        // Each request has its own flags. A new test cannot clear an older cancellation.
        let mut current = self.job.lock().unwrap_or_else(PoisonError::into_inner);
        let request = match cmd {
            // Not part of this build: nothing happens.
            Cmd::Measure if !self.speed_offered => return true,
            Cmd::Diagnose | Cmd::Test | Cmd::ScanMethods | Cmd::Measure => {
                let busy = |j: &Arc<JobFlags>| {
                    !j.done.load(Ordering::SeqCst) && !j.cancel.load(Ordering::SeqCst)
                };
                if current.as_ref().is_some_and(busy) {
                    return true;
                }
                let flags = Arc::new(JobFlags::default());
                *current = Some(Arc::clone(&flags));
                let job = match cmd {
                    Cmd::Test => Job::Test,
                    Cmd::ScanMethods => Job::Scan,
                    Cmd::Measure => Job::Measure,
                    _ => Job::Report,
                };
                Request::Job(job, Ticket(flags))
            }
            Cmd::Exit => {
                if let Some(job) = current.as_ref() {
                    job.cancel.store(true, Ordering::SeqCst);
                }
                Request::Command(cmd)
            }
            _ => Request::Command(cmd),
        };
        self.tx.send(request).is_ok()
    }

    pub fn cancel_diag(&self) {
        if let Some(job) = self.job.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            job.cancel.store(true, Ordering::SeqCst);
        }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.cancel_diag();
    }
}

impl Job {
    fn cancelled(self) -> Note {
        match self {
            Job::Report => Note::ReportCancelled,
            Job::Test => Note::TestCancelled,
            Job::Scan => Note::ScanCancelled,
            Job::Measure => Note::MeasureCancelled,
        }
    }
}

struct PendingScan {
    site: SiteId,
    /// The user asked for it: it does not need a connection, and its end is reported.
    wanted: bool,
    answer: mpsc::Receiver<Option<Vec<Found>>>,
}

struct Worker {
    backend: Backend,
    on_event: Arc<OnEvent>,
    cfg: Config,
    /// What was wrong with the settings file at the start.
    trouble: Option<Trouble>,
    sup: Option<Supervisor>,
    /// The site that is being asked for its addresses, and where the answer arrives. A run that
    /// is no longer wanted is left to end by itself; it has its own time limit.
    scan: Option<PendingScan>,
    /// Sites asked during this connection; one that did not answer is asked again in the next.
    asked: HashSet<SiteId>,
    /// Sites the user wants asked, in order.
    discover: VecDeque<SiteId>,
    /// The user wants to be connected.
    want: bool,
    /// The connection is to be made anew with the settings of now.
    restart: bool,
    /// The settings the connection was made with. Kept while a job interrupts it.
    applied: Option<Config>,
    /// The next connection is made with these sites, not with those of the list.
    keep_sites: Option<Vec<Site>>,
    /// That many changes are being applied.
    applying: Option<usize>,
    /// The user pressed Connect, and [`Note::Reopen`] was not said for it yet.
    remind: bool,
    /// A test or a report was asked for.
    job: Option<(Job, Ticket)>,
    /// The servers the measurement that was asked for may use.
    speed_servers: Option<Vec<&'static speed::Server>>,
    /// The method that was in use when the engine was stopped for a job.
    last_method: Option<StrategyId>,
    /// What Secure DNS saw in the last connection.
    last_dns: Option<DnsSeen>,
    comparison: Option<Arc<Comparison>>,
    /// The last Scan, the settings it was made with, and the network.
    method_scan: Option<(Arc<MethodScan>, Config, Option<Link>)>,
    /// The last measurement of the Internet, in the same way.
    speed: Option<(Arc<Speed>, Config, Option<Link>)>,
    /// When the network was last held against that of the Scan and the measurement.
    network_looked: Option<Instant>,
    /// What to show while there is no supervisor.
    phase: Phase,
    note: Option<Note>,
    note_count: u32,
    lists_taken: u32,
    /// The network profiles were last matched against.
    link: Option<Link>,
    /// Another one, seen once; it counts when it is seen again.
    link_seen: Option<Link>,
    link_asked: Option<Instant>,
    shown: Option<View>,
    /// The connection has worked since the last test.
    worked: bool,
    autostart: bool,
    /// When Windows did not say whether the app starts with it; it is asked again.
    autostart_unknown: Option<Instant>,
    /// How often in a row Windows did not say.
    autostart_silent: u32,
    autostart_taken: u32,
}

impl Worker {
    fn run(mut self, rx: &mpsc::Receiver<Request>) {
        self.refresh();
        self.ask_autostart();
        if let Some(trouble) = self.trouble {
            self.say(Note::Settings(trouble));
            // Before anything else has something to say.
            self.refresh();
        }
        loop {
            self.detach_offline();
            self.report_applied();
            self.remind_to_reopen();
            if self.autostart_unknown.is_some_and(|t| t.elapsed() >= self.backend.network_poll) {
                self.ask_autostart();
            }
            self.follow_network();
            if self.network_looked.is_none_or(|t| t.elapsed() >= self.backend.network_poll) {
                self.network_looked = Some(Instant::now());
                self.forget_results_of_another_network();
            }
            self.scan_sites();
            self.refresh();
            let first = if self.pending() {
                None
            } else if self.sup.is_some() || self.scan.is_some() {
                match rx.recv_timeout(POLL) {
                    Ok(c) => Some(c),
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => Some(Request::Command(Cmd::Exit)),
                }
            } else if self.cfg.auto_profile || self.autostart_unknown.is_some() || self.method_scan.is_some() || self.speed.is_some() {
                match rx.recv_timeout(self.backend.network_poll) {
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    c => Some(c.unwrap_or(Request::Command(Cmd::Exit))),
                }
            } else {
                Some(rx.recv().unwrap_or(Request::Command(Cmd::Exit)))
            };
            for request in first.into_iter().chain(rx.try_iter()) {
                match request {
                    Request::Command(Cmd::Exit) => {
                        self.stop(false);
                        (self.on_event)(Event::Stopped);
                        return;
                    }
                    Request::Command(cmd) => self.accept(cmd),
                    Request::Job(job, ticket) => {
                        self.note = None;
                        self.job = Some((job, ticket));
                        // Each measurement asks anew.
                        self.speed_servers = None;
                    }
                }
            }
            self.step();
        }
    }

    fn ask_autostart(&mut self) {
        match (self.backend.autostart)() {
            Ok(on) => {
                self.autostart = on;
                self.autostart_unknown = None;
                self.autostart_silent = 0;
            }
            Err(_) => {
                self.autostart_silent += 1;
                self.autostart_unknown = (self.autostart_silent < AUTOSTART_TRIES).then(Instant::now);
            }
        }
    }

    /// Is there a step to take without waiting for a command?
    fn pending(&self) -> bool {
        self.job.is_some() || self.restart || self.want != self.sup.is_some()
    }

    fn detach_offline(&mut self) {
        if self.sup.as_ref().is_some_and(|sup| sup.status().state == State::Offline) {
            if let Some(sup) = self.sup.take() { sup.stop(); }
            // The engine went with the Internet, so this connection's lookups are not known; those
            // of an earlier one must not pass for them.
            self.last_dns = None;
            self.want = false;
            self.restart = false;
            self.let_go();
            self.applying = None;
            self.phase = Phase::InternetLost;
        }
    }

    // ---- changes that wait ----

    /// The settings of the connection, while there is one. One that is about to be made anew holds
    /// nothing back.
    fn held(&self) -> Option<&Config> {
        self.applied.as_ref().filter(|_| self.want && !self.restart)
    }

    /// What a test or report is about.
    fn in_use(&self) -> &Config {
        self.held().unwrap_or(&self.cfg)
    }

    fn waiting(&self) -> Waiting {
        self.held().map_or_else(Waiting::default, |old| Waiting::between(old, &self.cfg))
    }

    /// The connection is over. A test of it does not speak for settings that were changed since,
    /// and one that could not start the engine says nothing any more once a connection did.
    fn let_go(&mut self) {
        self.keep_sites = None;
        let changed = self.applied.take().is_some_and(|old| Waiting::between(&old, &self.cfg).count() > 0);
        let disproved = std::mem::take(&mut self.worked)
            && self.comparison.as_ref().is_some_and(|c| c.engine_error.is_some());
        if changed || disproved {
            self.comparison = None;
        }
    }

    /// Let the connection have what needs no new one: new addresses, titles, suggestions, and sites
    /// that are off. The other sites stay in it as they were.
    fn go_live(&mut self) {
        if self.held().is_none() {
            return;
        }
        let Some(applied) = &mut self.applied else {
            return;
        };
        let mut old: Vec<Option<Site>> = std::mem::take(&mut applied.sites).into_iter().map(Some).collect();
        let before = sites::targets(&Config { sites: old.iter().flatten().cloned().collect(), ..applied.clone() });
        for site in &self.cfg.sites {
            let same = old.iter_mut().find(|s| s.as_ref().is_some_and(|s| s.id() == site.id()));
            let was = same.and_then(Option::take);
            if !needs_reconnect(was.as_ref(), Some(site)) {
                applied.sites.push(site.clone());
            } else {
                applied.sites.extend(was);
            }
        }
        // What was removed from the list, at its old place.
        for (i, gone) in old.into_iter().enumerate() {
            if let Some(site) = gone.filter(|s| needs_reconnect(Some(s), None)) {
                applied.sites.insert(i.min(applied.sites.len()), site);
            }
        }
        let now = sites::targets(applied);
        if now != before {
            if let Some(sup) = &self.sup {
                sup.set_targets(now);
            }
        }
    }

    fn apply(&mut self) {
        let n = self.waiting().count();
        if n > 0 {
            self.applying = Some(n);
            self.keep_sites = None;
            self.restart = true;
            self.comparison = None;
        }
    }

    fn discard(&mut self) {
        let Some(old) = self.held().cloned() else {
            return;
        };
        self.cfg.apply_network_settings(old.network_settings());
        let mut now = std::mem::take(&mut self.cfg.sites);
        self.cfg.sites = old
            .sites
            .into_iter()
            .map(|was| {
                let Some(i) = now.iter().position(|s| s.id() == was.id()) else {
                    return was;
                };
                let mut site = now.swap_remove(i);
                if needs_reconnect(Some(&was), Some(&site)) {
                    site.back_to(&was);
                }
                site
            })
            .collect();
        self.go_live();
        self.save();
    }

    /// Say it once the connection is there again.
    fn report_applied(&mut self) {
        let Some(n) = self.applying.filter(|_| !self.restart) else {
            return;
        };
        match self.sup.as_ref().map(|s| s.status().state) {
            Some(State::Active | State::NotBlocked) => self.say(Note::Applied(n)),
            Some(State::NoneWorks | State::Failed(_) | State::Waiting | State::Offline) => {}
            None if !self.want => {}
            _ => return,
        }
        self.applying = None;
    }

    /// Once for each Connect, when a method is at work. Not when the app connects again by itself.
    fn remind_to_reopen(&mut self) {
        if !self.remind {
            return;
        }
        match self.sup.as_ref().map(|s| s.status().state) {
            _ if !self.want => self.remind = false,
            Some(State::Active) => {
                self.remind = false;
                self.say(Note::Reopen);
            }
            Some(State::NotBlocked) => self.remind = false,
            _ => {}
        }
    }

    fn say(&mut self, note: Note) {
        self.note = Some(note);
        self.note_count = self.note_count.wrapping_add(1);
    }

    /// Switch to the profile that belongs to the network the PC is on. Only a change of network
    /// does that, so what the user picks holds until then.
    fn follow_network(&mut self) {
        if !self.cfg.auto_profile {
            self.link = None;
            self.link_seen = None;
            self.link_asked = None;
            return;
        }
        if self.link_asked.is_some_and(|t| t.elapsed() < self.backend.network_poll) {
            return;
        }
        self.link_asked = Some(Instant::now());
        // Without an answer (a VPN, a network that is coming up) everything stays as it is.
        let Some(now) = (self.backend.network)() else {
            self.link_seen = None;
            return;
        };
        if self.link.as_ref().is_some_and(|l| l.id == now.id) {
            self.link_seen = None;
            return;
        }
        // The first look counts at once, so a start connects with the right profile.
        if self.link.is_some() && self.link_seen.as_ref() != Some(&now) {
            self.link_seen = Some(now);
            return;
        }
        self.link_seen = None;
        let profile = self.cfg.profile_of(&now.id).map(str::to_owned);
        self.link = Some(now);
        if let Some(name) = profile.filter(|p| *p != self.cfg.active_profile) {
            tracing::info!("the network has a profile of its own; switching to it");
            self.profile(ProfileNews::Detected, |c| c.use_profile(&name));
        }
    }

    /// Do something to the profiles; `f` returns whether the engine settings changed.
    fn profile(&mut self, news: ProfileNews, f: impl FnOnce(&mut Config) -> Result<bool, &'static str>) {
        let before = self.cfg.active_profile.clone();
        match f(&mut self.cfg) {
            Err(why) => self.say(Note::ProfileRefused(why)),
            Ok(changed) => {
                // A profile is used at once, also when its settings were chosen by hand just before
                // and wait.
                let used = matches!(news, ProfileNews::Used | ProfileNews::Detected | ProfileNews::Deleted);
                let behind = self.held().is_some_and(|c| c.network_settings() != self.cfg.network_settings());
                let restart = changed || used && behind;
                let deleted = news == ProfileNews::Deleted;
                if self.cfg.auto_profile && matches!(news, ProfileNews::Used | ProfileNews::Created) {
                    // The network of this moment, not the last one seen; without one nothing is bound.
                    if let Some(link) = (self.backend.network)() {
                        self.cfg.bind_network(&link.id);
                        self.link = Some(link);
                        self.link_seen = None;
                    }
                }
                if restart {
                    // A profile says nothing about the sites; those that wait go on waiting.
                    self.keep_sites = self.held().map(|c| c.sites.clone()).or(self.keep_sites.take());
                    self.restart = true;
                    self.comparison = None;
                }
                let name = if deleted { before } else { self.cfg.active_profile.clone() };
                self.say(Note::Profile(news, name));
                self.save();
            }
        }
    }

    fn accept(&mut self, cmd: Cmd) {
        self.note = None;
        match cmd {
            Cmd::Connect => {
                self.detach_offline();
                self.remind |= !self.want;
                self.want = true;
            }
            Cmd::Disconnect => self.want = false,
            Cmd::Apply => self.apply(),
            Cmd::Discard => self.discard(),
            // A connection that failed is not tried again with what the user has replaced.
            Cmd::Retry if self.waiting().count() > 0 && self.failed() => self.apply(),
            Cmd::Retry => {
                if let Some(s) = &self.sup {
                    s.recheck();
                }
            }
            Cmd::SetMode(m) => self.change(|c| std::mem::replace(&mut c.mode, m) != m),
            Cmd::SetMethod(m) => self.change(|c| std::mem::replace(&mut c.strategy, m) != m),
            Cmd::SetDns(d) => {
                if valid_dns(&d) {
                    self.change(|c| {
                        let changed = std::mem::replace(&mut c.dns, d.clone()) != d;
                        c.remember_custom_dns();
                        changed
                    });
                } else { self.say(Note::InvalidDns); }
            }
            Cmd::SetNetworkSettings(settings) => {
                if valid_dns(&settings.dns) { self.change(|c| c.apply_network_settings(settings)); }
                else { self.say(Note::InvalidDns); }
            }
            Cmd::SetPreferences(preferences) => self.prefer(preferences),
            // One at a time, so a click made while the worker was busy does not undo another.
            Cmd::SetTheme(theme) => self.prefer(Preferences { theme, ..self.cfg.preferences }),
            Cmd::SetCheckUpdates(on) => {
                self.prefer(Preferences { auto_check_updates: on, ..self.cfg.preferences });
            }
            Cmd::SetIsp(isp) => self.change(|c| std::mem::replace(&mut c.isp, isp.clone()) != isp),
            Cmd::SetQuicBlock(on) => self.change(|c| std::mem::replace(&mut c.quic_block, on) != on),
            Cmd::SetUdpFake(on) => self.change(|c| std::mem::replace(&mut c.udp_fake, on) != on),
            Cmd::UseProfile(name) => self.profile(ProfileNews::Used, |c| c.use_profile(&name)),
            Cmd::CreateProfile(name) => self.profile(ProfileNews::Created, |c| c.create_profile(&name).map(|()| false)),
            Cmd::RenameProfile(name) => self.profile(ProfileNews::Renamed, |c| c.rename_profile(&name).map(|()| false)),
            Cmd::SaveProfile => self.profile(ProfileNews::Saved, |c| {
                c.save_profile();
                Ok(false)
            }),
            Cmd::DeleteProfile => self.profile(ProfileNews::Deleted, Config::delete_profile),
            Cmd::SetAutoProfile(on) => {
                if self.cfg.auto_profile != on {
                    self.cfg.auto_profile = on;
                    // What is in use now belongs to this network from here on.
                    self.link = if on { (self.backend.network)() } else { None };
                    self.link_asked = on.then(Instant::now);
                    if let Some(link) = &self.link {
                        self.cfg.bind_network(&link.id);
                    }
                    self.save();
                }
            }
            Cmd::SetSites(s) => self.set_sites(s),
            Cmd::Discover(id) => {
                if let Some(scan) = self.scan.as_mut().filter(|s| s.site == id) {
                    scan.wanted = true;
                } else if !self.discover.contains(&id) {
                    self.discover.push_back(id);
                }
            }
            Cmd::SetAutostart(on) => {
                if let Err(e) = (self.backend.set_autostart)(on) {
                    tracing::error!("cannot change the start with Windows: {e:#}");
                    self.say(if e.is::<NotInstalled>() {
                        Note::NotInstalled
                    } else {
                        Note::AutostartFailed
                    });
                    // What is true now, also after a failure half way. If Windows does not tell,
                    // what was true before stands: "off" would be a guess.
                    self.ask_autostart();
                } else {
                    // Verified already; asking Windows once more only takes time.
                    self.autostart = on;
                    self.autostart_unknown = None;
                    self.autostart_silent = 0;
                }
                self.autostart_taken = self.autostart_taken.wrapping_add(1);
            }
            Cmd::Diagnose | Cmd::Test | Cmd::ScanMethods | Cmd::Measure => unreachable!("these requests carry a cancellation flag"),
            Cmd::Exit => {} // handled by `run`
        }
    }

    fn prefer(&mut self, preferences: Preferences) {
        if self.cfg.preferences != preferences {
            self.cfg.preferences = preferences;
            self.save();
        }
    }

    fn failed(&self) -> bool {
        self.sup.as_ref().is_some_and(|s| matches!(s.status().state, State::Failed(_)))
    }

    /// Take a choice and save it. A connection that is there keeps what it was made with.
    fn change(&mut self, f: impl FnOnce(&mut Config) -> bool) {
        if !f(&mut self.cfg) {
            return;
        }
        self.save();
        if self.held().is_none() {
            self.comparison = None;
        }
    }

    fn save(&mut self) {
        if self.trouble == Some(Trouble::Unread) {
            // What the user had is still in there.
            self.say(Note::Settings(Trouble::Unread));
            return;
        }
        if let Err(e) = self.cfg.save(&self.backend.config_path) {
            tracing::error!("cannot save the config: {e:#}");
            self.say(Note::NotSaved);
        }
    }

    /// Take over the edited list. A connection gets at once what it can take as it is; the rest waits.
    fn set_sites(&mut self, mut list: Vec<Site>) {
        self.lists_taken = self.lists_taken.wrapping_add(1);
        sites::keep_discoveries(&mut list, &self.cfg.sites);
        if self.cfg.sites == list {
            return;
        }
        let (old_exam, old) = (sites::exam(&self.cfg), sites::targets(&self.cfg));
        self.cfg.sites = list;
        self.save();
        if self.held().is_some() {
            self.go_live();
        } else if sites::exam(&self.cfg) != old_exam || !covers(&sites::targets(&self.cfg), &old) {
            self.comparison = None;
        }
    }

    /// Ask sites for their other addresses, one after the other: those the user asked for, and
    /// while connected those the catalogue does not know. What they name waits for approval.
    fn scan_sites(&mut self) {
        if self.sup.is_none() {
            self.asked.clear();
            if self.scan.as_ref().is_some_and(|s| !s.wanted) {
                self.scan = None;
            }
        }
        if let Some(scan) = &self.scan {
            let found = match scan.answer.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Ok(found) => found,
                Err(mpsc::TryRecvError::Disconnected) => None,
            };
            let wanted = scan.wanted;
            let site = self.cfg.sites.iter_mut().find(|s| s.id() == scan.site);
            self.scan = None;
            match (site, found) {
                (Some(site), Some(found)) => {
                    let before = site.discovery_candidates().len();
                    site.scan_done(found);
                    let new = site.discovery_candidates().len() - before;
                    tracing::info!("a site named {new} more addresses for review");
                    self.save();
                    self.go_live();
                    if wanted && !matches!(self.note, Some(Note::NotSaved | Note::Settings(_))) {
                        self.say(Note::Discovered(new));
                    }
                }
                (Some(_), None) if wanted => self.say(Note::DiscoverFailed),
                _ => {}
            }
        }
        while let Some(id) = self.discover.pop_front() {
            if let Some(site) = self.cfg.sites.iter().find(|s| s.id() == id) {
                let host = site.discovery_host();
                self.asked.insert(id.clone());
                self.start_scan(id, host, true);
                return;
            }
        }
        let settled = |s: &Supervisor| matches!(s.status().state, State::Active | State::NotBlocked);
        if !self.sup.as_ref().is_some_and(settled) {
            return;
        }
        // Not one that the connection does not have yet.
        let waiting = self.waiting().sites;
        let next = self
            .cfg
            .sites
            .iter()
            .filter(|s| s.any_on() && !waiting.contains(&s.id()))
            .filter_map(|s| s.to_scan().map(|name| (s.id(), name.to_owned())))
            .find(|(id, _)| !self.asked.contains(id));
        if let Some((id, host)) = next {
            self.asked.insert(id.clone());
            self.start_scan(id, host, false);
        }
    }

    fn start_scan(&mut self, site: SiteId, host: String, wanted: bool) {
        let (tx, answer) = mpsc::channel();
        let scan = Arc::clone(&self.backend.scan);
        let spawned = std::thread::Builder::new()
            .name("karasu-scan".into())
            .spawn(move || {
                let _ = tx.send(scan(&host));
            });
        if spawned.is_ok() {
            self.scan = Some(PendingScan { site, wanted, answer });
        } else if wanted {
            self.say(Note::DiscoverFailed);
        }
    }

    /// One step towards what is wanted.
    fn step(&mut self) {
        if let Some((job, _)) = self.job.take_if(|(_, ticket)| ticket.cancelled()) {
            self.last_method = None;
            self.say(job.cancelled());
        }
        if self.job.is_some() {
            // The connection may have been lost since the last look.
            self.detach_offline();
        }
        if matches!(self.job, Some((Job::Measure, _))) && self.speed_servers.is_none() {
            self.ask_speed_servers();
        }
        if self.sup.is_some() {
            if self.job.is_some() || self.restart || !self.want {
                self.stop(self.want && self.job.is_none());
            }
        } else if let Some((job, ticket)) = self.job.take() {
            // A lost connection stays one: the job does not turn it into "never connected".
            let before = if self.phase == Phase::InternetLost {
                Phase::InternetLost
            } else {
                Phase::Off
            };
            match job {
                Job::Report => self.run_diag(&ticket.0.cancel),
                Job::Test => self.run_test(&ticket.0.cancel),
                Job::Scan => self.run_scan(&ticket.0.cancel),
                Job::Measure => self.run_measure(&ticket.0.cancel),
            }
            // Before the panel hears that it is over and offers the buttons again.
            drop(ticket);
            self.shown = None;
            self.phase = before;
            self.last_method = None;
        } else {
            let fresh = std::mem::take(&mut self.restart);
            if !self.want {
                self.let_go();
                self.applying = None;
            }
            if self.want {
                self.connect(fresh);
            } else if self.phase != Phase::InternetLost {
                // Also when the wish changed during the stop for a restart.
                self.phase = Phase::Off;
            }
        }
    }

    /// `fresh`: with the settings of now. Otherwise a connection that was only interrupted comes back
    /// as it was.
    fn connect(&mut self, fresh: bool) {
        let mut cfg = self.applied.take().filter(|_| !fresh).unwrap_or_else(|| self.cfg.clone());
        if let Some(sites) = self.keep_sites.take().filter(|_| fresh) {
            cfg.sites = sites;
        }
        tracing::info!(
            "connect: mode={:?} method={:?} secure_dns={}",
            cfg.mode,
            cfg.strategy,
            cfg.dns != DnsChoice::Off
        );
        self.forget_results_of_another_network();
        let (deps, targets) = (self.backend.start)(&cfg);
        self.sup = Some(Supervisor::start(deps, cfg.clone(), targets));
        self.applied = Some(cfg);
        // The list may have been edited on the way here.
        self.go_live();
        self.phase = Phase::Off;
    }

    /// Before the engine is stopped for a measurement: which servers may it contact? The connection
    /// is left as it is meanwhile, and stays so when there is none or the user cancels.
    fn ask_speed_servers(&mut self) {
        let Some((_, ticket)) = &self.job else { return };
        let cancel = Arc::clone(&ticket.0.cancel);
        let base = self.view();
        (self.on_event)(Event::Changed(Box::new(View { phase: Phase::Measuring(speed::FIRST), speed: None, ..base })));
        self.shown = None;
        let servers = (self.backend.speed_servers)(&cancel);
        let cancelled = cancel.load(Ordering::SeqCst);
        match servers {
            Some(servers) if !cancelled && !servers.is_empty() => {
                self.speed_servers = Some(servers);
                return;
            }
            Some(_) if !cancelled => {
                tracing::info!("measuring the Internet is switched off by the stop list");
                let cfg = self.in_use().clone();
                let link = (self.backend.network)();
                self.speed = Some((Arc::new(Speed::switched_off(cfg.mode)), cfg, link));
                self.say(Note::MeasureOff);
            }
            _ => {
                tracing::info!("measuring the Internet was cancelled");
                self.say(Note::MeasureCancelled);
            }
        }
        // Before the panel hears that it is over.
        self.job = None;
    }

    /// Blocks until the engine has stopped (the supervisor has its own time limits).
    fn stop(&mut self, restart: bool) {
        if let Some(sup) = self.sup.take() {
            if self.job.is_some() {
                let status = sup.status();
                self.last_method = status.strategy.filter(|_| status.state == State::Active);
            }
            self.phase = match self.job {
                // The test can be cancelled from here on.
                Some((Job::Test, _)) => Phase::Testing(Stage::PassThrough),
                Some((Job::Scan, _)) => Phase::Scanning(method_scan::FIRST),
                Some((Job::Measure, _)) => Phase::Measuring(speed::FIRST),
                _ => Phase::Stopping { restart },
            };
            self.refresh();
            self.last_dns = sup.dns_seen();
            sup.stop();
            tracing::info!("disconnected");
            if !self.want {
                self.let_go();
            }
        }
        // Otherwise the next step changes the phase by itself.
        if !restart && self.job.is_none() {
            self.phase = Phase::Off;
        }
    }

    /// Blocks until the test has ended; the wish to be connected is left as it is.
    fn run_test(&mut self, cancel: &AtomicBool) {
        let base = self.view();
        let on_event = &self.on_event;
        let mut progress = |stage: Stage, so_far: &Comparison| {
            on_event(Event::Changed(Box::new(View {
                phase: Phase::Testing(stage),
                comparison: Some(Arc::new(so_far.clone())),
                ..base.clone()
            })));
        };
        match (self.backend.compare)(self.in_use(), self.last_method, cancel, &mut progress) {
            Some(c) => {
                tracing::info!("connection test finished");
                self.comparison = Some(Arc::new(c));
                self.worked = false;
                self.say(Note::TestDone);
            }
            None => {
                tracing::info!("connection test cancelled");
                self.say(Note::TestCancelled);
            }
        }
    }

    /// Blocks until the Scan has ended. It changes no choice.
    fn run_scan(&mut self, cancel: &AtomicBool) {
        let base = self.view();
        let on_event = &self.on_event;
        let mut progress = |step: method_scan::Step, so_far: &MethodScan| {
            on_event(Event::Changed(Box::new(View {
                phase: Phase::Scanning(step),
                method_scan: Some(Arc::new(so_far.clone())),
                ..base.clone()
            })));
        };
        let cfg = self.in_use().clone();
        let link = (self.backend.network)();
        match (self.backend.scan_methods)(&cfg, cancel, &mut progress) {
            Some(scan) => {
                tracing::info!("scan of the methods finished: {}", scan.log_line());
                let done = scan.end == method_scan::End::Done;
                self.method_scan = Some((Arc::new(scan), cfg, link));
                self.say(if done { Note::ScanDone } else { Note::ScanStopped });
            }
            None => {
                tracing::info!("scan of the methods cancelled");
                self.say(Note::ScanCancelled);
            }
        }
    }

    /// Blocks until the Internet has been measured. It changes no choice.
    fn run_measure(&mut self, cancel: &AtomicBool) {
        let base = self.view();
        let on_event = &self.on_event;
        let mut progress = |step: speed::Step, so_far: &Speed| {
            on_event(Event::Changed(Box::new(View {
                phase: Phase::Measuring(step),
                speed: Some(Arc::new(so_far.clone())),
                ..base.clone()
            })));
        };
        let cfg = self.in_use().clone();
        let link = (self.backend.network)();
        let servers = self.speed_servers.take().unwrap_or_default();
        match (self.backend.measure)(&cfg, self.last_method, &servers, cancel, &mut progress) {
            Some(speed) => {
                tracing::info!("the Internet was measured: {}", speed.log_line());
                let done = speed.end == speed::End::Done;
                self.speed = Some((Arc::new(speed), cfg, link));
                self.say(if done { Note::MeasureDone } else { Note::MeasureStopped });
            }
            None => {
                tracing::info!("measuring the Internet was cancelled");
                self.say(Note::MeasureCancelled);
            }
        }
    }

    /// The last measurement, if it was made with the settings of now. The sites do not count: the
    /// server it was made with is none of them.
    fn valid_speed(&self) -> Option<Arc<Speed>> {
        let (speed, made_with, _) = self.speed.as_ref()?;
        let now = self.in_use();
        let same = made_with.mode == now.mode && made_with.dns == now.dns && made_with.strategy == now.strategy;
        same.then(|| Arc::clone(speed))
    }

    /// The last Scan, if it was made with the settings of now. The method does not count: choosing one
    /// is what the Scan is for.
    fn valid_scan(&self) -> Option<Arc<MethodScan>> {
        let (scan, made_with, _) = self.method_scan.as_ref()?;
        let now = self.in_use();
        let same = made_with.mode == now.mode && made_with.dns == now.dns && sites::exam(made_with) == sites::exam(now);
        same.then(|| Arc::clone(scan))
    }

    fn forget_results_of_another_network(&mut self) {
        if self.method_scan.is_none() && self.speed.is_none() {
            return;
        }
        let Some(now) = (self.backend.network)() else { return };
        // One that was not known then may be any.
        let other = |then: &Option<Link>| then.as_ref().is_none_or(|then| now.id != then.id);
        self.method_scan.take_if(|(_, _, then)| other(then));
        self.speed.take_if(|(_, _, then)| other(then));
    }

    fn run_diag(&mut self, cancel: &Arc<AtomicBool>) {
        self.phase = Phase::Diag { step: 0, total: 1 };
        self.forget_results_of_another_network();
        self.refresh();
        // Only the progress changes meanwhile, so the views are built from a copy.
        let base = self.view();
        let on_event = &self.on_event;
        let mut progress = |p: &diag::Progress| {
            on_event(Event::Changed(Box::new(View {
                phase: Phase::Diag {
                    step: p.step,
                    total: p.total.max(1),
                },
                ..base.clone()
            })));
        };
        let before = Before { dns: self.last_dns, scan: self.valid_scan(), speed: self.valid_speed() };
        let result = (self.backend.diag)(self.in_use(), before, cancel.clone(), &mut progress);
        if cancel.load(Ordering::SeqCst) {
            self.say(Note::ReportCancelled);
            tracing::info!("diagnostics cancelled");
            return;
        }
        match result {
            Ok(path) => {
                self.say(Note::ReportSaved);
                (self.on_event)(Event::Report(path));
            }
            Err(e) => {
                tracing::error!("diagnostics failed: {e:#}");
                self.say(Note::ReportFailed(format!("{e:#}")));
            }
        }
    }

    fn view(&self) -> View {
        let status = self.sup.as_ref().map(Supervisor::status);
        let waiting = self.waiting();
        View {
            used: self.held().filter(|_| waiting.count() > 0).map(|c| (c.network_settings(), c.sites.clone())),
            waiting,
            applying: self.applying.is_some(),
            phase: status
                .as_ref()
                .map_or_else(|| self.phase.clone(), |s| Phase::On(s.state.clone())),
            network: self.cfg.network_settings(),
            preferences: self.cfg.preferences,
            sites: self.cfg.sites.clone(),
            lists_taken: self.lists_taken,
            results: status
                .as_ref()
                .filter(|s| {
                    matches!(
                        s.state,
                        State::Active | State::NotBlocked | State::NoneWorks
                    )
                })
                .map(|s| s.sites.clone())
                .unwrap_or_default(),
            discovering: self
                .scan
                .as_ref()
                .filter(|s| s.wanted)
                .map(|s| s.site.clone()),
            autostart: self.autostart,
            autostart_taken: self.autostart_taken,
            strategy: status.and_then(|s| s.strategy),
            runtime: self.sup.as_ref().map_or_else(
                || RuntimeStatus::inactive(self.in_use().dns != DnsChoice::Off),
                Supervisor::runtime_status,
            ),
            comparison: self.comparison.clone(),
            method_scan: self.valid_scan(),
            speed: self.valid_speed(),
            note: self.note.clone(),
            note_count: self.note_count,
            profiles: self.cfg.profiles.iter().map(|p| p.name.clone()).collect(),
            active_profile: self.cfg.active_profile.clone(),
            profile_changed: self.cfg.profile_changed(),
            auto_profile: self.cfg.auto_profile,
            link: self.link.as_ref().map(|l| l.kind),
            custom_dns: self.cfg.custom_dns.clone(),
        }
    }

    /// Tell the UI, but only when something it shows has changed.
    fn refresh(&mut self) {
        let view = self.view();
        self.worked |= matches!(view.phase, Phase::On(State::Active | State::NotBlocked));
        if self.shown.as_ref() != Some(&view) {
            (self.on_event)(Event::Changed(Box::new(view.clone())));
            self.shown = Some(view);
        }
    }
}

/// Are all of these names covered by `targets`?
fn covers(targets: &[String], names: &[String]) -> bool {
    let covered = SuffixSet::new(targets);
    names.iter().all(|t| covered.matches(t))
}

/// Must the connection be made anew for this change of a site? Not for more addresses. But a running
/// engine may still know the IP addresses of a name that was taken out, and Auto judges by the list.
fn needs_reconnect(old: Option<&Site>, new: Option<&Site>) -> bool {
    if old == new {
        return false;
    }
    let only = |site: Option<&Site>| Config {
        mode: Mode::Targeted,
        sites: site.cloned().into_iter().collect(),
        ..Config::default()
    };
    let (old, new) = (only(old), only(new));
    sites::exam(&old) != sites::exam(&new) || !covers(&sites::targets(&new), &sites::targets(&old))
}

fn valid_dns(choice: &DnsChoice) -> bool {
    match choice {
        DnsChoice::Custom(url) => crate::dns::doh::validate_url(url).is_ok(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fake::{World, WorldState};
    use std::time::Instant;

    struct Rig {
        ctl: Controller,
        world: World,
        rx: mpsc::Receiver<Event>,
        config: PathBuf,
        _dir: tempfile::TempDir,
    }

    fn rig(setup: impl FnOnce(&mut WorldState)) -> Rig {
        rig_of(setup, |_| {})
    }

    fn rig_of(setup: impl FnOnce(&mut WorldState), change: impl FnOnce(&mut Backend)) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let world = World::new(Duration::ZERO);
        world.edit(setup);
        let mut backend = world.backend(dir.path());
        change(&mut backend);
        let config = backend.config_path.clone();
        let (tx, rx) = mpsc::channel();
        let ctl = Controller::start(backend, move |e| {
            let _ = tx.send(e);
        })
        .unwrap();
        Rig {
            ctl,
            world,
            rx,
            config,
            _dir: dir,
        }
    }

    impl Rig {
        /// Read events until one matches.
        fn until(&self, what: &str, mut f: impl FnMut(&Event) -> bool) -> Event {
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                let left = end.saturating_duration_since(Instant::now());
                let e = self
                    .rx
                    .recv_timeout(left)
                    .unwrap_or_else(|_| panic!("never saw: {what}"));
                if f(&e) {
                    return e;
                }
            }
        }

        fn until_waiting(&self, n: usize) -> View {
            match self.until(
                &format!("{n} changes that wait"),
                |e| matches!(e, Event::Changed(v) if v.waiting.count() == n),
            ) {
                Event::Changed(v) => *v,
                _ => unreachable!(),
            }
        }

        fn until_phase(&self, p: Phase) -> View {
            match self.until(
                &format!("{p:?}"),
                |e| matches!(e, Event::Changed(v) if v.phase == p),
            ) {
                Event::Changed(v) => *v,
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn connect_and_disconnect_leave_no_engine() {
        let r = rig(|_| {});
        r.until_phase(Phase::Off);
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        assert!(v.strategy.is_some());
        assert_eq!(r.world.engines(), 1);
        r.ctl.send(Cmd::Disconnect);
        r.until_phase(Phase::Off);
        assert_eq!(r.world.engines(), 0);
    }

    #[test]
    fn after_connect_it_is_said_once_that_programs_may_need_to_be_opened_again() {
        let r = rig(|_| {});
        // How often it was said until the event that is waited for.
        let count = |last: &mut dyn FnMut(&View) -> bool| {
            let mut said = Vec::new();
            r.until("the end of this part", |e| match e {
                Event::Changed(v) => {
                    if v.note == Some(Note::Reopen) && said.last() != Some(&v.note_count) {
                        said.push(v.note_count);
                    }
                    last(v)
                }
                _ => false,
            });
            said.len()
        };
        r.ctl.send(Cmd::Connect);
        assert_eq!(count(&mut |v| v.note == Some(Note::Reopen)), 1);
        // Not after changes, a test or a scan: the user knows by then.
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::Apply);
        assert_eq!(count(&mut |v| v.note == Some(Note::Applied(1))), 0);
        r.ctl.send(Cmd::Test);
        assert_eq!(count(&mut |v| v.note == Some(Note::TestDone)), 0);
        assert_eq!(count(&mut |v| v.phase == Phase::On(State::Active)), 0);
        r.ctl.send(Cmd::Disconnect);
        assert_eq!(count(&mut |v| v.phase == Phase::Off), 0);
        // The next Connect is a new one.
        r.ctl.send(Cmd::Connect);
        assert_eq!(count(&mut |v| v.note == Some(Note::Reopen)), 1);
    }

    #[test]
    fn without_a_method_nothing_needs_to_be_opened_again() {
        let r = rig(|w| w.blocked = false);
        r.ctl.send(Cmd::Connect);
        assert_eq!(r.until_phase(Phase::On(State::NotBlocked)).note, None);
        r.ctl.send(Cmd::SetTheme(ThemeChoice::Paper));
        let v = r.until("the theme", |e| matches!(e, Event::Changed(v) if v.preferences.theme == ThemeChoice::Paper));
        assert!(matches!(v, Event::Changed(v) if v.note.is_none()));
    }

    #[test]
    fn a_new_choice_restarts_once_and_is_saved() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!(v.network.mode, Mode::General);
        assert_eq!((r.world.starts(), r.world.engines()), (2, 1));
        assert_eq!(Config::load_or_default(&r.config).mode, Mode::General);
        // Choosing what is chosen already does nothing.
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert_eq!((r.world.starts(), r.world.engines()), (2, 0));
    }

    #[test]
    fn network_settings_apply_together_and_preferences_do_not_restart() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        let mut settings = r.until_phase(Phase::On(State::Active)).network;
        settings.mode = Mode::General;
        settings.dns = DnsChoice::Off;
        settings.quic_block = false;
        r.ctl.send(Cmd::SetNetworkSettings(settings.clone()));
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!(v.network, settings);
        assert_eq!(r.world.starts(), 2);
        assert_eq!(Config::load_or_default(&r.config).network_settings(), settings);

        let preferences = Preferences { theme: crate::config::ThemeChoice::Paper, auto_check_updates: false };
        r.ctl.send(Cmd::SetPreferences(preferences));
        r.until("preferences", |e| matches!(e, Event::Changed(v) if v.preferences == preferences));
        assert_eq!(Config::load_or_default(&r.config).preferences, preferences);
        assert_eq!(r.world.starts(), 2);
    }

    #[test]
    fn a_profile_switch_applies_everything_with_one_restart() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::CreateProfile("Mobile".into()));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        r.ctl.send(Cmd::SetQuicBlock(false));
        r.ctl.send(Cmd::SaveProfile);
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.active_profile.as_str(), v.profile_changed), ("Mobile", false));
        assert_eq!(v.profiles, ["Default", "Mobile"]);
        r.ctl.send(Cmd::UseProfile("Default".into()));
        r.until_phase(Phase::Stopping { restart: true });
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!(v.network, NetworkSettings::default());
        assert_eq!((r.world.starts(), r.world.engines()), (2, 1));
        assert_eq!(v.note, Some(Note::Profile(ProfileNews::Used, "Default".into())));
        // The same settings under another name need no restart.
        r.ctl.send(Cmd::CreateProfile("Copy".into()));
        r.ctl.send(Cmd::RenameProfile("Default".into()));
        r.until("refused", |e| matches!(e, Event::Changed(v) if matches!(v.note, Some(Note::ProfileRefused(_)))));
        r.ctl.send(Cmd::DeleteProfile);
        r.until("deleted", |e| matches!(e, Event::Changed(v) if v.profiles.len() == 2));
        assert_eq!(r.world.starts(), 2);
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        let saved = Config::load_or_default(&r.config);
        assert_eq!(saved.active_profile, "Default");
        assert_eq!(saved.profile("Mobile").unwrap().settings.mode, Mode::General);
    }

    #[test]
    fn profiles_follow_the_network_and_a_choice_holds() {
        let on = |v: &View, p: &str| v.active_profile == p;
        let r = rig(|w| w.link = Some(1));
        r.ctl.send(Cmd::SetAutoProfile(true));
        r.ctl.send(Cmd::CreateProfile("Home".into()));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::SaveProfile);
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        assert!(on(&v, "Home") && v.link == Some(LinkKind::WiFi));
        // A network nobody chose a profile for changes nothing; choosing one binds it.
        r.world.edit(|w| w.link = Some(2));
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(r.world.starts(), 1);
        r.ctl.send(Cmd::UseProfile("Default".into()));
        r.until_phase(Phase::Stopping { restart: true });
        r.until_phase(Phase::On(State::Active));
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.starts(), 2, "the choice holds");
        // No gateway for a moment: nothing happens. Back home: its profile, one restart.
        r.world.edit(|w| w.link = None);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.starts(), 2);
        r.world.edit(|w| w.link = Some(1));
        r.until("home again", |e| matches!(e, Event::Changed(v)
            if on(v, "Home") && v.note == Some(Note::Profile(ProfileNews::Detected, "Home".into()))));
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.network.mode, r.world.starts()), (Mode::General, 3));
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.starts(), 3);
    }

    #[test]
    fn a_profile_is_never_bound_to_a_network_the_pc_has_left() {
        let r = rig(|w| w.link = Some(1));
        r.ctl.send(Cmd::SetAutoProfile(true));
        r.ctl.send(Cmd::CreateProfile("Home".into()));
        r.until("home", |e| matches!(e, Event::Changed(v) if v.active_profile == "Home"));
        // No recognisable network, then another one that was not looked at yet.
        for link in [None, Some(2)] {
            r.world.edit(|w| w.link = link);
            r.ctl.send(Cmd::CreateProfile(format!("Away {link:?}")));
        }
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        let c = Config::load_or_default(&r.config);
        let networks = |p: &str| c.profile(p).unwrap().networks.len();
        assert_eq!((networks("Home"), networks("Away None"), networks("Away Some(2)")), (1, 0, 1));
    }

    #[test]
    fn a_start_uses_the_profile_of_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let world = World::new(Duration::ZERO);
        world.edit(|w| w.link = Some(1));
        let backend = world.backend(dir.path());
        let mut cfg = Config::default();
        cfg.prepare_profiles();
        cfg.create_profile("Home").unwrap();
        cfg.mode = Mode::General;
        cfg.save_profile();
        cfg.bind_network(&(backend.network)().unwrap().id);
        cfg.use_profile("Default").unwrap();
        cfg.auto_profile = true;
        cfg.save(&backend.config_path).unwrap();
        let (tx, rx) = mpsc::channel();
        let ctl = Controller::start(backend, move |e| {
            let _ = tx.send(e);
        })
        .unwrap();
        ctl.send(Cmd::Connect);
        loop {
            if let Event::Changed(v) = rx.recv_timeout(Duration::from_secs(20)).unwrap() {
                if v.phase == Phase::On(State::Active) {
                    assert_eq!((v.active_profile.as_str(), v.network.mode), ("Home", Mode::General));
                    break;
                }
            }
        }
        assert_eq!(world.starts(), 1);
    }

    #[test]
    fn pass_through_is_distinct_from_an_active_method() {
        let r = rig(|w| w.blocked = false);
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::NotBlocked));
        assert_eq!(v.runtime.packets, monitor::PacketActivity::PassThrough);
        assert!(matches!(v.runtime.dns, monitor::DnsActivity::Ready { .. }));
        r.ctl.send(Cmd::Disconnect);
        let v = r.until_phase(Phase::Off);
        assert_eq!(v.runtime.packets, monitor::PacketActivity::Stopped);
        assert_eq!(v.runtime.dns, monitor::DnsActivity::Inactive);
    }

    #[test]
    fn disconnect_during_a_restart_ends_disconnected() {
        let r = rig(|w| w.stop_time = Duration::from_millis(300));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        r.ctl.send(Cmd::Disconnect);
        r.until_phase(Phase::Off);
        assert_eq!((r.world.starts(), r.world.engines()), (1, 0));
    }

    #[test]
    fn a_crash_of_the_worker_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let mut backend = World::new(Duration::ZERO).backend(dir.path());
        backend.start = Box::new(|_| panic!("test"));
        let (tx, rx) = mpsc::channel();
        let ctl = Controller::start(backend, move |e| {
            let _ = tx.send(e);
        })
        .unwrap();
        ctl.send(Cmd::Connect);
        while rx.recv_timeout(Duration::from_secs(20)).unwrap() != Event::Crashed {}
        assert!(!ctl.send(Cmd::Disconnect), "commands are refused");
    }

    #[test]
    fn a_choice_while_disconnected_starts_nothing() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        r.until(
            "the choice",
            |e| matches!(e, Event::Changed(v) if v.network.dns == DnsChoice::Off),
        );
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert_eq!(r.world.starts(), 0);
    }

    #[test]
    fn the_list_is_saved_and_restarts_the_engine() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        // Slow enough for the worker, which looks twice a second, to see the search.
        r.world.edit(|w| w.probe_time = Duration::from_millis(300));
        let mut sites = crate::sites::prefilled();
        crate::sites::add(&mut sites, "a.example").unwrap();
        r.ctl.send(Cmd::SetSites(sites.clone()));
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        let v = r.until(
            "searching",
            |e| matches!(e, Event::Changed(v) if v.phase == Phase::On(State::Searching)),
        );
        assert!(
            matches!(v, Event::Changed(v) if v.results.is_empty()),
            "old results are gone"
        );
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!(v.results.len(), 7, "one result per site");
        assert_eq!(v.sites, sites);
        // Exit right behind it must not lose the change.
        r.ctl.send(Cmd::SetSites(Vec::new()));
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert!(Config::load_or_default(&r.config).sites.is_empty());
    }

    /// Wait until the running engine acts on `host` (or not).
    fn wait_target(r: &Rig, host: &str) {
        let end = Instant::now() + Duration::from_secs(20);
        while !r.world.targets().iter().any(|t| t == host) {
            assert!(Instant::now() < end, "the engine never got {host}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn found_addresses_wait_for_approval_and_then_need_no_new_connection() {
        let r = rig(|w| w.scan_time = Duration::from_millis(50));
        let mut sites = sites::prefilled();
        for s in ["a.example", "silent.example"] {
            sites::add(&mut sites, s).unwrap();
        }
        r.ctl.send(Cmd::SetSites(sites));
        r.ctl.send(Cmd::Connect);
        let site = |v: &View| v.sites.iter().position(|s| s.name == "a.example" && s.scanned());
        let Event::Changed(v) = r.until(
            "the other addresses",
            |e| matches!(e, Event::Changed(v) if site(v).is_some()),
        ) else {
            unreachable!()
        };
        assert_eq!(v.phase, Phase::On(State::Active));
        let mut edited = v.sites.clone();
        let a = &mut edited[site(&v).unwrap()];
        assert_eq!(a.discovery_candidates().len(), 2);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!r.world.targets().iter().any(|t| t == "a-cdn.example"), "not approved yet");
        // Turning one down does not concern the engine; approving one reaches it as it runs.
        a.dismiss_discovery("pics.example.net");
        a.approve_discovery("a-cdn.example").unwrap();
        a.set_label("My site");
        r.ctl.send(Cmd::SetSites(edited));
        wait_target(&r, "a-cdn.example");
        assert!(!r.world.targets().iter().any(|t| t == "pics.example.net"));
        assert_eq!(r.world.starts(), 1, "no new connection");
        // Saved; the one that did not answer stays to be asked.
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        let saved = Config::load_or_default(&r.config).sites;
        let state = |n: &str| saved.iter().find(|s| s.name == n).map(Site::scanned);
        assert_eq!(state("a.example"), Some(true));
        assert_eq!(state("silent.example"), Some(false));
    }

    #[test]
    fn taking_an_address_out_reconnects() {
        let r = rig(|_| {});
        let mut sites = sites::prefilled();
        sites[0].add_manual_address("extra.example").unwrap();
        r.ctl.send(Cmd::SetSites(sites.clone()));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        sites[0].remove_address("extra.example").unwrap();
        r.ctl.send(Cmd::SetSites(sites));
        let v = r.until_waiting(1);
        assert_eq!(v.waiting.sites, [v.sites[0].id()]);
        assert!(r.world.targets().iter().any(|t| t == "extra.example"), "still in use");
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        r.until_phase(Phase::On(State::Active));
        assert!(!r.world.targets().iter().any(|t| t == "extra.example"));
    }

    #[test]
    fn changes_wait_and_are_applied_with_one_new_connection() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.waiting.count(), v.used), (0, None));
        let before = v.network.clone();
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        let mut sites = v.sites.clone();
        sites[1].set_enabled(false);
        r.ctl.send(Cmd::SetSites(sites.clone()));
        let v = r.until_waiting(3);
        assert_eq!(v.phase, Phase::On(State::Active));
        assert!(v.waiting.mode && v.waiting.dns && !v.waiting.method);
        assert_eq!(v.waiting.sites, [sites[1].id()]);
        assert_eq!(v.running().network, before, "what is said about the connection goes by what is in use");
        assert!(v.running().sites[1].enabled() && !v.sites[1].enabled());
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.starts(), 1, "nothing happens by itself");
        // Saved already, for the next connection.
        assert_eq!(Config::load_or_default(&r.config).mode, Mode::General);
        // Back to what it was: nothing waits for that any more.
        r.ctl.send(Cmd::SetMode(Mode::Targeted));
        r.until_waiting(2);
        r.ctl.send(Cmd::Apply);
        let v = r.until_phase(Phase::Stopping { restart: true });
        assert!(v.applying);
        let Event::Changed(v) = r.until("applied", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::Applied(2)))) else {
            unreachable!()
        };
        assert_eq!((v.phase, v.waiting.count(), v.applying), (Phase::On(State::Active), 0, false));
        assert_eq!((v.network.dns, v.results.len()), (DnsChoice::Off, sites.len() - 1));
        assert_eq!(r.world.starts(), 2);
        // Nothing waits, so there is nothing to apply.
        r.ctl.send(Cmd::Apply);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.starts(), 2);
    }

    #[test]
    fn discard_goes_back_to_what_is_in_use() {
        let r = rig(|_| {});
        let mut sites = sites::prefilled();
        sites::add(&mut sites, "a.example").unwrap();
        r.ctl.send(Cmd::SetSites(sites.clone()));
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        let (before, used) = (v.sites.clone(), v.network.clone());
        // One switched, one removed, one added; and an address that needs no new connection.
        let mut edited = before.clone();
        edited[3].set_enabled(false);
        edited[4].add_manual_address("extra.example").unwrap();
        let gone = edited.remove(1);
        sites::add(&mut edited, "b.example").unwrap();
        r.ctl.send(Cmd::SetMethod(StrategyChoice::Manual(StrategyId::Split1)));
        r.ctl.send(Cmd::SetSites(edited));
        let v = r.until_waiting(4);
        assert!(v.waiting.sites.contains(&gone.id()) && v.waiting.method);
        wait_target(&r, "extra.example");
        r.ctl.send(Cmd::Discard);
        let v = r.until_waiting(0);
        assert_eq!(v.network, used);
        let ids = |list: &[Site]| list.iter().map(|s| (s.id(), s.enabled())).collect::<Vec<_>>();
        assert_eq!(ids(&v.sites), ids(&before));
        assert!(sites::targets(&Config { sites: v.sites.clone(), ..Config::default() }).iter().any(|t| t == "extra.example"));
        assert_eq!((r.world.starts(), v.phase), (1, Phase::On(State::Active)));
        assert_eq!(Config::load_or_default(&r.config).network_settings(), used);
        // Without a connection there is nothing to wait for, and nothing to go back to.
        r.ctl.send(Cmd::Disconnect);
        r.until_phase(Phase::Off);
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::Discard);
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.network.mode, v.waiting.count()), (Mode::General, 0));
    }

    /// Otherwise a look at the connection would change it.
    fn scan_done(r: &Rig) -> View {
        match r.until("the end of the scan", |e| {
            matches!(e, Event::Changed(v) if v.method_scan.is_some() && matches!(v.note, Some(Note::ScanDone | Note::ScanStopped)))
        }) {
            Event::Changed(v) => *v,
            _ => unreachable!(),
        }
    }

    #[test]
    fn a_scan_changes_nothing_and_the_connection_comes_back() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        let before = r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::ScanMethods);
        r.until("the scan", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Scanning(_))));
        let v = scan_done(&r);
        assert_eq!((v.network, v.waiting.count()), (before.network, 0));
        assert_eq!(v.method_scan.unwrap().best(), Some(StrategyId::Disorder));
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.strategy, r.world.engines()), (before.strategy, 1));

        // "Use" is a choice like any other: it waits for Apply, and the result stays to choose from.
        r.ctl.send(Cmd::SetMethod(StrategyChoice::Manual(StrategyId::Disorder)));
        assert!(r.until_waiting(1).method_scan.is_some());
        r.ctl.send(Cmd::Apply);
        r.until("the new connection", |e| {
            matches!(e, Event::Changed(v) if v.note == Some(Note::Applied(1)) && v.method_scan.is_some())
        });
        // Other sites, another DNS or mode: it was not made for those.
        r.ctl.send(Cmd::SetMode(Mode::General));
        assert!(r.until_waiting(1).method_scan.is_some(), "not in use yet");
        r.ctl.send(Cmd::Apply);
        r.until("no old result", |e| matches!(e, Event::Changed(v) if v.network.mode == Mode::General && v.method_scan.is_none()));
    }

    #[test]
    fn a_cancelled_scan_brings_the_connection_back() {
        let r = rig(|w| w.probe_time = Duration::from_millis(30));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::ScanMethods);
        r.until("a method", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Scanning(s) if s.step > 4)));
        // A click on "Scan" again changes nothing.
        r.ctl.send(Cmd::ScanMethods);
        r.ctl.cancel_diag();
        let v = r.until("the end", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::ScanCancelled)));
        assert!(matches!(v, Event::Changed(v) if v.method_scan.is_none()));
        r.until_phase(Phase::On(State::Active));
        assert_eq!(r.world.engines(), 1);
    }

    #[test]
    fn exit_ends_a_scan_at_once() {
        let r = rig(|w| w.probe_time = Duration::from_millis(500));
        r.ctl.send(Cmd::ScanMethods);
        r.until("the scan", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Scanning(s) if s.step > 1)));
        let start = Instant::now();
        r.ctl.send(Cmd::Exit);
        r.until("the end", |e| *e == Event::Stopped);
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        assert_eq!(r.world.engines(), 0);
    }

    #[test]
    fn a_profile_chosen_during_a_scan_is_used_after_it() {
        let r = rig(|w| w.probe_time = Duration::from_millis(5));
        r.ctl.send(Cmd::CreateProfile("Work".into()));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::SaveProfile);
        r.ctl.send(Cmd::Connect);
        r.until("Work, connected", |e| {
            matches!(e, Event::Changed(v) if v.phase == Phase::On(State::Active) && v.network.mode == Mode::General)
        });
        r.ctl.send(Cmd::ScanMethods);
        r.until("a method", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Scanning(s) if s.step > 4)));
        r.ctl.send(Cmd::UseProfile("Default".into()));
        // It ends undisturbed, and then the profile counts. Its result is about the other settings.
        r.until("the end", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::ScanDone)));
        r.until("Default, connected", |e| {
            matches!(e, Event::Changed(v) if v.phase == Phase::On(State::Active)
                && v.network.mode == Mode::Targeted && v.method_scan.is_none())
        });
        assert_eq!(r.world.engines(), 1);
    }

    #[test]
    fn a_scan_on_a_line_that_goes_away_ends_and_the_app_waits_for_the_internet() {
        let r = rig(|w| w.ends_at = Some(StrategyId::Overlap));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::ScanMethods);
        let v = scan_done(&r);
        assert_eq!(v.method_scan.unwrap().end, crate::method_scan::End::LineLost);
        r.until("waiting", |e| matches!(e, Event::Changed(v) if v.phase == Phase::On(State::Waiting)));
        r.world.edit(|w| (w.offline, w.ends_at) = (false, None));
        r.until_phase(Phase::On(State::Active));
    }

    #[test]
    fn the_report_gets_the_last_scan_and_another_network_forgets_it() {
        let r = rig(|w| w.link = Some(1));
        r.ctl.send(Cmd::ScanMethods);
        scan_done(&r);
        let report = |r: &Rig| {
            r.ctl.send(Cmd::Diagnose);
            match r.until("the report", |e| matches!(e, Event::Report(_))) {
                Event::Report(path) => std::fs::read_to_string(path).unwrap(),
                _ => unreachable!(),
            }
        };
        assert!(report(&r).contains("disorder"));
        r.world.edit(|w| w.link = Some(2));
        assert!(!report(&r).contains("disorder"));
        // Also without a report or a connection in between.
        r.ctl.send(Cmd::ScanMethods);
        scan_done(&r);
        r.world.edit(|w| w.link = Some(3));
        r.until("nothing of the other network", |e| matches!(e, Event::Changed(v) if v.method_scan.is_none() && v.phase == Phase::Off));
    }

    fn measured(r: &Rig) -> View {
        match r.until("the measurement", |e| {
            matches!(e, Event::Changed(v) if matches!(v.note, Some(Note::MeasureDone | Note::MeasureStopped | Note::MeasureCancelled)))
        }) {
            Event::Changed(v) => *v,
            _ => unreachable!(),
        }
    }

    #[test]
    fn a_stopped_measurement_contacts_no_server_and_keeps_the_connection() {
        let r = rig(|w| w.stop_list = Some("off".to_owned()));
        // Without a connection it makes none.
        r.ctl.send(Cmd::Measure);
        let off = |r: &Rig| match r.until("switched off", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::MeasureOff))) {
            Event::Changed(v) => *v,
            _ => unreachable!(),
        };
        let v = off(&r);
        assert_eq!((v.phase, r.world.starts(), r.world.finds().len()), (Phase::Off, 0, 0));
        assert!(matches!(v.speed.unwrap().end, crate::speed::End::Off));

        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Measure);
        // Up to the answer nothing is shown but the looking, and no stop of the connection.
        let v = match r.until("switched off", |e| {
            assert!(!matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Stopping { .. } | Phase::Off)), "{e:?}");
            matches!(e, Event::Changed(v) if v.note == Some(Note::MeasureOff))
        }) {
            Event::Changed(v) => *v,
            _ => unreachable!(),
        };
        assert_eq!(v.phase, Phase::On(State::Active));
        assert_eq!((r.world.starts(), r.world.engines(), r.world.finds().len()), (1, 1, 0));
        assert_eq!(r.world.list_reads(), 2);
    }

    #[test]
    fn the_stop_list_is_read_only_when_a_measurement_is_started() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Test);
        r.until("the test", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::TestDone)));
        r.ctl.send(Cmd::ScanMethods);
        scan_done(&r);
        assert_eq!(r.world.list_reads(), 0);
        r.ctl.send(Cmd::Measure);
        assert!(matches!(measured(&r).speed.unwrap().end, crate::speed::End::Done));
        assert_eq!(r.world.list_reads(), 1);
        // And each time anew: what was allowed a moment ago may be stopped now.
        r.world.edit(|w| w.stop_list = Some("off".to_owned()));
        let asked = r.world.finds().len();
        r.ctl.send(Cmd::Measure);
        r.until("switched off", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::MeasureOff)));
        assert_eq!((r.world.list_reads(), r.world.finds().len()), (2, asked));
    }

    #[test]
    fn cancel_while_the_stop_list_is_read_is_quick_and_keeps_the_connection() {
        let r = rig(|w| w.list_time = Duration::from_secs(30));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        for cancel in [true, false] {
            r.ctl.send(Cmd::Measure);
            r.until("the looking", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Measuring(_))));
            std::thread::sleep(Duration::from_millis(100));
            let at = Instant::now();
            if cancel {
                r.ctl.cancel_diag();
                let v = measured(&r);
                assert_eq!((v.note, v.speed, v.phase), (Some(Note::MeasureCancelled), None, Phase::On(State::Active)));
                assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
                assert_eq!((r.world.starts(), r.world.engines(), r.world.finds().len()), (1, 1, 0));
            } else {
                r.ctl.send(Cmd::Exit);
                r.until("stopped", |e| *e == Event::Stopped);
                assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
                assert_eq!(r.world.engines(), 0);
            }
        }
    }

    #[test]
    fn a_build_without_the_measurement_does_nothing_on_the_command() {
        let r = rig_of(|_| {}, |b| b.speed_offered = false);
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Measure);
        // Whatever comes after it is taken as usual.
        r.ctl.send(Cmd::Disconnect);
        r.until("off", |e| {
            assert!(!matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Measuring(_)) || v.speed.is_some()), "{e:?}");
            matches!(e, Event::Changed(v) if v.phase == Phase::Off)
        });
        assert_eq!((r.world.list_reads(), r.world.finds().len(), r.world.starts()), (0, 0, 1));
    }

    #[test]
    fn measuring_changes_nothing_and_the_connection_comes_back() {
        let r = rig(|_| {});
        // Without a connection it leaves none behind.
        r.ctl.send(Cmd::Measure);
        let v = measured(&r);
        assert_eq!((v.note, v.speed.unwrap().method), (Some(Note::MeasureDone), None));
        assert_eq!((v.phase, v.waiting.count(), r.world.engines()), (Phase::Off, 0, 0));

        r.ctl.send(Cmd::Connect);
        let before = r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Measure);
        r.until("the first run", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Measuring(s) if s.step > 1)));
        let v = measured(&r);
        assert_eq!((v.network, v.waiting.count()), (before.network, 0));
        // With the method the connection had, though Auto had chosen it.
        assert_eq!(v.speed.unwrap().method, before.strategy);
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.strategy, r.world.engines()), (before.strategy, 1));
        // The result is about these settings and this network.
        r.ctl.send(Cmd::SetMode(Mode::General));
        assert!(r.until_waiting(1).speed.is_some(), "not in use yet");
        r.ctl.send(Cmd::Apply);
        r.until("no old result", |e| matches!(e, Event::Changed(v) if v.network.mode == Mode::General && v.speed.is_none()));
    }

    #[test]
    fn a_measurement_of_another_network_is_forgotten() {
        let r = rig(|w| w.link = Some(1));
        r.ctl.send(Cmd::Measure);
        assert!(measured(&r).speed.is_some());
        r.world.edit(|w| w.link = Some(2));
        r.until("nothing of the other network", |e| matches!(e, Event::Changed(v) if v.speed.is_none() && v.phase == Phase::Off));
    }

    #[test]
    fn a_cancelled_measurement_brings_the_connection_back() {
        for step in [1, 3, 6] {
            let r = rig(|w| w.probe_time = Duration::from_millis(5));
            r.ctl.send(Cmd::Connect);
            let before = r.until_phase(Phase::On(State::Active));
            r.ctl.send(Cmd::Measure);
            r.until("this step", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Measuring(s) if s.step >= step)));
            let at = Instant::now();
            r.ctl.cancel_diag();
            let v = measured(&r);
            assert_eq!((&v.note, &v.speed), (&Some(Note::MeasureCancelled), &None));
            assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
            // Cancelled before the engine was stopped, the connection is there all along.
            let v = if v.phase == Phase::On(State::Active) { v } else { r.until_phase(Phase::On(State::Active)) };
            assert_eq!((v.strategy, r.world.engines()), (before.strategy, 1));
        }
    }

    #[test]
    fn a_measurement_that_cannot_go_on_still_gives_the_connection_back() {
        // The driver fails only while it is measured.
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.world.edit(|w| w.start_error = Some(1275));
        r.ctl.send(Cmd::Measure);
        let v = measured(&r);
        assert_eq!(v.note, Some(Note::MeasureStopped));
        assert!(matches!(&v.speed.unwrap().end, crate::speed::End::Engine(_)));
        r.world.edit(|w| w.start_error = None);
        r.until("a connection or its failure", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::On(State::Active | State::Failed(_)))));
    }

    #[test]
    fn exit_ends_a_measurement_at_once() {
        let r = rig(|w| w.probe_time = Duration::from_millis(5));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Measure);
        r.until("the app's side", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Measuring(s) if s.with)));
        let at = Instant::now();
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
        assert_eq!(r.world.engines(), 0);
    }

    #[test]
    fn a_test_does_not_apply_what_waits() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        r.until_waiting(1);
        r.ctl.send(Cmd::Test);
        r.until("the test", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::TestDone)));
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.waiting.count(), v.network.dns.clone()), (1, DnsChoice::Off));
        assert_ne!(v.runtime.dns, monitor::DnsActivity::Off, "Secure DNS is still in use");
        // A new connection by hand takes it over.
        r.ctl.send(Cmd::Disconnect);
        r.until_phase(Phase::Off);
        r.ctl.send(Cmd::Connect);
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.waiting.count(), v.runtime.dns), (0, monitor::DnsActivity::Off));
    }

    /// What was added to a site since is no part of what is taken back.
    #[test]
    fn discard_keeps_what_did_not_wait() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        let mut list = r.until_phase(Phase::On(State::Active)).sites;
        let shut = list[0].addresses().into_iter().find(|a| a.on && a.removable).unwrap().host;
        let taken = list[0].addresses().into_iter().rfind(|a| a.on && a.removable).unwrap().host;
        assert_ne!(shut, taken);
        list[0].set_enabled(false);
        list[0].switch(&shut, false);
        list[0].remove_address(&taken).unwrap();
        r.ctl.send(Cmd::SetSites(list.clone()));
        r.until_waiting(1);
        list[0].add_manual_address("kept.example").unwrap();
        list[0].set_label("Mine");
        r.ctl.send(Cmd::SetSites(list));
        r.ctl.send(Cmd::Discard);
        let v = r.until_waiting(0);
        let site = &v.sites[0];
        let on = |h: &str| site.addresses().iter().any(|a| a.host == h && a.on);
        assert!(site.enabled() && on(&shut) && on(&taken) && on("kept.example"));
        assert_eq!((site.title(), site.removed_count()), ("Mine", 0));
        wait_target(&r, "kept.example");
        assert_eq!(r.world.starts(), 1);
    }

    #[test]
    fn a_profile_does_not_apply_the_sites_that_wait() {
        let r = rig(|w| w.stop_time = Duration::from_millis(300));
        r.ctl.send(Cmd::CreateProfile("Mobile".into()));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::SaveProfile);
        r.ctl.send(Cmd::UseProfile("Default".into()));
        r.ctl.send(Cmd::Connect);
        let mut list = r.until_phase(Phase::On(State::Active)).sites;
        list[0].set_enabled(false);
        r.ctl.send(Cmd::SetSites(list));
        r.until_waiting(1);
        r.ctl.send(Cmd::UseProfile("Mobile".into()));
        let v = r.until_phase(Phase::Stopping { restart: true });
        assert_eq!(v.waiting.count(), 0, "nothing to apply or discard on the way");
        // So this does nothing.
        r.ctl.send(Cmd::Discard);
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.network.mode, v.waiting.count(), v.results.len()), (Mode::General, 1, 6));
        assert!(!v.sites[0].enabled());
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        assert_eq!(r.until_phase(Phase::On(State::Active)).results.len(), 5);
    }

    #[test]
    fn a_test_result_does_not_outlive_the_settings_it_is_about() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Test);
        r.until("the test", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::TestDone)));
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        assert!(r.until_waiting(1).comparison.is_some(), "the connection is still the one that was tested");
        r.ctl.send(Cmd::Disconnect);
        assert!(r.until_phase(Phase::Off).comparison.is_none());
    }

    #[test]
    fn a_profile_is_used_at_once_whatever_waits() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::CreateProfile("Mobile".into()));
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::SaveProfile);
        r.ctl.send(Cmd::UseProfile("Default".into()));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        // The same by hand first: the settings do not change with the profile any more.
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.until_waiting(1);
        r.ctl.send(Cmd::UseProfile("Mobile".into()));
        r.until_phase(Phase::Stopping { restart: true });
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!((v.active_profile.as_str(), v.network.mode, v.waiting.count()), ("Mobile", Mode::General, 0));
        assert_eq!(r.world.starts(), 2);
    }

    #[test]
    fn a_site_can_be_asked_without_a_connection() {
        let r = rig(|w| w.scan_time = Duration::from_millis(50));
        let v = r.until_phase(Phase::Off);
        let id = v.sites[0].id();
        r.ctl.send(Cmd::Discover(id.clone()));
        r.until("asking", |e| matches!(e, Event::Changed(v) if v.discovering.as_ref() == Some(&id)));
        let Event::Changed(v) = r.until(
            "the answer",
            |e| matches!(e, Event::Changed(v) if v.note == Some(Note::Discovered(2))),
        ) else {
            unreachable!()
        };
        assert_eq!(v.sites[0].discovery_candidates().len(), 2);
        assert_eq!((v.discovering, r.world.starts()), (None, 0));
        // An edit made on an older copy of the list keeps the suggestions.
        let mut old = sites::prefilled();
        old[1].set_enabled(false);
        r.ctl.send(Cmd::SetSites(old));
        r.until("both", |e| matches!(e, Event::Changed(v)
            if !v.sites[1].enabled() && v.sites[0].discovery_candidates().len() == 2));
        let mut silent = Vec::new();
        sites::add(&mut silent, "silent.example").unwrap();
        let id = silent[0].id();
        r.ctl.send(Cmd::SetSites(silent));
        r.ctl.send(Cmd::Discover(id));
        r.until("no answer", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::DiscoverFailed)));
        assert_eq!(r.world.starts(), 0);
    }

    #[test]
    fn exit_does_not_wait_for_a_site_that_is_being_asked() {
        let r = rig(|w| w.scan_time = Duration::from_secs(5));
        let mut sites = Vec::new();
        sites::add(&mut sites, "a.example").unwrap();
        r.ctl.send(Cmd::SetSites(sites));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.scans(), 1);
        let t = Instant::now();
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn autostart_shows_what_is_true() {
        let r = rig(|w| w.autostart = true);
        r.until(
            "on at the start",
            |e| matches!(e, Event::Changed(v) if v.autostart),
        );
        r.ctl.send(Cmd::SetAutostart(false));
        r.until("off", |e| matches!(e, Event::Changed(v) if !v.autostart));
        // Windows neither changes it nor says how it is: what was true stays.
        r.ctl.send(Cmd::SetAutostart(true));
        r.until("on", |e| matches!(e, Event::Changed(v) if v.autostart));
        r.world.edit(|w| (w.autostart_fails, w.autostart_unknown) = (true, true));
        r.ctl.send(Cmd::SetAutostart(false));
        r.until("still on", |e| {
            matches!(e, Event::Changed(v) if v.note == Some(Note::AutostartFailed) && v.autostart && v.autostart_taken == 3)
        });
        r.world.edit(|w| (w.autostart_fails, w.autostart_unknown) = (false, false));
        r.ctl.send(Cmd::SetAutostart(false));
        r.until("off again", |e| matches!(e, Event::Changed(v) if !v.autostart));
        r.world.edit(|w| w.autostart_fails = true);
        r.ctl.send(Cmd::SetAutostart(true));
        r.until(
            "the failure",
            |e| matches!(e, Event::Changed(v) if !v.autostart && v.note == Some(Note::AutostartFailed)),
        );
        r.world.edit(|w| {
            w.autostart_fails = false;
            w.not_installed = true;
        });
        r.ctl.send(Cmd::SetAutostart(true));
        r.until(
            "the refusal",
            |e| matches!(e, Event::Changed(v) if !v.autostart && v.note == Some(Note::NotInstalled)),
        );
    }

    #[test]
    fn autostart_is_asked_again_when_windows_did_not_say_at_the_start() {
        let r = rig(|w| (w.autostart, w.autostart_unknown) = (true, true));
        r.until("not known", |e| matches!(e, Event::Changed(v) if !v.autostart));
        r.world.edit(|w| w.autostart_unknown = false);
        r.until("on after all", |e| matches!(e, Event::Changed(v) if v.autostart));
    }

    /// The connection that worked since says more than the test before it.
    #[test]
    fn a_test_that_could_not_start_the_engine_is_forgotten_after_a_connection() {
        let r = rig(|w| w.start_error = Some(1275));
        r.ctl.send(Cmd::Test);
        let failed = |v: &View| v.comparison.as_ref().is_some_and(|c| c.engine_error.is_some());
        r.until("the failed test", |e| matches!(e, Event::Changed(v) if v.phase == Phase::Off && failed(v)));
        r.world.edit(|w| w.start_error = None);
        r.ctl.send(Cmd::Connect);
        // It is still there to be read.
        assert!(failed(&r.until_phase(Phase::On(State::Active))));
        r.ctl.send(Cmd::Disconnect);
        assert!(r.until_phase(Phase::Off).comparison.is_none());
    }

    #[test]
    fn exit_stops_the_engine_during_a_search() {
        let r = rig(|w| w.probe_time = Duration::from_secs(2));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Searching));
        let t = Instant::now();
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert_eq!(r.world.engines(), 0);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn dropping_the_handle_stops_everything() {
        let Rig {
            ctl,
            world,
            rx,
            config: _,
            _dir,
        } = rig(|_| {});
        ctl.send(Cmd::Connect);
        while world.engines() == 0 {
            rx.recv_timeout(Duration::from_secs(20)).unwrap();
        }
        drop(ctl);
        while rx.recv_timeout(Duration::from_secs(20)).unwrap() != Event::Stopped {}
        assert_eq!(world.engines(), 0);
    }

    #[test]
    fn diagnostics_run_without_an_engine_and_reconnect() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Diagnose);
        let mut engines_seen = Vec::new();
        r.until("the report", |e| {
            if matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Diag { .. })) {
                engines_seen.push(r.world.engines());
            }
            matches!(e, Event::Report(_))
        });
        assert!(!engines_seen.is_empty() && engines_seen.iter().all(|n| *n == 0));
        r.until_phase(Phase::On(State::Active));
        assert_eq!(r.world.engines(), 1);
    }

    fn stage(e: &Event, s: Stage) -> bool {
        matches!(e, Event::Changed(v) if v.phase == Phase::Testing(s))
    }

    #[test]
    fn the_connection_test_runs_alone_and_the_connection_comes_back() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Test);
        r.until("stage 1", |e| stage(e, Stage::PassThrough));
        r.until("stage 3", |e| stage(e, Stage::DnsDpi));
        let v = r.until_phase(Phase::On(State::Active));
        let c = v.comparison.expect("the result");
        assert_eq!(c.method, Some(StrategyId::Disorder));
        let open = |s| c.stage(s).summary().unwrap().0;
        assert_eq!((open(Stage::PassThrough), open(Stage::DnsOnly), open(Stage::DnsDpi)), (0, 0, 6));
        // The one of the app, the one of the test, and the app's again.
        assert_eq!((r.world.starts(), r.world.engines()), (3, 1));
        // A choice it depends on makes it old, once it is in use.
        r.ctl.send(Cmd::SetMode(Mode::General));
        assert!(r.until_waiting(1).comparison.is_some());
        r.ctl.send(Cmd::Apply);
        r.until("no old result", |e| matches!(e, Event::Changed(v) if v.comparison.is_none()));
    }

    #[test]
    fn a_list_sent_during_a_test_is_not_shown_as_taken_too_early() {
        let r = rig(|w| w.probe_time = Duration::from_millis(150));
        r.ctl.send(Cmd::Test);
        r.until("stage 1", |e| stage(e, Stage::PassThrough));
        let mut list = sites::prefilled();
        sites::add(&mut list, "a.example").unwrap();
        r.ctl.send(Cmd::SetSites(list.clone()));
        r.ctl.send(Cmd::SetTheme(ThemeChoice::Paper));
        r.ctl.send(Cmd::SetCheckUpdates(false));
        let Event::Changed(v) = r.until("a later stage", |e| stage(e, Stage::DnsOnly)) else {
            unreachable!()
        };
        assert_eq!((v.sites.len(), v.lists_taken), (6, 0), "still the old list, and it says so");
        let Event::Changed(v) = r.until("taken", |e| matches!(e, Event::Changed(v) if v.lists_taken == 1)) else {
            unreachable!()
        };
        assert_eq!(v.sites, list);
        assert_eq!(v.preferences, Preferences { theme: ThemeChoice::Paper, auto_check_updates: false });
    }

    #[test]
    fn a_cancelled_test_restores_what_was_before() {
        for connected in [true, false] {
            let r = rig(|_| {});
            if connected {
                r.ctl.send(Cmd::Connect);
                r.until_phase(Phase::On(State::Active));
            }
            r.world.edit(|w| w.probe_time = Duration::from_secs(2));
            r.ctl.send(Cmd::Test);
            r.until("running", |e| stage(e, Stage::PassThrough));
            r.world.edit(|w| w.probe_time = Duration::ZERO);
            let t = Instant::now();
            r.ctl.cancel_diag();
            let end = if connected { Phase::On(State::Active) } else { Phase::Off };
            r.until("restored", |e| matches!(e, Event::Changed(v) if v.phase == end
                && v.note == Some(Note::TestCancelled) && v.comparison.is_none()));
            assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
            assert_eq!(r.world.engines(), usize::from(connected));
        }
    }

    #[test]
    fn a_second_request_does_not_cancel_the_first() {
        // Both before the worker has said anything.
        for (first, second) in [(Cmd::Test, Cmd::Diagnose), (Cmd::Diagnose, Cmd::Test)] {
            let r = rig(|w| w.probe_time = Duration::from_millis(20));
            let test = first == Cmd::Test;
            assert!(r.ctl.send(first));
            assert!(r.ctl.send(second.clone()));
            assert!(r.ctl.send(second.clone()));
            let mut reports = 0;
            let done = if test { Note::TestDone } else { Note::ReportSaved };
            r.until("the first one to end", |e| {
                reports += usize::from(matches!(e, Event::Report(_)));
                if let Event::Changed(v) = e {
                    assert!(!matches!(v.note, Some(Note::TestCancelled | Note::ReportCancelled)));
                    let other = if test {
                        matches!(v.phase, Phase::Diag { .. })
                    } else {
                        matches!(v.phase, Phase::Testing(_))
                    };
                    assert!(!other, "{:?}", v.phase);
                }
                matches!(e, Event::Changed(v) if v.note == Some(done.clone()))
            });
            assert_eq!(reports, usize::from(!test));
            // The panel offers the buttons again now, and they work.
            assert!(r.ctl.send(second));
            let done = if test { Note::ReportSaved } else { Note::TestDone };
            r.until("the second one", |e| matches!(e, Event::Changed(v) if v.note == Some(done.clone())));
        }
    }

    #[test]
    fn cancel_works_before_the_job_has_begun_and_a_new_one_may_follow() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Test);
        r.ctl.cancel_diag();
        r.ctl.send(Cmd::Diagnose);
        r.until("the report", |e| {
            assert!(!matches!(e, Event::Changed(v) if v.note == Some(Note::TestDone)));
            matches!(e, Event::Report(_))
        });
    }

    #[test]
    fn a_test_does_not_hide_that_the_internet_was_lost() {
        let r = rig(|w| (w.offline, w.hurry) = (true, 500));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::InternetLost);
        r.ctl.send(Cmd::Test);
        r.until("stage 1", |e| stage(e, Stage::PassThrough));
        let v = r.until_phase(Phase::InternetLost);
        assert_eq!((v.note, r.world.engines()), (Some(Note::TestDone), 0));
    }

    #[test]
    fn exit_cancels_diagnostics() {
        let r = rig(|w| w.diag_step = Duration::from_millis(200));
        r.ctl.send(Cmd::Diagnose);
        r.until(
            "diagnostics",
            |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Diag { step: 1, .. })),
        );
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| {
            assert!(
                !matches!(e, Event::Report(_)),
                "the report was not cancelled"
            );
            *e == Event::Stopped
        });
        assert_eq!(r.world.starts(), 0);
    }

    #[test]
    fn replacing_a_cancelled_diagnostic_does_not_revive_it() {
        let r = rig(|w| w.diag_step = Duration::from_millis(100));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::Diagnose);
        r.until("first test", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Diag { step: 1, .. })));
        r.ctl.cancel_diag();
        r.ctl.send(Cmd::Diagnose);
        r.until("second test start", |e| {
            assert!(!matches!(e, Event::Report(_)), "the first test was revived");
            matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Diag { step: 0, .. }))
        });
        r.ctl.cancel_diag();
        r.until("restored connection", |e| {
            assert!(!matches!(e, Event::Report(_)));
            matches!(e, Event::Changed(v) if v.phase == Phase::On(State::Active))
        });
        assert_eq!(r.world.engines(), 1);
    }

    #[test]
    fn cancelling_while_disconnected_leaves_the_engine_stopped() {
        let r = rig(|w| w.diag_step = Duration::from_millis(100));
        r.ctl.send(Cmd::Diagnose);
        r.until("test started", |e| matches!(e, Event::Changed(v) if matches!(v.phase, Phase::Diag { step: 1, .. })));
        r.ctl.cancel_diag();
        r.until("cancelled", |e| {
            assert!(!matches!(e, Event::Report(_)));
            matches!(e, Event::Changed(v) if v.phase == Phase::Off && v.note == Some(Note::ReportCancelled))
        });
        assert_eq!(r.world.starts(), 0);
    }

    #[test]
    fn settings_that_cannot_be_read_are_not_written_over() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let backend = World::new(Duration::ZERO).backend(dir.path());
        let path = backend.config_path.clone();
        Config { mode: Mode::General, ..Config::default() }.save(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let held = std::fs::File::options().read(true).share_mode(0).open(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let ctl = Controller::start(backend, move |e| drop(tx.send(e))).unwrap();
        drop(held);
        let told = |rx: &mpsc::Receiver<Event>| {
            while let Ok(e) = rx.recv_timeout(Duration::from_secs(10)) {
                if matches!(e, Event::Changed(v) if v.note == Some(Note::Settings(Trouble::Unread))) {
                    return;
                }
            }
            panic!("the user was not told");
        };
        told(&rx);
        ctl.send(Cmd::SetTheme(ThemeChoice::Paper));
        told(&rx);
        ctl.send(Cmd::Exit);
        while rx.recv().is_ok_and(|e| e != Event::Stopped) {}
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_driver_error_is_shown_and_retry_recovers() {
        let r = rig(|w| w.start_error = Some(1275));
        r.ctl.send(Cmd::Connect);
        r.until(
            "the failure",
            |e| matches!(e, Event::Changed(v) if matches!(&v.phase, Phase::On(State::Failed(m)) if m.contains("1275"))),
        );
        r.world.edit(|w| w.start_error = None);
        r.ctl.send(Cmd::Retry);
        r.until_phase(Phase::On(State::Active));
    }

    #[test]
    fn a_dead_secure_dns_is_reported() {
        let r = rig(|w| w.dns_down = true);
        r.ctl.send(Cmd::Connect);
        r.until(
            "secure DNS down",
            |e| matches!(e, Event::Changed(v) if matches!(v.runtime.dns, monitor::DnsActivity::Failed { .. })),
        );
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        r.ctl.send(Cmd::Apply);
        r.until_phase(Phase::Stopping { restart: true });
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!(v.runtime.dns, monitor::DnsActivity::Off);
    }

    #[test]
    fn a_report_after_a_lost_connection_has_no_older_lookups() {
        let r = rig(|w| w.hurry = 500);
        let report = || {
            r.ctl.send(Cmd::Diagnose);
            match r.until("the report", |e| matches!(e, Event::Report(_))) {
                Event::Report(path) => std::fs::read_to_string(path).unwrap(),
                _ => unreachable!(),
            }
        };
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        // What a connection that ends by itself has seen is in the report.
        r.ctl.send(Cmd::Disconnect);
        r.until_phase(Phase::Off);
        assert!(!report().contains("Last connection: none"));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.world.edit(|w| w.offline = true);
        r.until_phase(Phase::InternetLost);
        assert!(report().contains("Last connection: none"));
    }

    #[test]
    fn offline_stops_and_requires_connect_again() {
        let r = rig(|w| (w.offline, w.hurry) = (true, 500));
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Waiting));
        assert_eq!(r.world.engines(), 0);
        let v = r.until_phase(Phase::InternetLost);
        assert_eq!(v.runtime.packets, monitor::PacketActivity::Stopped);
        assert_eq!(r.world.engines(), 0);
        r.world.edit(|w| w.offline = false);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(r.world.engines(), 0);
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        assert_eq!(r.world.engines(), 1);
    }

    #[test]
    fn invalid_custom_doh_does_not_replace_the_saved_provider() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::SetDns(DnsChoice::Custom("http://example.com/dns-query".into())));
        let v = match r.until("invalid DNS", |e| matches!(e, Event::Changed(v) if v.note == Some(Note::InvalidDns))) {
            Event::Changed(v) => *v,
            _ => unreachable!(),
        };
        assert_eq!(v.network.dns, DnsChoice::Cloudflare);
        assert_eq!(Config::load_or_default(&r.config).dns, DnsChoice::Cloudflare);
        assert_eq!(r.world.starts(), 0);
    }
}
