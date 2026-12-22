//! The worker between the panel and the engine: it owns the [`Supervisor`] and runs everything
//! that can block (start, stop, diagnostics) on one thread, so the UI thread never waits.
//!
//! The panel sends [`Cmd`]s and gets a [`View`] back whenever something changed. Commands only
//! change what is *wanted*; the worker then takes one step at a time towards it and looks at the
//! commands again after every step, so quick clicks collapse into the last wish.
//!
//! A supervisor cannot change its config, so a changed choice means stop and start again.

use crate::auto::monitor::{self, RuntimeStatus, State, Supervisor};
use crate::auto::select::SiteResult;
use crate::compare::{Comparison, Stage};
use crate::config::{Config, DnsChoice, IspChoice, Mode, NetworkSettings, Preferences, StrategyChoice, ThemeChoice};
use crate::diag;
use crate::engine::StrategyId;
use crate::net::netid::{Link, LinkKind};
use crate::scan::Found;
use crate::sites::{self, Site, SiteId};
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
type RunDiag = dyn Fn(&Config, Arc<AtomicBool>, OnProgress<'_>) -> Result<PathBuf> + Send;

/// What the worker needs from the outside: the real machine, or the preview's fakes.
pub struct Backend {
    /// Dependencies and target list for a new supervisor.
    pub start: Box<StartDeps>,
    /// Write a diagnostics report; must return soon after the flag is raised.
    pub diag: Box<RunDiag>,
    /// The connection test with the method that was in use, if any. `None` when the flag was raised.
    pub compare: Box<Compare>,
    /// Ask a site which other addresses belong to it. May take some seconds.
    pub scan: Arc<Scan>,
    /// The network the PC is on, from local tables only.
    pub network: Box<dyn Fn() -> Option<Link> + Send>,
    /// How often [`Backend::network`] is asked.
    pub network_poll: Duration,
    pub config_path: PathBuf,
    /// Does the app start with Windows? Asked once, at the start.
    pub autostart: Box<dyn Fn() -> bool + Send>,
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
    /// Compare the connection without the app, with Secure DNS, and with the method as well.
    Test,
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
}

/// A one-line message from the last action, shown until the next command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    TestDone,
    TestCancelled,
    ReportSaved,
    ReportCancelled,
    ReportFailed(String),
    NotSaved,
    InvalidDns,
    /// A site was asked for more addresses; this many new ones wait for review.
    Discovered(usize),
    /// The site did not answer.
    DiscoverFailed,
    /// "Start with Windows" could not be changed.
    AutostartFailed,
    Profile(ProfileNews, String),
    ProfileRefused(&'static str),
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
    /// The strategy in use, when there is one to show.
    pub strategy: Option<StrategyId>,
    pub runtime: RuntimeStatus,
    /// The last connection test; while one runs, what it has found so far. Gone when a choice
    /// changed that it depends on.
    pub comparison: Option<Arc<Comparison>>,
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
    cancel_diag: Mutex<Option<Arc<AtomicBool>>>,
}

enum Request {
    Command(Cmd),
    Job(Job, Arc<AtomicBool>),
}

/// Work that needs the engine stopped. The connection comes back after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Job {
    Report,
    Test,
}

impl Controller {
    pub fn start(
        backend: Backend,
        on_event: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Controller> {
        let (tx, rx) = mpsc::channel();
        let on_event: Arc<OnEvent> = Arc::new(on_event);
        let on_crash = Arc::clone(&on_event);
        let mut cfg = Config::load_or_default(&backend.config_path);
        cfg.prepare_profiles();
        let worker = Worker {
            cfg,
            backend,
            on_event,
            sup: None,
            scan: None,
            asked: HashSet::new(),
            discover: VecDeque::new(),
            want: false,
            restart: false,
            job: None,
            last_method: None,
            comparison: None,
            phase: Phase::Off,
            note: None,
            note_count: 0,
            lists_taken: 0,
            link: None,
            link_seen: None,
            link_asked: None,
            shown: None,
            autostart: false,
        };
        std::thread::Builder::new()
            .name("karasu-control".into())
            .spawn(move || {
                // Unwinding drops the worker and with it the supervisor, which stops the engine.
                // The receiver goes too, so later commands are refused instead of lost.
                if catch_unwind(AssertUnwindSafe(move || worker.run(&rx))).is_err() {
                    on_crash(Event::Crashed);
                }
            })?;
        Ok(Controller { tx, cancel_diag: Mutex::new(None) })
    }

    /// Returns false when the worker is gone (it crashed); its engine is stopped then.
    pub fn send(&self, cmd: Cmd) -> bool {
        // Each request has its own flag. A new test cannot clear an older cancellation.
        let mut current = self.cancel_diag.lock().unwrap_or_else(PoisonError::into_inner);
        let request = match cmd {
            Cmd::Diagnose | Cmd::Test => {
                if let Some(old) = current.as_ref() {
                    old.store(true, Ordering::SeqCst);
                }
                let cancel = Arc::new(AtomicBool::new(false));
                *current = Some(cancel.clone());
                Request::Job(if cmd == Cmd::Test { Job::Test } else { Job::Report }, cancel)
            }
            Cmd::Exit => {
                if let Some(cancel) = current.as_ref() {
                    cancel.store(true, Ordering::SeqCst);
                }
                Request::Command(cmd)
            }
            _ => Request::Command(cmd),
        };
        self.tx.send(request).is_ok()
    }

    pub fn cancel_diag(&self) {
        if let Some(cancel) = self.cancel_diag.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            cancel.store(true, Ordering::SeqCst);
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
    /// A choice changed while connected.
    restart: bool,
    /// A test or a report was asked for.
    job: Option<(Job, Arc<AtomicBool>)>,
    /// The method that was in use when the engine was stopped for a job.
    last_method: Option<StrategyId>,
    comparison: Option<Arc<Comparison>>,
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
    autostart: bool,
}

impl Worker {
    fn run(mut self, rx: &mpsc::Receiver<Request>) {
        self.refresh();
        self.autostart = (self.backend.autostart)();
        loop {
            self.detach_offline();
            self.follow_network();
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
            } else if self.cfg.auto_profile {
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
                    Request::Job(job, cancel) => {
                        self.note = None;
                        self.job = Some((job, cancel));
                    }
                }
            }
            self.step();
        }
    }

    /// Is there a step to take without waiting for a command?
    fn pending(&self) -> bool {
        self.job.is_some() || self.restart || self.want != self.sup.is_some()
    }

    fn detach_offline(&mut self) {
        if self.sup.as_ref().is_some_and(|sup| sup.status().state == State::Offline) {
            if let Some(sup) = self.sup.take() { sup.stop(); }
            self.want = false;
            self.restart = false;
            self.phase = Phase::InternetLost;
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
            Ok(restart) => {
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
                self.want = true;
            }
            Cmd::Disconnect => self.want = false,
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
                    self.say(Note::AutostartFailed);
                }
                // What is true now, also after a failure half way.
                self.autostart = (self.backend.autostart)();
            }
            Cmd::Diagnose | Cmd::Test => unreachable!("these requests carry a cancellation flag"),
            Cmd::Exit => {} // handled by `run`
        }
    }

    fn prefer(&mut self, preferences: Preferences) {
        if self.cfg.preferences != preferences {
            self.cfg.preferences = preferences;
            self.save();
        }
    }

    /// Apply a choice; save it and restart a running engine when it is a real change.
    fn change(&mut self, f: impl FnOnce(&mut Config) -> bool) {
        if !f(&mut self.cfg) {
            return;
        }
        self.save();
        self.restart = true;
        self.comparison = None;
    }

    fn save(&mut self) {
        if let Err(e) = self.cfg.save(&self.backend.config_path) {
            tracing::error!("cannot save the config: {e:#}");
            self.say(Note::NotSaved);
        }
    }

    /// Take over the edited list. The engine restarts only when that is needed: new addresses
    /// reach a running one, and titles or suggestions do not concern it at all.
    fn set_sites(&mut self, mut list: Vec<Site>) {
        self.lists_taken = self.lists_taken.wrapping_add(1);
        sites::keep_discoveries(&mut list, &self.cfg.sites);
        if self.cfg.sites == list {
            return;
        }
        let (old_exam, old) = (sites::exam(&self.cfg), sites::targets(&self.cfg));
        self.cfg.sites = list;
        self.save();
        let new = sites::targets(&self.cfg);
        // A running engine may still know the IP addresses of a name that was taken out.
        let covered = SuffixSet::new(&new);
        if sites::exam(&self.cfg) != old_exam || !old.iter().all(|t| covered.matches(t)) {
            self.restart = true;
            self.comparison = None;
        } else if new != old {
            if let Some(sup) = &self.sup {
                sup.set_targets(new);
            }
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
                    if wanted && self.note != Some(Note::NotSaved) {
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
        let next = self
            .cfg
            .sites
            .iter()
            .filter(|s| s.any_on())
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
        if let Some((job, _)) = self.job.take_if(|(_, cancel)| cancel.load(Ordering::SeqCst)) {
            self.last_method = None;
            self.say(job.cancelled());
        }
        if self.job.is_some() {
            // The connection may have been lost since the last look.
            self.detach_offline();
        }
        if self.sup.is_some() {
            if self.job.is_some() || self.restart || !self.want {
                self.stop(self.want && self.job.is_none());
            }
        } else if let Some((job, cancel)) = self.job.take() {
            // A lost connection stays one: the job does not turn it into "never connected".
            let before = if self.phase == Phase::InternetLost {
                Phase::InternetLost
            } else {
                Phase::Off
            };
            match job {
                Job::Report => self.run_diag(&cancel),
                Job::Test => self.run_test(&cancel),
            }
            self.shown = None;
            self.phase = before;
            self.last_method = None;
        } else {
            self.restart = false;
            if self.want {
                self.connect();
            } else if self.phase != Phase::InternetLost {
                // Also when the wish changed during the stop for a restart.
                self.phase = Phase::Off;
            }
        }
    }

    fn connect(&mut self) {
        tracing::info!(
            "connect: mode={:?} method={:?} secure_dns={}",
            self.cfg.mode,
            self.cfg.strategy,
            self.cfg.dns != DnsChoice::Off
        );
        let (deps, targets) = (self.backend.start)(&self.cfg);
        self.sup = Some(Supervisor::start(deps, self.cfg.clone(), targets));
        self.phase = Phase::Off;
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
                _ => Phase::Stopping { restart },
            };
            self.refresh();
            sup.stop();
            tracing::info!("disconnected");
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
        match (self.backend.compare)(&self.cfg, self.last_method, cancel, &mut progress) {
            Some(c) => {
                tracing::info!("connection test finished");
                self.comparison = Some(Arc::new(c));
                self.say(Note::TestDone);
            }
            None => {
                tracing::info!("connection test cancelled");
                self.say(Note::TestCancelled);
            }
        }
    }

    fn run_diag(&mut self, cancel: &Arc<AtomicBool>) {
        self.phase = Phase::Diag { step: 0, total: 1 };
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
        let result = (self.backend.diag)(&self.cfg, cancel.clone(), &mut progress);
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
        View {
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
            strategy: status.and_then(|s| s.strategy),
            runtime: self.sup.as_ref().map_or_else(
                || RuntimeStatus::inactive(self.cfg.dns != DnsChoice::Off),
                Supervisor::runtime_status,
            ),
            comparison: self.comparison.clone(),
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
        if self.shown.as_ref() != Some(&view) {
            (self.on_event)(Event::Changed(Box::new(view.clone())));
            self.shown = Some(view);
        }
    }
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
        let dir = tempfile::tempdir().unwrap();
        let world = World::new(Duration::ZERO);
        world.edit(setup);
        let backend = world.backend(dir.path());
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
    fn a_new_choice_restarts_once_and_is_saved() {
        let r = rig(|_| {});
        r.ctl.send(Cmd::Connect);
        r.until_phase(Phase::On(State::Active));
        r.ctl.send(Cmd::SetMode(Mode::General));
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
        // Exit right behind it must not lose the change.
        r.ctl.send(Cmd::SetSites(sites.clone()));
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
        r.until_phase(Phase::Stopping { restart: true });
        r.until_phase(Phase::On(State::Active));
        assert!(!r.world.targets().iter().any(|t| t == "extra.example"));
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
        r.world.edit(|w| w.autostart_fails = true);
        r.ctl.send(Cmd::SetAutostart(true));
        r.until(
            "the failure",
            |e| matches!(e, Event::Changed(v) if !v.autostart && v.note == Some(Note::AutostartFailed)),
        );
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
        // A choice it depends on makes it old.
        r.ctl.send(Cmd::SetMode(Mode::General));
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
    fn a_test_does_not_hide_that_the_internet_was_lost() {
        let r = rig(|w| w.offline = true);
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
        let v = r.until_phase(Phase::On(State::Active));
        assert_eq!(v.runtime.dns, monitor::DnsActivity::Off);
    }

    #[test]
    fn offline_stops_and_requires_connect_again() {
        let r = rig(|w| w.offline = true);
        r.ctl.send(Cmd::Connect);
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
