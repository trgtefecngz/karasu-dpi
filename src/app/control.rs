//! The worker between the panel and the engine: it owns the [`Supervisor`] and runs everything
//! that can block (start, stop, diagnostics) on one thread, so the UI thread never waits.
//!
//! The panel sends [`Cmd`]s and gets a [`View`] back whenever something changed. Commands only
//! change what is *wanted*; the worker then takes one step at a time towards it and looks at the
//! commands again after every step, so quick clicks collapse into the last wish.
//!
//! A supervisor cannot change its config, so a changed choice means stop and start again.

use crate::auto::monitor::{self, State, Supervisor};
use crate::auto::select::SiteResult;
use crate::config::{Config, DnsChoice, Mode, StrategyChoice};
use crate::diag;
use crate::engine::StrategyId;
use crate::scan::Found;
use crate::sites::{self, Site};
use anyhow::Result;
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// How often a running supervisor is asked for its status.
const POLL: Duration = Duration::from_millis(500);

type OnEvent = dyn Fn(Event) + Send + Sync;
type OnProgress<'a> = &'a mut dyn FnMut(&diag::Progress);
type StartDeps = dyn Fn(&Config) -> (monitor::Deps, Vec<String>) + Send;
type Scan = dyn Fn(&str) -> Option<Vec<Found>> + Send + Sync;
type RunDiag = dyn Fn(&Config, Arc<AtomicBool>, OnProgress<'_>) -> Result<PathBuf> + Send;

/// What the worker needs from the outside: the real machine, or the preview's fakes.
pub struct Backend {
    /// Dependencies and target list for a new supervisor.
    pub start: Box<StartDeps>,
    /// Write a diagnostics report; must return soon after the flag is raised.
    pub diag: Box<RunDiag>,
    /// Ask a site which other addresses belong to it. May take some seconds.
    pub scan: Arc<Scan>,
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
    /// The user's sites, the whole list.
    SetSites(Vec<Site>),
    /// Start with Windows.
    SetAutostart(bool),
    Diagnose,
    Exit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Nothing runs.
    Off,
    /// A supervisor runs.
    On(State),
    /// Stopping; `restart` when it starts again right after with new choices.
    Stopping { restart: bool },
    /// Diagnostics are running.
    Diag { step: usize, total: usize },
}

/// A one-line message from the last action, shown until the next command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    ReportSaved,
    ReportFailed(String),
    NotSaved,
    /// "Start with Windows" could not be changed.
    AutostartFailed,
}

/// Everything the panel shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub phase: Phase,
    pub mode: Mode,
    pub method: StrategyChoice,
    pub dns: DnsChoice,
    pub sites: Vec<Site>,
    /// What the last search found for each site; empty while there is nothing valid to show.
    pub results: Vec<SiteResult>,
    pub autostart: bool,
    /// The strategy in use, when there is one to show.
    pub strategy: Option<StrategyId>,
    pub dns_down: bool,
    pub note: Option<Note>,
}

/// What the worker tells the UI. Sent from the worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Changed(View),
    /// The diagnostics report is ready.
    Report(PathBuf),
    /// Everything is stopped; the process may exit.
    Stopped,
    /// The worker panicked. Its engine is stopped, and no command works any more.
    Crashed,
}

/// Handle used by the UI thread. No call blocks.
pub struct Controller {
    tx: mpsc::Sender<Cmd>,
    cancel_diag: Arc<AtomicBool>,
}

impl Controller {
    pub fn start(
        backend: Backend,
        on_event: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Controller> {
        let (tx, rx) = mpsc::channel();
        let cancel_diag = Arc::new(AtomicBool::new(false));
        let on_event: Arc<OnEvent> = Arc::new(on_event);
        let on_crash = Arc::clone(&on_event);
        let worker = Worker {
            cfg: Config::load_or_default(&backend.config_path),
            backend,
            on_event,
            cancel_diag: Arc::clone(&cancel_diag),
            sup: None,
            scan: None,
            asked: HashSet::new(),
            want: false,
            restart: false,
            diag: false,
            phase: Phase::Off,
            note: None,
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
        Ok(Controller { tx, cancel_diag })
    }

    /// Returns false when the worker is gone (it crashed); its engine is stopped then.
    pub fn send(&self, cmd: Cmd) -> bool {
        // The flag changes on this side only, in the order of the clicks: a cancel can never be
        // undone by a diagnostics run that starts late.
        match cmd {
            Cmd::Diagnose => self.cancel_diag.store(false, Ordering::SeqCst),
            Cmd::Exit => self.cancel_diag(),
            _ => {}
        }
        self.tx.send(cmd).is_ok()
    }

    pub fn cancel_diag(&self) {
        self.cancel_diag.store(true, Ordering::SeqCst);
    }
}

struct Worker {
    backend: Backend,
    on_event: Arc<OnEvent>,
    cancel_diag: Arc<AtomicBool>,
    cfg: Config,
    sup: Option<Supervisor>,
    /// The site that is being asked for its addresses, and where the answer arrives. A run that
    /// is no longer wanted is left to end by itself; it has its own time limit.
    scan: Option<(String, mpsc::Receiver<Option<Vec<Found>>>)>,
    /// Sites asked during this connection; one that did not answer is asked again in the next.
    asked: HashSet<String>,
    /// The user wants to be connected.
    want: bool,
    /// A choice changed while connected.
    restart: bool,
    /// A diagnostics run was asked for.
    diag: bool,
    /// What to show while there is no supervisor.
    phase: Phase,
    note: Option<Note>,
    shown: Option<View>,
    autostart: bool,
}

impl Worker {
    fn run(mut self, rx: &mpsc::Receiver<Cmd>) {
        self.refresh();
        self.autostart = (self.backend.autostart)();
        loop {
            self.scan_sites();
            self.refresh();
            let first = if self.pending() {
                None
            } else if self.sup.is_some() {
                match rx.recv_timeout(POLL) {
                    Ok(c) => Some(c),
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => Some(Cmd::Exit),
                }
            } else {
                Some(rx.recv().unwrap_or(Cmd::Exit))
            };
            for cmd in first.into_iter().chain(rx.try_iter()) {
                if cmd == Cmd::Exit {
                    self.stop(false);
                    (self.on_event)(Event::Stopped);
                    return;
                }
                self.accept(cmd);
            }
            self.step();
        }
    }

    /// Is there a step to take without waiting for a command?
    fn pending(&self) -> bool {
        self.diag || self.restart || self.want != self.sup.is_some()
    }

    fn accept(&mut self, cmd: Cmd) {
        self.note = None;
        match cmd {
            Cmd::Connect => self.want = true,
            Cmd::Disconnect => self.want = false,
            Cmd::Retry => {
                if let Some(s) = &self.sup {
                    s.recheck();
                }
            }
            Cmd::SetMode(m) => self.change(|c| std::mem::replace(&mut c.mode, m) != m),
            Cmd::SetMethod(m) => self.change(|c| std::mem::replace(&mut c.strategy, m) != m),
            Cmd::SetDns(d) => {
                self.change(|c| std::mem::replace(&mut c.dns, d.clone()) != d);
            }
            Cmd::SetSites(s) => {
                self.change(|c| std::mem::replace(&mut c.sites, s.clone()) != s);
            }
            Cmd::SetAutostart(on) => {
                if let Err(e) = (self.backend.set_autostart)(on) {
                    tracing::error!("cannot change the start with Windows: {e:#}");
                    self.note = Some(Note::AutostartFailed);
                }
                // What is true now, also after a failure half way.
                self.autostart = (self.backend.autostart)();
            }
            Cmd::Diagnose => self.diag = true,
            Cmd::Exit => {} // handled by `run`
        }
    }

    /// Apply a choice; save it and restart a running engine when it is a real change.
    fn change(&mut self, f: impl FnOnce(&mut Config) -> bool) {
        if !f(&mut self.cfg) {
            return;
        }
        self.save();
        self.restart = true;
    }

    fn save(&mut self) {
        if let Err(e) = self.cfg.save(&self.backend.config_path) {
            tracing::error!("cannot save the config: {e:#}");
            self.note = Some(Note::NotSaved);
        }
    }

    /// While connected, ask the sites the catalogue does not know for their other addresses, one
    /// after the other. New addresses are used at once, without reconnecting.
    fn scan_sites(&mut self) {
        let Some(sup) = &self.sup else {
            self.scan = None;
            self.asked.clear();
            return;
        };
        if let Some((name, answer)) = &self.scan {
            let found = match answer.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Ok(found) => found,
                Err(mpsc::TryRecvError::Disconnected) => None,
            };
            let site = self
                .cfg
                .sites
                .iter_mut()
                .find(|s| s.to_scan() == Some(name));
            let news = match (site, found) {
                (Some(site), Some(found)) => {
                    tracing::info!("an own site named {} more addresses", found.len());
                    site.scan_done(found);
                    true
                }
                _ => false,
            };
            self.scan = None;
            if news {
                sup.set_targets(sites::targets(&self.cfg));
                self.save();
            }
            return;
        }
        if !matches!(sup.status().state, State::Active | State::NotBlocked) {
            return;
        }
        let next = self
            .cfg
            .sites
            .iter()
            .filter(|s| s.any_on())
            .filter_map(Site::to_scan)
            .find(|n| !self.asked.contains(*n));
        if let Some(name) = next.map(str::to_owned) {
            self.asked.insert(name.clone());
            let (tx, rx) = mpsc::channel();
            let (scan, host) = (Arc::clone(&self.backend.scan), name.clone());
            let spawned = std::thread::Builder::new()
                .name("karasu-scan".into())
                .spawn(move || {
                    let _ = tx.send(scan(&host));
                });
            if spawned.is_ok() {
                self.scan = Some((name, rx));
            }
        }
    }

    /// One step towards what is wanted.
    fn step(&mut self) {
        if self.sup.is_some() {
            if self.diag || self.restart || !self.want {
                self.stop(self.want && !self.diag);
            }
        } else if std::mem::take(&mut self.diag) {
            self.run_diag();
        } else {
            self.restart = false;
            if self.want {
                self.connect();
            } else {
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
            self.phase = Phase::Stopping { restart };
            self.refresh();
            sup.stop();
            tracing::info!("disconnected");
        }
        // Otherwise the next step changes the phase by itself.
        if !restart && !self.diag {
            self.phase = Phase::Off;
        }
    }

    fn run_diag(&mut self) {
        self.phase = Phase::Diag { step: 0, total: 1 };
        self.refresh();
        // Only the progress changes meanwhile, so the views are built from a copy.
        let base = self.view();
        let on_event = &self.on_event;
        let mut progress = |p: &diag::Progress| {
            on_event(Event::Changed(View {
                phase: Phase::Diag {
                    step: p.step,
                    total: p.total.max(1),
                },
                ..base.clone()
            }));
        };
        let cancel = Arc::clone(&self.cancel_diag);
        let result = (self.backend.diag)(&self.cfg, cancel, &mut progress);
        self.shown = None;
        self.phase = Phase::Off;
        match result {
            Ok(path) => {
                self.note = Some(Note::ReportSaved);
                (self.on_event)(Event::Report(path));
            }
            Err(_) if self.cancel_diag.load(Ordering::SeqCst) => {
                tracing::info!("diagnostics cancelled");
            }
            Err(e) => {
                tracing::error!("diagnostics failed: {e:#}");
                self.note = Some(Note::ReportFailed(format!("{e:#}")));
            }
        }
    }

    fn view(&self) -> View {
        let status = self.sup.as_ref().map(Supervisor::status);
        View {
            phase: status
                .as_ref()
                .map_or_else(|| self.phase.clone(), |s| Phase::On(s.state.clone())),
            mode: self.cfg.mode,
            method: self.cfg.strategy,
            dns: self.cfg.dns.clone(),
            sites: self.cfg.sites.clone(),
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
            autostart: self.autostart,
            strategy: status.and_then(|s| s.strategy),
            dns_down: self.sup.as_ref().is_some_and(Supervisor::secure_dns_down),
            note: self.note.clone(),
        }
    }

    /// Tell the UI, but only when something it shows has changed.
    fn refresh(&mut self) {
        let view = self.view();
        if self.shown.as_ref() != Some(&view) {
            (self.on_event)(Event::Changed(view.clone()));
            self.shown = Some(view);
        }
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
                Event::Changed(v) => v,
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
        assert_eq!(v.mode, Mode::General);
        assert_eq!((r.world.starts(), r.world.engines()), (2, 1));
        assert_eq!(Config::load_or_default(&r.config).mode, Mode::General);
        // Choosing what is chosen already does nothing.
        r.ctl.send(Cmd::SetMode(Mode::General));
        r.ctl.send(Cmd::Exit);
        r.until("stopped", |e| *e == Event::Stopped);
        assert_eq!((r.world.starts(), r.world.engines()), (2, 0));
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
            |e| matches!(e, Event::Changed(v) if v.dns == DnsChoice::Off),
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

    #[test]
    fn an_own_site_is_asked_once_connected_without_reconnecting() {
        let r = rig(|w| w.scan_time = Duration::from_millis(50));
        let mut sites = sites::prefilled();
        for s in ["a.example", "silent.example"] {
            sites::add(&mut sites, s).unwrap();
        }
        r.ctl.send(Cmd::SetSites(sites));
        r.ctl.send(Cmd::Connect);
        let more = |v: &View| v.sites.iter().any(|s| s.name == "a.example" && s.scanned());
        let Event::Changed(v) = r.until(
            "the other addresses",
            |e| matches!(e, Event::Changed(v) if more(v)),
        ) else {
            unreachable!()
        };
        assert_eq!(v.phase, Phase::On(State::Active));
        let end = Instant::now() + Duration::from_secs(20);
        while !r.world.targets().iter().any(|t| t == "a-cdn.example") {
            assert!(Instant::now() < end, "the engine never got the address");
            std::thread::sleep(Duration::from_millis(10));
        }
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
            |e| matches!(e, Event::Changed(v) if v.dns_down),
        );
        r.ctl.send(Cmd::SetDns(DnsChoice::Off));
        let v = r.until_phase(Phase::On(State::Active));
        assert!(!v.dns_down, "switched off is not down");
    }
}
