//! Does by itself what a person would try by hand: the real worker of the tray app, the real driver
//! and the real Internet, one step after the other, with a verdict for each. Only the clicks and the
//! drawing are left out. Part of test builds only; `scripts/verify-app.ps1` runs it.
//!
//! It never touches what the user has: settings, reports and the memory of methods live in a folder
//! of its own, and "Start with Windows" cannot be changed.

use super::control::{Backend, Cmd, Controller, Event, Note, Phase, View};
use crate::auto::cache::Cache;
use crate::auto::monitor::{self, State};
use crate::cli::{probe, ProbeResult};
use crate::config::{Config, Mode, StrategyChoice};
use crate::{method_scan, sites, speed};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Added to the list; it must appear in nothing that is shared.
const OWN: &str = "drive-own-site.example";
const ORDINARY: [&str; 2] = ["example.com", "www.microsoft.com"];
const PROBE: Duration = Duration::from_secs(4);

/// Does this site open now?
type Opens<'a> = dyn Fn(&str) -> bool + 'a;
/// Cancel and Quit in the middle of a job.
const SOON: Duration = Duration::from_secs(12);

struct Drive<'a> {
    opens: &'a Opens<'a>,
    ctl: Controller,
    rx: mpsc::Receiver<Event>,
    /// The last view, and the last report.
    view: Option<View>,
    report: Option<PathBuf>,
    hints: usize,
    last_note: u32,
    passed: usize,
    failed: usize,
}

impl Drive<'_> {
    fn check(&mut self, what: &str, ok: bool, seen: &str) {
        if ok { self.passed += 1 } else { self.failed += 1 }
        println!("{} | {what} | {seen}", if ok { "PASS" } else { "FAIL" });
    }

    fn take(&mut self, e: Event) {
        match e {
            Event::Changed(v) => {
                if v.note_count != self.last_note {
                    self.last_note = v.note_count;
                    self.hints += usize::from(v.note == Some(Note::Reopen));
                }
                self.view = Some(*v);
            }
            Event::Report(path) => self.report = Some(path),
            Event::Stopped | Event::Crashed => {}
        }
    }

    /// Wait for a view like this. How long it took.
    fn until(&mut self, limit: Duration, f: impl Fn(&View) -> bool) -> Option<Duration> {
        // The fake engine of the tests answers at once.
        let limit = if cfg!(test) { limit.min(Duration::from_secs(6)) } else { limit };
        let start = Instant::now();
        loop {
            let e = self.rx.recv_timeout(limit.checked_sub(start.elapsed())?).ok()?;
            let changed = matches!(e, Event::Changed(_));
            self.take(e);
            if changed && self.view.as_ref().is_some_and(&f) {
                return Some(start.elapsed());
            }
        }
    }

    fn connected(&mut self, limit: Duration) -> Option<Duration> {
        self.until(limit, |v| matches!(v.phase, Phase::On(State::Active | State::NotBlocked)))
    }

    fn seen(&self) -> String {
        self.view.as_ref().map_or_else(|| "nothing".to_owned(), |v| format!("{:?}, note {:?}, method {:?}", v.phase, v.note, v.strategy))
    }

    /// A step that sends a command and waits for its end.
    fn step(&mut self, what: &str, cmd: Cmd, limit: Duration, f: impl Fn(&View) -> bool) -> bool {
        self.ctl.send(cmd);
        let took = self.until(limit, f);
        let seen = took.map_or_else(|| format!("not within {limit:?}: {}", self.seen()), |t| format!("{:.1} s", t.as_secs_f32()));
        self.check(what, took.is_some(), &seen);
        took.is_some()
    }

    fn back(&mut self, what: &str) {
        let took = self.connected(Duration::from_secs(90));
        let seen = format!("{took:?}: {}", self.seen());
        self.check(what, took.is_some(), &seen);
    }

    fn ordinary(&mut self, when: &str) {
        let closed: Vec<&str> = ORDINARY.into_iter().filter(|h| !(self.opens)(h) && !(self.opens)(h)).collect();
        self.check(&format!("ordinary sites open {when}"), closed.is_empty(), &format!("closed: {closed:?}"));
    }

    fn blocked(&mut self, site: Option<&str>, open: bool, when: &str) {
        let Some(site) = site else { return };
        // A second look, for one lost packet.
        let ok = (self.opens)(site) == open || (self.opens)(site) == open;
        self.check(&format!("the blocked site is {} {when}", if open { "open" } else { "closed" }), ok, site);
    }

    fn speed(&mut self, whole: bool) {
        let Some(s) = self.view.as_ref().and_then(|v| v.speed.clone()) else {
            self.check("there is a measurement", false, &self.seen());
            return;
        };
        for line in s.report().lines() {
            println!("       {line}");
        }
        let full = |s: &speed::Side| s.down.len() == 2 && s.up.len() == 2 && s.delays.len() == 2;
        if whole {
            self.check("both sides were measured twice", s.end == speed::End::Done && full(&s.without) && full(&s.with), &format!("{:?}", s.end));
        }
        self.check("no more data than promised", s.bytes <= speed::MOST_MB * 1_000_000, &format!("{} bytes", s.bytes));
    }
}

/// Run everything for real. `blocked`: a site a simulated box keeps closed, if there is one. `dir`:
/// an own, empty folder. Returns whether all steps passed.
pub fn run(dir: &Path, blocked: Option<&str>) -> Result<bool> {
    let mut backend = super::real_backend();
    backend.config_path = dir.join("config.toml");
    backend.start = Box::new(|cfg| (monitor::Deps::real(Cache::in_memory(), monitor::PROBE_TIMEOUT), sites::targets(cfg)));
    let out = dir.to_path_buf();
    backend.diag = Box::new(move |cfg, before, cancel, progress| {
        let mut deps = crate::diag::Deps::real(monitor::PROBE_TIMEOUT);
        deps.out_dir = out.clone();
        (deps.last_dns, deps.last_scan, deps.last_speed, deps.cancel) = (before.dns, before.scan, before.speed, cancel);
        crate::diag::run(&deps, cfg, progress)
    });
    backend.autostart = Box::new(|| Ok(false));
    backend.set_autostart = Box::new(|_| anyhow::bail!("not in a test"));
    Ok(drive(backend, &|host| probe(host, PROBE).result == ProbeResult::Ok, blocked)? == 0)
}

/// Returns how many steps failed.
fn drive<'a>(backend: Backend, opens: &'a Opens<'a>, blocked: Option<&str>) -> Result<usize> {
    let mut cfg = Config::default();
    sites::add(&mut cfg.sites, OWN).map_err(anyhow::Error::msg)?;
    // The address does not exist, so it is on the list but no part of any verdict.
    let own = cfg.sites.last_mut().context("the own site")?;
    own.set_enabled(false);
    cfg.save(&backend.config_path)?;

    let offered = backend.speed_offered;
    let (tx, rx) = mpsc::channel();
    let ctl = Controller::start(backend, move |e| {
        let _ = tx.send(e);
    })?;
    let mut d = Drive { opens, ctl, rx, view: None, report: None, hints: 0, last_note: 0, passed: 0, failed: 0 };
    let minutes = |n: u64| Duration::from_secs(60 * n);

    d.ordinary("before anything");
    d.blocked(blocked, false, "before anything");

    // Connect.
    d.ctl.send(Cmd::Connect);
    d.back("Connect reaches a connection");
    let hinted = d.until(Duration::from_secs(3), |v| v.note == Some(Note::Reopen)).is_some() || d.hints > 0;
    d.check("the hint about programs comes with a method, and only then", hinted == blocked.is_some(), &format!("{} times", d.hints));
    d.blocked(blocked, true, "while connected");
    d.ordinary("while connected");

    // Scan, Use, Apply.
    let ended = |v: &View| matches!(v.note, Some(Note::ScanDone | Note::ScanStopped));
    if d.step("the Scan ends within two minutes", Cmd::ScanMethods, minutes(2), ended) {
        let scan = d.view.as_ref().and_then(|v| v.method_scan.clone());
        let done = scan.as_ref().is_some_and(|s| s.end == method_scan::End::Done);
        d.check("the Scan is complete", done, &scan.as_ref().map_or_else(String::new, |s| s.log_line()));
        d.back("the connection comes back after the Scan");
        let best = scan.and_then(|s| s.best());
        d.check("a method is recommended exactly when something is blocked", best.is_some() == blocked.is_some(), &format!("{best:?}"));
    }
    let method = d.view.as_ref().and_then(|v| v.method_scan.as_ref()?.best()).unwrap_or(crate::engine::StrategyId::FakeTtlSplit);
    let choice = StrategyChoice::Manual(method);
    d.step("Use waits for Apply", Cmd::SetMethod(choice), Duration::from_secs(5), |v| v.waiting.count() == 1);
    d.step("Apply connects again", Cmd::Apply, Duration::from_secs(60), |v| matches!(v.note, Some(Note::Applied(1))));
    d.blocked(blocked, true, "with the chosen method");

    // The connection test.
    d.step("the connection test ends", Cmd::Test, minutes(2), |v| v.note == Some(Note::TestDone));
    d.back("the connection comes back after the test");

    // Measure: to the end, then cancelled on the app's side. A build without it skips these.
    let measured = |v: &View| matches!(v.note, Some(Note::MeasureDone | Note::MeasureStopped));
    if offered {
        if d.step("the measurement ends within two minutes", Cmd::Measure, minutes(2), measured) {
            d.speed(true);
            d.back("the connection comes back after the measurement");
        }
        d.ctl.send(Cmd::Measure);
        let there = d.until(minutes(1), |v| matches!(v.phase, Phase::Measuring(s) if s.with && matches!(s.doing, speed::Doing::Transfer(_))));
        d.check("the measurement reaches the app's side", there.is_some(), &d.seen());
        d.ctl.cancel_diag();
        let took = d.until(SOON, |v| v.note == Some(Note::MeasureCancelled));
        d.check("Cancel ends it soon", took.is_some_and(|t| t < Duration::from_secs(5)), &format!("{took:?}"));
        d.back("the connection comes back after Cancel");
        d.blocked(blocked, true, "after Cancel");
    }

    // General mode: here the method works on every connection, the measuring ones too.
    d.step("General mode waits for Apply", Cmd::SetMode(Mode::General), Duration::from_secs(5), |v| v.waiting.mode);
    d.step("Apply connects in General mode", Cmd::Apply, Duration::from_secs(60), |v| matches!(v.note, Some(Note::Applied(_))));
    d.ordinary("in General mode");
    if offered && d.step("the measurement ends in General mode", Cmd::Measure, minutes(2), measured) {
        d.speed(false);
        d.back("the connection comes back");
    }

    // The report.
    if d.step("the report is made", Cmd::Diagnose, minutes(3), |v| v.note == Some(Note::ReportSaved)) {
        let text = d.report.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
        if offered {
            d.check("the report holds the measurement", text.contains("Last measurement of the Internet") && text.contains("down="), &format!("{} bytes", text.len()));
        }
        d.check("the report does not name the user's own site", !text.is_empty() && !text.contains("drive-own-site"), "");
        d.back("the connection comes back after the report");
    }
    let hints = d.hints;
    d.check("the hint came once", hints == usize::from(blocked.is_some()), &format!("{hints} times"));

    // Quit in the middle of a measurement.
    if offered {
        d.ctl.send(Cmd::Measure);
        d.until(minutes(1), |v| matches!(v.phase, Phase::Measuring(s) if s.with));
    }
    let at = Instant::now();
    d.ctl.send(Cmd::Exit);
    let mut stopped = false;
    while let Some(left) = Duration::from_secs(20).checked_sub(at.elapsed()) {
        match d.rx.recv_timeout(left) {
            Ok(Event::Stopped) => {
                stopped = true;
                break;
            }
            Ok(e) => d.take(e),
            Err(_) => break,
        }
    }
    d.check("Quit in the middle stops everything within 20 s", stopped, &format!("{:.1} s", at.elapsed().as_secs_f32()));
    d.blocked(blocked, false, "again after Quit: nothing of the app is left");
    d.ordinary("after Quit");
    println!("RESULT: {} passed, {} failed", d.passed, d.failed);
    Ok(d.failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fake::{World, WorldState};
    use crate::auto::probe::Prober;
    use crate::engine::StrategyId;

    /// The same steps over the fake engine: how many failed.
    fn on(blocked: Option<&str>, setup: impl FnOnce(&mut WorldState)) -> usize {
        let dir = tempfile::tempdir().unwrap();
        let world = World::new(Duration::ZERO);
        world.edit(|w| {
            w.blocked = blocked.is_some();
            w.working = vec![StrategyId::FakeTtlSplit];
            w.probe_time = Duration::from_millis(2);
        });
        world.edit(setup);
        let backend = world.backend(dir.path());
        let opens = |host: &str| world.probe(host, PROBE) == ProbeResult::Ok;
        drive(backend, &opens, blocked).unwrap()
    }

    #[test]
    fn a_sound_app_passes_and_a_broken_one_does_not() {
        std::thread::scope(|s| {
            let sound = s.spawn(|| on(Some("discord.com"), |_| {}));
            let open = s.spawn(|| on(None, |_| {}));
            // A method that keeps ordinary sites away in every connection.
            let harms = s.spawn(|| on(Some("discord.com"), |w| w.harmful = vec![StrategyId::FakeTtlSplit]));
            // Nothing opens the site.
            let useless = s.spawn(|| on(Some("discord.com"), |w| w.working.clear()));
            assert_eq!(sound.join().unwrap(), 0);
            assert_eq!(open.join().unwrap(), 0);
            assert!(harms.join().unwrap() > 0);
            assert!(useless.join().unwrap() > 0);
        });
    }
}
