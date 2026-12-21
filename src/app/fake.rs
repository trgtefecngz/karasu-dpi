//! A fake engine and network for the worker's tests and the preview exe. The real
//! [`Supervisor`](crate::auto::monitor::Supervisor) runs on top of it, so the states, timings and
//! stop path the panel shows are the real ones.

use super::control::Backend;
use crate::auto::cache::Cache;
use crate::auto::monitor::{Deps, EngineApi, EngineFactory, IspLookup, NetIdSource, SystemClock};
use crate::auto::probe::Prober;
use crate::cli::ProbeResult;
use crate::config::{Config, IspChoice};
use crate::diag::Progress;
use crate::dns::intercept::DnsStats;
use crate::engine::{EngineOptions, StatsSnapshot, StrategyId};
use crate::net::isp::{IspInfo, KnownIsp};
use crate::net::netid::{net_id_from, NetId};
use crate::scan::Found;
use crate::sites;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct WorldState {
    /// Every site but the control hosts is blocked without a strategy.
    pub blocked: bool,
    /// The strategies that get through.
    pub working: Vec<StrategyId>,
    /// Hosts that differ from the rest (sub-domains too).
    pub rules: Vec<(&'static str, Rule)>,
    pub offline: bool,
    /// Starting the engine fails with this Win32 code.
    pub start_error: Option<u32>,
    pub dns_down: bool,
    /// How long stopping the engine takes.
    pub stop_time: Duration,
    pub probe_time: Duration,
    pub diag_step: Duration,
    /// How long a site takes to name its other addresses.
    pub scan_time: Duration,
    pub autostart: bool,
    pub autostart_fails: bool,
    opts: Option<EngineOptions>,
    engines: usize,
    starts: usize,
    scans: usize,
}

#[derive(Debug, Clone)]
pub enum Rule {
    Open,
    /// Only these strategies get through.
    Needs(Vec<StrategyId>),
    /// No connection at all, whatever the strategy.
    Dead,
}

#[derive(Clone)]
pub struct World {
    state: Arc<Mutex<WorldState>>,
    settle: Duration,
}

impl World {
    pub fn new(settle: Duration) -> World {
        World {
            state: Arc::new(Mutex::new(WorldState {
                blocked: true,
                working: vec![StrategyId::Disorder],
                rules: Vec::new(),
                offline: false,
                start_error: None,
                dns_down: false,
                stop_time: Duration::ZERO,
                probe_time: Duration::ZERO,
                diag_step: Duration::ZERO,
                scan_time: Duration::ZERO,
                scans: 0,
                autostart: false,
                autostart_fails: false,
                opts: None,
                engines: 0,
                starts: 0,
            })),
            settle,
        }
    }

    fn lock(&self) -> MutexGuard<'_, WorldState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn edit(&self, f: impl FnOnce(&mut WorldState)) {
        f(&mut self.lock());
    }

    /// Engines running now.
    pub fn engines(&self) -> usize {
        self.lock().engines
    }

    /// Sites asked for their addresses so far.
    #[cfg(test)]
    pub fn scans(&self) -> usize {
        self.lock().scans
    }

    /// What the running engine acts on.
    #[cfg(test)]
    pub fn targets(&self) -> Vec<String> {
        let w = self.lock();
        w.opts
            .as_ref()
            .map(|o| o.targets.clone())
            .unwrap_or_default()
    }

    /// Engines started so far.
    pub fn starts(&self) -> usize {
        self.lock().starts
    }

    /// A backend that keeps its config and reports in `dir`.
    pub fn backend(&self, dir: &Path) -> Backend {
        let (me, diag_world, out) = (self.clone(), self.clone(), dir.to_path_buf());
        let (get_world, set_world) = (self.clone(), self.clone());
        let scan_world = self.clone();
        Backend {
            start: Box::new(move |cfg: &Config| {
                let deps = Deps {
                    engine: Box::new(me.clone()),
                    prober: Arc::new(me.clone()),
                    clock: Arc::new(SystemClock::new()),
                    netid: Arc::new(me.clone()),
                    isp: Arc::new(me.clone()),
                    cache: Cache::in_memory(),
                    probe_timeout: Duration::from_secs(3),
                    settle: me.settle,
                };
                (deps, sites::targets(cfg))
            }),
            diag: Box::new(move |_cfg, cancel, progress| {
                const STEPS: usize = 12;
                let pause = diag_world.lock().diag_step;
                for step in 1..=STEPS {
                    progress(&Progress {
                        step,
                        total: STEPS,
                        message: "fake".to_owned(),
                    });
                    std::thread::sleep(pause);
                    anyhow::ensure!(!cancel.load(Ordering::SeqCst), "cancelled");
                }
                let path = out.join("karasu-diag-preview.txt");
                std::fs::write(&path, "This is a preview, not a real report.\n")?;
                Ok(path)
            }),
            scan: Arc::new(move |host| {
                let pause = {
                    let mut w = scan_world.lock();
                    w.scans += 1;
                    w.scan_time
                };
                std::thread::sleep(pause);
                let (name, _) = host.split_once('.')?;
                let found = |host: String, on| Found { host, on };
                (name != "silent").then(|| {
                    vec![
                        found(format!("{name}-cdn.example"), true),
                        found("pics.example.net".to_owned(), false),
                    ]
                })
            }),
            config_path: dir.join("config.toml"),
            autostart: Box::new(move || get_world.lock().autostart),
            set_autostart: Box::new(move |on| {
                let mut w = set_world.lock();
                anyhow::ensure!(!w.autostart_fails, "fake failure");
                w.autostart = on;
                Ok(())
            }),
        }
    }
}

struct FakeEngine(World);

impl EngineApi for FakeEngine {
    fn set_options(&self, opts: EngineOptions) {
        self.0.lock().opts = Some(opts);
    }
    fn stats(&self) -> StatsSnapshot {
        StatsSnapshot::default()
    }
    fn is_running(&self) -> bool {
        true
    }
    fn dns_stats(&self) -> Option<DnsStats> {
        Some(DnsStats {
            breaker_open: self.0.lock().dns_down,
            ..DnsStats::default()
        })
    }
}

impl Drop for FakeEngine {
    fn drop(&mut self) {
        let pause = self.0.lock().stop_time;
        std::thread::sleep(pause);
        let mut w = self.0.lock();
        w.engines -= 1;
        w.opts = None;
    }
}

impl EngineFactory for World {
    fn start(&mut self, opts: &EngineOptions) -> anyhow::Result<Box<dyn EngineApi>> {
        let mut w = self.lock();
        if let Some(code) = w.start_error {
            anyhow::bail!("WinDivertOpen failed: win32 error {code}");
        }
        w.engines += 1;
        w.starts += 1;
        w.opts = Some(opts.clone());
        Ok(Box::new(FakeEngine(self.clone())))
    }
}

impl Prober for World {
    fn probe(&self, host: &str, _timeout: Duration) -> ProbeResult {
        let w = self.lock().clone();
        std::thread::sleep(w.probe_time);
        let control = Config::default().control_hosts.iter().any(|c| c == host);
        let rule = w
            .rules
            .iter()
            .find(|(h, _)| sites::is_part_of(host, h))
            .map(|(_, r)| r.clone());
        let helps = |list: &[StrategyId]| {
            w.opts
                .as_ref()
                .is_some_and(|o| !o.paused && list.contains(&o.strategy))
        };
        let open = match rule {
            _ if control => true,
            Some(Rule::Open) => true,
            Some(Rule::Needs(list)) => helps(&list),
            Some(Rule::Dead) => return ProbeResult::NoConnect,
            None => !w.blocked || helps(&w.working),
        };
        if w.offline {
            ProbeResult::Timeout
        } else if open {
            ProbeResult::Ok
        } else {
            ProbeResult::Reset
        }
    }
    fn probe_large(&self, host: &str, timeout: Duration) -> ProbeResult {
        self.probe(host, timeout)
    }
}

impl NetIdSource for World {
    fn current(&self, trusted_asn: Option<u32>) -> NetId {
        net_id_from(Some([2, 0, 0, 0, 0, 1]), trusted_asn)
    }
}

impl IspLookup for World {
    fn lookup(&self, _choice: &IspChoice) -> anyhow::Result<IspInfo> {
        Ok(IspInfo {
            asn: 64500,
            org: "Example Telecom".to_owned(),
            known: Some(KnownIsp::Other),
            trusted: true,
        })
    }
}

/// The preview exe: the real tray app over [`World`]. Arguments, in any order: a scenario
/// (`blocked` is the default, `open`, `partial`, `none-works`, `offline`, `error-<code>`, `dns-down`),
/// `slow-stop`, `fast`, and `light` or `dark`. For screenshots: `stay` keeps the panel open,
/// `card-<n>` starts on My sites with card n open, `empty` and `own` replace the list, and
/// `connect` connects at once.
#[cfg(feature = "preview")]
pub fn run_preview() -> i32 {
    use super::{run_ui, win, Setup};
    const NAME: &str = "KarasuDPI-preview";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x == a);
    let fast = has("fast");
    let world = World::new(Duration::from_millis(if fast { 1 } else { 300 }));
    world.edit(|w| {
        if !fast {
            w.probe_time = Duration::from_millis(700);
            w.diag_step = Duration::from_millis(700);
        }
        w.blocked = !has("open");
        w.offline = has("offline");
        w.dns_down = has("dns-down");
        if has("partial") {
            w.rules = vec![
                ("roblox.com", Rule::Needs(vec![StrategyId::SplitSni])),
                ("wattpad.com", Rule::Open),
                ("archive.ph", Rule::Dead),
            ];
        }
        if has("none-works") {
            w.working.clear();
        }
        if has("slow-stop") {
            w.stop_time = Duration::from_secs(4);
        }
        w.start_error = args
            .iter()
            .find_map(|a| a.strip_prefix("error-"))
            .and_then(|c| c.parse().ok());
    });
    let dir = std::env::temp_dir().join(NAME);
    let logs_dir = dir.join("logs");
    if std::fs::create_dir_all(&logs_dir).is_err() {
        return 1;
    }
    let instance = match crate::platform::secure::current_session_id()
        .and_then(|session| win::Instance::claim(&dir, session))
    {
        Ok(Some(instance)) => instance,
        Ok(None) => return 0,
        Err(e) => {
            win::error_box(&format!("{e:#}"));
            return 1;
        }
    };
    let guard = crate::logging::init_in(&logs_dir);
    if has("empty") || has("own") {
        let mut cfg = Config::default();
        if has("empty") {
            cfg.sites.clear();
        } else {
            for site in ["a-forum-with-a-rather-long-name.example.com", "imgur.com"] {
                let _ = sites::add(&mut cfg.sites, site);
            }
        }
        let _ = cfg.save(&dir.join("config.toml"));
    }
    let setup = Setup {
        backend: world.backend(&dir),
        logs_dir,
        stay: has("stay"),
        card: args
            .iter()
            .find_map(|a| a.strip_prefix("card-"))
            .and_then(|n| n.parse().ok()),
        quiet: has("--autostart"),
        dark: if has("dark") {
            Some(true)
        } else {
            has("light").then_some(false)
        },
    };
    let code = match run_ui(setup, instance) {
        Ok(()) => 0,
        Err(e) => {
            win::error_box(&format!("{e:#}"));
            1
        }
    };
    tracing::info!("exit with {} engines left", world.engines());
    drop(guard);
    code
}
