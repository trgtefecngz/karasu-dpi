//! A fake engine and network for the worker's tests and the preview exe. The real
//! [`Supervisor`](crate::auto::monitor::Supervisor) runs on top of it, so the states, timings and
//! stop path the panel shows are the real ones.

use super::control::Backend;
use crate::auto::cache::Cache;
use crate::auto::monitor::{Deps, EngineApi, EngineFactory, IspLookup, NetIdSource, SystemClock};
use crate::auto::probe::Prober;
use crate::cli::ProbeResult;
use crate::compare;
use crate::config::{Config, DnsChoice, IspChoice};
use crate::diag::Progress;
use crate::dns::intercept::{DnsStats, ResolverReadiness};
use crate::engine::{EngineOptions, StatsSnapshot, StrategyId};
use crate::net::isp::{IspInfo, KnownIsp};
use crate::net::netid::{net_id_from, netid_from, Link, LinkKind, NetId};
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
    /// The network the PC is on.
    pub link: Option<u8>,
    opts: Option<EngineOptions>,
    engines: usize,
    starts: usize,
    scans: usize,
}

#[derive(Debug, Clone)]
pub enum Rule {
    Open,
    /// Opens as soon as names go through Secure DNS.
    NeedsDns,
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
                link: None,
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

    /// The connection test on this world.
    pub fn compare_deps(&self) -> compare::Deps {
        compare::Deps {
            engine: Box::new(self.clone()),
            prober: Arc::new(self.clone()),
            timeout: Duration::from_secs(3),
            settle: self.settle,
            flush_dns: Box::new(|| {}),
        }
    }

    /// A backend that keeps its config and reports in `dir`.
    pub fn backend(&self, dir: &Path) -> Backend {
        let (me, diag_world, out) = (self.clone(), self.clone(), dir.to_path_buf());
        let (get_world, set_world) = (self.clone(), self.clone());
        let (scan_world, link_world) = (self.clone(), self.clone());
        let test_world = self.clone();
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
            compare: Box::new(move |cfg, known, cancel, progress| {
                compare::run(test_world.compare_deps(), cfg, known, cancel, progress)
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
            network: Box::new(move || {
                link_world.lock().link.map(|n| Link {
                    id: netid_from(Some([2, 0, 0, 0, 0, n]), None),
                    kind: LinkKind::WiFi,
                })
            }),
            network_poll: Duration::from_millis(100),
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
    fn packet_strategy(&self) -> Option<StrategyId> {
        self.0.lock().opts.as_ref().and_then(|o| (!o.paused).then_some(o.strategy))
    }
    fn dns_stats(&self) -> Option<DnsStats> {
        let w = self.0.lock();
        Some(DnsStats {
            breaker_open: w.dns_down,
            provider: "cloudflare",
            readiness: if w.dns_down { ResolverReadiness::Failed } else { ResolverReadiness::Ready { latency_ms: 14 } },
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
            Some(Rule::NeedsDns) => {
                !w.dns_down && w.opts.as_ref().is_some_and(|o| o.dns != DnsChoice::Off)
            }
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
/// `slow-stop`, `fast`, `light` or `dark`, `update` (a newer version exists), and `empty` or `own`
/// to replace the list. `stay` keeps the panel open without the focus. `script=<file>` plays a
/// file of steps, see [`play`]; `home=<folder>` keeps the settings there.
#[cfg(feature = "preview")]
pub fn run_preview() -> i32 {
    use super::{run_ui, win, Setup};
    const NAME: &str = "KarasuDPI-preview";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x == a);
    let value = |name: &str| args.iter().find_map(|a| a.strip_prefix(name));
    let fast = has("fast");
    let world = World::new(Duration::from_millis(if fast { 1 } else { 300 }));
    world.edit(|w| {
        w.probe_time = Duration::from_millis(if fast { 20 } else { 700 });
        if !fast {
            w.diag_step = Duration::from_millis(700);
            w.scan_time = Duration::from_millis(1500);
        }
        w.link = Some(1);
        w.blocked = !has("open");
        w.offline = has("offline");
        w.dns_down = has("dns-down");
        w.rules = vec![("pastebin.com", Rule::Open), ("wattpad.com", Rule::NeedsDns)];
        if has("partial") {
            w.rules.extend([
                ("roblox.com", Rule::Needs(vec![StrategyId::SplitSni])),
                ("archive.ph", Rule::Dead),
            ]);
        }
        if has("none-works") {
            w.working.clear();
            w.rules.clear();
        }
        if has("slow-stop") {
            w.stop_time = Duration::from_secs(4);
        }
        w.start_error = value("error-").and_then(|c| c.parse().ok());
    });
    let dir = value("home=").map_or_else(|| std::env::temp_dir().join(NAME), Into::into);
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
    let script = value("script=").map(str::to_owned);
    let newer = has("update");
    let setup = Setup {
        backend: world.backend(&dir),
        logs_dir,
        stay: has("stay"),
        quiet: has("--autostart"),
        dark: if has("dark") {
            Some(true)
        } else {
            has("light").then_some(false)
        },
        check_update: Arc::new(move || Ok(newer.then(|| "26.12.3".to_owned()))),
        first_check: Duration::from_millis(100),
        ready: script.map(|file| {
            Box::new(move || {
                let steps = std::fs::read_to_string(&file).unwrap_or_default();
                play(steps.lines().map(str::to_owned).collect());
            }) as Box<dyn FnOnce()>
        }),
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

/// Play steps on the panel, one line each: `wait <ms>`, `click <x> <y>`, `move <x> <y>`, `rclick` (the tray menu),
/// `key <name>` (with `ctrl+` or `shift+`), `type <text>`, `shot <file.png>`, `menushot <file.png>`, `menuesc`, `limit <height>` and
/// `quit`. The events go to the panel itself, not through the mouse and keyboard of the PC.
#[cfg(feature = "preview")]
fn play(mut steps: std::collections::VecDeque<String>) {
    use slint::platform::{Key, PointerEventButton, WindowEvent};
    use slint::ComponentHandle;
    let Some(step) = steps.pop_front() else {
        return;
    };
    let (word, rest) = step.split_once(' ').unwrap_or((&step, ""));
    let mut pause = 30;
    super::with_ui(|ui| {
        let window = ui.panel.window();
        match word {
            "wait" => pause = rest.trim().parse().unwrap_or(0),
            "click" => {
                let mut n = rest.split_whitespace().filter_map(|n| n.parse::<f32>().ok());
                let position = slint::LogicalPosition::new(n.next().unwrap_or(0.0), n.next().unwrap_or(0.0));
                let button = PointerEventButton::Left;
                window.dispatch_event(WindowEvent::PointerMoved { position });
                window.dispatch_event(WindowEvent::PointerPressed { position, button });
                window.dispatch_event(WindowEvent::PointerReleased { position, button });
                window.dispatch_event(WindowEvent::PointerExited);
            }
            "move" => {
                let mut n = rest.split_whitespace().filter_map(|n| n.parse::<f32>().ok());
                let position = slint::LogicalPosition::new(n.next().unwrap_or(0.0), n.next().unwrap_or(0.0));
                window.dispatch_event(WindowEvent::PointerMoved { position });
            }
            "rclick" => ui.open_menu(),
            "key" => {
                let (modifier, name) = rest.split_once('+').map_or((None, rest), |(m, n)| (Some(m), n));
                let modifier = modifier.map(|m| if m == "ctrl" { Key::Control } else { Key::Shift });
                let text: slint::SharedString = match name {
                    "tab" if modifier == Some(Key::Shift) => Key::Backtab.into(),
                    "tab" => Key::Tab.into(),
                    "enter" => Key::Return.into(),
                    "esc" => Key::Escape.into(),
                    "left" => Key::LeftArrow.into(),
                    "right" => Key::RightArrow.into(),
                    "up" => Key::UpArrow.into(),
                    "down" => Key::DownArrow.into(),
                    "pgdn" => Key::PageDown.into(),
                    "space" => " ".into(),
                    other => other.into(),
                };
                if let Some(m) = modifier {
                    window.dispatch_event(WindowEvent::KeyPressed { text: m.into() });
                }
                window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
                window.dispatch_event(WindowEvent::KeyReleased { text });
                if let Some(m) = modifier {
                    window.dispatch_event(WindowEvent::KeyReleased { text: m.into() });
                }
            }
            "type" => {
                for c in rest.chars() {
                    window.dispatch_event(WindowEvent::KeyPressed { text: c.into() });
                    window.dispatch_event(WindowEvent::KeyReleased { text: c.into() });
                }
            }
            "limit" => ui.panel.set_limit(rest.trim().parse().unwrap_or(2000.0)),
            "shot" | "menushot" => {
                let window = if word == "shot" { window } else { ui.menu.window() };
                let done = window
                    .take_snapshot()
                    .map_err(anyhow::Error::from)
                    .and_then(|p| Ok(std::fs::write(rest, png(p.width(), p.height(), p.as_bytes()))?));
                if let Err(e) = done {
                    tracing::error!("no picture {rest}: {e:#}");
                }
            }
            "menuesc" => {
                let text: slint::SharedString = Key::Escape.into();
                ui.menu.window().dispatch_event(WindowEvent::KeyPressed { text });
            }
            "quit" => ui.exit(),
            "" => {}
            other => tracing::error!("unknown step {other}"),
        }
    });
    slint::Timer::single_shot(Duration::from_millis(pause), move || play(steps));
}

/// A picture file from RGBA pixels.
#[cfg(feature = "preview")]
fn png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(rgba.len() + height as usize);
    for line in rgba.chunks(width as usize * 4) {
        raw.push(0);
        raw.extend_from_slice(line);
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut part = |kind: &[u8; 4], data: &[u8]| {
        out.extend((data.len() as u32).to_be_bytes());
        let from = out.len();
        out.extend(kind);
        out.extend(data);
        let crc = out[from..].iter().fold(!0u32, |mut c, b| {
            c ^= u32::from(*b);
            for _ in 0..8 {
                c = if c & 1 == 1 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
            }
            c
        });
        out.extend((!crc).to_be_bytes());
    };
    let mut head = Vec::new();
    head.extend(width.to_be_bytes());
    head.extend(height.to_be_bytes());
    head.extend([8, 6, 0, 0, 0]);
    part(b"IHDR", &head);
    part(b"IDAT", &miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6));
    part(b"IEND", &[]);
    out
}
