use clap::{Parser, ValueEnum};
use karasu_dpi::auto::cache::Cache;
use karasu_dpi::auto::monitor::{self, Deps, State, Supervisor};
use karasu_dpi::auto::probe::{NetProber, Prober};
use karasu_dpi::auto::select::{self, LiveEngine, SelectOutcome};
use karasu_dpi::cli;
use karasu_dpi::config::{Config, DnsChoice, Mode, StrategyChoice};
use karasu_dpi::diag;
use karasu_dpi::dns::intercept::DnsStats;
use karasu_dpi::engine::{Engine, EngineOptions, StrategyId};
use karasu_dpi::method_scan;
use karasu_dpi::net::{isp, netid};
use karasu_dpi::{logging, platform, sites};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const EXIT_NOT_ELEVATED: i32 = 5;
const EXIT_DRIVER: i32 = 6;
const EXIT_INSECURE_DIR: i32 = 7;
const EXIT_ENGINE: i32 = 8;

/// Interval between stats lines in `--cli` mode.
const STATS_EVERY: Duration = Duration::from_secs(10);

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliMode {
    Targeted,
    General,
}

impl From<CliMode> for Mode {
    fn from(m: CliMode) -> Mode {
        match m {
            CliMode::Targeted => Mode::Targeted,
            CliMode::General => Mode::General,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliDns {
    Off,
    Auto,
    Cloudflare,
    Google,
    Quad9,
}

impl From<CliDns> for DnsChoice {
    fn from(d: CliDns) -> DnsChoice {
        match d {
            CliDns::Off => DnsChoice::Off,
            CliDns::Auto => DnsChoice::Auto,
            CliDns::Cloudflare => DnsChoice::Cloudflare,
            CliDns::Google => DnsChoice::Google,
            CliDns::Quad9 => DnsChoice::Quad9,
        }
    }
}

/// Karasu DPI. Without arguments only the driver load check runs.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    /// Run the packet engine in the console until Ctrl+C.
    #[arg(long)]
    cli: bool,
    /// Print the detected ISP (ASN, organisation, known ISP) and the network id, then exit.
    /// Does not start the engine.
    #[arg(long, conflicts_with = "cli")]
    isp_info: bool,
    /// Write a diagnostics report (plain text, masked) to %ProgramData%\KarasuDPI\reports and exit.
    /// Runs for up to about a minute: checks the driver, ISP and DNS, then tries every strategy
    /// against the probe hosts on a temporary engine. Changes no settings and no cache.
    #[arg(long, conflicts_with_all = ["cli", "isp_info"])]
    diag: bool,
    /// Bypass strategy (split1, split-sni, disorder, fake-ttl, fake-bad-sum, fake-ttl-split).
    /// Defaults to split-sni, except with --probe, where no strategy means no engine (baseline).
    #[arg(long, requires = "cli")]
    strategy: Option<StrategyId>,
    /// Which connections to act on.
    #[arg(long, requires = "cli", value_enum, default_value = "targeted")]
    mode: CliMode,
    /// Answer plain DNS (UDP/53) over DoH with this provider (off leaves DNS alone).
    #[arg(long, requires = "cli", value_enum, default_value = "off")]
    dns: CliDns,
    /// Do not drop QUIC Initial packets (by default they are dropped so browsers fall back from
    /// HTTP/3 to TCP, where the strategies apply).
    #[arg(long, requires = "cli")]
    no_quic_block: bool,
    /// EXPERIMENTAL: send one fake datagram before each new UDP flow to a target IP on the Discord
    /// voice ports (19294-19344, 50000-65535). Off by default.
    #[arg(long, requires = "cli")]
    udp_fake: bool,
    /// Probe host:443 with a TLS handshake (repeatable); then print results and exit.
    #[arg(long = "probe", requires = "cli")]
    probe: Vec<String>,
    /// Resolve this name via the system resolver before probing (repeatable); prints
    /// `resolve name=<n> result=<ips|fail> ms=<n>`.
    #[arg(long = "resolve", requires = "probe")]
    resolve: Vec<String>,
    /// Detect the ISP and network, pick the strategy that works (cached per network), then keep
    /// the engine running until Ctrl+C and select again whenever it stops working (one `auto:`
    /// line per status change). With --probe: select once, probe and exit.
    #[arg(long, requires = "cli", conflicts_with = "strategy")]
    auto: bool,
    /// Run the Scan of the app (questions about the box, then every method twice), print its result
    /// and exit. Asks the prefilled sites, never those of the settings; see --scan-site.
    #[arg(long, requires = "cli", conflicts_with_all = ["strategy", "auto", "probe", "run_ms"])]
    scan: bool,
    /// Scan this site instead of the prefilled ones (repeatable).
    #[arg(long, requires = "scan")]
    scan_site: Vec<String>,
    /// End the Scan after this many seconds; what is missing is said.
    #[arg(long, requires = "scan")]
    scan_limit_s: Option<u64>,
    /// Do by itself what a person would try by hand, with the worker of the tray app, and say of each
    /// step whether it passed. Settings and reports go to this folder, which must be empty.
    #[cfg(feature = "sim")]
    #[arg(long, requires = "cli", conflicts_with_all = ["strategy", "auto", "probe", "run_ms", "scan"])]
    drive: Option<std::path::PathBuf>,
    /// Per-probe timeout in milliseconds (the unattended --auto run caps it at 3000).
    #[arg(long, requires = "cli", default_value_t = cli::DEFAULT_TIMEOUT_MS)]
    timeout_ms: u64,
    /// Stop by itself, cleanly (the same path as Ctrl+C), after this many milliseconds.
    #[arg(long, requires = "cli")]
    run_ms: Option<u64>,
    /// Start the local DPI simulator blocking these host suffixes (comma separated).
    #[cfg(feature = "sim")]
    #[arg(long, requires = "cli", value_delimiter = ',')]
    sim_block: Vec<String>,
    /// What the simulated DPI does: first-segment, any-segment, strict, drop, strict-drop, or one that
    /// follows the reports: field-plain, field-superonline, field-no-ttl, field-window,
    /// field-no-decoys, field-first-record.
    #[cfg(feature = "sim")]
    #[arg(long, requires = "cli", default_value = "first-segment")]
    sim_mode: karasu_dpi::sim::SimMode,
    /// Change the simulator to this mode while running (needs --sim-switch-after-ms).
    #[cfg(feature = "sim")]
    #[arg(long, requires = "sim_switch_after_ms")]
    sim_switch_to: Option<karasu_dpi::sim::SimMode>,
    /// Milliseconds after the simulator start at which --sim-switch-to applies.
    #[cfg(feature = "sim")]
    #[arg(long, requires = "sim_switch_to")]
    sim_switch_after_ms: Option<u64>,
}

/// Milliseconds since the process started, printed on status lines so a script can time them.
fn t_ms() -> u128 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis()
}

fn main() {
    platform::harden();
    t_ms(); // start the clock
            // Parse first so `--help` and usage errors work before the elevation check.
    let args = Args::parse();

    // Read-only network lookup: needs no driver, engine or data directory.
    if args.isp_info {
        let (text, ok) = karasu_dpi::net::info_report(Duration::from_secs(4));
        println!("{text}");
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Check elevation before touching %ProgramData%: only an administrator may create or
    // reset the protected data directory, and logs live inside it.
    if !platform::is_elevated() {
        eprintln!("error: Karasu DPI must run as administrator");
        std::process::exit(EXIT_NOT_ELEVATED);
    }
    // Secure the data dir before logging init writes into it (logging is not up yet, so
    // failures go to stderr).
    let moved = platform::secure::secure_data_dir().unwrap_or_else(|e| {
        eprintln!("error: cannot secure the data directory: {e:#}");
        std::process::exit(EXIT_INSECURE_DIR);
    });

    let guard = logging::init();
    tracing::info!("karasu-dpi {} starting", env!("CARGO_PKG_VERSION"));
    if moved {
        tracing::warn!(
            "an untrusted data folder was moved aside (kept as *.untrusted-* next to the new one)"
        );
    }

    let code = if args.diag {
        run_diag()
    } else if args.cli {
        run_cli(&args)
    } else {
        match run_driver_check() {
            Ok(()) => {
                tracing::info!("driver OK");
                println!("driver OK");
                0
            }
            Err(e) => {
                tracing::error!("driver check failed: {e:#}");
                eprintln!("error: driver check failed: {e:#}");
                EXIT_DRIVER
            }
        }
    };
    drop(guard); // flush the log before exiting
    if code != 0 {
        std::process::exit(code);
    }
}

/// `--diag`: build the report, printing one line per step. Exit code 0 when it was written.
fn run_diag() -> i32 {
    let cfg = Config::load_or_default(&platform::paths::config_path());
    let deps = diag::Deps::real(Duration::from_millis(cli::DEFAULT_TIMEOUT_MS));
    let mut progress = |p: &diag::Progress| println!("[{}/{}] {}", p.step, p.total, p.message);
    match diag::run(&deps, &cfg, &mut progress) {
        Ok(path) => {
            println!("report written: {}", path.display());
            0
        }
        Err(e) => {
            tracing::error!("diagnostics failed: {e:#}");
            eprintln!("error: diagnostics failed: {e:#}");
            1
        }
    }
}

fn run_driver_check() -> anyhow::Result<()> {
    let dir = platform::driver::ensure_extracted()?;
    tracing::info!("driver files ready in {}", dir.display());
    platform::driver::check_load()?;
    Ok(())
}

/// Wait before probing so the engine and simulator are really attached.
const SETTLE: Duration = Duration::from_millis(300);

#[cfg(feature = "sim")]
type Sim = karasu_dpi::sim::Simulator;
#[cfg(not(feature = "sim"))]
struct Sim;

#[cfg(feature = "sim")]
fn start_sim(args: &Args) -> Result<Option<Sim>, String> {
    if args.sim_block.is_empty() {
        return Ok(None);
    }
    let sim = Sim::start(args.sim_block.clone(), args.sim_mode)
        .map_err(|e| format!("simulator start failed: {e:#}"))?;
    let line = format!("sim: mode={} t_ms={}", args.sim_mode, t_ms());
    tracing::info!("{line}");
    println!("{line}");
    if let (Some(to), Some(after)) = (args.sim_switch_to, args.sim_switch_after_ms) {
        let switch = sim.switch();
        let spawned = std::thread::Builder::new()
            .name("karasu-sim-switch".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(after));
                switch.set(to);
                let line = format!("sim: mode={to} t_ms={}", t_ms());
                tracing::info!("{line}");
                println!("{line}");
            });
        if let Err(e) = spawned {
            return Err(format!("cannot start the mode switch thread: {e}"));
        }
    }
    Ok(Some(sim))
}
#[cfg(not(feature = "sim"))]
fn start_sim(_args: &Args) -> Result<Option<Sim>, String> {
    Ok(None)
}
#[cfg(feature = "sim")]
fn sim_stats_text(s: &Sim) -> String {
    let st = s.stats();
    format!("sim blocked={} allowed={}", st.blocked, st.allowed)
}
#[cfg(not(feature = "sim"))]
fn sim_stats_text(_s: &Sim) -> String {
    String::new()
}
#[cfg(feature = "sim")]
fn stop_sim(s: Sim) {
    s.stop();
}
#[cfg(not(feature = "sim"))]
fn stop_sim(_s: Sim) {}

/// Console runner: optional simulator and engine; with `--probe` run the probes and exit,
/// otherwise print stats every 10 s until Ctrl+C.
fn run_cli(args: &Args) -> i32 {
    let probing = !args.probe.is_empty();
    // Without --probe the engine always runs (default split-sni); with it, only if asked for.
    let strategy = if args.auto {
        Some(StrategyId::SplitSni)
    } else if probing {
        args.strategy
    } else {
        Some(args.strategy.unwrap_or(StrategyId::SplitSni))
    };
    let (tx, rx) = mpsc::channel::<()>();
    let cancel = Arc::new(AtomicBool::new(false));
    if let Some(ms) = args.run_ms {
        // The same signal as Ctrl+C, so the clean stop path is the one that runs.
        let tx_t = tx.clone();
        let cancel_t = Arc::clone(&cancel);
        let spawned = std::thread::Builder::new()
            .name("karasu-run-ms".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(ms));
                cancel_t.store(true, Ordering::SeqCst);
                let _ = tx_t.send(());
            });
        if let Err(e) = spawned {
            eprintln!("error: cannot start the --run-ms timer: {e}");
            return EXIT_ENGINE;
        }
    }
    let cancel_h = Arc::clone(&cancel);
    if let Err(e) = ctrlc::set_handler(move || {
        cancel_h.store(true, Ordering::SeqCst);
        let _ = tx.send(());
    }) {
        eprintln!("error: cannot install the Ctrl+C handler: {e}");
        return EXIT_ENGINE;
    }
    let sim = match start_sim(args) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("error: {e}");
            return EXIT_ENGINE;
        }
    };
    if args.scan {
        return run_scan(args, &cancel, sim);
    }
    #[cfg(feature = "sim")]
    if let Some(dir) = &args.drive {
        let done = karasu_dpi::app::drive::run(dir, args.sim_block.first().map(String::as_str));
        if let Some(s) = sim {
            stop_sim(s);
        }
        return match done {
            Ok(all) => i32::from(!all),
            Err(e) => {
                eprintln!("error: {e:#}");
                2
            }
        };
    }
    let cfg = Config::load_or_default(&platform::paths::config_path());
    let mode = Mode::from(args.mode);
    let mut base_opts = EngineOptions {
        mode,
        targets: sites::targets(&cfg),
        dns: args.dns.into(),
        quic_block: cfg.quic_block && !args.no_quic_block,
        udp_fake: cfg.udp_fake || args.udp_fake,
        paused: args.auto,
        ..EngineOptions::default()
    };
    if args.auto && !probing {
        let mut sup_cfg = cfg.clone();
        sup_cfg.mode = mode;
        sup_cfg.dns = args.dns.into();
        sup_cfg.quic_block = base_opts.quic_block;
        sup_cfg.udp_fake = base_opts.udp_fake;
        sup_cfg.strategy = StrategyChoice::Auto;
        return run_supervised(args, sup_cfg, base_opts.targets.clone(), &rx, sim);
    }
    let engine = match strategy {
        None => None,
        Some(strategy) => {
            base_opts.strategy = strategy;
            match Engine::start(base_opts.clone()) {
                Ok(e) => Some(e),
                Err(e) => {
                    tracing::error!("engine start failed: {e:#}");
                    eprintln!("error: engine start failed: {e:#}");
                    if let Some(s) = sim {
                        stop_sim(s);
                    }
                    return EXIT_ENGINE;
                }
            }
        }
    };
    let mut strategy_name = strategy.map(|s| s.to_string());
    println!(
        "engine: {} mode={:?}{}",
        strategy_name.as_deref().unwrap_or("none"),
        Mode::from(args.mode),
        if probing { "" } else { " (Ctrl+C to stop)" }
    );

    let mut auto_cancelled = false;
    if let (true, Some(e)) = (args.auto, engine.as_ref()) {
        let (label, was_cancelled) = run_auto(args, &cfg, e, base_opts, &cancel);
        strategy_name = label;
        auto_cancelled = was_cancelled;
    }

    let code = if auto_cancelled {
        0
    } else if probing {
        run_probes(args, strategy_name.as_deref(), &engine, &sim)
    } else {
        watch(&rx, &engine, &sim)
    };

    // Engine first (restores normal traffic), then the simulator.
    let last = engine.as_ref().map(Engine::stats);
    let last_dns = engine.as_ref().and_then(Engine::dns_stats);
    if let Some(e) = engine {
        e.stop();
    }
    if let Some(s) = sim {
        stop_sim(s);
    }
    if let Some(l) = last {
        println!("stopped; final stats: {l:?}");
        if let Some(d) = last_dns {
            println!("final {}", dns_text(&d));
        }
    }
    code
}

/// `--cli --scan`: exit code 0 when the Scan ran to its end or its time limit.
fn run_scan(args: &Args, cancel: &AtomicBool, sim: Option<Sim>) -> i32 {
    let mut cfg = Config::default();
    cfg.mode = args.mode.into();
    cfg.dns = args.dns.into();
    if !args.scan_site.is_empty() {
        cfg.sites.clear();
        for site in &args.scan_site {
            if let Err(e) = sites::add(&mut cfg.sites, site) {
                eprintln!("error: {site}: {e}");
                return 2;
            }
        }
    }
    let mut deps = method_scan::Deps::real();
    if let Some(s) = args.scan_limit_s {
        deps.limit = Duration::from_secs(s);
    }
    let started = Instant::now();
    let found = method_scan::run(deps, &cfg, cancel, &mut |s, _| println!("[{}/{}] {:?}", s.step, s.total, s.doing));
    let code = match &found {
        Some(scan) => {
            println!("{}", scan.report(scan.at));
            i32::from(!matches!(scan.end, method_scan::End::Done | method_scan::End::TimeUp))
        }
        None => 1,
    };
    println!("scan: took_ms={}", started.elapsed().as_millis());
    if let Some(s) = sim {
        println!("stats: {}", sim_stats_text(&s));
        stop_sim(s);
    }
    code
}

/// How often the supervised run looks at the status (and at Ctrl+C).
const STATUS_POLL: Duration = Duration::from_millis(500);

/// `--cli --auto` without `--probe`: the supervisor starts the engine, selects a strategy and
/// keeps it working until Ctrl+C. One `auto:` line is printed per status change. Returns the exit
/// code (`EXIT_ENGINE` when the supervisor gave up).
fn run_supervised(
    args: &Args,
    cfg: Config,
    targets: Vec<String>,
    rx: &mpsc::Receiver<()>,
    sim: Option<Sim>,
) -> i32 {
    let cache = Cache::load(&platform::paths::cache_path());
    let timeout = Duration::from_millis(args.timeout_ms).min(monitor::PROBE_TIMEOUT);
    let mode = cfg.mode;
    let sup = Supervisor::start(Deps::real(cache, timeout), cfg, targets);
    println!("auto: supervising, mode={mode:?} (Ctrl+C to stop)");
    let mut shown: Option<(State, Option<StrategyId>)> = None;
    let mut code = 0;
    loop {
        let st = sup.status();
        let key = (st.state.clone(), st.strategy);
        if shown.as_ref() != Some(&key) {
            let strategy = st
                .strategy
                .map_or_else(|| "none".to_string(), |s| s.to_string());
            let line = format!(
                "auto: state={} strategy={strategy} t_ms={}",
                st.state,
                t_ms()
            );
            tracing::info!("{line}");
            // The ISP label goes to the console only, not to the log.
            println!("{line} isp={}", st.isp);
            shown = Some(key);
        }
        if matches!(st.state, State::Failed(_)) {
            eprintln!("error: the supervisor gave up: {}", st.state);
            code = EXIT_ENGINE;
            break;
        }
        if st.state == State::Offline {
            eprintln!("Internet connection lost; engine and DNS stopped.");
            code = EXIT_ENGINE;
            break;
        }
        // Anything but a timeout means Ctrl+C (or the handler going away).
        if !matches!(
            rx.recv_timeout(STATUS_POLL),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
    println!("stopping...");
    // The supervisor stops the engine (traffic back to normal) before the simulator goes.
    sup.stop();
    if let Some(s) = sim {
        stop_sim(s);
    }
    code
}

fn dns_text(d: &DnsStats) -> String {
    format!(
        "dns seen={} answered={} passed={} errors={} provider={} breaker_open={}",
        d.seen, d.answered, d.passed, d.errors, d.provider, d.breaker_open
    )
}

fn run_probes(
    args: &Args,
    strategy: Option<&str>,
    engine: &Option<Engine>,
    sim: &Option<Sim>,
) -> i32 {
    std::thread::sleep(SETTLE);
    let timeout = Duration::from_millis(args.timeout_ms);
    let mut all_ok = true;
    for name in &args.resolve {
        let (ok, line) = cli::resolve_line(name);
        all_ok &= ok;
        tracing::info!("{line}");
        println!("{line}");
    }
    for host in &args.probe {
        let o = cli::probe(host, timeout);
        all_ok &= o.result == cli::ProbeResult::Ok;
        let line = cli::format_line(strategy, host, &o);
        tracing::info!("{line}");
        println!("{line}");
    }
    let mut parts = Vec::new();
    if let Some(e) = engine {
        let s = e.stats();
        parts.push(format!(
            "engine modified={} passed={} errors={} rst_after_hello={} hello_retransmits={} quic_dropped={} udp_fakes={}",
            s.modified,
            s.passed,
            s.errors,
            s.rst_after_hello,
            s.hello_retransmits,
            s.quic_dropped,
            s.udp_fakes
        ));
        if let Some(d) = e.dns_stats() {
            parts.push(dns_text(&d));
        }
    }
    if let Some(s) = sim {
        parts.push(sim_stats_text(s));
    }
    let line = format!("stats: {}", parts.join(" | "));
    tracing::info!("{line}");
    println!("{line}");
    if all_ok {
        0
    } else {
        1
    }
}

fn watch(rx: &mpsc::Receiver<()>, engine: &Option<Engine>, sim: &Option<Sim>) -> i32 {
    let mut code = 0;
    // Any result other than a timeout means Ctrl+C (or the handler going away).
    while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(STATS_EVERY) {
        if let Some(engine) = engine {
            let s = engine.stats();
            let line = format!(
                "stats: seen={} modified={} passed={} errors={} rst_after_hello={} hello_retransmits={} quic_dropped={} udp_fakes={}{}",
                s.seen,
                s.modified,
                s.passed,
                s.errors,
                s.rst_after_hello,
                s.hello_retransmits,
                s.quic_dropped,
                s.udp_fakes,
                engine
                    .dns_stats()
                    .map(|d| format!(" | {}", dns_text(&d)))
                    .unwrap_or_default()
            );
            tracing::info!("{line}");
            println!("{line}");
            engine.poll_udp();
            if !engine.is_running() {
                eprintln!("error: the engine loop stopped unexpectedly");
                code = EXIT_ENGINE;
                break;
            }
        }
        if let Some(s) = sim {
            let t = sim_stats_text(s);
            if !t.is_empty() {
                println!("stats: {t}");
            }
        }
    }
    println!("stopping...");
    code
}

/// ISP detect -> network id -> auto-select; prints the `auto:` line. Returns the name of the
/// strategy now active (`None` when the engine is paused or cancelled) and whether the run was
/// cancelled with Ctrl+C.
fn run_auto(
    args: &Args,
    cfg: &Config,
    engine: &Engine,
    base_opts: EngineOptions,
    cancel: &AtomicBool,
) -> (Option<String>, bool) {
    let started = std::time::Instant::now();
    let info = isp::resolve(&cfg.isp, Duration::from_secs(4)).unwrap_or_else(|e| {
        tracing::warn!("ISP detection failed: {e:#}");
        isp::IspInfo {
            asn: 0,
            org: String::new(),
            known: None,
            https_asn: false,
        }
    });
    let id = netid::current(info.https_asn());
    let mut cache = Cache::load(&platform::paths::cache_path());
    let mut cfg = cfg.clone();
    cfg.mode = base_opts.mode;
    cfg.dns = base_opts.dns.clone();
    cfg.quic_block = base_opts.quic_block;
    cfg.udp_fake = base_opts.udp_fake;
    let mut live = LiveEngine::new(engine, base_opts);
    let ask = select::Ask {
        cfg: &cfg,
        isp: &info,
        netid: &id,
        timeout: Duration::from_millis(args.timeout_ms),
        cancel,
        settle: select::SETTLE,
        fresh: false,
        only: None,
        now: karasu_dpi::auto::cache::now_secs(),
        same_network: &|| true,
    };
    struct CancellableNetProber<'a>(&'a AtomicBool);
    impl Prober for CancellableNetProber<'_> {
        fn cancelled(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
        fn probe(&self, host: &str, timeout: Duration) -> karasu_dpi::cli::ProbeResult {
            NetProber.probe(host, timeout)
        }
        fn probe_large(&self, host: &str, timeout: Duration) -> karasu_dpi::cli::ProbeResult {
            NetProber.probe_large(host, timeout)
        }
    }
    let outcome = select::run(&mut live, &CancellableNetProber(cancel), &ask, &mut cache).outcome;
    let (name, strategy) = match outcome {
        SelectOutcome::Chosen(s) => ("chosen", Some(s)),
        SelectOutcome::NotBlocked => ("not-blocked", None),
        SelectOutcome::NoneWorks => ("none-works", None),
        SelectOutcome::Offline => ("offline", None),
        SelectOutcome::Cancelled => ("cancelled", None),
    };
    let known = matches!(info.known, Some(k) if k != isp::KnownIsp::Other);
    let line = format!(
        "auto: outcome={name} strategy={} isp={} took_ms={}",
        strategy.map_or_else(|| "none".to_string(), |s| s.to_string()),
        if known { "known" } else { "other" },
        started.elapsed().as_millis()
    );
    tracing::info!("{line}");
    println!("{line}");
    (
        strategy.map(|s| s.to_string()),
        outcome == SelectOutcome::Cancelled,
    )
}
