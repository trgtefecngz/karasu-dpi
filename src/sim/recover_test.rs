//! Auto against a whole small Internet: the real engine code, a box of the provider, servers. The
//! question of this version: what happens when a provider stops believing packets with a low TTL?

use super::field::{Flow, Rules, Seen, FIRST_RECORD, NO_DECOYS, NO_LOW_TTL, PLAIN, SUPERONLINE, WINDOW};
use super::server::{Kind, Server};
use crate::auto::cache::Cache;
use crate::auto::probe::Prober;
use crate::auto::select::{run, Ask, EngineControl, SelectOutcome, Selection};
use crate::cli::ProbeResult;
use crate::config::Config;
use crate::engine::inject;
use crate::engine::plan::{Outcome, Prepared, Processor};
use crate::engine::targets::TargetIps;
use crate::engine::wire_test::{hello_for, large_hello_for, packet, syn, MSS, SEQ};
use crate::engine::{EngineOptions, StrategyId, StrategyId::*};
use crate::net::isp::{IspInfo, KnownIsp};
use std::cell::Cell;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Net {
    rules: Mutex<Rules>,
    /// The engine; Windows servers among the sites.
    engine: Mutex<(Prepared, Processor)>,
    windows: Vec<&'static str>,
    port: std::sync::atomic::AtomicU16,
}

impl Net {
    fn connect(&self, host: &str, hello: &[u8]) -> ProbeResult {
        let cfg = Config::default();
        let targets = crate::sites::targets(&cfg);
        let listed = |h: &str| targets.iter().any(|t| h == t || h.ends_with(&format!(".{t}")));
        let port = self.port.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Every host has an address of its own.
        let ip = host.bytes().fold(7u8, |a, b| a.wrapping_mul(31).wrapping_add(b));
        let put = |mut p: Vec<u8>, data: &[u8]| {
            p[18] = ip;
            p[20..22].copy_from_slice(&port.to_be_bytes());
            if data.is_empty() { p } else { inject::build_rewritten(&p, data).unwrap() }
        };
        let kind = if self.windows.contains(&host) { Kind::Windows } else { Kind::Unix };
        let (mut dpi, mut server) =
            (Flow::new(*self.rules.lock().unwrap(), SEQ), Server::new(kind, 12, SEQ));
        let mut engine = self.engine.lock().unwrap();
        let (p, pr) = &mut *engine;
        pr.process(p, true, &put(syn(false), &[]));
        for from in (0..hello.len()).step_by(MSS) {
            let to = hello.len().min(from + MSS);
            let pkt = put(packet(false, from, &hello[from..to], to == hello.len()), &hello[from..to]);
            let list = match pr.process(p, true, &pkt) {
                Outcome::Modified(list) => list,
                _ => vec![pkt],
            };
            for q in &list {
                let v = inject::view(q).unwrap();
                let sum_ok = inject::checksum_ok(q);
                if dpi.packet(&v, sum_ok, &listed) == Seen::Listed {
                    return ProbeResult::Reset;
                }
                server.packet(&v, sum_ok);
            }
        }
        if server.read == hello { ProbeResult::Ok } else { ProbeResult::TlsError }
    }
}

impl Prober for Net {
    fn probe(&self, host: &str, _: Duration) -> ProbeResult {
        self.connect(host, &hello_for(host))
    }
    fn probe_large(&self, host: &str, _: Duration) -> ProbeResult {
        self.connect(host, &large_hello_for(host))
    }
}

struct Control<'a>(&'a Net, &'a Cell<Vec<StrategyId>>);
impl EngineControl for Control<'_> {
    fn set_strategy(&mut self, s: StrategyId) {
        self.0.engine.lock().unwrap().0.strategy = s;
        let mut tried = self.1.take();
        tried.push(s);
        self.1.set(tried);
    }
    fn set_paused(&mut self, paused: bool) {
        self.0.engine.lock().unwrap().0.paused = paused;
    }
}

fn net(rules: Rules, windows: &[&'static str]) -> Net {
    let cfg = Config::default();
    let options = EngineOptions { targets: crate::sites::targets(&cfg), ..EngineOptions::default() };
    // No lookup is ever seen, as on the PC of the Superonline reports.
    let engine = (Prepared::new(&options), Processor::with_target_ips(TargetIps::new()));
    Net {
        rules: Mutex::new(rules),
        engine: Mutex::new(engine),
        windows: windows.to_vec(),
        port: 2000.into(),
    }
}

fn search(net: &Net, known: KnownIsp, cache: &mut Cache, fresh: bool) -> (Selection, Vec<StrategyId>) {
    let cfg = Config::default();
    let isp = IspInfo { asn: 9121, org: String::new(), known: Some(known), https_asn: true };
    let cancel = Arc::new(AtomicBool::new(false));
    let tried = Cell::new(Vec::new());
    let ask = Ask {
        cfg: &cfg,
        isp: &isp,
        netid: "0123456789abcdef",
        timeout: Duration::from_secs(3),
        cancel: &cancel,
        settle: Duration::ZERO,
        fresh,
        only: None,
        now: 1_000_000,
        same_network: &|| true,
    };
    let found = run(&mut Control(net, &tried), net, &ask, cache);
    (found, tried.into_inner())
}

/// Each box alone: what Auto ends with, and how many methods it tried.
#[test]
fn auto_opens_the_sites_behind_every_box() {
    for (rules, isp, want, tries) in [
        (PLAIN, KnownIsp::TurkTelekom, FakeTtlSplit, 1),
        (SUPERONLINE, KnownIsp::Superonline, FakeTtl, 1),
        (WINDOW, KnownIsp::Vodafone, FakeTtlSplit, 1),
        (NO_LOW_TTL, KnownIsp::TurkTelekom, Overlap, 7),
        (NO_LOW_TTL, KnownIsp::Superonline, Overlap, 7),
        (NO_DECOYS, KnownIsp::Other, OverlapReversed, 9),
        (FIRST_RECORD, KnownIsp::Other, OverlapReversed, 9),
    ] {
        let (found, tried) = search(&net(rules, &[]), isp, &mut Cache::in_memory(), false);
        assert_eq!(found.outcome, SelectOutcome::Chosen(want), "{rules:?}");
        assert_eq!(tried.len(), tries, "{rules:?}: {tried:?}");
        for s in &found.sites {
            assert_eq!(s.open_hosts, s.hosts, "{rules:?}: {}", s.name);
        }
    }
}

/// The provider changes while the app runs: the cached method fails its check, the search finds
/// another one, and the next connection uses that at once.
#[test]
fn auto_comes_back_when_low_ttls_stop_working() {
    let net = net(SUPERONLINE, &[]);
    let mut cache = Cache::in_memory();
    let (found, _) = search(&net, KnownIsp::Superonline, &mut cache, false);
    assert_eq!(found.outcome, SelectOutcome::Chosen(FakeTtl));
    *net.rules.lock().unwrap() = NO_LOW_TTL;
    let (found, tried) = search(&net, KnownIsp::Superonline, &mut cache, false);
    assert_eq!(found.outcome, SelectOutcome::Chosen(Overlap));
    // The cached one, the six known ones, the first new one. A method that fails costs at most a
    // settling pause and two rounds of the probe timeout, also behind a box that is silent.
    assert_eq!(tried.len(), 8, "{tried:?}");
    let longest = 8 * (Duration::from_millis(300) + 2 * Duration::from_secs(3));
    assert!(longest < Duration::from_secs(120));
    let (found, tried) = search(&net, KnownIsp::Superonline, &mut cache, false);
    assert_eq!((found.outcome, tried), (SelectOutcome::Chosen(Overlap), vec![Overlap]));
}

/// A site on a Windows server stays closed under `overlap-reversed`; the others open, and it is
/// said which one does not.
#[test]
fn a_windows_server_is_not_called_open() {
    let net = net(NO_DECOYS, &["pastebin.com"]);
    let (found, _) = search(&net, KnownIsp::Other, &mut Cache::in_memory(), false);
    assert_eq!(found.outcome, SelectOutcome::Chosen(OverlapReversed));
    for s in &found.sites {
        let windows = s.hosts.iter().any(|h| h == "pastebin.com");
        assert_eq!(s.open_hosts != s.hosts, windows, "{}", s.name);
    }
}
