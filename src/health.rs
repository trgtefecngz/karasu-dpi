//! Is the Internet connection itself fine? Measured while nothing of the app runs, so that a
//! block can be told from a bad line or a dead DNS server.
//!
//! A few short rounds ask the control hosts (system DNS and a TLS handshake each time) and open
//! connections to fixed public addresses that need no DNS. No speed test and no large transfer:
//! the line may be a mobile one. [`Internet::verdict`] is a pure function of what was counted, and
//! it says "not clear" whenever something else could explain the numbers.

use crate::auto::monitor::{run_cancellable, CancelProber};
use crate::auto::probe::Prober;
use crate::cli::ProbeResult;
use crate::net::netid::{LinkKind, Route};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Rounds of one measurement.
pub const ROUNDS: usize = 5;
/// After this many rounds without a single answer the rest is not worth waiting for.
const DEAD_ROUNDS: usize = 3;
const TIMEOUT: Duration = Duration::from_millis(1500);
/// Public resolvers by address, one of them IPv6. One that never answers is not counted: it can
/// be blocked, and many lines have no IPv6.
const ENDPOINTS: [&str; 4] = ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443", "[2620:fe::fe]:443"];

/// What the measurement needs from the outside.
pub trait Line: Send + Sync {
    /// The way to the Internet, from local tables.
    fn route(&self) -> Option<Route>;
    /// Does the router answer a ping? `None` when there is none to ask.
    fn router_answers(&self, timeout: Duration) -> Option<bool>;
    /// Other programs that change packets, by the names their makers use.
    fn other_tools(&self) -> Vec<&'static str>;
    /// Forget names looked up before, so the system's DNS server is really asked.
    fn forget_names(&self);
    /// Open a connection to this address and close it again.
    fn connect(&self, to: SocketAddr, timeout: Duration) -> Option<Duration>;
}

pub struct SystemLine;

impl Line for SystemLine {
    fn route(&self) -> Option<Route> {
        crate::net::netid::route()
    }
    fn router_answers(&self, timeout: Duration) -> Option<bool> {
        crate::net::netid::gateway_answers(timeout)
    }
    fn other_tools(&self) -> Vec<&'static str> {
        let mut found: Vec<&'static str> = crate::platform::running_programs()
            .iter()
            .filter_map(|exe| tool_name(exe))
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }
    fn forget_names(&self) {
        crate::dns::flush_quietly();
    }
    fn connect(&self, to: SocketAddr, timeout: Duration) -> Option<Duration> {
        let start = Instant::now();
        std::net::TcpStream::connect_timeout(&to, timeout).ok()?;
        Some(start.elapsed())
    }
}

/// The DPI tools common in Turkey. Only a program that runs counts: this app loads the WinDivert
/// driver itself, so the driver says nothing.
fn tool_name(exe: &str) -> Option<&'static str> {
    Some(match exe.to_ascii_lowercase().as_str() {
        "goodbyedpi.exe" => "GoodbyeDPI",
        "winws.exe" | "winws2.exe" => "zapret",
        "ciadpi.exe" => "ByeDPI",
        "spoofdpi.exe" | "spoof-dpi.exe" => "SpoofDPI",
        "proxifyre.exe" => "ProxiFyre",
        "splitwire-turkey.exe" => "SplitWire-Turkey",
        "greentunnel.exe" | "green-tunnel.exe" => "GreenTunnel",
        _ => return None,
    })
}

/// What was counted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Internet {
    pub link: Option<LinkKind>,
    pub vpn: bool,
    pub tools: Vec<&'static str>,
    /// `None` without a router.
    pub router: Option<bool>,
    pub controls: usize,
    /// Control hosts that answered at least once.
    pub controls_ok: usize,
    /// Tries towards everything that answered at least once, and how many of them failed.
    pub tries: usize,
    pub lost: usize,
    /// How often a control host was looked up, and how often that failed.
    pub lookups: usize,
    pub lookups_failed: usize,
    /// Time to open a connection to the nearest address, and how much that varies.
    pub latency_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Fine,
    Trouble,
    Unclear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Works,
    /// Nothing answered.
    Down,
    /// Addresses answer, names are not found.
    Dns,
    /// Many tries failed.
    Lossy,
    /// A VPN or another DPI tool may be what was measured.
    OtherProgram,
    SomeLost,
    Uneven,
    /// Addresses answer, but no control host finished a handshake.
    NoControl,
}

impl Internet {
    pub fn verdict(&self) -> (Verdict, Reason) {
        let measured = self.line_alone();
        if self.vpn || !self.tools.is_empty() {
            return (Verdict::Unclear, Reason::OtherProgram);
        }
        measured
    }

    fn line_alone(&self) -> (Verdict, Reason) {
        let share = |part: usize, of: usize| part * 100 / of.max(1);
        let names_fail = self.lookups > 0 && share(self.lookups_failed, self.lookups) >= 50;
        if self.tries == 0 {
            // A silent router or ping proves nothing, but here nothing else answered either.
            return (Verdict::Trouble, Reason::Down);
        }
        if self.controls_ok == 0 {
            return if names_fail && self.lookups_failed == self.lookups {
                (Verdict::Trouble, Reason::Dns)
            } else {
                (Verdict::Unclear, Reason::NoControl)
            };
        }
        if self.lost >= 3 && share(self.lost, self.tries) >= 20 {
            return (Verdict::Trouble, if names_fail { Reason::Dns } else { Reason::Lossy });
        }
        if self.lost >= 2 && share(self.lost, self.tries) >= 8 {
            return (Verdict::Unclear, Reason::SomeLost);
        }
        if self.latency_ms.is_some_and(|ms| ms >= 400) || self.jitter_ms.is_some_and(|ms| ms >= 100) {
            return (Verdict::Unclear, Reason::Uneven);
        }
        (Verdict::Fine, Reason::Works)
    }

    /// One sentence. `blocked` is the number of sites that look blocked, once it is known.
    pub fn sentence(&self, blocked: Option<usize>) -> String {
        match self.verdict().1 {
            Reason::Works => match blocked {
                Some(1) => "Your Internet works. 1 site looks blocked.".to_owned(),
                Some(n) if n > 1 => format!("Your Internet works. {n} sites look blocked."),
                _ => "Your Internet works.".to_owned(),
            },
            Reason::Down => "There is a problem with your Internet: nothing answered.".to_owned(),
            Reason::Dns => "There is a problem with your Internet: its DNS server does not answer.".to_owned(),
            Reason::Lossy => format!(
                "There is a problem with your Internet: {} of {} tries failed.",
                self.lost, self.tries
            ),
            Reason::OtherProgram => format!("Not clear: {} may change the result.", self.others()),
            Reason::SomeLost => format!("Not clear: {} of {} tries failed.", self.lost, self.tries),
            Reason::Uneven => "Not clear: the connection is slow or uneven right now.".to_owned(),
            Reason::NoControl => "Not clear: the ordinary sites did not answer.".to_owned(),
        }
    }

    fn others(&self) -> String {
        let vpn = self.vpn.then_some("a VPN");
        vpn.into_iter().chain(self.tools.iter().copied()).collect::<Vec<_>>().join(" and ")
    }

    /// The numbers, one per line. No addresses and no names of networks.
    pub fn details(&self) -> String {
        let mut s = String::new();
        let link = match self.link {
            Some(LinkKind::WiFi) => "Wi-Fi",
            Some(LinkKind::Ethernet) => "Ethernet",
            Some(LinkKind::Mobile) => "mobile",
            Some(LinkKind::Other) => "other",
            None => "none found",
        };
        let _ = writeln!(s, "Link:        {link}");
        let _ = writeln!(s, "Router:      {}", match self.router {
            Some(true) => "answers",
            Some(false) => "no answer to a ping (many routers never answer; no fault by itself)",
            None => "none to ask",
        });
        let _ = writeln!(s, "Tries:       {} of {} answered", self.tries - self.lost, self.tries);
        let _ = match (self.latency_ms, self.jitter_ms) {
            (Some(ms), Some(j)) => writeln!(s, "Latency:     {ms} ms, varies by {j} ms"),
            (Some(ms), None) => writeln!(s, "Latency:     {ms} ms"),
            _ => writeln!(s, "Latency:     not measured"),
        };
        let _ = writeln!(s, "System DNS:  {} of {} lookups answered", self.lookups - self.lookups_failed, self.lookups);
        let _ = writeln!(s, "Controls:    {} of {} ordinary sites answered", self.controls_ok, self.controls);
        let _ = writeln!(s, "Other tools: {}", if self.others().is_empty() { "no VPN or DPI tool seen".to_owned() } else { self.others() });
        s
    }
}

/// Measure. `None` when cancelled. `gap` is the pause between two rounds.
pub(crate) fn measure(
    line: &Arc<dyn Line>,
    prober: &CancelProber<'_>,
    controls: &[&str],
    gap: Duration,
    cancel: &AtomicBool,
) -> Option<Internet> {
    let route = line.route();
    let mut out = Internet {
        link: route.map(|r| r.kind),
        vpn: route.is_some_and(|r| r.vpn),
        tools: line.other_tools(),
        controls: controls.len(),
        ..Internet::default()
    };
    let endpoints: Vec<SocketAddr> = ENDPOINTS.iter().filter_map(|e| e.parse().ok()).collect();
    // By what was asked, one entry per round.
    let mut sites: Vec<Vec<ProbeResult>> = vec![Vec::new(); controls.len()];
    let mut times: Vec<Vec<Option<Duration>>> = vec![Vec::new(); endpoints.len()];
    for round in 0..ROUNDS {
        if round > 0 {
            std::thread::sleep(gap);
        }
        let silent = sites.iter().flatten().all(|r| *r != ProbeResult::Ok) && times.iter().flatten().all(Option::is_none);
        if round >= DEAD_ROUNDS && silent {
            break;
        }
        line.forget_names();
        std::thread::scope(|scope| {
            let router = (out.router != Some(true)).then(|| {
                scope.spawn(|| {
                    let line = Arc::clone(line);
                    run_cancellable(cancel, 2 * TIMEOUT, move || line.router_answers(TIMEOUT)).flatten()
                })
            });
            let shakes: Vec<_> = controls.iter().map(|host| scope.spawn(move || prober.probe(host, TIMEOUT))).collect();
            let opens: Vec<_> = endpoints
                .iter()
                .map(|to| {
                    let (line, to) = (Arc::clone(line), *to);
                    scope.spawn(move || {
                        run_cancellable(cancel, 2 * TIMEOUT, move || line.connect(to, TIMEOUT)).flatten()
                    })
                })
                .collect();
            for (seen, h) in sites.iter_mut().zip(shakes) {
                seen.push(h.join().unwrap_or(ProbeResult::Timeout));
            }
            for (seen, h) in times.iter_mut().zip(opens) {
                seen.push(h.join().unwrap_or(None));
            }
            if let Some(answer) = router.and_then(|h| h.join().ok()).flatten() {
                out.router = Some(answer);
            }
        });
        if cancel.load(Ordering::SeqCst) {
            return None;
        }
    }
    count(&mut out, &sites, &times);
    Some(out)
}

fn count(out: &mut Internet, sites: &[Vec<ProbeResult>], times: &[Vec<Option<Duration>>]) {
    for seen in sites {
        out.lookups += seen.len();
        out.lookups_failed += seen.iter().filter(|r| **r == ProbeResult::DnsFail).count();
        let ok = seen.iter().filter(|r| **r == ProbeResult::Ok).count();
        if ok > 0 {
            out.controls_ok += 1;
            out.tries += seen.len();
            out.lost += seen.len() - ok;
        }
    }
    for seen in times {
        let answered: Vec<u32> = seen.iter().flatten().map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)).collect();
        if answered.is_empty() {
            continue;
        }
        out.tries += seen.len();
        out.lost += seen.len() - answered.len();
        let ms = median(answered.clone());
        if ms.is_some_and(|ms| out.latency_ms.is_none_or(|best| ms < best)) {
            out.latency_ms = ms;
            out.jitter_ms = median(answered.windows(2).map(|w| w[0].abs_diff(w[1])).collect());
        }
    }
}

pub(crate) fn median(mut of: Vec<u32>) -> Option<u32> {
    of.sort_unstable();
    of.get(of.len() / 2).copied()
}

/// What the DNS interceptor did, and for how long it was watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsSeen {
    pub seen: u64,
    pub answered: u64,
    pub passed: u64,
    pub watched: Duration,
    /// Secure DNS was ready and there was other traffic, but no lookup came.
    pub quiet: bool,
}

/// Why no lookup may have come. Only a guess, so it says "may".
pub const QUIET: &str = "Secure DNS is ready, but no lookup has reached it. Windows, a browser or another program may be using encrypted DNS of its own.";

impl DnsSeen {
    pub fn line(&self) -> String {
        let secs = self.watched.as_secs();
        let time = if secs < 120 { format!("{secs} s") } else { format!("{} min", secs / 60) };
        format!("seen {}, answered {}, passed on to the system {}, watched for {time}", self.seen, self.answered, self.passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fake::{World, WorldState};

    fn good() -> Internet {
        Internet {
            link: Some(LinkKind::WiFi),
            router: Some(true),
            controls: 2,
            controls_ok: 2,
            tries: 25,
            lookups: 10,
            latency_ms: Some(20),
            jitter_ms: Some(3),
            ..Internet::default()
        }
    }

    #[test]
    fn verdict_table() {
        use Reason::*;
        use Verdict::*;
        let cases: Vec<(&str, Internet, Verdict, Reason)> = vec![
            ("good", good(), Fine, Works),
            ("the router is silent", Internet { router: Some(false), ..good() }, Fine, Works),
            ("no router to ask", Internet { router: None, link: Some(LinkKind::Mobile), ..good() }, Fine, Works),
            ("one control host is dead", Internet { controls_ok: 1, tries: 20, ..good() }, Fine, Works),
            ("one lost packet", Internet { lost: 1, ..good() }, Fine, Works),
            ("some lost", Internet { lost: 3, ..good() }, Unclear, SomeLost),
            ("many lost", Internet { lost: 6, ..good() }, Trouble, Lossy),
            ("nothing", Internet { controls_ok: 0, tries: 0, lookups: 6, lookups_failed: 6, router: None, ..good() }, Trouble, Down),
            ("a router and nothing behind it", Internet { controls_ok: 0, tries: 0, lookups: 6, lookups_failed: 6, ..good() }, Trouble, Down),
            ("no names", Internet { controls_ok: 0, tries: 15, lookups_failed: 10, ..good() }, Trouble, Dns),
            ("names now and then", Internet { lost: 6, lookups_failed: 6, ..good() }, Trouble, Dns),
            ("no handshake", Internet { controls_ok: 0, tries: 15, ..good() }, Unclear, NoControl),
            ("slow", Internet { latency_ms: Some(600), ..good() }, Unclear, Uneven),
            ("uneven", Internet { jitter_ms: Some(150), ..good() }, Unclear, Uneven),
            ("a VPN on a good line", Internet { vpn: true, ..good() }, Unclear, OtherProgram),
            ("a tool on a dead line", Internet { tools: vec!["GoodbyeDPI"], tries: 0, controls_ok: 0, ..good() }, Unclear, OtherProgram),
        ];
        for (name, internet, verdict, reason) in cases {
            assert_eq!(internet.verdict(), (verdict, reason), "{name}");
            let text = internet.sentence(Some(4));
            let start = match verdict {
                Fine => "Your Internet works. 4 sites look blocked.",
                Trouble => "There is a problem with your Internet:",
                Unclear => "Not clear:",
            };
            assert!(text.starts_with(start), "{name}: {text}");
        }
        assert_eq!(good().sentence(None), "Your Internet works.");
        assert_eq!(good().sentence(Some(0)), "Your Internet works.");
        let both = Internet { vpn: true, tools: vec!["zapret"], ..good() };
        assert_eq!(both.sentence(None), "Not clear: a VPN and zapret may change the result.");
    }

    fn run(edit: impl FnOnce(&mut WorldState)) -> Internet {
        let world = World::new(Duration::ZERO);
        world.edit(edit);
        let deps = world.compare_deps();
        let cancel = AtomicBool::new(false);
        let prober = CancelProber { inner: &deps.prober, cancel: &cancel };
        measure(&deps.line, &prober, &["example.com", "www.microsoft.com"], Duration::ZERO, &cancel).unwrap()
    }

    #[test]
    fn what_is_measured_leads_to_the_verdict() {
        let fine = run(|w| w.link = Some(1));
        assert_eq!(fine.verdict(), (Verdict::Fine, Reason::Works), "{fine:?}");
        // Two hosts and three addresses that answer; the fourth never does and is not counted.
        assert_eq!((fine.tries, fine.lost, fine.router, fine.link), (25, 0, Some(true), Some(LinkKind::WiFi)));
        let down = run(|w| w.offline = true);
        assert_eq!(down.verdict(), (Verdict::Trouble, Reason::Down));
        assert_eq!(down.lookups, 2 * DEAD_ROUNDS, "it does not go on for long");
        assert_eq!(run(|w| w.system_dns_down = true).verdict(), (Verdict::Trouble, Reason::Dns));
        assert_eq!(run(|w| w.vpn = true).verdict().1, Reason::OtherProgram);
        assert_eq!(run(|w| w.dead_control = Some("example.com")).verdict(), (Verdict::Fine, Reason::Works));
    }

    #[test]
    fn cancelling_ends_it_at_once() {
        let world = World::new(Duration::ZERO);
        world.edit(|w| w.probe_time = Duration::from_secs(3));
        let deps = world.compare_deps();
        let cancel = AtomicBool::new(false);
        let prober = CancelProber { inner: &deps.prober, cancel: &cancel };
        let start = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                cancel.store(true, Ordering::SeqCst);
            });
            assert_eq!(measure(&deps.line, &prober, &["example.com"], Duration::ZERO, &cancel), None);
        });
        assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    }

    #[test]
    fn the_numbers_carry_no_address() {
        let text = run(|w| w.link = Some(1)).details();
        assert!(!text.contains("1.1.1.1") && crate::diag::redact(&text) == text, "{text}");
        assert!(text.contains("25 of 25 answered") && text.contains("no VPN or DPI tool seen"), "{text}");
    }

    #[test]
    fn tools_are_known_by_their_program() {
        assert_eq!(tool_name("GoodbyeDPI.exe"), Some("GoodbyeDPI"));
        assert_eq!(tool_name("winws.exe"), Some("zapret"));
        assert_eq!(tool_name("karasu-dpi.exe"), None);
        let _ = SystemLine.other_tools();
        let _ = SystemLine.route();
    }

    /// `cargo test -- --ignored this_pc --nocapture`
    #[test]
    #[ignore = "live network"]
    fn this_pc() {
        let line: Arc<dyn Line> = Arc::new(SystemLine);
        let inner: Arc<dyn Prober + Send + Sync> = Arc::new(crate::auto::probe::NetProber);
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let found = measure(&line, &CancelProber { inner: &inner, cancel: &cancel }, &["example.com", "www.microsoft.com"], crate::compare::ROUND_GAP, &cancel).unwrap();
        println!("{}\n{}({:?})", found.sentence(None), found.details(), start.elapsed());
    }
}
