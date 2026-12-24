//! Strategy prober: which of the given hosts get through now, and is ordinary traffic fine?

use crate::cli::{self, ProbeResult};
use crate::config::Config;
use std::time::Duration;

/// Maximum number of control hosts probed per call.
pub const MAX_CONTROL_HOSTS: usize = 4;
/// Maximum number of simultaneous tasks, counting normal and large probes separately.
pub const MAX_PROBE_TASKS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// Every probe host and at least one control host completed a handshake, and no control host
    /// that answered without a strategy failed with it.
    Works,
    /// The control hosts are fine but at least one probe host is not: the strategy does not help.
    Blocked,
    /// The strategy breaks ordinary traffic: every control host fails although some worked with
    /// the engine off, or ONE control host that worked with the engine off fails now (after the
    /// retry).
    Broken,
    /// Every control host fails even with the engine off: no usable network.
    Offline,
}

/// What is known about the control hosts without a strategy (engine paused). A host that failed
/// then is dead for other reasons and is not held against the strategy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baseline {
    /// This check IS the baseline: the engine is paused. No control host answering is `Offline`.
    Paused,
    /// Not measured (a cached strategy tried first, a confirming check of the running strategy).
    ///
    /// How such a check decides: no control host answering is `Broken` (the engine was fine a
    /// moment ago). A control host that fails (after a retry) while another answers cannot be
    /// told from a host that is simply dead, so [`check_full`] does not judge it but reports it
    /// in [`Checked::unjudged`]; the caller, which owns the engine, pauses it and asks those
    /// hosts again with [`answering`]: one that answers then was broken by the strategy.
    Unknown,
    /// Measured with the engine paused (see [`Checked::baseline`]): whether each control host
    /// answered, in [`control_list`] order.
    Known(Vec<bool>),
}

impl Baseline {
    /// Is a failure of control host number `i` held against the strategy? Only a measured
    /// baseline can say so: the host answered without the strategy.
    fn held_against(&self, i: usize) -> bool {
        match self {
            Baseline::Known(v) => v.get(i).copied().unwrap_or(true),
            _ => false,
        }
    }

    /// Is a failed control host number `i` worth another try before the verdict? Yes unless it is
    /// known to be dead (or this is the baseline itself, where one dead host is normal).
    fn retry_worth(&self, i: usize) -> bool {
        match self {
            Baseline::Paused => false,
            Baseline::Unknown => true,
            Baseline::Known(v) => v.get(i).copied().unwrap_or(true),
        }
    }

    /// At least one control host answered without a strategy (or nothing is known).
    fn any_was_ok(&self) -> bool {
        match self {
            Baseline::Paused => false,
            Baseline::Unknown => true,
            Baseline::Known(v) => v.iter().any(|b| *b),
        }
    }
}

/// Something that can probe a host. The real one wraps `cli::probe`; the tests use mocks.
pub trait Prober: Sync {
    fn cancelled(&self) -> bool {
        false
    }
    fn probe(&self, host: &str, timeout: Duration) -> ProbeResult;
    /// Send a browser-sized ClientHello (about 1.7 KB, the name in the second segment) and see
    /// whether a TLS record comes back. See [`cli::probe_large`].
    fn probe_large(&self, host: &str, timeout: Duration) -> ProbeResult;
    /// Independent transport evidence when DNS or the control hosts cannot be reached.
    fn internet_transport_ok(&self, _timeout: Duration) -> bool {
        false
    }
}

/// Real prober over `cli::probe`.
pub struct NetProber;

impl Prober for NetProber {
    fn probe(&self, host: &str, timeout: Duration) -> ProbeResult {
        cli::probe(host, timeout).result
    }

    fn probe_large(&self, host: &str, timeout: Duration) -> ProbeResult {
        cli::probe_large(host, timeout).result
    }

    fn internet_transport_ok(&self, timeout: Duration) -> bool {
        use std::net::{SocketAddr, TcpStream};
        // The same known public resolver IPs used by Secure DNS, with no DNS lookup or payload.
        let endpoints: [SocketAddr; 4] = [
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
            "9.9.9.9:443".parse().unwrap(),
            "[2620:fe::fe]:443".parse().unwrap(),
        ];
        std::thread::scope(|scope| {
            let probes: Vec<_> = endpoints.iter().map(|addr| {
                scope.spawn(move || TcpStream::connect_timeout(addr, timeout).is_ok())
            }).collect();
            let mut reachable = false;
            for probe in probes {
                reachable |= probe.join().unwrap_or(false);
            }
            reachable
        })
    }
}

/// Pure verdict. Anything but `ProbeResult::Ok` counts as failure (a block page with a wrong
/// certificate shows up as `BadCert`). `controls` has one result per control host, in
/// [`control_list`] order.
///
/// * No control host answers: `Offline` when the baseline says none answered without a strategy
///   either (or this IS the baseline), else `Broken`.
/// * Some answer, but one that answered in the baseline does not: `Broken` (a strategy that
///   breaks one ordinary host is a bad strategy, whatever the probe hosts say).
/// * Otherwise the probe hosts decide: all `Ok` is `Works`.
///
/// An empty `targets` list never yields `Works` (nothing was proven): with healthy controls it
/// returns `Blocked`, so callers do not accept a strategy on no evidence.
pub fn verdict(
    targets: &[ProbeResult],
    controls: &[ProbeResult],
    baseline: &Baseline,
) -> ProbeVerdict {
    if !controls.contains(&ProbeResult::Ok) {
        return if baseline.any_was_ok() {
            ProbeVerdict::Broken
        } else {
            ProbeVerdict::Offline
        };
    }
    let broke_one = controls
        .iter()
        .enumerate()
        .any(|(i, r)| *r != ProbeResult::Ok && baseline.held_against(i));
    if broke_one {
        return ProbeVerdict::Broken;
    }
    if !targets.is_empty() && targets.iter().all(|r| *r == ProbeResult::Ok) {
        ProbeVerdict::Works
    } else {
        ProbeVerdict::Blocked
    }
}

/// The control hosts to probe: at most [`MAX_CONTROL_HOSTS`]; an empty list falls back to one
/// well-known host so a hand-edited config can never make every check "offline".
pub fn control_list(cfg: &Config) -> Vec<&str> {
    let v: Vec<&str> = cfg
        .control_hosts
        .iter()
        .take(MAX_CONTROL_HOSTS)
        .map(String::as_str)
        .collect();
    if v.is_empty() {
        vec!["example.com"]
    } else {
        v
    }
}

/// Is the network up? Probes the control hosts in parallel (one round, at most one timeout);
/// true when any one completes a handshake.
pub fn control_ok<P: Prober + ?Sized>(prober: &P, cfg: &Config, timeout: Duration) -> bool {
    let hosts = control_list(cfg);
    let tasks: Vec<(&str, Kind)> = hosts.iter().map(|h| (*h, Kind::Normal)).collect();
    run_tasks(prober, &tasks, timeout).contains(&ProbeResult::Ok)
}

/// Which of `hosts` complete a handshake right now (one parallel round, at most one timeout).
/// Used with the engine paused, to tell a control host that a strategy broke from one that is
/// simply dead.
pub fn answering<P: Prober + ?Sized>(
    prober: &P,
    hosts: &[String],
    timeout: Duration,
) -> Vec<String> {
    let tasks: Vec<(&str, Kind)> = hosts.iter().map(|h| (h.as_str(), Kind::Normal)).collect();
    run_tasks(prober, &tasks, timeout)
        .into_iter()
        .zip(hosts)
        .filter(|(r, _)| *r == ProbeResult::Ok)
        .map(|(_, h)| h.clone())
        .collect()
}

/// Which probe to run for a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Normal TLS handshake with the certificate checked.
    Normal,
    /// Browser-sized ClientHello (see [`cli::probe_large`]).
    Large,
}

/// Run every task in bounded batches, preserving task order. Cancelled tasks and errors
/// starting or joining a probe thread count as timeouts.
fn run_tasks<P: Prober + ?Sized>(
    prober: &P,
    tasks: &[(&str, Kind)],
    timeout: Duration,
) -> Vec<ProbeResult> {
    let mut results = Vec::with_capacity(tasks.len());
    for batch in tasks.chunks(MAX_PROBE_TASKS) {
        if prober.cancelled() {
            break;
        }
        std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .iter()
                .map(|&(h, k)| {
                    std::thread::Builder::new().spawn_scoped(s, move || match k {
                        Kind::Normal => prober.probe(h, timeout),
                        Kind::Large => prober.probe_large(h, timeout),
                    })
                })
                .collect();
            results.extend(handles.into_iter().map(|h| {
                h.ok()
                    .and_then(|h| h.join().ok())
                    .unwrap_or(ProbeResult::Timeout)
            }));
        });
    }
    results.resize(tasks.len(), ProbeResult::Timeout);
    results
}

/// One result for a probe host from its two probes: `Ok` only when both are `Ok`, otherwise
/// the first failure (the normal probe first).
fn both_ok(normal: ProbeResult, large: ProbeResult) -> ProbeResult {
    if normal != ProbeResult::Ok {
        normal
    } else {
        large
    }
}

/// The outcome of [`check_full`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub verdict: ProbeVerdict,
    /// Target batches were skipped until the caller can verify an uncertain control.
    pub preflight_only: bool,
    /// Final result (after the retry) of every probe host, in the order asked. In the baseline a
    /// host that cannot be reached can come back as its `www.` name (see [`check_full`]).
    pub hosts: Vec<(String, ProbeResult)>,
    /// Final result (after the retry) of every control host, in [`control_list`] order.
    pub controls: Vec<ProbeResult>,
    /// Control hosts that failed although another one answered, when the baseline is
    /// [`Baseline::Unknown`] and nobody could judge them (see there). Empty otherwise.
    pub unjudged: Vec<String>,
}

impl Checked {
    /// The baseline this check measured when the engine was paused: which control hosts answered.
    pub fn baseline(&self) -> Baseline {
        Baseline::Known(
            self.controls
                .iter()
                .map(|r| *r == ProbeResult::Ok)
                .collect(),
        )
    }
}

/// Probe the configured hosts plus the control hosts, in parallel, and return the verdict.
/// See [`check_full`]; this is only its verdict.
pub fn check<P: Prober + ?Sized>(
    prober: &P,
    hosts: &[String],
    cfg: &Config,
    baseline: &Baseline,
    timeout: Duration,
) -> ProbeVerdict {
    check_full(prober, hosts, cfg, baseline, timeout).verdict
}

/// Probe the configured hosts plus the control hosts, in parallel, and return the verdict with
/// the control results.
///
/// A probe host counts as `Ok` only when both its normal TLS probe (certificate checked) and
/// its large-hello probe are `Ok`: a browser sends a 1.7 KB hello in two segments, and a
/// strategy that passes only a small hello would be judged wrong. Both run at the same time,
/// so the time does not grow. Control hosts use only the normal probe on purpose: a control
/// host that dislikes big hellos must not make a healthy network look offline.
///
/// At most [`MAX_PROBE_TASKS`] tasks run concurrently. Large lists are fully probed in batches.
///
/// Many sites answer only as `www.`. So in the baseline ([`Baseline::Paused`]) the retry asks a
/// host that does not resolve or connect under that name as well, and takes it when it can be
/// reached. Other failures stay with the typed name: they can be the block itself.
///
/// Before returning `Blocked` or `Broken` the failed probes are run once more, so a single
/// lost packet does not discard a good strategy. A failed control host is retried too, except
/// one that already failed in the baseline while another one answers (it is dead, not broken).
/// Under [`Baseline::Unknown`] a failed control host is retried whenever the check would
/// otherwise end, so its failure is not one lost packet. Each round takes up to one timeout
/// per batch, plus thread scheduling; the fast path takes one round.
pub fn check_full<P: Prober + ?Sized>(
    prober: &P,
    hosts: &[String],
    cfg: &Config,
    baseline: &Baseline,
    timeout: Duration,
) -> Checked {
    // A long exam should not leave an unsafe candidate blocking ordinary traffic while all
    // target batches finish. Confirm controls first, including the normal control retry.
    let preflight = if hosts.len().saturating_mul(2) + MAX_CONTROL_HOSTS > MAX_PROBE_TASKS {
        let mut control = check_full(prober, &[], cfg, baseline, timeout);
        if matches!(
            control.verdict,
            ProbeVerdict::Broken | ProbeVerdict::Offline
        ) || !control.unjudged.is_empty()
            || prober.cancelled()
        {
            control.preflight_only = true;
            if control.verdict == ProbeVerdict::Works {
                control.verdict = ProbeVerdict::Blocked;
            }
            control.hosts = hosts
                .iter()
                .map(|h| (h.clone(), ProbeResult::Timeout))
                .collect();
            return control;
        }
        Some(control.controls)
    } else {
        None
    };
    let mut hosts: Vec<String> = hosts.to_vec();
    let controls = control_list(cfg);
    // Task layout: [h0 normal, h0 large, h1 normal, h1 large, ..., control 0, control 1, ...].
    let mut tasks: Vec<(&str, Kind)> = Vec::new();
    let asked = hosts.clone();
    for h in &asked {
        tasks.push((h, Kind::Normal));
        tasks.push((h, Kind::Large));
    }
    let n = hosts.len() * 2;
    tasks.extend(controls.iter().map(|c| (*c, Kind::Normal)));

    // A completed preflight already measured and retried the controls. Preserve its evidence
    // instead of replacing it with a second, potentially inconsistent check.
    let mut results = if let Some(control_results) = &preflight {
        let mut results = run_tasks(prober, &tasks[..n], timeout);
        results.extend(control_results.iter().copied());
        results
    } else {
        tasks.rotate_left(n);
        let mut results = run_tasks(prober, &tasks, timeout);
        tasks.rotate_right(n);
        results.rotate_right(n);
        results
    };
    let v = |r: &[ProbeResult]| {
        let targets: Vec<ProbeResult> = r[..n].chunks(2).map(|p| both_ok(p[0], p[1])).collect();
        match verdict(&targets, &r[n..], baseline) {
            // Nothing to open, so nothing that fails to open.
            ProbeVerdict::Blocked if targets.is_empty() => ProbeVerdict::Works,
            other => other,
        }
    };
    // A control host that failed while another answered and that nobody can judge yet.
    let unsure = |r: &[ProbeResult]| {
        *baseline == Baseline::Unknown
            && r[n..].contains(&ProbeResult::Ok)
            && r[n..].iter().any(|x| *x != ProbeResult::Ok)
    };
    let done = |hosts: Vec<String>, results: &[ProbeResult], verdict: ProbeVerdict| {
        let answers = results[..n].chunks(2).map(|p| both_ok(p[0], p[1]));
        let unjudged: Vec<String> = if verdict != ProbeVerdict::Offline
            && verdict != ProbeVerdict::Broken
            && *baseline == Baseline::Unknown
            && results[n..].contains(&ProbeResult::Ok)
        {
            controls
                .iter()
                .zip(&results[n..])
                .filter(|(_, r)| **r != ProbeResult::Ok)
                .map(|(c, _)| (*c).to_owned())
                .collect()
        } else {
            Vec::new()
        };
        Checked {
            verdict,
            preflight_only: false,
            hosts: hosts.into_iter().zip(answers).collect(),
            controls: results[n..].to_vec(),
            unjudged,
        }
    };
    let first = v(&results);
    if first == ProbeVerdict::Works && !unsure(&results) {
        return done(hosts, &results, first);
    }
    // Retry only the failed probes, then recompute. A failed control host is left alone when
    // another one answered and it was already dead in the baseline.
    let control_fine = results[n..].contains(&ProbeResult::Ok);
    let failed: Vec<usize> = (0..results.len())
        .filter(|&i| {
            results[i] != ProbeResult::Ok
                && (i < n
                    || (preflight.is_none() && (!control_fine || baseline.retry_worth(i - n))))
        })
        .collect();
    let www: Vec<(usize, String)> = (0..hosts.len())
        .filter(|_| *baseline == Baseline::Paused)
        .filter(|i| both_ok(results[2 * i], results[2 * i + 1]).unreachable())
        .filter(|i| !hosts[*i].starts_with("www."))
        .map(|i| (i, format!("www.{}", hosts[i])))
        .collect();
    let mut retry_tasks: Vec<(&str, Kind)> = failed.iter().map(|&i| tasks[i]).collect();
    for (_, h) in &www {
        retry_tasks.push((h, Kind::Normal));
        retry_tasks.push((h, Kind::Large));
    }
    let mut retried = run_tasks(prober, &retry_tasks, timeout);
    let other = retried.split_off(failed.len());
    for (i, r) in failed.into_iter().zip(retried) {
        results[i] = r;
    }
    for ((i, name), r) in www.into_iter().zip(other.chunks(2)) {
        let still = both_ok(results[2 * i], results[2 * i + 1]).unreachable();
        if still && !both_ok(r[0], r[1]).unreachable() {
            hosts[i] = name;
            results[2 * i..2 * i + 2].copy_from_slice(r);
        }
    }
    let verdict = v(&results);
    done(hosts, &results, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Instant;
    use ProbeResult::{DnsFail, NoConnect, Reset, Timeout, TlsError};
    const OK: ProbeResult = ProbeResult::Ok;

    use Baseline::{Known, Paused, Unknown};

    #[test]
    fn verdict_table() {
        use ProbeVerdict::*;
        // Healthy controls: the probe hosts decide.
        assert_eq!(verdict(&[OK, OK], &[OK], &Unknown), Works);
        assert_eq!(verdict(&[OK, TlsError], &[OK], &Unknown), Blocked);
        assert_eq!(verdict(&[Reset, Timeout], &[OK], &Paused), Blocked);
        assert_eq!(verdict(&[DnsFail], &[OK], &Unknown), Blocked);
        assert_eq!(verdict(&[], &[OK], &Unknown), Blocked);
        // Nobody answers: broken when the engine was fine a moment ago, offline otherwise.
        assert_eq!(verdict(&[OK, OK], &[Timeout], &Unknown), Broken);
        assert_eq!(verdict(&[OK], &[Reset, Timeout], &Unknown), Broken);
        assert_eq!(verdict(&[OK, OK], &[DnsFail], &Paused), Offline);
        assert_eq!(verdict(&[], &[Timeout], &Paused), Offline);
        assert_eq!(
            verdict(&[OK], &[Timeout, Reset], &Known(vec![true, true])),
            Broken
        );
        assert_eq!(
            verdict(&[OK], &[Timeout, Reset], &Known(vec![true, false])),
            Broken
        );
        assert_eq!(
            verdict(&[OK], &[Timeout, Reset], &Known(vec![false, false])),
            Offline
        );
    }

    #[test]
    fn a_control_host_that_worked_without_the_strategy_must_still_work() {
        use ProbeVerdict::*;
        // Both controls answered in the baseline; with the strategy only the second does.
        let base = Known(vec![true, true]);
        assert_eq!(verdict(&[OK, OK], &[Timeout, OK], &base), Broken);
        assert_eq!(verdict(&[OK, OK], &[OK, TlsError], &base), Broken);
        // Even when the probe hosts are blocked too: the strategy breaks traffic, say so.
        assert_eq!(verdict(&[Reset], &[OK, Reset], &base), Broken);
        // A host that was already dead in the baseline is not held against the strategy.
        let base = Known(vec![true, false]);
        assert_eq!(verdict(&[OK, OK], &[OK, Timeout], &base), Works);
        assert_eq!(verdict(&[OK, OK], &[Timeout, OK], &base), Broken);
        // No baseline measured: such a host is unjudged here (the caller asks again paused).
        assert_eq!(verdict(&[OK, OK], &[Timeout, OK], &Unknown), Works);
        // The baseline itself: one dead control host is normal.
        assert_eq!(verdict(&[OK, OK], &[Timeout, OK], &Paused), Works);
        // A config with more control hosts than the baseline knows: the new ones count as fine.
        assert_eq!(
            verdict(&[OK], &[OK, OK, Timeout], &Known(vec![true, true])),
            Broken
        );
    }
    struct Mock {
        delay: Duration,
        /// Large-hello results per host (same rules); a host not listed answers `Ok`.
        large: Mutex<HashMap<String, Vec<ProbeResult>>>,
        large_calls: Mutex<Vec<String>>,
        /// Results popped per host; the last one repeats.
        script: Mutex<HashMap<String, Vec<ProbeResult>>>,
        calls: Mutex<Vec<String>>,
    }

    impl Mock {
        fn new(delay: Duration, script: &[(&str, &[ProbeResult])]) -> Mock {
            Mock {
                delay,
                large: Mutex::new(HashMap::new()),
                large_calls: Mutex::new(Vec::new()),
                script: Mutex::new(
                    script
                        .iter()
                        .map(|(h, r)| (h.to_string(), r.to_vec()))
                        .collect(),
                ),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Mock {
        fn with_large(self, script: &[(&str, &[ProbeResult])]) -> Mock {
            if let Ok(mut l) = self.large.lock() {
                *l = script
                    .iter()
                    .map(|(h, r)| (h.to_string(), r.to_vec()))
                    .collect();
            }
            self
        }
    }

    impl Prober for Mock {
        fn probe(&self, host: &str, _t: Duration) -> ProbeResult {
            std::thread::sleep(self.delay);
            if let Ok(mut c) = self.calls.lock() {
                c.push(host.to_owned());
            }
            let Ok(mut s) = self.script.lock() else {
                return Timeout;
            };
            match s.get_mut(host) {
                Some(v) if v.len() > 1 => v.remove(0),
                Some(v) => v.first().copied().unwrap_or(Timeout),
                None => Timeout,
            }
        }

        fn probe_large(&self, host: &str, _t: Duration) -> ProbeResult {
            std::thread::sleep(self.delay);
            if let Ok(mut c) = self.large_calls.lock() {
                c.push(host.to_owned());
            }
            let Ok(mut s) = self.large.lock() else {
                return Timeout;
            };
            match s.get_mut(host) {
                Some(v) if v.len() > 1 => v.remove(0),
                Some(v) => v.first().copied().unwrap_or(Timeout),
                None => OK,
            }
        }
    }

    fn names(hosts: &[&str]) -> Vec<String> {
        hosts.iter().map(|h| (*h).to_owned()).collect()
    }

    fn cfg3() -> Config {
        Config {
            control_hosts: vec!["ctl".into()],
            ..Config::default()
        }
    }

    #[test]
    fn check_runs_hosts_in_parallel() {
        let m = Mock::new(
            Duration::from_millis(200),
            &[("a", &[OK]), ("b", &[OK]), ("c", &[OK]), ("ctl", &[OK])],
        );
        let t = Instant::now();
        let v = check(
            &m,
            &names(&["a", "b", "c"]),
            &cfg3(),
            &Baseline::Unknown,
            Duration::from_secs(1),
        );
        let el = t.elapsed();
        assert_eq!(v, ProbeVerdict::Works);
        assert!(el < Duration::from_millis(500), "took {el:?}, not parallel");
    }

    #[test]
    fn check_retries_once_before_blocked() {
        // "b" fails once, then succeeds: the strategy is kept.
        let m = Mock::new(
            Duration::ZERO,
            &[
                ("a", &[OK]),
                ("b", &[Timeout, OK]),
                ("c", &[OK]),
                ("ctl", &[OK]),
            ],
        );
        assert_eq!(
            check(
                &m,
                &names(&["a", "b", "c"]),
                &cfg3(),
                &Baseline::Unknown,
                Duration::from_secs(1)
            ),
            ProbeVerdict::Works
        );
        // "b" keeps failing: Blocked, probed exactly twice, healthy hosts only once.
        let m = Mock::new(
            Duration::ZERO,
            &[
                ("a", &[OK]),
                ("b", &[TlsError]),
                ("c", &[OK]),
                ("ctl", &[OK]),
            ],
        );
        assert_eq!(
            check(
                &m,
                &names(&["a", "b", "c"]),
                &cfg3(),
                &Baseline::Unknown,
                Duration::from_secs(1)
            ),
            ProbeVerdict::Blocked
        );
        let calls = m.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|h| *h == "b").count(), 2);
        assert_eq!(calls.iter().filter(|h| *h == "a").count(), 1);
    }

    #[test]
    fn a_host_needs_both_probes_to_be_ok() {
        // The normal probe passes but the large hello is blocked: the strategy does not work.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("b", &[OK]), ("c", &[OK]), ("ctl", &[OK])],
        )
        .with_large(&[("b", &[Timeout])]);
        let t = Duration::from_secs(1);
        assert_eq!(
            check(&m, &names(&["a", "b", "c"]), &cfg3(), &Baseline::Unknown, t),
            ProbeVerdict::Blocked
        );
        // Retried once like any failure: two large calls for "b", one for the others.
        let lc = m.large_calls.lock().unwrap();
        assert_eq!(lc.iter().filter(|h| *h == "b").count(), 2);
        assert_eq!(lc.iter().filter(|h| *h == "a").count(), 1);
        drop(lc);
        // The normal probe is not repeated for a host whose normal probe was fine.
        assert_eq!(
            m.calls.lock().unwrap().iter().filter(|h| *h == "b").count(),
            1
        );
        // A large probe that fails once and then passes keeps the strategy.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("b", &[OK]), ("c", &[OK]), ("ctl", &[OK])],
        )
        .with_large(&[("c", &[Reset, OK])]);
        assert_eq!(
            check(&m, &names(&["a", "b", "c"]), &cfg3(), &Baseline::Unknown, t),
            ProbeVerdict::Works
        );
    }

    #[test]
    fn control_hosts_get_no_large_probe() {
        // A control host that dislikes big hellos must not look offline.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("b", &[OK]), ("c", &[OK]), ("ctl", &[OK])],
        )
        .with_large(&[("ctl", &[Timeout])]);
        assert_eq!(
            check(
                &m,
                &names(&["a", "b", "c"]),
                &cfg3(),
                &Baseline::Unknown,
                Duration::from_secs(1)
            ),
            ProbeVerdict::Works
        );
        assert!(!m.large_calls.lock().unwrap().iter().any(|h| h == "ctl"));
        assert!(control_ok(&m, &cfg3(), Duration::from_secs(1)));
        assert!(!m.large_calls.lock().unwrap().iter().any(|h| h == "ctl"));
    }

    #[test]
    fn normal_and_large_probes_run_at_the_same_time() {
        // 3 hosts x 2 probes + 1 control, 200 ms each: still one round.
        let m = Mock::new(
            Duration::from_millis(200),
            &[("a", &[OK]), ("b", &[OK]), ("c", &[OK]), ("ctl", &[OK])],
        );
        let t = Instant::now();
        assert_eq!(
            check(
                &m,
                &names(&["a", "b", "c"]),
                &cfg3(),
                &Baseline::Unknown,
                Duration::from_secs(1)
            ),
            ProbeVerdict::Works
        );
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(m.large_calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn the_baseline_tries_www_for_a_host_that_cannot_be_reached() {
        let m = Mock::new(
            Duration::ZERO,
            &[
                ("a", &[DnsFail]),
                ("www.a", &[Reset]),
                ("b", &[NoConnect]),
                ("www.b", &[NoConnect]),
                ("c", &[TlsError]),
                ("www.c", &[OK]),
                ("ctl", &[OK]),
            ],
        );
        let (hosts, t) = (names(&["a", "b", "c"]), Duration::from_secs(1));
        let c = check_full(&m, &hosts, &cfg3(), &Baseline::Paused, t);
        let want = [("www.a", Reset), ("b", NoConnect), ("c", TlsError)];
        assert_eq!(c.hosts, want.map(|(h, r)| (h.to_owned(), r)));
        // Only there: a strategy is judged by the names the baseline settled on.
        let known = Baseline::Known(vec![true]);
        let c = check_full(&m, &hosts, &cfg3(), &known, t);
        assert_eq!(c.hosts[0], ("a".to_owned(), DnsFail));
    }

    #[test]
    fn uncertain_control_preflight_defers_long_target_batches() {
        let m = Mock::new(Duration::ZERO, &[("c1", &[OK]), ("c2", &[Timeout])]);
        let hosts: Vec<String> = (0..100).map(|i| format!("h{i}.example")).collect();
        let result = check_full(&m, &hosts, &cfg_two_controls(), &Unknown, Duration::ZERO);
        assert!(result.preflight_only);
        assert_eq!(result.unjudged, ["c2"]);
        assert_eq!(result.controls, [OK, Timeout]);
        assert_eq!(result.verdict, ProbeVerdict::Blocked);
        assert!(m
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|h| h == "c1" || h == "c2"));
        assert!(m.large_calls.lock().unwrap().is_empty());
    }

    fn cfg_two_controls() -> Config {
        Config {
            control_hosts: vec!["c1".into(), "c2".into()],
            ..Config::default()
        }
    }

    #[test]
    fn a_control_host_that_is_dead_anyway_is_not_a_failure() {
        let t = Duration::from_secs(1);
        // The baseline (engine paused) knew c1 was dead: it is neither a failure nor retried
        // while c2 answers.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout]), ("c2", &[OK])],
        );
        let base = Baseline::Known(vec![false, true]);
        assert_eq!(
            check(&m, &names(&["a"]), &cfg_two_controls(), &base, t),
            ProbeVerdict::Works
        );
        assert_eq!(
            check(
                &m,
                &names(&["a"]),
                &cfg_two_controls(),
                &Baseline::Paused,
                t
            ),
            ProbeVerdict::Works,
            "the baseline itself: not offline either"
        );
        assert!(control_ok(&m, &cfg_two_controls(), t));
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[TlsError]), ("c1", &[Timeout]), ("c2", &[OK])],
        );
        assert_eq!(
            check(&m, &names(&["a"]), &cfg_two_controls(), &base, t),
            ProbeVerdict::Blocked
        );
        let calls = m.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|h| *h == "c1").count(), 1);
    }

    #[test]
    fn a_strategy_that_breaks_one_control_host_is_broken_after_the_retry() {
        let t = Duration::from_secs(1);
        let base = Baseline::Known(vec![true, true]);
        // c1 fails and keeps failing although c2 answers and the probe hosts are fine.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[TlsError]), ("c2", &[OK])],
        );
        assert_eq!(
            check(&m, &names(&["a"]), &cfg_two_controls(), &base, t),
            ProbeVerdict::Broken
        );
        // The failed host was retried once, the healthy one not.
        let calls = m.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|h| *h == "c1").count(), 2);
        assert_eq!(calls.iter().filter(|h| *h == "c2").count(), 1);
        drop(calls);
        // One lost packet is not enough: c1 fails once, then answers.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout, OK]), ("c2", &[OK])],
        );
        assert_eq!(
            check(&m, &names(&["a"]), &cfg_two_controls(), &base, t),
            ProbeVerdict::Works
        );
        // All controls dead: Broken when the baseline had one alive, Offline when none.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout]), ("c2", &[Timeout])],
        );
        assert_eq!(
            check(&m, &names(&["a"]), &cfg_two_controls(), &base, t),
            ProbeVerdict::Broken
        );
        let none = Baseline::Known(vec![false, false]);
        assert_eq!(
            check(&m, &names(&["a"]), &cfg_two_controls(), &none, t),
            ProbeVerdict::Offline
        );
    }

    #[test]
    fn broken_control_costs_no_more_than_two_rounds() {
        // One round to find the failure, one to retry it: about two timeouts, as before.
        let m = Mock::new(
            Duration::from_millis(100),
            &[("a", &[OK]), ("c1", &[Timeout]), ("c2", &[OK])],
        );
        let base = Baseline::Known(vec![true, true]);
        let t0 = Instant::now();
        assert_eq!(
            check(
                &m,
                &names(&["a"]),
                &cfg_two_controls(),
                &base,
                Duration::from_secs(1)
            ),
            ProbeVerdict::Broken
        );
        assert!(
            t0.elapsed() < Duration::from_millis(450),
            "{:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn without_a_baseline_a_failed_control_host_is_left_to_the_caller() {
        let t = Duration::from_secs(1);
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout]), ("c2", &[OK])],
        );
        let c = check_full(
            &m,
            &names(&["a"]),
            &cfg_two_controls(),
            &Baseline::Unknown,
            t,
        );
        assert_eq!(c.verdict, ProbeVerdict::Works);
        assert_eq!(c.unjudged, vec!["c1".to_owned()]);
        // Retried first (one lost packet is not a verdict): c1 was probed twice.
        assert_eq!(
            m.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|h| *h == "c1")
                .count(),
            2
        );
        // A lost packet that recovers on the retry is nothing to judge.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout, OK]), ("c2", &[OK])],
        );
        let c = check_full(
            &m,
            &names(&["a"]),
            &cfg_two_controls(),
            &Baseline::Unknown,
            t,
        );
        assert_eq!(
            (c.verdict, c.unjudged.is_empty()),
            (ProbeVerdict::Works, true)
        );
        // The baseline check never leaves anything unjudged and does not retry a dead host.
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout]), ("c2", &[OK])],
        );
        let c = check_full(
            &m,
            &names(&["a"]),
            &cfg_two_controls(),
            &Baseline::Paused,
            t,
        );
        assert!(c.unjudged.is_empty());
        assert_eq!(c.baseline(), Baseline::Known(vec![false, true]));
        assert_eq!(
            m.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|h| *h == "c1")
                .count(),
            1
        );
    }

    #[test]
    fn answering_names_the_hosts_that_complete_a_handshake() {
        let m = Mock::new(
            Duration::ZERO,
            &[("c1", &[Timeout]), ("c2", &[OK]), ("c3", &[OK])],
        );
        let hosts = vec!["c1".to_owned(), "c2".to_owned(), "c3".to_owned()];
        assert_eq!(
            answering(&m, &hosts, Duration::from_secs(1)),
            vec!["c2".to_owned(), "c3".to_owned()]
        );
        assert!(answering(&m, &[], Duration::from_secs(1)).is_empty());
    }

    #[test]
    fn all_control_hosts_dead_is_broken_or_offline() {
        let m = Mock::new(
            Duration::ZERO,
            &[("a", &[OK]), ("c1", &[Timeout]), ("c2", &[Reset])],
        );
        let t = Duration::from_secs(1);
        assert_eq!(
            check(
                &m,
                &names(&["a"]),
                &cfg_two_controls(),
                &Baseline::Unknown,
                t
            ),
            ProbeVerdict::Broken
        );
        assert_eq!(
            check(
                &m,
                &names(&["a"]),
                &cfg_two_controls(),
                &Baseline::Paused,
                t
            ),
            ProbeVerdict::Offline
        );
        assert!(!control_ok(&m, &cfg_two_controls(), t));
    }

    #[test]
    fn control_hosts_are_probed_in_parallel_and_capped() {
        let m = Mock::new(
            Duration::from_millis(150),
            &[("c1", &[Timeout]), ("c2", &[Timeout]), ("c3", &[OK])],
        );
        let mut cfg = cfg_two_controls();
        cfg.control_hosts = (1..=9).map(|i| format!("c{i}")).collect();
        let t = Instant::now();
        assert!(control_ok(&m, &cfg, Duration::from_secs(1)));
        assert!(t.elapsed() < Duration::from_millis(400), "not parallel");
        assert_eq!(m.calls.lock().unwrap().len(), MAX_CONTROL_HOSTS);
    }

    #[test]
    fn empty_control_list_falls_back() {
        let mut cfg = cfg_two_controls();
        cfg.control_hosts.clear();
        assert_eq!(control_list(&cfg), vec!["example.com"]);
    }
}
