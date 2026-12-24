//! Which Secure DNS provider suits this network best? Used only while Secure DNS is on Auto.
//!
//! The connection comes up with the remembered provider or the one that answers first. After
//! that the supervisor runs [`ROUNDS`] short rounds, one per tick, with the DPI method kept as it
//! is. A round asks all providers for the user's sites and connects to the addresses they give,
//! with the real host name and the certificate checked. Then [`decide`]:
//!
//! 1. Access: the provider whose addresses open more sites in most rounds wins, however slow.
//! 2. Speed, only when access is equal: the time to connect to the addresses, and only a clear
//!    difference counts. How fast the provider itself answers is logged but decides nothing.
//!
//! A connection that the engine did not treat with the method says nothing about the provider: it
//! is left out ([`Seen::Unknown`]) instead of being counted as a failure. An address that takes
//! no connection at all is a failure of the provider: nothing was sent that a method could change.
//!
//! The site names are private: they go to the three providers, never to a log.

use crate::cli::ProbeResult;
use crate::config::DnsProvider;
use crate::health::median;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

pub const ROUNDS: usize = 3;
/// A faster provider must be faster by both of these.
pub const FASTER_MS: u32 = 20;
pub const FASTER_PERCENT: u32 = 20;
/// Most hosts asked in one round. The user's own sites come first.
pub const MAX_HOSTS: usize = 16;
/// Lookups or connections at the same time.
const AT_ONCE: usize = 8;
/// Addresses tried for one host; browsers go on to the next one too.
const ADDRESSES: usize = 2;
/// No lookup is started after this time in a round, and no connection after this time from the
/// last lookup. Apart, so slow lookups leave time to connect.
const LOOKUP_LIMIT: Duration = Duration::from_secs(8);
const CONNECT_LIMIT: Duration = Duration::from_secs(12);
/// A provider that fails this often without one answer is not asked again in the round.
const GIVE_UP: usize = 3;

pub const PROVIDERS: [DnsProvider; 3] = [DnsProvider::Cloudflare, DnsProvider::Google, DnsProvider::Quad9];

/// One try to open a host at the addresses a provider gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shot {
    /// `NoConnect` when no address took a connection.
    pub result: ProbeResult,
    /// Time to open the connection.
    pub connect_ms: u32,
    /// Local port and remote address of every connection that carried a host name.
    pub flows: Vec<(u16, SocketAddr)>,
}

/// What a round needs from the outside.
pub trait Lab: Send + Sync {
    /// The IPv4 addresses this provider gives, none for a name without any. `None` when it does not
    /// answer.
    fn lookup(&self, provider: DnsProvider, host: &str) -> Option<Vec<IpAddr>>;
    fn open(&self, host: &str, addresses: &[IpAddr], timeout: Duration) -> Shot;
}

/// The real thing: DoH directly to the providers, past the interceptor, and real connections.
#[derive(Default)]
pub struct SystemLab {
    clients: Mutex<BTreeMap<&'static str, std::sync::Arc<crate::dns::doh::DohClient>>>,
}

impl Lab for SystemLab {
    fn lookup(&self, provider: DnsProvider, host: &str) -> Option<Vec<IpAddr>> {
        let client = {
            let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            match clients.get(provider.name()) {
                Some(c) => std::sync::Arc::clone(c),
                None => {
                    let c = std::sync::Arc::new(crate::dns::doh::DohClient::new(&provider.choice()).ok()?);
                    clients.insert(provider.name(), std::sync::Arc::clone(&c));
                    c
                }
            }
        };
        client.lookup(host).ok()
    }

    fn open(&self, host: &str, addresses: &[IpAddr], timeout: Duration) -> Shot {
        crate::cli::open_at(host, addresses, timeout)
    }
}

/// How a site did with the addresses of one provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Open { connect_ms: u32 },
    Closed,
    /// Not measured, or measured without the method: neither for nor against the provider.
    Unknown,
}

/// One provider in one round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// In the order of the sites.
    pub sites: Vec<Seen>,
    /// Median time of its answers.
    pub doh_ms: Option<u32>,
}

/// In the order of [`PROVIDERS`].
pub type Round = [Row; 3];

/// Addresses that can belong to a public site. A provider or a filter that answers with
/// something else has not given one, and nothing inside the user's network is touched.
fn usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || a == 0
                || a >= 240
                || a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(_) => false,
    }
}

/// Run `f` over `of`, at most [`AT_ONCE`] at a time. `None` for what was not started in time.
fn spread<T: Sync, R: Send>(of: &[T], go_on: &(dyn Fn() -> bool + Sync), f: impl Fn(&T) -> R + Sync) -> Vec<Option<R>> {
    let mut out = Vec::with_capacity(of.len());
    for batch in of.chunks(AT_ONCE) {
        if !go_on() {
            break;
        }
        std::thread::scope(|s| {
            let running: Vec<_> = batch.iter().map(|x| s.spawn(|| f(x))).collect();
            out.extend(running.into_iter().map(|h| h.join().ok()));
        });
    }
    out.resize_with(of.len(), || None);
    out
}

/// One round over `sites` (the hosts of each). `treated` tells whether the engine applied the
/// method to a connection; `None` when the sites open without one. `cancelled` ends it early.
pub fn round(
    lab: &dyn Lab,
    sites: &[Vec<String>],
    timeout: Duration,
    treated: Option<&(dyn Fn(u16, SocketAddr) -> bool + Sync)>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Round {
    let started = Instant::now();
    let go_on = || !cancelled() && started.elapsed() < LOOKUP_LIMIT;
    let hosts: Vec<&str> = sites.iter().flatten().map(String::as_str).collect();
    // Host by host, so a round that runs out of time is short of the same hosts for everyone.
    let asks: Vec<(usize, &str)> = hosts.iter().flat_map(|h| (0..PROVIDERS.len()).map(move |p| (p, *h))).collect();
    let answered = PROVIDERS.map(|_| AtomicBool::new(false));
    let failed = PROVIDERS.map(|_| AtomicUsize::new(0));
    let answers = spread(&asks, &go_on, |(p, host)| {
        if !answered[*p].load(Ordering::Relaxed) && failed[*p].load(Ordering::Relaxed) >= GIVE_UP {
            return None;
        }
        let t = Instant::now();
        let Some(mut found) = lab.lookup(PROVIDERS[*p], host) else {
            failed[*p].fetch_add(1, Ordering::Relaxed);
            return None;
        };
        answered[*p].store(true, Ordering::Relaxed);
        let ms = u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX);
        // Answers come in changing order: the same set must lead to the same connection.
        found.retain(usable);
        found.sort_unstable();
        found.dedup();
        found.truncate(ADDRESSES);
        Some((found, ms))
    });
    // Providers often agree; then one connection speaks for all of them.
    let mut jobs: Vec<(&str, &[IpAddr])> = Vec::new();
    for ((_, host), answer) in asks.iter().zip(&answers) {
        if let Some(Some((ips, _))) = answer {
            let job = (*host, ips.as_slice());
            if !ips.is_empty() && !jobs.contains(&job) {
                jobs.push(job);
            }
        }
    }
    let connecting = Instant::now();
    let go_on = || !cancelled() && connecting.elapsed() < CONNECT_LIMIT;
    let shots = spread(&jobs, &go_on, |(host, ips)| {
        let shot = lab.open(host, ips, timeout);
        judge(&shot, treated)
    });
    let answer = |p: usize, h: usize| &answers[h * PROVIDERS.len() + p];
    let host_seen = |p: usize, h: usize| match answer(p, h) {
        None => Seen::Unknown,
        // No answer, or no address that can be used.
        Some(None) => Seen::Closed,
        Some(Some((ips, _))) if ips.is_empty() => Seen::Closed,
        Some(Some((ips, _))) => {
            let at = jobs.iter().position(|j| *j == (hosts[h], ips.as_slice()));
            at.and_then(|i| shots[i]).unwrap_or(Seen::Unknown)
        }
    };
    [0, 1, 2].map(|p| {
        let mut h = 0;
        let sites = sites
            .iter()
            .map(|of| {
                let seen: Vec<Seen> = (h..h + of.len()).map(|i| host_seen(p, i)).collect();
                h += of.len();
                whole_site(&seen)
            })
            .collect();
        let times = (0..hosts.len()).filter_map(|h| answer(p, h).as_ref()?.as_ref());
        Row {
            sites,
            doh_ms: median(times.map(|(_, ms)| *ms).collect()),
        }
    })
}

fn judge(shot: &Shot, treated: Option<&(dyn Fn(u16, SocketAddr) -> bool + Sync)>) -> Seen {
    if shot.result == ProbeResult::NoConnect {
        return Seen::Closed;
    }
    if treated.is_some_and(|t| shot.flows.is_empty() || !shot.flows.iter().all(|(port, to)| t(*port, *to))) {
        return Seen::Unknown;
    }
    if shot.result == ProbeResult::Ok {
        Seen::Open { connect_ms: shot.connect_ms }
    } else {
        Seen::Closed
    }
}

/// A site needs all of its hosts.
fn whole_site(hosts: &[Seen]) -> Seen {
    if hosts.contains(&Seen::Closed) {
        return Seen::Closed;
    }
    let times: Option<Vec<u32>> = hosts
        .iter()
        .map(|s| match s {
            Seen::Open { connect_ms } => Some(*connect_ms),
            _ => None,
        })
        .collect();
    match times.and_then(median) {
        Some(connect_ms) => Seen::Open { connect_ms },
        None => Seen::Unknown,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Access,
    Speed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The provider in use is as good as any.
    Keep,
    Switch(DnsProvider, Why),
    /// Too little was measured to say anything; the provider stays.
    Unclear,
}

/// Two providers over the sites that both were judged on.
#[derive(Debug, Default)]
struct Pair {
    /// Rounds in which the first or the second opened more sites, or both the same.
    first: usize,
    second: usize,
    equal: usize,
    /// Rounds in which the second connected faster, and all times where both opened a site.
    faster: usize,
    times: (Vec<u32>, Vec<u32>),
}

impl Pair {
    fn of(rounds: &[Round], a: usize, b: usize) -> Pair {
        let mut out = Pair::default();
        for r in rounds {
            let both: Vec<(Seen, Seen)> = r[a]
                .sites
                .iter()
                .copied()
                .zip(r[b].sites.iter().copied())
                .filter(|(x, y)| *x != Seen::Unknown && *y != Seen::Unknown)
                .collect();
            let open = |s: &Seen| matches!(s, Seen::Open { .. });
            // Half of the sites at least, and a round in which nothing opens is a bad line.
            if both.is_empty() || both.len() * 2 < r[a].sites.len() || !both.iter().any(|(x, y)| open(x) || open(y)) {
                continue;
            }
            let count = |f: &dyn Fn(&(Seen, Seen)) -> bool| both.iter().filter(|p| f(p)).count();
            match count(&|p| open(&p.0)).cmp(&count(&|p| open(&p.1))) {
                std::cmp::Ordering::Greater => out.first += 1,
                std::cmp::Ordering::Less => out.second += 1,
                std::cmp::Ordering::Equal => out.equal += 1,
            }
            let (mut x, mut y) = (Vec::new(), Vec::new());
            for pair in &both {
                if let (Seen::Open { connect_ms: a }, Seen::Open { connect_ms: b }) = pair {
                    x.push(*a);
                    y.push(*b);
                }
            }
            if median(y.clone()) < median(x.clone()) {
                out.faster += 1;
            }
            out.times.0.append(&mut x);
            out.times.1.append(&mut y);
        }
        out
    }

    /// The second is clearly faster to connect to.
    fn second_faster(&self) -> bool {
        let (Some(a), Some(b)) = (median(self.times.0.clone()), median(self.times.1.clone())) else {
            return false;
        };
        most(self.faster) && b + FASTER_MS <= a && u64::from(b) * 100 <= u64::from(a) * u64::from(100 - FASTER_PERCENT)
    }
}

/// Most of all planned rounds, not of those that happened to work.
fn most(n: usize) -> bool {
    n * 2 > ROUNDS
}

pub fn decide(current: DnsProvider, rounds: &[Round]) -> Decision {
    let at = |p: DnsProvider| PROVIDERS.iter().position(|x| *x == p).unwrap_or(0);
    let now = at(current);
    let others = || (0..PROVIDERS.len()).filter(|p| *p != now);
    let judged = |p: usize| {
        let pair = Pair::of(rounds, now, p);
        most(pair.first + pair.second + pair.equal)
    };
    if !others().any(judged) {
        return Decision::Unclear;
    }
    // Access first.
    let mut best = now;
    for p in others() {
        if most(Pair::of(rounds, best, p).second) {
            best = p;
        }
    }
    let mut why = Why::Access;
    // Then speed, among those that open just as much.
    let equal = |p: usize| most(Pair::of(rounds, best, p).equal) && !most(Pair::of(rounds, now, p).first);
    let median_of = |p: usize| {
        let times = rounds.iter().flat_map(|r| &r[p].sites).filter_map(|s| match s {
            Seen::Open { connect_ms } => Some(*connect_ms),
            _ => None,
        });
        median(times.collect()).unwrap_or(u32::MAX)
    };
    let quickest = (0..PROVIDERS.len())
        .filter(|p| *p != best && equal(*p) && Pair::of(rounds, best, *p).second_faster())
        .min_by_key(|p| median_of(*p));
    if let Some(p) = quickest {
        if best == now {
            why = Why::Speed;
        }
        best = p;
    }
    if best == now {
        Decision::Keep
    } else {
        Decision::Switch(PROVIDERS[best], why)
    }
}

/// What was measured, for the log: counts and times only.
pub fn summary(rounds: &[Round]) -> String {
    let of = |p: usize| {
        let mid = |v: Vec<u32>| median(v).map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
        let sites = || rounds.iter().flat_map(|r| &r[p].sites);
        let open: Vec<u32> = sites()
            .filter_map(|s| match s {
                Seen::Open { connect_ms } => Some(*connect_ms),
                _ => None,
            })
            .collect();
        let judged = sites().filter(|s| **s != Seen::Unknown).count();
        format!(
            "{} opened {} of {judged}, connects in {}, answers in {}",
            PROVIDERS[p].name(),
            open.len(),
            mid(open),
            mid(rounds.iter().filter_map(|r| r[p].doh_ms).collect()),
        )
    };
    format!("{}; {}; {} ({} rounds)", of(0), of(1), of(2), rounds.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use DnsProvider::{Cloudflare, Google, Quad9};
    use Seen::{Closed as X, Unknown as U};

    const fn o(connect_ms: u32) -> Seen {
        Seen::Open { connect_ms }
    }

    fn r(rows: [&[Seen]; 3]) -> Round {
        rows.map(|s| Row { sites: s.to_vec(), doh_ms: Some(10) })
    }

    #[test]
    fn more_sites_win_even_when_slow() {
        let better = r([&[o(10), X, X], &[o(400), o(400), X], &[o(10), X, X]]);
        let same = r([&[o(10), X, X], &[o(400), X, X], &[o(10), X, X]]);
        let of = |rounds: &[Round]| decide(Cloudflare, rounds);
        assert_eq!(of(&[better.clone(), better.clone(), better.clone()]), Decision::Switch(Google, Why::Access));
        assert_eq!(of(&[better.clone(), same.clone(), better.clone()]), Decision::Switch(Google, Why::Access));
        assert_eq!(of(&[better.clone(), same.clone(), same]), Decision::Keep, "one round is not enough");
        // The one that opens more stays, although others are much faster.
        assert_eq!(decide(Google, &[better.clone(), better.clone(), better]), Decision::Keep);
    }

    #[test]
    fn the_best_of_two_better_ones_is_taken() {
        let one = r([&[o(10), X, X], &[o(10), o(10), X], &[o(300), o(300), o(300)]]);
        assert_eq!(decide(Cloudflare, &[one.clone(), one.clone(), one]), Decision::Switch(Quad9, Why::Access));
        // Both open more than the one in use; between them speed decides.
        let two = r([&[o(10), X], &[o(200), o(200)], &[o(50), o(50)]]);
        assert_eq!(decide(Cloudflare, &[two.clone(), two.clone(), two]), Decision::Switch(Quad9, Why::Access));
    }

    #[test]
    fn speed_counts_only_when_clear_and_steady() {
        let of = |a: u32, b: u32| r([&[o(a), o(a)], &[o(b), o(b)], &[o(a), o(a)]]);
        let all = |a, b| decide(Cloudflare, &[of(a, b), of(a, b), of(a, b)]);
        assert_eq!(all(100, 60), Decision::Switch(Google, Why::Speed));
        assert_eq!(all(30, 12), Decision::Keep, "less than 20 ms");
        assert_eq!(all(200, 170), Decision::Keep, "less than 20 percent");
        assert_eq!(all(100, 80), Decision::Switch(Google, Why::Speed), "exactly at both limits");
        // Addresses that change from round to round do not move the choice back and forth.
        let jumpy = [of(300, 80), of(80, 90), of(80, 90)];
        assert_eq!(decide(Cloudflare, &jumpy), Decision::Keep);
        assert_eq!(decide(Google, &jumpy), Decision::Keep);
        // A faster one that opens less is no choice.
        let less = r([&[o(100), o(100)], &[o(10), X], &[o(100), o(100)]]);
        assert_eq!(decide(Cloudflare, &[less.clone(), less.clone(), less]), Decision::Keep);
    }

    #[test]
    fn what_was_not_treated_counts_for_nobody() {
        // Without the third site both are equal; counted as closed, Google would look worse.
        let a = r([&[o(10), o(10), o(10)], &[o(10), o(10), U], &[U, U, U]]);
        assert_eq!(decide(Google, &[a.clone(), a.clone(), a]), Decision::Keep);
        let b = r([&[X, o(10), U], &[o(10), o(10), U], &[U, U, U]]);
        assert_eq!(decide(Cloudflare, &[b.clone(), b.clone(), b]), Decision::Switch(Google, Why::Access));
        // Too little is left to judge by.
        let c = r([&[X, U, U], &[o(10), o(10), U], &[U, U, U]]);
        assert_eq!(decide(Cloudflare, &[c.clone(), c.clone(), c]), Decision::Unclear);
        let dead = r([&[X, X], &[X, X], &[X, X]]);
        assert_eq!(decide(Cloudflare, &[dead.clone(), dead.clone(), dead]), Decision::Unclear);
        assert_eq!(decide(Cloudflare, &[]), Decision::Unclear);
    }

    /// Providers with an address each; what an address does is up to the test.
    struct Fake {
        lookup: fn(DnsProvider, &str) -> Option<Vec<IpAddr>>,
        open: fn(&str, &[IpAddr]) -> ProbeResult,
        opened: Mutex<Vec<String>>,
    }

    impl Lab for Fake {
        fn lookup(&self, provider: DnsProvider, host: &str) -> Option<Vec<IpAddr>> {
            (self.lookup)(provider, host)
        }
        fn open(&self, host: &str, addresses: &[IpAddr], _timeout: Duration) -> Shot {
            let mut opened = self.opened.lock().unwrap();
            opened.push(format!("{host} {addresses:?}"));
            let result = (self.open)(host, addresses);
            let flows = if result == ProbeResult::NoConnect {
                Vec::new()
            } else {
                vec![(opened.len() as u16, SocketAddr::new(addresses[0], 443))]
            };
            Shot { result, connect_ms: 30, flows }
        }
    }

    fn ips(list: &[&str]) -> Option<Vec<IpAddr>> {
        Some(list.iter().map(|s| s.parse().unwrap()).collect())
    }

    /// One that never answers costs a few lookups, not the round.
    #[test]
    fn a_silent_provider_does_not_use_up_the_round() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        let lab = Fake {
            lookup: |p, _| {
                if p == Quad9 {
                    ASKED.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                ips(&["203.0.115.1"])
            },
            open: |_, _| ProbeResult::Ok,
            opened: Mutex::new(Vec::new()),
        };
        let many: Vec<Vec<String>> = (0..MAX_HOSTS).map(|i| vec![format!("s{i}.example")]).collect();
        let one = || round(&lab, &many, Duration::from_secs(1), None, &|| false);
        let rounds = [one(), one(), one()];
        let asked = ASKED.load(Ordering::Relaxed);
        assert!(asked <= 3 * (GIVE_UP + AT_ONCE), "{asked} lookups");
        assert!(rounds[0][0].sites.iter().all(|s| matches!(s, Seen::Open { .. })));
        assert!(rounds[0][2].sites.iter().all(|s| *s == Seen::Closed));
        assert_eq!(decide(Cloudflare, &rounds), Decision::Keep, "a result, so it is not repeated every hour");
        assert_eq!(decide(Quad9, &rounds), Decision::Switch(Cloudflare, Why::Access));
    }

    /// A name that is gone everywhere says nothing about who was asked.
    #[test]
    fn dead_names_are_not_held_against_a_provider() {
        let lab = Fake {
            lookup: |_, host| if host.starts_with("dead") { Some(Vec::new()) } else { ips(&["203.0.115.1"]) },
            open: |_, _| ProbeResult::Ok,
            opened: Mutex::new(Vec::new()),
        };
        let many: Vec<Vec<String>> =
            (0..12).map(|i| vec![if i < 5 { format!("dead{i}.example") } else { format!("s{i}.example") }]).collect();
        let one = || round(&lab, &many, Duration::from_secs(1), None, &|| false);
        let rounds = [one(), one(), one()];
        for row in &rounds[0] {
            assert_eq!(row.sites.iter().filter(|s| matches!(s, Seen::Open { .. })).count(), 7);
        }
        assert_eq!(decide(Cloudflare, &rounds), Decision::Keep);
    }

    fn sites() -> Vec<Vec<String>> {
        vec![vec!["a.example".to_owned(), "b.example".to_owned()], vec!["c.example".to_owned()]]
    }

    #[test]
    fn a_fast_answer_with_a_bad_address_loses() {
        let lab = Fake {
            lookup: |p, _| match p {
                Cloudflare => ips(&["203.0.114.1"]),
                Google => {
                    std::thread::sleep(Duration::from_millis(5));
                    ips(&["203.0.114.2", "203.0.114.3"])
                }
                Quad9 => ips(&["10.0.0.1", "127.0.0.1", "0.0.0.0", "100.64.0.1"]),
            },
            open: |_, ips| {
                assert!(ips.iter().all(usable), "nothing private is touched: {ips:?}");
                if ips[0].to_string().ends_with(".1") { ProbeResult::NoConnect } else { ProbeResult::Ok }
            },
            opened: Mutex::default(),
        };
        // Not one connection to the bad address carried a name, yet that is a clear failure.
        let treated = |_: u16, _: SocketAddr| true;
        let one = round(&lab, &sites(), Duration::from_secs(1), Some(&treated), &|| false);
        assert_eq!(one[0].sites, [X, X]);
        assert_eq!(one[1].sites, [o(30), o(30)]);
        assert_eq!(one[2].sites, [X, X]);
        assert_eq!(decide(Cloudflare, &[one.clone(), one.clone(), one]), Decision::Switch(Google, Why::Access));
    }

    #[test]
    fn only_treated_connections_count_and_equal_answers_are_asked_once() {
        let lab = Fake {
            // The same set in another order.
            lookup: |p, _| if p == Google { ips(&["203.0.114.9", "203.0.114.8"]) } else { ips(&["203.0.114.8", "203.0.114.9"]) },
            open: |_, _| ProbeResult::Reset,
            opened: Mutex::default(),
        };
        let one = round(&lab, &sites(), Duration::from_secs(1), Some(&|_, _| false), &|| false);
        assert!(one.iter().all(|row| row.sites == [U, U]), "{one:?}");
        assert_eq!(lab.opened.lock().unwrap().len(), 3, "one per host");
        // Without a method there is nothing to prove.
        let one = round(&lab, &sites(), Duration::from_secs(1), None, &|| false);
        assert!(one.iter().all(|row| row.sites == [X, X]), "{one:?}");
        // Cancelled: nothing was measured, and that is no failure.
        let one = round(&lab, &sites(), Duration::from_secs(1), None, &|| true);
        assert!(one.iter().all(|row| row.sites == [U, U]), "{one:?}");
    }

    #[test]
    fn a_round_that_is_cut_short_is_short_for_everyone() {
        let lab = Fake {
            lookup: |p, _| ips(&[["203.0.114.1", "203.0.114.2", "203.0.114.3"][p as usize]]),
            open: |_, _| ProbeResult::Ok,
            opened: Mutex::default(),
        };
        let many: Vec<Vec<String>> = (0..8).map(|i| vec![format!("s{i}.example")]).collect();
        // Three batches of lookups, then one batch of connections.
        let batches = Mutex::new(0);
        let stop = || {
            let mut n = batches.lock().unwrap();
            *n += 1;
            *n > 4
        };
        let one = round(&lab, &many, Duration::from_secs(1), None, &stop);
        let judged = one.iter().map(|row| row.sites.iter().filter(|s| **s != U).count());
        assert_eq!(judged.collect::<Vec<_>>(), [3, 3, 2]);
    }

    #[test]
    fn the_log_line_has_no_names() {
        let line = summary(&[r([&[o(10), X, U], &[o(30), o(50), U], &[U, U, U]])]);
        assert_eq!(line, "cloudflare opened 1 of 2, connects in 10 ms, answers in 10 ms; google opened 2 of 2, connects in 50 ms, answers in 10 ms; quad9 opened 0 of 0, connects in -, answers in 10 ms (1 rounds)");
    }

    /// `cargo test -- --ignored real_providers --nocapture`: rounds without the engine.
    #[test]
    #[ignore = "live network"]
    fn real_providers() {
        let lab = SystemLab::default();
        let sites: Vec<Vec<String>> = crate::sites::exam(&crate::config::Config::default()).into_iter().map(|e| e.hosts).collect();
        let start = Instant::now();
        let mut rounds = Vec::new();
        for _ in 0..ROUNDS {
            let t = Instant::now();
            rounds.push(round(&lab, &sites, Duration::from_secs(3), None, &|| false));
            println!("round: {:?}, {}", t.elapsed(), summary(&rounds[rounds.len() - 1..]));
        }
        println!("{}\n{:?} after {:?}", summary(&rounds), PROVIDERS.map(|p| decide(p, &rounds)), start.elapsed());
    }
}
