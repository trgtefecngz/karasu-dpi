//! DoH circuit breaker and provider failover.
//!
//! Problem: when an ISP blocks the DoH server, every lookup would wait for the 3 s DoH timeout
//! before the original query is passed through, which makes browsing crawl.
//!
//! [`Breaker`] is a pure state machine (the clock is passed in, nothing sleeps or locks):
//! - Providers are tried in order: the user's choice first, then the other built-in ones. A
//!   Custom provider is alone in its list, so it never fails over to a public resolver
//!   (the user chose it for privacy).
//! - Before interception, Auto checks the built-ins in parallel; explicit choices check their
//!   preferred provider first. Failed startup checks open the breaker without delaying queries.
//! - [`FAIL_THRESHOLD`] consecutive transport or provider failures (see
//!   [`classify`]) on the current provider switch to the next one. Any DNS answer, NXDOMAIN and
//!   SERVFAIL included, counts as a success and resets the counter.
//! - When every allowed provider has failed, the breaker opens: queries are passed through
//!   at once and unchanged, nothing waits. After [`PROBE_INITIAL`] one single probe query
//!   tries DoH in a background thread while the client's own query still passes through at
//!   once. A good probe closes the breaker; a bad one doubles the interval up to
//!   [`PROBE_MAX`]. Probes rotate over the providers.
//! - Queries that were already waiting on a worker when the breaker opened finish within their
//!   own DoH timeout and are then passed through once (a worker handles each job exactly once);
//!   jobs still in the queue see the open breaker and pass at once.
//!
//! While the breaker is open the PC resolves through the ISP again, so poisoned answers for
//! target hosts are possible. [`ResolverStatus::breaker_open`] exposes that so the UI can show
//! "Secure DNS unavailable". Only state changes are logged, never queried names.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use super::doh::{DohClient, ProviderFailure, TransportFailure};
use super::intercept::{Resolver, ResolverReadiness, ResolverStatus};
use crate::config::{DnsChoice, DnsProvider};

/// Consecutive transport or provider failures before a provider is given up on.
pub const FAIL_THRESHOLD: u32 = 3;
/// Wait before the first probe once the breaker is open.
pub const PROBE_INITIAL: Duration = Duration::from_secs(30);
/// Upper bound of the probe interval.
pub const PROBE_MAX: Duration = Duration::from_secs(300);

/// Result of one DoH attempt, as the breaker sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A DNS answer arrived (any response code).
    Success,
    /// Transport failure or unusable provider response.
    Failure,
    /// A query-specific or local error: neither counted nor reset.
    Neutral,
}

/// Map a DoH result to an [`Outcome`].
pub fn classify(r: &Result<Vec<u8>>) -> Outcome {
    match r {
        Ok(_) => Outcome::Success,
        Err(e) if e.is::<TransportFailure>() || e.is::<ProviderFailure>() => Outcome::Failure,
        Err(_) => Outcome::Neutral,
    }
}

/// What to do with one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Resolve over DoH with this provider and report the outcome.
    Use(usize),
    /// Pass the query through at once.
    Pass,
    /// Pass the query through at once and probe this provider in the background.
    Probe(usize),
}

/// A state change worth a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    FailedOver { from: usize, to: usize },
    Opened,
    ProbeFailed { next_in: Duration },
    Closed,
}

#[derive(Debug)]
struct Open {
    next_probe: Instant,
    interval: Duration,
    probing: bool,
    probe_idx: usize,
}

/// Pure breaker state.
#[derive(Debug)]
pub struct Breaker {
    providers: usize,
    current: usize,
    consecutive: u32,
    /// Providers that reached the threshold since the last success.
    exhausted: usize,
    open: Option<Open>,
    readiness: ResolverReadiness,
    generation: u64,
}

impl Breaker {
    pub fn new(providers: usize) -> Self {
        Breaker {
            providers: providers.max(1),
            current: 0,
            consecutive: 0,
            exhausted: 0,
            open: None,
            readiness: ResolverReadiness::Starting,
            generation: 0,
        }
    }

    pub fn current(&self) -> usize {
        self.current
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Decide what to do with a query at `now`.
    pub fn admit(&mut self, now: Instant) -> Admit {
        let providers = self.providers;
        match &mut self.open {
            None => Admit::Use(self.current),
            Some(open) if !open.probing && now >= open.next_probe => {
                open.probing = true;
                Admit::Probe(open.probe_idx % providers)
            }
            Some(_) => Admit::Pass,
        }
    }

    /// Report the outcome of a regular query that was admitted with [`Admit::Use`].
    /// Results of other providers (stale in-flight queries) and results that arrive while the
    /// breaker is open are ignored: only a probe can close it.
    pub fn report(&mut self, provider: usize, outcome: Outcome, now: Instant) -> Option<Event> {
        if self.open.is_some() || provider != self.current {
            return None;
        }
        match outcome {
            Outcome::Neutral => None,
            Outcome::Success => {
                self.consecutive = 0;
                self.exhausted = 0;
                None
            }
            Outcome::Failure => {
                self.consecutive += 1;
                if self.consecutive < FAIL_THRESHOLD {
                    return None;
                }
                self.consecutive = 0;
                self.exhausted += 1;
                if self.exhausted >= self.providers {
                    self.open = Some(Open {
                        next_probe: now + PROBE_INITIAL,
                        interval: PROBE_INITIAL,
                        probing: false,
                        probe_idx: 0,
                    });
                    self.generation += 1;
                    self.readiness = ResolverReadiness::Failed;
                    return Some(Event::Opened);
                }
                let from = self.current;
                self.current = (self.current + 1) % self.providers;
                self.generation += 1;
                self.readiness = ResolverReadiness::ProviderChanged;
                Some(Event::FailedOver {
                    from,
                    to: self.current,
                })
            }
        }
    }

    /// Report the outcome of the probe started by [`Admit::Probe`]. Only a DNS answer closes
    /// the breaker; anything else keeps it open and doubles the interval (capped).
    pub fn report_probe(&mut self, outcome: Outcome, now: Instant) -> Option<Event> {
        let providers = self.providers;
        let open = self.open.as_mut().filter(|o| o.probing)?;
        open.probing = false;
        if outcome == Outcome::Success {
            self.current = open.probe_idx % providers;
            self.consecutive = 0;
            self.exhausted = 0;
            self.open = None;
            self.generation += 1;
            self.readiness = ResolverReadiness::ProviderChanged;
            return Some(Event::Closed);
        }
        open.interval = (open.interval * 2).min(PROBE_MAX);
        open.next_probe = now + open.interval;
        open.probe_idx = (open.probe_idx + 1) % providers;
        Some(Event::ProbeFailed {
            next_in: open.interval,
        })
    }

    fn finish_startup(&mut self, best: Option<(usize, u64)>, now: Instant) {
        if let Some((index, latency_ms)) = best {
            self.current = index;
            self.readiness = ResolverReadiness::Ready { latency_ms };
        } else {
            self.readiness = ResolverReadiness::Failed;
            self.open = Some(Open {
                next_probe: now + PROBE_INITIAL,
                interval: PROBE_INITIAL,
                probing: false,
                probe_idx: self.current,
            });
        }
        self.generation += 1;
    }

    fn record_ready(&mut self, latency_ms: Option<u64>) {
        if let Some(latency_ms) = latency_ms {
            if !self.is_open() && !matches!(self.readiness, ResolverReadiness::Ready { .. }) {
                self.readiness = ResolverReadiness::Ready { latency_ms };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail(b: &mut Breaker, p: usize, n: u32, t: Instant) -> Option<Event> {
        let mut last = None;
        for _ in 0..n {
            last = b.report(p, Outcome::Failure, t);
        }
        last
    }

    #[test]
    fn fails_over_after_three() {
        let t = Instant::now();
        let mut b = Breaker::new(3);
        assert_eq!(fail(&mut b, 0, 2, t), None);
        assert_eq!(b.admit(t), Admit::Use(0));
        assert_eq!(
            b.report(0, Outcome::Failure, t),
            Some(Event::FailedOver { from: 0, to: 1 })
        );
        assert_eq!(b.admit(t), Admit::Use(1));
        assert!(!b.is_open());
    }

    #[test]
    fn custom_never_fails_over() {
        let t = Instant::now();
        let mut b = Breaker::new(1);
        assert_eq!(fail(&mut b, 0, 3, t), Some(Event::Opened));
        assert_eq!(b.current(), 0);
        assert!(b.is_open());
        // The provider list of a Custom choice has exactly one entry.
        let order = provider_order(&DnsChoice::Custom("https://example.net/dns".into()));
        assert_eq!(order.len(), 1);
        assert_eq!(order[0].0, "custom");
        let b3 = provider_order(&DnsChoice::Google);
        let names: Vec<_> = b3.iter().map(|p| p.0).collect();
        assert_eq!(names, ["google", "cloudflare", "quad9"]);
    }

    #[test]
    fn opens_when_all_fail() {
        let t = Instant::now();
        let mut b = Breaker::new(3);
        fail(&mut b, 0, 3, t);
        fail(&mut b, 1, 3, t);
        assert!(!b.is_open());
        assert_eq!(fail(&mut b, 2, 3, t), Some(Event::Opened));
        assert!(b.is_open());
    }

    #[test]
    fn open_passes_immediately() {
        let t = Instant::now();
        let mut b = Breaker::new(2);
        fail(&mut b, 0, 3, t);
        fail(&mut b, 1, 3, t);
        assert_eq!(b.admit(t), Admit::Pass);
        assert_eq!(b.admit(t + Duration::from_secs(29)), Admit::Pass);
        // A late result of a query that was in flight does not change anything.
        assert_eq!(b.report(0, Outcome::Success, t), None);
        assert!(b.is_open());
    }

    #[test]
    fn half_open_single_probe() {
        let t = Instant::now();
        let mut b = Breaker::new(1);
        fail(&mut b, 0, 3, t);
        let later = t + PROBE_INITIAL;
        assert_eq!(b.admit(later), Admit::Probe(0));
        // Only one probe at a time.
        assert_eq!(b.admit(later), Admit::Pass);
        assert_eq!(b.admit(later + Duration::from_secs(5)), Admit::Pass);
        assert_eq!(b.report_probe(Outcome::Success, later), Some(Event::Closed));
        assert!(!b.is_open());
        assert_eq!(b.admit(later), Admit::Use(0));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let mut now = Instant::now();
        let mut b = Breaker::new(1);
        fail(&mut b, 0, 3, now);
        let mut expect = PROBE_INITIAL;
        let mut seen = Vec::new();
        for _ in 0..7 {
            assert_eq!(
                b.admit(now + expect - Duration::from_millis(1)),
                Admit::Pass
            );
            now += expect;
            assert_eq!(b.admit(now), Admit::Probe(0));
            let ev = b.report_probe(Outcome::Failure, now);
            expect = (expect * 2).min(PROBE_MAX);
            assert_eq!(ev, Some(Event::ProbeFailed { next_in: expect }));
            seen.push(expect.as_secs());
        }
        assert_eq!(seen, vec![60, 120, 240, 300, 300, 300, 300]);
    }

    #[test]
    fn nxdomain_is_not_a_failure() {
        use hickory_proto::op::{Message, ResponseCode};
        let t = Instant::now();
        let mut m = Message::query();
        m.metadata.response_code = ResponseCode::NXDomain;
        let nx: Result<Vec<u8>> = Ok(m.to_vec().unwrap());
        m.metadata.response_code = ResponseCode::ServFail;
        let sf: Result<Vec<u8>> = Ok(m.to_vec().unwrap());
        assert_eq!(classify(&nx), Outcome::Success);
        assert_eq!(classify(&sf), Outcome::Success);
        let timeout: Result<Vec<u8>> = Err(anyhow::Error::new(TransportFailure("t".into())));
        assert_eq!(classify(&timeout), Outcome::Failure);
        let http: Result<Vec<u8>> = Err(anyhow::anyhow!("DoH server returned HTTP 503"));
        assert_eq!(classify(&http), Outcome::Neutral);
        let mut b = Breaker::new(2);
        for _ in 0..10 {
            fail(&mut b, 0, 2, t);
            b.report(0, classify(&nx), t);
        }
        assert_eq!(b.current(), 0);
        assert!(!b.is_open());
    }

    #[test]
    fn success_resets_counter() {
        let t = Instant::now();
        let mut b = Breaker::new(2);
        fail(&mut b, 0, 2, t);
        assert_eq!(b.report(0, Outcome::Success, t), None);
        assert_eq!(fail(&mut b, 0, 2, t), None);
        assert_eq!(b.current(), 0);
        // A neutral result neither counts nor resets.
        b.report(0, Outcome::Neutral, t);
        assert_eq!(
            b.report(0, Outcome::Failure, t),
            Some(Event::FailedOver { from: 0, to: 1 })
        );
    }
}

/// Providers in try order: the user's choice first, then the other built-in ones. A Custom
/// choice (or Off) yields a single entry and never a public fallback.
pub fn provider_order(choice: &DnsChoice) -> Vec<(&'static str, DnsChoice)> {
    const BUILT_IN: [(&str, DnsChoice); 3] = [
        ("cloudflare", DnsChoice::Cloudflare),
        ("google", DnsChoice::Google),
        ("quad9", DnsChoice::Quad9),
    ];
    match choice {
        DnsChoice::Custom(_) => vec![("custom", choice.clone())],
        DnsChoice::Off => Vec::new(),
        DnsChoice::Auto => BUILT_IN.to_vec(),
        built_in => {
            let mut v: Vec<(&'static str, DnsChoice)> = BUILT_IN
                .iter()
                .filter(|(_, c)| c == built_in)
                .cloned()
                .collect();
            v.extend(BUILT_IN.iter().filter(|(_, c)| c != built_in).cloned());
            v
        }
    }
}

struct Provider {
    name: &'static str,
    client: Arc<dyn Resolver>,
}

/// A [`Resolver`] over several DoH providers behind the circuit breaker.
pub struct FailoverResolver {
    providers: Arc<Vec<Provider>>,
    state: Arc<Mutex<Breaker>>,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
}

fn log_event(providers: &[Provider], ev: Event) {
    let name = |i: usize| providers.get(i).map_or("?", |p| p.name);
    match ev {
        Event::FailedOver { from, to } => {
            tracing::warn!(
                "dns: DoH provider {} failed {FAIL_THRESHOLD} times, switching to {}",
                name(from),
                name(to)
            );
        }
        Event::Opened => tracing::warn!(
            "dns: every DoH provider failed; secure DNS unavailable, queries go to the system resolver"
        ),
        Event::ProbeFailed { next_in } => {
            tracing::debug!("dns: DoH probe failed, next one in {next_in:?}");
        }
        Event::Closed => tracing::info!("dns: DoH works again, secure DNS restored"),
    }
}

impl FailoverResolver {
    /// Build the resolver for `choice`; the chosen provider must be creatable, the built-in
    /// fallbacks that fail to build are left out.
    pub fn from_choice(choice: &DnsChoice) -> Result<Self> {
        let mut providers = Vec::new();
        for (i, (name, c)) in provider_order(choice).into_iter().enumerate() {
            match DohClient::new(&c) {
                Ok(client) => providers.push(Provider {
                    name,
                    client: Arc::new(client),
                }),
                Err(e) if i == 0 && !matches!(choice, DnsChoice::Auto) => return Err(e),
                Err(e) => tracing::warn!("dns: fallback provider {name} unavailable: {e:#}"),
            }
        }
        if providers.is_empty() {
            bail!("no usable DoH providers configured");
        }
        Ok(Self::with_providers(
            providers.into_iter().map(|p| (p.name, p.client)).collect(),
            Arc::new(Instant::now),
        ))
    }

    /// Bounded rounds before interception opens. Only a fixed public DNS query is sent.
    /// Auto prefers a verified network hint, otherwise the fastest responding provider.
    /// Explicit built-in choices retain their ordered preference; Custom has a single provider.
    pub fn prepare(&self, automatic: bool, preferred: Option<DnsProvider>, cancel: Option<&AtomicBool>) {
        let query = health_query();
        let best = if automatic {
            self.probe_group(&query, 0).into_iter().min_by_key(|(index, ms)| {
                (u64::from(preferred.is_none_or(|p| self.providers[*index].name != p.name())), *ms)
            })
        } else {
            let primary = measure_provider(&self.providers[0], &query).map(|ms| (0, ms));
            if primary.is_some() || cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                primary
            } else {
                self.probe_group(&query, 1).into_iter().min_by_key(|(index, _)| *index)
            }
        };
        Self::lock(&self.state).finish_startup(best, (self.clock)());
        if let Some((index, ms)) = best {
            tracing::info!("dns: provider {} ready in {ms} ms", self.providers[index].name);
        } else {
            tracing::warn!("dns: no provider answered the startup check; using system DNS until recovery");
        }
    }

    fn probe_group(&self, query: &[u8], skip: usize) -> Vec<(usize, u64)> {
        std::thread::scope(|scope| {
            let handles: Vec<_> = self.providers.iter().enumerate().skip(skip).map(|(index, p)| {
                (index, std::thread::Builder::new().spawn_scoped(scope, move || measure_provider(p, query)))
            }).collect();
            handles.into_iter().filter_map(|(index, handle)| {
                handle.ok()?.join().ok().flatten().map(|ms| (index, ms))
            }).collect()
        })
    }

    fn with_providers(
        list: Vec<(&'static str, Arc<dyn Resolver>)>,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        let providers: Vec<Provider> = list
            .into_iter()
            .map(|(name, client)| Provider { name, client })
            .collect();
        FailoverResolver {
            state: Arc::new(Mutex::new(Breaker::new(providers.len()))),
            providers: Arc::new(providers),
            clock,
        }
    }

    fn lock(state: &Mutex<Breaker>) -> std::sync::MutexGuard<'_, Breaker> {
        state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run the probe in a short-lived thread (at most one exists: the breaker hands out a single
    /// probe at a time). The query result is discarded; the client's query already passed.
    fn spawn_probe(&self, idx: usize, generation: u64) {
        let (providers, state, clock) = (
            Arc::clone(&self.providers),
            Arc::clone(&self.state),
            Arc::clone(&self.clock),
        );
        let spawned = std::thread::Builder::new()
            .name("karasu-dns-probe".into())
            .spawn(move || {
                let latency = providers.get(idx).and_then(|p| measure_provider(p, &health_query()));
                finish_probe(&providers, &state, &*clock, generation, latency);
            });
        if spawned.is_err() {
            finish_probe(&self.providers, &self.state, &*self.clock, generation, None);
        }
    }
}

fn finish_probe(
    providers: &[Provider],
    state: &Mutex<Breaker>,
    clock: &(dyn Fn() -> Instant + Send + Sync),
    generation: u64,
    latency: Option<u64>,
) {
    let mut breaker = FailoverResolver::lock(state);
    if breaker.generation != generation {
        return;
    }
    let outcome = if latency.is_some() { Outcome::Success } else { Outcome::Failure };
    let ev = breaker.report_probe(outcome, clock());
    breaker.record_ready(latency);
    if let Some(ev) = ev {
        log_event(providers, ev);
    }
}

impl Resolver for FailoverResolver {
    fn resolve(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let (admit, generation) = {
            let mut breaker = Self::lock(&self.state);
            (breaker.admit((self.clock)()), breaker.generation)
        };
        match admit {
            Admit::Pass => bail!("secure DNS unavailable (circuit breaker open)"),
            Admit::Probe(i) => {
                self.spawn_probe(i, generation);
                bail!("secure DNS unavailable (probing in the background)")
            }
            Admit::Use(i) => {
                let Some(p) = self.providers.get(i) else {
                    bail!("no DoH provider configured");
                };
                let start = Instant::now();
                let result = p.client.resolve(query_wire);
                let mut breaker = Self::lock(&self.state);
                if breaker.generation != generation {
                    return result;
                }
                let ev = breaker.report(i, classify(&result), (self.clock)());
                if breaker.current() == i && result.as_ref().is_ok_and(|wire| usable_answer(wire)) {
                    breaker.record_ready(Some(elapsed_ms(start)));
                }
                if let Some(ev) = ev {
                    log_event(&self.providers, ev);
                }
                result
            }
        }
    }

    fn status(&self) -> ResolverStatus {
        let b = Self::lock(&self.state);
        ResolverStatus {
            breaker_open: b.is_open(),
            provider: self.providers.get(b.current()).map_or("", |p| p.name),
            readiness: b.readiness,
        }
    }

    fn poll(&self) {
        let probe = {
            let mut breaker = Self::lock(&self.state);
            if !breaker.is_open() { return; }
            match breaker.admit((self.clock)()) {
                Admit::Probe(index) => Some((index, breaker.generation)),
                _ => None,
            }
        };
        if let Some((index, generation)) = probe {
            self.spawn_probe(index, generation);
        }
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn health_query() -> Vec<u8> {
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};
    let mut q = Message::query();
    q.metadata.id = 0x4b44;
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(Name::from_ascii("example.com.").expect("fixed health name"), RecordType::A));
    q.to_vec().expect("fixed health query fits DNS wire format")
}

fn health_answer(wire: &[u8]) -> bool {
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::RData;
    Message::from_vec(wire).is_ok_and(|m| {
        m.metadata.message_type == MessageType::Response && m.metadata.response_code == ResponseCode::NoError
            && m.answers.iter().any(|record| matches!(record.data, RData::A(_)))
    })
}

fn measure_provider(provider: &Provider, query: &[u8]) -> Option<u64> {
    let start = Instant::now();
    let answer = provider.client.resolve(query).ok()?;
    let ready = if provider.name == "custom" { usable_answer(&answer) } else { health_answer(&answer) };
    ready.then_some(elapsed_ms(start))
}

fn usable_answer(wire: &[u8]) -> bool {
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    Message::from_vec(wire).is_ok_and(|m| {
        m.metadata.message_type == MessageType::Response && matches!(m.metadata.response_code, ResponseCode::NoError | ResponseCode::NXDomain)
    })
}

#[cfg(test)]
mod resolver_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scripted {
        calls: AtomicUsize,
        ok: bool,
    }
    impl Resolver for Scripted {
        fn resolve(&self, _q: &[u8]) -> Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.ok {
                Ok(healthy_response())
            } else {
                Err(anyhow::Error::new(TransportFailure("timeout".into())))
            }
        }
    }

    fn scripted(ok: bool) -> Arc<Scripted> {
        Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            ok,
        })
    }

    fn healthy_response() -> Vec<u8> {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{rdata::A, Name, RData, Record};
        let mut m = Message::from_vec(&health_query()).unwrap();
        m.metadata.message_type = MessageType::Response;
        m.add_answer(Record::from_rdata(Name::from_ascii("example.com.").unwrap(), 60, RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 1)))));
        m.to_vec().unwrap()
    }

    #[test]
    fn startup_prefers_verified_network_hint_and_never_trusts_a_failed_hint() {
        let a = scripted(true);
        let b = scripted(true);
        let c = scripted(false);
        let r = FailoverResolver::with_providers(
            vec![("cloudflare", a.clone()), ("google", b.clone()), ("quad9", c.clone())],
            Arc::new(Instant::now),
        );
        assert_eq!(r.status().readiness, ResolverReadiness::Starting);
        r.prepare(true, Some(DnsProvider::Google), None);
        assert_eq!(r.status().provider, "google");
        assert!(matches!(r.status().readiness, ResolverReadiness::Ready { .. }));
        assert_eq!(a.calls.load(Ordering::SeqCst), 1);
        assert_eq!(b.calls.load(Ordering::SeqCst), 1);
        assert_eq!(c.calls.load(Ordering::SeqCst), 1);
        let r = FailoverResolver::with_providers(vec![("cloudflare", a), ("quad9", c)], Arc::new(Instant::now));
        r.prepare(true, Some(DnsProvider::Quad9), None);
        assert_eq!(r.status().provider, "cloudflare");
    }

    #[test]
    fn failed_startup_passes_queries_without_repeating_timeouts() {
        let a = scripted(false);
        let r = FailoverResolver::with_providers(vec![("custom", a.clone())], Arc::new(Instant::now));
        r.prepare(false, None, None);
        assert_eq!(r.status().readiness, ResolverReadiness::Failed);
        for _ in 0..5 { assert!(r.resolve(&health_query()).is_err()); }
        assert_eq!(a.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn explicit_provider_does_not_contact_fallbacks_when_ready() {
        let primary = scripted(true);
        let fallback = scripted(true);
        let r = FailoverResolver::with_providers(vec![("google", primary.clone()), ("quad9", fallback.clone())], Arc::new(Instant::now));
        r.prepare(false, None, None);
        assert_eq!(r.status().provider, "google");
        assert_eq!(primary.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn open_breaker_never_calls_the_provider() {
        let a = scripted(false);
        let r = FailoverResolver::with_providers(
            vec![("custom", a.clone() as Arc<dyn Resolver>)],
            Arc::new(Instant::now),
        );
        for _ in 0..3 {
            assert!(r.resolve(b"q").is_err());
        }
        assert!(r.status().breaker_open);
        assert_eq!(r.status().provider, "custom");
        assert_eq!(a.calls.load(Ordering::SeqCst), 3);
        for _ in 0..50 {
            assert!(r.resolve(b"q").is_err());
        }
        assert_eq!(a.calls.load(Ordering::SeqCst), 3, "no DoH call while open");
    }

    #[test]
    fn failover_reaches_second_provider() {
        let (a, b) = (scripted(false), scripted(true));
        let r = FailoverResolver::with_providers(
            vec![
                ("cloudflare", a.clone() as Arc<dyn Resolver>),
                ("google", b.clone() as Arc<dyn Resolver>),
            ],
            Arc::new(Instant::now),
        );
        for _ in 0..3 {
            assert!(r.resolve(b"q").is_err());
        }
        assert_eq!(r.status().provider, "google");
        assert_eq!(r.status().readiness, ResolverReadiness::ProviderChanged);
        assert_eq!(r.resolve(b"q").unwrap(), healthy_response());
        assert!(matches!(r.status().readiness, ResolverReadiness::Ready { .. }));
        assert!(!r.status().breaker_open);
    }
}
