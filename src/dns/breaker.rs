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
//! - A provider that the user chose is not forgotten after a failover: it is asked again every
//!   minute at first, then less often ([`HOME_FIRST`] to [`HOME_MAX`]), and used when it answers.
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

/// Failures in a row, failed looks at the provider included, before it is given up on.
pub const FAIL_THRESHOLD: u32 = 3;
/// Wait before the first probe once the breaker is open.
pub const PROBE_INITIAL: Duration = Duration::from_secs(30);
/// Upper bound of the probe interval.
pub const PROBE_MAX: Duration = Duration::from_secs(300);

/// Wait before the chosen provider is asked again after a failover. It doubles every time.
pub const HOME_FIRST: Duration = Duration::from_secs(60);
pub const HOME_MAX: Duration = Duration::from_secs(15 * 60);
/// A chosen provider that lasted this long after its return starts over with [`HOME_FIRST`].
const HOME_STEADY: Duration = Duration::from_secs(60 * 60);
/// Longest wait for another provider when the one in use fails on a site of the user's.
/// With the time the first one took it stays below what a stop of the interceptor waits for.
const ELSEWHERE: Duration = Duration::from_millis(1500);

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
    /// A failure that may be the fault of the name that was asked: look whether the provider
    /// answers a plain question, and tell [`Breaker::looked`].
    Suspected { look: u64 },
    FailedOver { from: usize, to: usize },
    Opened,
    /// Back to the provider that the user chose.
    Home,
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
    /// The number of the look at the current provider that is running.
    looking: Option<u64>,
    /// Its result does not count any more. It still has to end before the next one starts.
    void: bool,
    looks: u64,
    open: Option<Open>,
    readiness: ResolverReadiness,
    generation: u64,
    /// The first provider is the user's own choice.
    chosen: bool,
    /// When to ask it again while another one is in use.
    home_next: Option<Instant>,
    home_wait: Duration,
    home_back: Option<Instant>,
}

impl Breaker {
    pub fn new(providers: usize) -> Self {
        Breaker {
            providers: providers.max(1),
            current: 0,
            consecutive: 0,
            looking: None,
            void: false,
            looks: 0,
            open: None,
            readiness: ResolverReadiness::Starting,
            generation: 0,
            chosen: false,
            home_next: None,
            home_wait: HOME_FIRST,
            home_back: None,
        }
    }

    /// Is it time to ask the chosen provider again? Then the answer goes to [`Breaker::home`].
    fn home_due(&mut self, now: Instant) -> bool {
        if !self.chosen || self.current == 0 || self.is_open() {
            self.home_next = None;
            return false;
        }
        let Some(at) = self.home_next else {
            if self.home_back.take().is_some_and(|t| now.saturating_duration_since(t) >= HOME_STEADY) {
                self.home_wait = HOME_FIRST;
            }
            self.home_next = Some(now + self.home_wait);
            return false;
        };
        if now < at {
            return false;
        }
        self.home_wait = (self.home_wait * 2).min(HOME_MAX);
        self.home_next = Some(now + self.home_wait);
        true
    }

    /// The chosen provider has answered.
    fn home(&mut self, latency_ms: u64, now: Instant) -> Option<Event> {
        if self.current == 0 || !self.prefer(0, latency_ms) {
            return None;
        }
        self.home_next = None;
        self.home_back = Some(now);
        Some(Event::Home)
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
    pub fn report(&mut self, provider: usize, outcome: Outcome) -> Option<Event> {
        if self.open.is_some() || provider != self.current {
            return None;
        }
        match outcome {
            Outcome::Neutral => None,
            Outcome::Success => {
                self.trust();
                None
            }
            Outcome::Failure => {
                self.consecutive += 1;
                if self.looking.is_some() {
                    return None;
                }
                self.looks += 1;
                self.looking = Some(self.looks);
                Some(Event::Suspected { look: self.looks })
            }
        }
    }

    /// The current provider has just worked, or is a new one. A look still running is void.
    fn trust(&mut self) {
        self.consecutive = 0;
        self.void = self.looking.is_some();
    }

    /// Does the result of this look still matter?
    fn wants(&self, look: u64) -> bool {
        self.looking == Some(look) && !self.void && self.open.is_none()
    }

    /// The answer to [`Event::Suspected`]. A provider that answers keeps its place, whatever it
    /// was asked before. Otherwise `other` takes over, a provider that has just answered; without
    /// one the breaker opens.
    ///
    /// A provider that answers our question but nothing else is kept too: its failed queries go
    /// to the system resolver one by one.
    pub fn looked(&mut self, look: u64, healthy: bool, other: Option<usize>, now: Instant) -> Option<Event> {
        if self.looking != Some(look) {
            return None;
        }
        let counts = self.wants(look);
        self.looking = None;
        self.void = false;
        if !counts {
            return None;
        }
        if healthy {
            self.consecutive = 0;
            return None;
        }
        self.consecutive += 1;
        if self.consecutive < FAIL_THRESHOLD {
            return None;
        }
        self.consecutive = 0;
        self.generation += 1;
        let from = self.current;
        if let Some(to) = other.filter(|to| *to < self.providers && *to != from) {
            self.current = to;
            self.readiness = ResolverReadiness::ProviderChanged;
            return Some(Event::FailedOver { from, to });
        }
        self.open = Some(Open {
            next_probe: now + PROBE_INITIAL,
            interval: PROBE_INITIAL,
            probing: false,
            probe_idx: 0,
        });
        self.readiness = ResolverReadiness::Failed;
        Some(Event::Opened)
    }

    /// Report the outcome of the probe started by [`Admit::Probe`]. Only a DNS answer closes
    /// the breaker; anything else keeps it open and doubles the interval (capped).
    pub fn report_probe(&mut self, outcome: Outcome, now: Instant) -> Option<Event> {
        let providers = self.providers;
        let open = self.open.as_mut().filter(|o| o.probing)?;
        open.probing = false;
        if outcome == Outcome::Success {
            self.current = open.probe_idx % providers;
            self.trust();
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

    /// Use this provider from now on. Not while the breaker is open: nothing is known to work.
    fn prefer(&mut self, provider: usize, latency_ms: u64) -> bool {
        if self.is_open() || provider >= self.providers {
            return false;
        }
        self.current = provider;
        self.trust();
        self.generation += 1;
        self.readiness = ResolverReadiness::Ready { latency_ms };
        true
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

    /// `n` failures; each look that follows finds the provider dead and `other` alive.
    fn fail(b: &mut Breaker, n: u32, other: Option<usize>, t: Instant) -> Option<Event> {
        let mut last = None;
        for _ in 0..n {
            last = b.report(b.current(), Outcome::Failure);
            if let Some(Event::Suspected { look }) = last {
                last = b.looked(look, false, other, t);
            }
        }
        last
    }

    #[test]
    fn a_dead_provider_is_left_after_two_failures_and_two_looks() {
        let t = Instant::now();
        let mut b = Breaker::new(3);
        assert_eq!(fail(&mut b, 1, Some(2), t), None);
        assert_eq!(b.admit(t), Admit::Use(0));
        assert_eq!(fail(&mut b, 1, Some(2), t), Some(Event::FailedOver { from: 0, to: 2 }));
        assert_eq!(b.admit(t), Admit::Use(2));
        assert!(!b.is_open());
        // Queries that fail while the look runs count as well.
        let look = b.report(2, Outcome::Failure);
        assert_eq!(look, Some(Event::Suspected { look: 3 }));
        assert_eq!(b.report(2, Outcome::Failure), None);
        assert_eq!(b.looked(3, false, Some(0), t), Some(Event::FailedOver { from: 2, to: 0 }));
    }

    #[test]
    fn custom_never_fails_over() {
        let t = Instant::now();
        let mut b = Breaker::new(1);
        assert_eq!(fail(&mut b, 2, None, t), Some(Event::Opened));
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
    fn opens_when_nobody_answers() {
        let t = Instant::now();
        let mut b = Breaker::new(3);
        assert_eq!(fail(&mut b, 2, None, t), Some(Event::Opened));
        assert!(b.is_open());
    }

    #[test]
    fn a_healthy_provider_keeps_its_place_for_ever() {
        let t = Instant::now();
        let mut b = Breaker::new(1);
        for _ in 0..500 {
            if let Some(Event::Suspected { look }) = b.report(0, Outcome::Failure) {
                assert_eq!(b.looked(look, true, None, t), None);
            }
        }
        assert!(!b.is_open());
    }

    #[test]
    fn an_old_look_does_not_count() {
        let t = Instant::now();
        let mut b = Breaker::new(2);
        let Some(Event::Suspected { look: old }) = b.report(0, Outcome::Failure) else { panic!() };
        for _ in 0..5 { b.report(0, Outcome::Failure); }
        // A good answer came first.
        b.report(0, Outcome::Success);
        // The next look waits until this one has ended.
        for _ in 0..5 { assert_eq!(b.report(0, Outcome::Failure), None); }
        assert!(!b.wants(old));
        assert_eq!(b.looked(old, false, Some(1), t), None);
        let Some(Event::Suspected { look: new }) = b.report(0, Outcome::Failure) else { panic!() };
        for _ in 0..5 { b.report(0, Outcome::Failure); }
        assert_eq!(b.looked(old, false, Some(1), t), None);
        assert_eq!(b.looked(new, true, None, t), None);
        assert_eq!(b.current(), 0);
    }

    #[test]
    fn open_passes_immediately() {
        let t = Instant::now();
        let mut b = Breaker::new(2);
        fail(&mut b, 2, None, t);
        assert_eq!(b.admit(t), Admit::Pass);
        assert_eq!(b.admit(t + Duration::from_secs(29)), Admit::Pass);
        // A late result of a query that was in flight does not change anything.
        assert_eq!(b.report(0, Outcome::Success), None);
        assert!(b.is_open());
    }

    #[test]
    fn half_open_single_probe() {
        let t = Instant::now();
        let mut b = Breaker::new(1);
        fail(&mut b, 2, None, t);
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
        fail(&mut b, 2, None, now);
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
            fail(&mut b, 1, Some(1), t);
            b.report(0, classify(&nx));
        }
        assert_eq!(b.current(), 0);
        assert!(!b.is_open());
    }

    #[test]
    fn success_resets_counter() {
        let t = Instant::now();
        let mut b = Breaker::new(2);
        fail(&mut b, 1, Some(1), t);
        assert_eq!(b.report(0, Outcome::Success), None);
        assert_eq!(fail(&mut b, 1, Some(1), t), None);
        assert_eq!(b.current(), 0);
        // A neutral result neither counts nor resets.
        b.report(0, Outcome::Neutral);
        assert_eq!(fail(&mut b, 1, Some(1), t), Some(Event::FailedOver { from: 0, to: 1 }));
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
        Event::Suspected { .. } => {}
        Event::FailedOver { from, to } => {
            tracing::warn!(
                "dns: DoH provider {} does not answer any more, switching to {}",
                name(from),
                name(to)
            );
        }
        Event::Opened => tracing::warn!(
            "dns: every DoH provider failed; secure DNS unavailable, queries go to the system resolver"
        ),
        Event::Home => tracing::info!("dns: back to the chosen DoH provider {}", name(0)),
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
            probe_group(&self.providers, &query, |_| true).into_iter().min_by_key(|(index, ms)| {
                (u64::from(preferred.is_none_or(|p| self.providers[*index].name != p.name())), *ms)
            })
        } else {
            let primary = measure_provider(&self.providers[0], &query).map(|ms| (0, ms));
            if primary.is_some() || cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                primary
            } else {
                probe_group(&self.providers, &query, |i| i > 0).into_iter().min_by_key(|(index, _)| *index)
            }
        };
        {
            let mut breaker = Self::lock(&self.state);
            breaker.chosen = !automatic;
            breaker.finish_startup(best, (self.clock)());
        }
        if let Some((index, ms)) = best {
            tracing::info!("dns: provider {} ready in {ms} ms", self.providers[index].name);
        } else {
            tracing::warn!("dns: no provider answered the startup check; using system DNS until recovery");
        }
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

    /// Look whether the provider answers at all, without holding up the queries, and if it does
    /// not, which other one does.
    fn spawn_look(&self, current: usize, look: u64) {
        let (providers, state, clock) =
            (Arc::clone(&self.providers), Arc::clone(&self.state), Arc::clone(&self.clock));
        let spawned = std::thread::Builder::new().name("karasu-dns-look".into()).spawn(move || {
            let query = health_query();
            let healthy = measure_provider(&providers[current], &query).is_some();
            let other = if healthy || !FailoverResolver::lock(&state).wants(look) {
                None
            } else {
                // In the order of preference after the current one.
                let n = providers.len();
                let alive = probe_group(&providers, &query, |i| i != current);
                (1..n).map(|step| (current + step) % n).find(|i| alive.iter().any(|(a, _)| a == i))
            };
            finish_look(&providers, &state, &*clock, look, healthy, other);
        });
        if spawned.is_err() {
            finish_look(&self.providers, &self.state, &*self.clock, look, false, None);
        }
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

impl FailoverResolver {
    /// Ask the chosen provider whether it is back, in a thread of its own.
    fn spawn_home(&self, generation: u64) {
        let (providers, state, clock) =
            (Arc::clone(&self.providers), Arc::clone(&self.state), Arc::clone(&self.clock));
        // Without a thread the next poll that is due tries again.
        let _ = std::thread::Builder::new().name("karasu-dns-home".into()).spawn(move || {
            let Some(ms) = measure_provider(&providers[0], &health_query()) else {
                return;
            };
            let mut breaker = FailoverResolver::lock(&state);
            if breaker.generation == generation {
                if let Some(ev) = breaker.home(ms, clock()) {
                    log_event(&providers, ev);
                }
            }
        });
    }
}

/// Ask some of the providers at the same time; returns those that answered.
fn probe_group(providers: &[Provider], query: &[u8], which: impl Fn(usize) -> bool) -> Vec<(usize, u64)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = providers.iter().enumerate().filter(|(i, _)| which(*i)).map(|(index, p)| {
            (index, std::thread::Builder::new().spawn_scoped(scope, move || measure_provider(p, query)))
        }).collect();
        handles.into_iter().filter_map(|(index, handle)| {
            handle.ok()?.join().ok().flatten().map(|ms| (index, ms))
        }).collect()
    })
}

fn finish_look(
    providers: &[Provider],
    state: &Mutex<Breaker>,
    clock: &(dyn Fn() -> Instant + Send + Sync),
    look: u64,
    healthy: bool,
    other: Option<usize>,
) {
    let ev = FailoverResolver::lock(state).looked(look, healthy, other, clock());
    if let Some(ev) = ev {
        log_event(providers, ev);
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
                let ev = breaker.report(i, classify(&result));
                if let Some(Event::Suspected { look }) = ev {
                    drop(breaker);
                    self.spawn_look(i, look);
                    return result;
                }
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

    /// The other providers at the same time; the first answer counts. It says nothing about the
    /// provider in use, so nothing is reported.
    fn resolve_elsewhere(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let current = Self::lock(&self.state).current();
        let (tx, rx) = std::sync::mpsc::channel();
        for i in (0..self.providers.len()).filter(|i| *i != current) {
            let (providers, tx, query) = (Arc::clone(&self.providers), tx.clone(), query_wire.to_vec());
            let _ = std::thread::Builder::new().name("karasu-dns-other".into()).spawn(move || {
                if let Some(answer) = providers[i].client.resolve(&query).ok().filter(|a| usable_answer(a)) {
                    let _ = tx.send(answer);
                }
            });
        }
        drop(tx);
        rx.recv_timeout(ELSEWHERE).map_err(|_| anyhow::anyhow!("no other DoH provider answered"))
    }

    fn status(&self) -> ResolverStatus {
        let b = Self::lock(&self.state);
        ResolverStatus {
            breaker_open: b.is_open(),
            provider: self.providers.get(b.current()).map_or("", |p| p.name),
            readiness: b.readiness,
        }
    }

    fn prefer(&self, provider: &str, latency_ms: u64) -> bool {
        self.providers
            .iter()
            .position(|p| p.name == provider)
            .is_some_and(|i| Self::lock(&self.state).prefer(i, latency_ms))
    }

    fn poll(&self) {
        let probe = {
            let mut breaker = Self::lock(&self.state);
            if breaker.home_due((self.clock)()) {
                let generation = breaker.generation;
                drop(breaker);
                return self.spawn_home(generation);
            }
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

    /// The look at a provider runs in a thread of its own.
    fn until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < end, "never: {what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Answers everything but one kind of question.
    struct Picky(AtomicUsize);
    impl Resolver for Picky {
        fn resolve(&self, q: &[u8]) -> Result<Vec<u8>> {
            if q == b"slow name" {
                self.0.fetch_add(1, Ordering::SeqCst);
                return Err(anyhow::Error::new(TransportFailure("timeout".into())));
            }
            Ok(healthy_response())
        }
    }

    #[test]
    fn one_bad_name_does_not_switch_secure_dns_off() {
        let (a, b) = (Arc::new(Picky(AtomicUsize::new(0))), scripted(true));
        let r = FailoverResolver::with_providers(
            vec![("cloudflare", a.clone() as Arc<dyn Resolver>), ("google", b.clone() as Arc<dyn Resolver>)],
            Arc::new(Instant::now),
        );
        r.prepare(false, None, None);
        // Nothing else is asked, so no good answer helps.
        for _ in 0..200 {
            assert!(r.resolve(b"slow name").is_err());
        }
        until("the look has ended", || FailoverResolver::lock(&r.state).looking.is_none());
        assert!(r.resolve(b"another name").is_ok());
        let st = r.status();
        assert_eq!((st.provider, st.breaker_open), ("cloudflare", false));
        assert_eq!(b.calls.load(Ordering::SeqCst), 0);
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
        until("open", || r.resolve(b"q").is_err() && r.status().breaker_open);
        assert_eq!(r.status().provider, "custom");
        let calls = a.calls.load(Ordering::SeqCst);
        for _ in 0..50 {
            assert!(r.resolve(b"q").is_err());
        }
        assert_eq!(a.calls.load(Ordering::SeqCst), calls, "no DoH call while open");
    }

    #[test]
    fn a_preferred_provider_is_used_at_once_and_can_still_fail_over() {
        let (a, b) = (scripted(true), scripted(false));
        let list = || vec![("cloudflare", a.clone() as Arc<dyn Resolver>), ("quad9", b.clone() as Arc<dyn Resolver>)];
        let r = FailoverResolver::with_providers(list(), Arc::new(Instant::now));
        r.prepare(true, None, None);
        assert_eq!(r.status().provider, "cloudflare");
        assert!(!r.prefer("custom", 5));
        assert!(r.prefer("quad9", 5));
        assert_eq!((r.status().provider, r.status().readiness), ("quad9", ResolverReadiness::Ready { latency_ms: 5 }));
        until("it fails", || r.resolve(b"q").is_ok() && r.status().provider == "cloudflare");
        // While nothing works there is nothing to prefer.
        let r = FailoverResolver::with_providers(vec![("cloudflare", b as Arc<dyn Resolver>)], Arc::new(Instant::now));
        r.prepare(true, None, None);
        assert!(!r.prefer("cloudflare", 5) && r.status().breaker_open);
    }

    /// Answers as long as it is switched on.
    struct Switch(AtomicBool);
    impl Resolver for Switch {
        fn resolve(&self, _q: &[u8]) -> Result<Vec<u8>> {
            if self.0.load(Ordering::SeqCst) {
                Ok(healthy_response())
            } else {
                Err(anyhow::Error::new(TransportFailure("timeout".into())))
            }
        }
    }

    /// Two providers, of which the first is down, and a clock that is moved by hand.
    fn away(automatic: bool) -> (FailoverResolver, Arc<Switch>, Arc<Mutex<Instant>>) {
        let first = Arc::new(Switch(AtomicBool::new(false)));
        let clock = Arc::new(Mutex::new(Instant::now()));
        let now = Arc::clone(&clock);
        let r = FailoverResolver::with_providers(
            vec![("quad9", first.clone() as Arc<dyn Resolver>), ("google", scripted(true) as Arc<dyn Resolver>)],
            Arc::new(move || *now.lock().unwrap()),
        );
        r.prepare(automatic, None, None);
        assert_eq!(r.status().provider, "google");
        (r, first, clock)
    }

    #[test]
    fn the_chosen_provider_is_used_again_when_it_is_back() {
        let (r, first, clock) = away(false);
        let pass = |d: Duration| {
            *clock.lock().unwrap() += d;
            r.poll();
        };
        pass(Duration::ZERO);
        // Still down after a minute: the next look is later.
        pass(HOME_FIRST);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(r.status().provider, "google");
        first.0.store(true, Ordering::SeqCst);
        pass(HOME_FIRST);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(r.status().provider, "google", "not every minute");
        pass(HOME_FIRST);
        until("the chosen one", || r.status().provider == "quad9");
        assert!(matches!(r.status().readiness, ResolverReadiness::Ready { .. }));
        assert!(!r.status().breaker_open);
    }

    #[test]
    fn auto_has_no_provider_to_go_back_to() {
        let (r, first, clock) = away(true);
        first.0.store(true, Ordering::SeqCst);
        for _ in 0..20 {
            *clock.lock().unwrap() += HOME_FIRST;
            r.poll();
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(r.status().provider, "google");
    }

    #[test]
    fn the_looks_for_the_chosen_provider_get_rarer_and_start_over() {
        let mut t = Instant::now();
        let mut b = Breaker::new(2);
        (b.chosen, b.current) = (true, 1);
        let next = |b: &mut Breaker, t: &mut Instant| {
            for s in 1..=2000u64 {
                *t += Duration::from_secs(1);
                if b.home_due(*t) { return s; }
            }
            panic!("never");
        };
        let waits: Vec<u64> = (0..6).map(|_| next(&mut b, &mut t)).collect();
        assert_eq!(waits, [61, 120, 240, 480, 900, 900]);
        assert_eq!(b.home(7, t), Some(Event::Home));
        assert_eq!((b.current(), b.home_due(t)), (0, false));
        // It fails again soon: the waits stay long. After a steady hour they are short again.
        b.current = 1;
        assert_eq!(next(&mut b, &mut t), 901);
        b.home(7, t);
        t += HOME_STEADY;
        b.current = 1;
        assert_eq!(next(&mut b, &mut t), 61);
    }

    #[test]
    fn another_provider_answers_for_one_name() {
        let (r, ..) = away(true);
        // Google is in use; only the first one is left, and it is down.
        assert!(r.resolve_elsewhere(b"q").is_err());
        let r = FailoverResolver::with_providers(
            vec![("cloudflare", scripted(false) as Arc<dyn Resolver>), ("google", scripted(true) as Arc<dyn Resolver>)],
            Arc::new(Instant::now),
        );
        assert_eq!(r.resolve_elsewhere(b"q").unwrap(), healthy_response());
        assert_eq!(r.status().provider, "cloudflare");
        // A provider of the user's own is never replaced by a public one.
        let r = FailoverResolver::with_providers(vec![("custom", scripted(false) as Arc<dyn Resolver>)], Arc::new(Instant::now));
        assert!(r.resolve_elsewhere(b"q").is_err());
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
        until("the second provider", || r.status().provider == "google" || r.resolve(b"q").is_ok());
        assert_eq!(r.resolve(b"q").unwrap(), healthy_response());
        assert!(matches!(r.status().readiness, ResolverReadiness::Ready { .. }));
        assert!(!r.status().breaker_open);
    }
}
