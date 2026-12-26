//! Auto-select: find the strategy that opens the user's sites on the current network.
//!
//! The engine sits behind [`EngineControl`] and probing behind [`Prober`], so [`run`] is tested
//! with mocks. See [`run`] for the order of steps and the time bound.
//!
//! The sites come from the user's list, so their names are private: log lines carry counts only.

use crate::auto::cache::{age_secs, Cache, Entry};
use crate::auto::probe::{
    answering, check_full, control_list, Baseline, Checked, ProbeVerdict, Prober,
};
use crate::cli::ProbeResult;
use crate::config::Config;
use crate::engine::{Engine, EngineOptions, Standing, StrategyId};
use crate::net::isp::{IspInfo, KnownIsp};
use crate::sites;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Wait after changing the engine before probing, so the new options are really in effect.
pub const SETTLE: Duration = Duration::from_millis(300);
/// A result that left a site closed is tried anew from the start after this long (seconds); until
/// then a connection on the same network uses it as it is.
pub const TRY_AGAIN_SECS: u64 = 24 * 60 * 60;

/// What auto-select needs from the engine.
pub trait EngineControl {
    fn set_strategy(&mut self, s: StrategyId);
    /// Pass-through on/off (DNS interception keeps working while paused).
    fn set_paused(&mut self, paused: bool);
}

/// [`EngineControl`] over a running [`Engine`]: keeps the other options and swaps the rest.
pub struct LiveEngine<'a> {
    engine: &'a Engine,
    opts: EngineOptions,
}

impl<'a> LiveEngine<'a> {
    pub fn new(engine: &'a Engine, opts: EngineOptions) -> LiveEngine<'a> {
        LiveEngine { engine, opts }
    }
}

impl EngineControl for LiveEngine<'_> {
    fn set_strategy(&mut self, s: StrategyId) {
        self.opts.strategy = s;
        self.engine.set_options(self.opts.clone());
    }

    fn set_paused(&mut self, paused: bool) {
        self.opts.paused = paused;
        self.engine.set_options(self.opts.clone());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectOutcome {
    /// This strategy is active (and cached): it opens every blocked site, or more of them than
    /// any other one.
    Chosen(StrategyId),
    /// No site needs a strategy: packet pass-through remains active.
    NotBlocked,
    /// No safe strategy opens any blocked site, or none can be reached. Packet pass-through remains active.
    NoneWorks,
    /// There is no usable network. Packet pass-through remains active.
    Offline,
    /// The cancel flag was raised.
    Cancelled,
}

/// What is known about a site of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SiteState {
    /// Opens without a strategy.
    Open,
    /// Blocked, and the strategy opens it.
    Opened,
    /// Blocked, and the strategy does not open it.
    NotOpened,
    /// Some, but not all, required hosts answer.
    Partial,
    /// Cannot be judged: the name does not resolve, or no connection can be made at all (address
    /// blocked, or the server is down). No strategy helps there.
    Unjudged,
}

/// The engine configuration under which a site's last full measurement was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeasurementStage {
    PassThrough,
    DnsOnly,
    Dpi { strategy: StrategyId, secure_dns: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteResult {
    /// Absent in caches written before stable site identities were introduced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<sites::SiteId>,
    /// Stable card name (private when own).
    pub name: String,
    /// Original required probe group, retained even for unreachable hosts.
    pub probes: Vec<String>,
    /// Actual names probed (including www fallback), in original group order.
    pub hosts: Vec<String>,
    /// Members that passed both probes.
    pub open_hosts: Vec<String>,
    /// Members that could not be reached.
    pub unjudged_hosts: Vec<String>,
    /// The user put it on the list.
    pub own: bool,
    pub state: SiteState,
    /// Absent for legacy cached measurements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<MeasurementStage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub outcome: SelectOutcome,
    /// One entry per site that was looked at; empty after `Offline` and `Cancelled`.
    pub sites: Vec<SiteResult>,
}

impl Selection {
    fn without_sites(outcome: SelectOutcome) -> Selection {
        Selection {
            outcome,
            sites: Vec::new(),
        }
    }
}

/// The hosts that must go on answering, including reachable members of partial sites.
pub fn watched(sites: &[SiteResult]) -> Vec<String> {
    let mut seen = HashSet::new();
    sites
        .iter()
        .flat_map(|s| s.open_hosts.iter().cloned())
        .filter(|h| seen.insert(h.clone()))
        .collect()
}

impl SiteResult {
    fn has_blocked_host(&self) -> bool {
        self.open_hosts.len() + self.unjudged_hosts.len() < self.hosts.len()
    }

    pub(crate) fn update_state(&mut self, opened: bool) {
        self.state = if self.open_hosts.len() == self.hosts.len() {
            if opened {
                SiteState::Opened
            } else {
                SiteState::Open
            }
        } else if !self.open_hosts.is_empty() {
            SiteState::Partial
        } else if self.unjudged_hosts.len() == self.hosts.len() {
            SiteState::Unjudged
        } else {
            SiteState::NotOpened
        };
    }
}

/// What a selection works with.
pub struct Ask<'a> {
    pub cfg: &'a Config,
    pub isp: &'a IspInfo,
    pub netid: &'a str,
    /// Longest time for one probe.
    pub timeout: Duration,
    pub cancel: &'a AtomicBool,
    pub settle: Duration,
    /// Measure everything anew; the cached strategy is only the first one to try.
    pub fresh: bool,
    /// Look at these sites only; `None` for every enabled one.
    pub only: Option<&'a [sites::Exam]>,
    /// Unix seconds.
    pub now: u64,
    /// Is the PC still on the network `netid`? Asked before a result is stored for it.
    pub same_network: &'a dyn Fn() -> bool,
}

impl Ask<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn settle(&self) {
        std::thread::sleep(self.settle);
    }

    /// The sites to look at, nothing known about them yet.
    fn sites(&self) -> Vec<SiteResult> {
        self.only
            .map_or_else(|| sites::exam(self.cfg), <[_]>::to_vec)
            .into_iter()
            .map(|e| SiteResult {
                id: Some(e.id),
                name: e.name,
                probes: e.hosts.clone(),
                hosts: e.hosts.clone(),
                open_hosts: Vec::new(),
                unjudged_hosts: e.hosts,
                own: e.own,
                state: SiteState::Unjudged,
                measurement: None,
            })
            .collect()
    }
}

/// Strategies to try, without duplicates:
/// the cached one first, then the ISP's preferred order, then everything else. A cached
/// experimental one stays in its place: a search gives the known ones their chance again.
pub fn candidate_order(cached: Option<StrategyId>, isp: Option<KnownIsp>) -> Vec<StrategyId> {
    let mut out: Vec<StrategyId> = Vec::new();
    let mut push = |s: StrategyId| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    if let Some(c) = cached.filter(|c| c.standing() != Standing::Experimental) {
        push(c);
    }
    for s in isp.unwrap_or(KnownIsp::Other).preferred_order() {
        push(s);
    }
    for s in StrategyId::all() {
        push(*s);
    }
    out
}

/// Safe resting state: packet pass-through with Secure DNS.
fn restore<E: EngineControl + ?Sized>(engine: &mut E) {
    engine.set_paused(true);
}

/// A control host failed under the running strategy while another one answered, and nobody could
/// tell it from a host that is just dead (no baseline: see [`Baseline::Unknown`]). Pause the engine
/// and ask those hosts again: one that answers now was broken by the strategy. The engine is
/// running again when this returns. Costs one `settle` and one probe round, and only in this case.
fn breaks_a_control_host<E, P>(
    engine: &mut E,
    prober: &P,
    unjudged: &[String],
    ask: &Ask<'_>,
) -> bool
where
    E: EngineControl + ?Sized,
    P: Prober + ?Sized,
{
    if unjudged.is_empty() {
        return false;
    }
    engine.set_paused(true);
    ask.settle();
    let alive = answering(prober, unjudged, ask.timeout);
    if alive.is_empty() {
        engine.set_paused(false);
    }
    !alive.is_empty()
}

/// Verify an active strategy's controls before scheduling the remaining target batches.
pub(crate) fn check_active<E, P>(
    engine: &mut E,
    prober: &P,
    ask: &Ask<'_>,
    hosts: &[String],
) -> Checked
where
    E: EngineControl + ?Sized,
    P: Prober + ?Sized,
{
    let mut checked = check_full(prober, hosts, ask.cfg, &Baseline::Unknown, ask.timeout);
    if !checked.unjudged.is_empty() && !ask.cancelled() {
        if breaks_a_control_host(engine, prober, &checked.unjudged, ask) {
            checked.verdict = ProbeVerdict::Broken;
        } else if checked.preflight_only && !ask.cancelled() {
            // The missed controls are dead even without this method. The ones that answered
            // during preflight still have to pass now.
            checked = check_full(prober, hosts, ask.cfg, &checked.baseline(), ask.timeout);
        }
    }
    checked
}

/// Measure the list and the control hosts without a strategy. `None` when there is no network.
/// A blocked site comes back as `NotOpened`: that is the exam. The engine is still paused.
fn measure<E, P>(engine: &mut E, prober: &P, ask: &Ask<'_>) -> Option<(Baseline, Vec<SiteResult>)>
where
    E: EngineControl + ?Sized,
    P: Prober + ?Sized,
{
    let mut sites = ask.sites();
    let hosts: Vec<String> = sites.iter().flat_map(|s| s.hosts.clone()).collect();
    engine.set_paused(true);
    ask.settle();
    let c = check_full(prober, &hosts, ask.cfg, &Baseline::Paused, ask.timeout);
    if matches!(c.verdict, ProbeVerdict::Offline | ProbeVerdict::Broken) {
        return None;
    }
    let baseline = c.baseline();
    let mut answers = c.hosts.into_iter();
    for site in &mut sites {
        let group: Vec<_> = answers.by_ref().take(site.probes.len()).collect();
        site.hosts = group.iter().map(|(h, _)| h.clone()).collect();
        site.open_hosts = group
            .iter()
            .filter(|(_, r)| *r == ProbeResult::Ok)
            .map(|(h, _)| h.clone())
            .collect();
        site.unjudged_hosts = group
            .iter()
            .filter(|(_, r)| r.unreachable())
            .map(|(h, _)| h.clone())
            .collect();
        site.update_state(false);
        site.measurement = Some(if ask.cfg.dns == crate::config::DnsChoice::Off {
            MeasurementStage::PassThrough
        } else {
            MeasurementStage::DnsOnly
        });
    }
    Some((baseline, sites))
}

/// What one strategy did.
enum Attempt {
    /// It opens sites or some of their blocked members, and breaks nothing.
    Opens {
        score: (usize, usize, usize),
        /// Every blocked host opens that can be reached at all: no other strategy does better.
        full: bool,
        sites: Vec<SiteResult>,
    },
    /// It breaks ordinary traffic or a host that opens without it.
    Breaks,
    /// The network went away meanwhile.
    Offline,
}

/// Try a strategy against every baseline-reachable host, leaving the baseline immutable.
fn attempt<E, P>(
    engine: &mut E,
    prober: &P,
    ask: &Ask<'_>,
    strategy: StrategyId,
    baseline: &Baseline,
    sites: &[SiteResult],
) -> Attempt
where
    E: EngineControl + ?Sized,
    P: Prober + ?Sized,
{
    engine.set_strategy(strategy);
    engine.set_paused(false);
    ask.settle();
    let mut seen = HashSet::new();
    let hosts: Vec<String> = sites
        .iter()
        .flat_map(|s| s.hosts.iter().filter(|h| !s.unjudged_hosts.contains(h)))
        .filter(|h| seen.insert((*h).clone()))
        .cloned()
        .collect();
    let c = check_full(prober, &hosts, ask.cfg, baseline, ask.timeout);
    let answers: HashMap<&str, ProbeResult> =
        c.hosts.iter().map(|(h, r)| (h.as_str(), *r)).collect();
    let is_ok = |h: &String| answers.get(h.as_str()) == Some(&ProbeResult::Ok);
    let mut failed_open: Vec<String> = watched(sites).into_iter().filter(|h| !is_ok(h)).collect();
    let control_broke = matches!(c.verdict, ProbeVerdict::Broken | ProbeVerdict::Offline);
    if control_broke || !failed_open.is_empty() {
        // Protect baseline-OK hosts even when another member of their site was blocked.
        // Do not remove them from the next candidate's exam if they are temporarily down.
        let controls: Vec<String> = control_list(ask.cfg)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut open = controls.clone();
        open.append(&mut failed_open);
        engine.set_paused(true);
        ask.settle();
        let mut alive: HashSet<String> =
            answering(prober, &open, ask.timeout).into_iter().collect();
        let missing: Vec<String> = open.into_iter().filter(|h| !alive.contains(h)).collect();
        if !missing.is_empty() {
            alive.extend(answering(prober, &missing, ask.timeout));
        }
        if !controls.iter().any(|h| alive.contains(h)) {
            return Attempt::Offline;
        }
        if control_broke
            || watched(sites)
                .iter()
                .any(|h| !is_ok(h) && alive.contains(h))
        {
            return Attempt::Breaks;
        }
        engine.set_paused(false);
    }

    let mut found = sites.to_vec();
    let mut score = (0, 0, 0);
    for (base, site) in sites.iter().zip(&mut found) {
        site.measurement = Some(MeasurementStage::Dpi {
            strategy,
            secure_dns: ask.cfg.dns != crate::config::DnsChoice::Off,
        });
        site.open_hosts = site.hosts.iter().filter(|h| is_ok(h)).cloned().collect();
        site.unjudged_hosts = site
            .hosts
            .iter()
            .filter(|h| {
                !is_ok(h)
                    && (base.unjudged_hosts.contains(h)
                        || base.open_hosts.contains(h)
                        || answers.get(h.as_str()).is_none_or(|r| r.unreachable()))
            })
            .cloned()
            .collect();
        let helped = site
            .open_hosts
            .iter()
            .filter(|h| !base.open_hosts.contains(h))
            .count();
        site.update_state(helped > 0);
        if helped > 0 {
            score.0 += usize::from(site.state == SiteState::Opened);
            score.1 += 1;
            score.2 += helped;
        }
    }
    let full = sites
        .iter()
        .filter(|base| base.has_blocked_host())
        .all(|base| base.hosts.iter().all(|h| is_ok(h) || base.unjudged_hosts.contains(h)));
    Attempt::Opens {
        score,
        full,
        sites: found,
    }
}

/// The result of a list without a blocked site in it: fine when something opens (or the list is
/// empty), otherwise nothing could be reached.
fn nothing_blocked(sites: &[SiteResult]) -> bool {
    sites.is_empty() || sites.iter().any(|s| !s.open_hosts.is_empty())
}

/// Find the safe strategy for this network that opens the most sites.
///
/// A matching cached strategy is verified on previously open sites unless a fresh search
/// was requested or the partial result has expired. On failure, measure the entire list with
/// packet pass-through and test each candidate against every judged site. A candidate may never
/// break a control host or an otherwise open site. If none helps, keep packet pass-through.
///
/// A probe round runs in bounded batches. Duration grows with the number of hosts.
/// Unknown networks are never cached.
pub fn run<E, P>(engine: &mut E, prober: &P, ask: &Ask<'_>, cache: &mut Cache) -> Selection
where
    E: EngineControl + ?Sized,
    P: Prober + ?Sized,
{
    let netid = ask.netid;
    let cacheable = netid != "unknown" && !netid.is_empty();
    if ask.cancelled() {
        restore(engine);
        return Selection::without_sites(SelectOutcome::Cancelled);
    }
    let listed = ask.sites();
    let list_id = list_id(&listed, ask);
    let save = |cache: &Cache| {
        if let Err(e) = cache.save() {
            tracing::warn!("cannot save the strategy cache: {e:#}");
        }
    };

    // 1. Cached strategy, no baseline.
    let cached: Option<Entry> = cacheable.then(|| cache.get(netid).cloned()).flatten();
    if let Some(e) = cached.as_ref().filter(|e| {
        let old = age_secs(ask.now, e.searched_at) >= TRY_AGAIN_SECS;
        !ask.fresh && e.list == list_id && (e.complete || !old)
    }) {
        let mut sites = listed;
        let complete_records = recall(e, &mut sites);
        let hosts = watched(&sites);
        if complete_records && !hosts.is_empty() {
            let s = e.strategy;
            engine.set_strategy(s);
            engine.set_paused(false);
            ask.settle();
            let c = check_active(engine, prober, ask, &hosts);
            if ask.cancelled() {
                restore(engine);
                return Selection::without_sites(SelectOutcome::Cancelled);
            }
            if c.verdict == ProbeVerdict::Works && !ask.cancelled() {
                tracing::info!("cached strategy {s} still works");
                if (ask.same_network)() {
                    cache.verified(netid, ask.isp.https_asn(), ask.now);
                    save(cache);
                }
                return Selection {
                    outcome: SelectOutcome::Chosen(s),
                    sites,
                };
            }
            tracing::info!("cached strategy {s} no longer works");
            restore(engine);
        }
    }

    // 2. Baseline without a strategy.
    let measured = measure(engine, prober, ask);
    if ask.cancelled() {
        restore(engine);
        return Selection::without_sites(SelectOutcome::Cancelled);
    }
    let Some((baseline, sites)) = measured else {
        restore(engine);
        return Selection::without_sites(SelectOutcome::Offline);
    };
    let exam = sites.iter().filter(|s| s.has_blocked_host()).count();
    tracing::info!("{exam} of {} sites are blocked here", sites.len());
    if exam == 0 {
        restore(engine);
        let outcome = if nothing_blocked(&sites) {
            SelectOutcome::NotBlocked
        } else {
            SelectOutcome::NoneWorks
        };
        return Selection { outcome, sites };
    }

    // 3. Candidates.
    let cached = cached.map(|e| e.strategy);
    struct Candidate {
        strategy: StrategyId,
        score: (usize, usize, usize),
        sites: Vec<SiteResult>,
    }
    let mut best: Option<Candidate> = None;
    let mut current = None;
    let mut known_helps = false;
    for c in candidate_order(cached, ask.isp.known) {
        // The last resort: only when no known method opened anything.
        if c.standing() == Standing::Experimental && known_helps {
            continue;
        }
        if ask.cancelled() {
            restore(engine);
            return Selection::without_sites(SelectOutcome::Cancelled);
        }
        current = Some(c);
        let result = attempt(engine, prober, ask, c, &baseline, &sites);
        restore(engine);
        if ask.cancelled() {
            return Selection::without_sites(SelectOutcome::Cancelled);
        }
        match result {
            Attempt::Opens {
                score,
                full,
                sites: found,
            } => {
                tracing::info!(
                    "strategy {c} opens {} of {exam} blocked sites, helps {}",
                    score.0,
                    score.1
                );
                known_helps |= score.1 > 0 && c.standing() != Standing::Experimental;
                if score.1 > 0 && best.as_ref().is_none_or(|old| score > old.score) {
                    best = Some(Candidate {
                        strategy: c,
                        score,
                        sites: found,
                    });
                }
                if full {
                    break;
                }
            }
            Attempt::Breaks => tracing::warn!("strategy {c} breaks other traffic; skipping it"),
            Attempt::Offline => {
                tracing::warn!("control host fails without a strategy too: offline");
                restore(engine);
                return Selection::without_sites(SelectOutcome::Offline);
            }
        }
    }

    // 4. The best one, or nothing worked.
    let Some(Candidate { strategy: s, sites, .. }) = best else {
        // The cache entry stays: a target outage must not erase a good strategy. It is
        // overwritten when another strategy wins.
        restore(engine);
        return Selection {
            outcome: SelectOutcome::NoneWorks,
            sites,
        };
    };
    if current != Some(s) {
        engine.set_strategy(s);
    }
    engine.set_paused(false);
    if cacheable && (ask.same_network)() && cache.put(netid, entry_of(s, ask, list_id, &sites)) {
        save(cache);
    }
    Selection {
        outcome: SelectOutcome::Chosen(s),
        sites,
    }
}

/// Judge one strategy the user chose: it stays active whatever the result. `Chosen` when it opens
/// a blocked site or none is blocked, `NoneWorks` when it opens none or breaks other traffic. At
/// most three checks of `S + 2T` (see [`run`]).
pub fn judge<E, P>(engine: &mut E, prober: &P, ask: &Ask<'_>, strategy: StrategyId) -> Selection
where
    E: EngineControl + ?Sized,
    P: Prober + ?Sized,
{
    let measured = measure(engine, prober, ask);
    engine.set_paused(false);
    let Some((baseline, sites)) = measured else {
        return Selection::without_sites(SelectOutcome::Offline);
    };
    if ask.cancelled() {
        return Selection::without_sites(SelectOutcome::Cancelled);
    }
    let blocked = sites.iter().any(SiteResult::has_blocked_host);
    let attempted = attempt(engine, prober, ask, strategy, &baseline, &sites);
    engine.set_paused(false);
    let (outcome, sites) = match attempted {
        Attempt::Offline => return Selection::without_sites(SelectOutcome::Offline),
        Attempt::Opens {
            score,
            sites: found,
            ..
        } if score.1 > 0 || (!blocked && nothing_blocked(&found)) => {
            (SelectOutcome::Chosen(strategy), found)
        }
        Attempt::Opens { sites: found, .. } => (SelectOutcome::NoneWorks, found),
        Attempt::Breaks => (SelectOutcome::NoneWorks, sites),
    };
    Selection { outcome, sites }
}

/// Stands for the list of sites in the cache: a different list gives a different value.
fn list_id(sites: &[SiteResult], ask: &Ask<'_>) -> String {
    use sha2::{Digest, Sha256};
    let mut hosts: Vec<String> = sites
        .iter()
        .map(|s| format!("{}:{}:{}", s.own, s.name, s.probes.join(" ")))
        .collect();
    hosts.sort();
    let cfg = ask.cfg;
    let mut targets = crate::sites::targets(cfg);
    targets.sort();
    let settings = format!(
        "{:?} {:?} {:?} {} {} {:?} {:?}",
        cfg.mode,
        cfg.dns,
        cfg.isp,
        cfg.quic_block,
        cfg.udp_fake,
        control_list(cfg),
        targets
    );
    // Not what the look at the provider found: it can fail, and the list is still the same.
    let hash = Sha256::digest(format!("v4\n{settings}\n{}", hosts.join("\n")).as_bytes());
    hash.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn entry_of(strategy: StrategyId, ask: &Ask<'_>, list: String, sites: &[SiteResult]) -> Entry {
    let now = ask.now;
    Entry {
        searched_at: now,
        complete: sites
            .iter()
            .all(|s| matches!(s.state, SiteState::Open | SiteState::Opened)),
        list,
        sites: sites.to_vec(),
        ..Entry::of(strategy, ask.isp.https_asn(), now)
    }
}

/// Restore only a record for the exact card and full probe group. The old format remains
/// usable as a strategy hint, but could not prove every member of a site was measured.
fn recall(e: &Entry, sites: &mut [SiteResult]) -> bool {
    let records: HashMap<&sites::SiteId, &SiteResult> = e.sites.iter()
        .filter_map(|s| s.id.as_ref().map(|id| (id, s))).collect();
    let legacy: HashMap<&str, &SiteResult> = e.sites.iter()
        .filter(|s| s.id.is_none()).map(|s| (s.name.as_str(), s)).collect();
    let mut complete = true;
    for site in sites {
        let Some(saved) = site.id.as_ref().and_then(|id| records.get(id))
            .or_else(|| legacy.get(site.name.as_str())) else {
            complete = false;
            continue;
        };
        let valid = saved.probes == site.probes
            && saved.own == site.own
            && saved.measurement.is_none_or(|stage| {
                matches!(stage, MeasurementStage::Dpi { strategy, .. } if strategy == e.strategy)
            })
            && saved.hosts.len() == site.probes.len()
            && saved.hosts.iter().zip(&site.probes).all(|(h, original)| {
                h == original
                    || (!original.starts_with("www.") && h.strip_prefix("www.") == Some(original))
            })
            && saved
                .open_hosts
                .iter()
                .chain(&saved.unjudged_hosts)
                .all(|h| saved.hosts.contains(h))
            && saved
                .open_hosts
                .iter()
                .chain(&saved.unjudged_hosts)
                .collect::<HashSet<_>>()
                .len()
                == saved.open_hosts.len() + saved.unjudged_hosts.len();
        if valid {
            let id = site.id.clone();
            let name = site.name.clone();
            site.clone_from(saved);
            site.id = id;
            site.name = name;
            site.update_state(saved.state == SiteState::Opened);
        } else {
            complete = false;
        }
    }
    complete
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::cache::Cache;
    use crate::auto::probe::Prober;
    use crate::cli::ProbeResult;
    use crate::config::Config;
    use crate::engine::StrategyId::{self, *};
    use crate::net::isp::{IspInfo, KnownIsp};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const NET: &str = "0123456789abcdef";

    #[derive(Default)]
    struct World {
        strategy: Option<StrategyId>,
        paused: bool,
        set_strategy_calls: Vec<StrategyId>,
        pause_calls: Vec<bool>,
        asked: std::collections::HashSet<String>,
    }

    type Shared = Arc<Mutex<World>>;

    /// Scenario knobs for the fake network.
    #[derive(Clone, Default)]
    struct Net {
        /// Strategies that unblock the targets.
        working: Vec<StrategyId>,
        /// Strategies that break the control host.
        broken: Vec<StrategyId>,
        /// Strategies that unblock the targets but break ONE control host (`example.com`).
        breaks_example: Vec<StrategyId>,
        /// Targets are blocked even in pass-through.
        blocked_base: bool,
        /// Everything fails.
        offline: bool,
        /// Everything fails once a strategy was set at least this many times.
        down_after_sets: Option<usize>,
        /// Hosts that differ from `working`: only these strategies open them.
        needs: Vec<(&'static str, Vec<StrategyId>)>,
        /// Hosts that open by themselves, except under these strategies.
        open: Vec<(&'static str, Vec<StrategyId>)>,
        /// Hosts without any connection.
        dead: Vec<&'static str>,
        /// Hosts that answer only while the first strategy has not been set yet.
        dies: Vec<&'static str>,
        /// How long a failing probe takes.
        timeout: Duration,
    }

    struct MockEngine {
        w: Shared,
        cancel_after_sets: Option<(usize, Arc<AtomicBool>)>,
    }

    impl EngineControl for MockEngine {
        fn set_strategy(&mut self, s: StrategyId) {
            let mut w = self.w.lock().unwrap();
            w.strategy = Some(s);
            w.set_strategy_calls.push(s);
            if let Some((n, flag)) = &self.cancel_after_sets {
                if w.set_strategy_calls.len() >= *n {
                    flag.store(true, Ordering::SeqCst);
                }
            }
        }
        fn set_paused(&mut self, p: bool) {
            let mut w = self.w.lock().unwrap();
            w.paused = p;
            w.pause_calls.push(p);
        }
    }

    struct MockProber {
        w: Shared,
        net: Net,
    }

    impl Prober for MockProber {
        fn probe(&self, host: &str, _t: Duration) -> ProbeResult {
            let r = self.answer(host);
            if r != ProbeResult::Ok {
                std::thread::sleep(self.net.timeout);
            }
            r
        }

        fn probe_large(&self, host: &str, t: Duration) -> ProbeResult {
            self.probe(host, t)
        }
    }

    impl MockProber {
        fn answer(&self, host: &str) -> ProbeResult {
            let mut w = self.w.lock().unwrap();
            w.asked.insert(host.to_owned());
            let n = &self.net;
            if n.offline
                || n.down_after_sets
                    .is_some_and(|k| w.set_strategy_calls.len() >= k)
            {
                return ProbeResult::Timeout;
            }
            let died = n.dies.contains(&host) && !w.set_strategy_calls.is_empty();
            if n.dead.contains(&host) || died {
                return ProbeResult::NoConnect;
            }
            let s = w.strategy.unwrap_or(SplitSni);
            if host == "example.com" || host == "www.microsoft.com" {
                let breaks_this = n.broken.contains(&s)
                    || (host == "example.com" && n.breaks_example.contains(&s));
                return if !w.paused && breaks_this {
                    ProbeResult::Timeout
                } else {
                    ProbeResult::Ok
                };
            }
            let find = |l: &[(&str, Vec<StrategyId>)]| {
                l.iter().find(|(h, _)| *h == host).map(|(_, v)| v.clone())
            };
            let open = if let Some(broken_by) = find(&n.open) {
                w.paused || !broken_by.contains(&s)
            } else if let Some(needs) = find(&n.needs) {
                !w.paused && needs.contains(&s)
            } else if w.paused {
                !n.blocked_base
            } else {
                !n.blocked_base || n.working.contains(&s)
            };
            if open {
                ProbeResult::Ok
            } else {
                ProbeResult::TlsError
            }
        }
    }

    struct Out {
        outcome: SelectOutcome,
        sites: Vec<SiteResult>,
        w: Shared,
        cache: Cache,
    }

    impl Out {
        fn state(&self, host: &str) -> SiteState {
            let of = |s: &&SiteResult| s.hosts.iter().any(|h| h == host);
            self.sites.iter().find(of).expect(host).state
        }
    }

    fn cfg(own: &[&str]) -> Config {
        let mut sites = Vec::new();
        for s in own.iter().rev() {
            sites::add(&mut sites, s).unwrap();
        }
        Config {
            sites,
            ..Config::default()
        }
    }

    fn ask<'a>(
        cfg: &'a Config,
        isp: &'a IspInfo,
        netid: &'a str,
        cancel: &'a AtomicBool,
    ) -> Ask<'a> {
        Ask {
            cfg,
            isp,
            netid,
            timeout: Duration::from_secs(1),
            cancel,
            settle: Duration::ZERO,
            fresh: false,
            only: None,
            now: crate::auto::cache::now_secs(),
            same_network: &|| true,
        }
    }

    /// Select for `cfg`, with the given memory of earlier runs.
    fn select(cfg: &Config, net: Net, mut cache: Cache) -> Out {
        let w: Shared = Arc::default();
        let mut eng = MockEngine {
            w: w.clone(),
            cancel_after_sets: None,
        };
        let (isp, cancel) = (isp(), AtomicBool::new(false));
        let found = run(
            &mut eng,
            &MockProber { w: w.clone(), net },
            &ask(cfg, &isp, NET, &cancel),
            &mut cache,
        );
        Out {
            outcome: found.outcome,
            sites: found.sites,
            w,
            cache,
        }
    }

    /// A cache that remembers `s` as the winner that opened the whole default list.
    fn remembers(s: StrategyId) -> Cache {
        let r = select(&Config::default(), blocked(&[s]), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(s));
        r.cache
    }

    fn isp() -> IspInfo {
        IspInfo {
            asn: 13335,
            org: String::new(),
            known: Some(KnownIsp::Other),
            https_asn: true,
        }
    }

    fn run_with(
        net: Net,
        mut cache: Cache,
        cancel: Arc<AtomicBool>,
        cancel_after_sets: Option<usize>,
    ) -> Out {
        let w: Shared = Arc::new(Mutex::new(World::default()));
        let mut eng = MockEngine {
            w: w.clone(),
            cancel_after_sets: cancel_after_sets.map(|n| (n, cancel.clone())),
        };
        let prober = MockProber { w: w.clone(), net };
        let (cfg, isp) = (Config::default(), isp());
        let found = run(
            &mut eng,
            &prober,
            &ask(&cfg, &isp, NET, &cancel),
            &mut cache,
        );
        Out {
            outcome: found.outcome,
            sites: found.sites,
            w,
            cache,
        }
    }

    fn go(net: Net) -> Out {
        run_with(
            net,
            Cache::in_memory(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
    }

    fn blocked(working: &[StrategyId]) -> Net {
        Net {
            blocked_base: true,
            working: working.to_vec(),
            ..Net::default()
        }
    }

    #[test]
    fn candidate_order_cached_first_no_dupes() {
        let o = candidate_order(Some(FakeTtl), Some(KnownIsp::TurkTelekom));
        assert_eq!(o[0], FakeTtl);
        assert_eq!(o[1], FakeTtlSplit);
        let mut seen = std::collections::HashSet::new();
        assert!(o.iter().all(|s| seen.insert(*s)), "{o:?}");
        assert_eq!(o.len(), StrategyId::all().len());
        // Without a cached entry the ISP order leads.
        let o = candidate_order(None, Some(KnownIsp::TurkTelekom));
        assert_eq!(&o[..3], &[FakeTtlSplit, FakeTtl, FakeBadSum]);
        let o = candidate_order(None, None);
        assert_eq!(o.len(), StrategyId::all().len());
    }

    #[test]
    fn unknown_isp_order_starts_with_the_decoys() {
        assert_eq!(
            candidate_order(None, None),
            vec![
                FakeTtlSplit,
                FakeTtl,
                FakeBadSum,
                Split1,
                Disorder,
                SplitSni,
                Overlap,
                FakeSeq,
                OverlapReversed,
                FakeCopy
            ]
        );
    }

    #[test]
    fn new_methods_are_the_last_resort() {
        // They open everything, but a known one opens something.
        let cfg = cfg(&["a.example", "b.example"]);
        let net = Net {
            needs: vec![
                ("a.example", vec![Split1, Overlap]),
                ("b.example", vec![Overlap]),
            ],
            ..Net::default()
        };
        let r = select(&cfg, net, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(Split1));
        assert!(!r.w.lock().unwrap().set_strategy_calls.contains(&Overlap));
        // Nothing known helps: all of them are tried first.
        let r = go(blocked(&[OverlapReversed, FakeCopy]));
        assert_eq!(r.outcome, SelectOutcome::Chosen(OverlapReversed));
        let calls = r.w.lock().unwrap().set_strategy_calls.clone();
        assert_eq!(calls[6..], [Overlap, FakeSeq, OverlapReversed]);
        // The next connection uses it at once; a new search asks the known ones first.
        let again = run_with(blocked(&[OverlapReversed]), r.cache, Arc::new(AtomicBool::new(false)), None);
        assert_eq!(again.w.lock().unwrap().set_strategy_calls, [OverlapReversed]);
        assert_eq!(candidate_order(Some(OverlapReversed), None), candidate_order(None, None));
        // Of several new ones the best counts, not the first that helps a little.
        let net = Net {
            needs: vec![
                ("a.example", vec![Overlap, OverlapReversed]),
                ("b.example", vec![OverlapReversed]),
            ],
            ..Net::default()
        };
        let r = select(&cfg, net, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(OverlapReversed));
        // One that breaks an ordinary site is no resort.
        let mut net = blocked(&[OverlapReversed, FakeCopy]);
        net.breaks_example = vec![OverlapReversed];
        assert_eq!(go(net).outcome, SelectOutcome::Chosen(FakeCopy));
    }

    #[test]
    fn select_picks_first_working() {
        let r = go(blocked(&[FakeTtl, Disorder]));
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let w = r.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls, vec![FakeTtlSplit, FakeTtl]);
        assert!(!w.paused);
        assert_eq!(r.cache.get(NET).unwrap().strategy, FakeTtl);
        assert_eq!(r.cache.get(NET).unwrap().isp_asn, Some(13335));
    }

    #[test]
    fn cached_strategy_is_tried_first_without_baseline() {
        let r = run_with(
            blocked(&[FakeTtl]),
            remembers(FakeTtl),
            Arc::new(AtomicBool::new(false)),
            None,
        );
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let w = r.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls, vec![FakeTtl]);
        assert!(
            !w.pause_calls.contains(&true),
            "no baseline when cache hits"
        );
        assert!(r.sites.iter().all(|s| s.id.is_some()
            && s.measurement == Some(MeasurementStage::Dpi {
                strategy: FakeTtl,
                secure_dns: true,
            })));
    }

    #[test]
    fn legacy_cache_records_get_the_current_site_identity() {
        let mut cache = remembers(FakeTtl);
        let mut entry = cache.get(NET).unwrap().clone();
        for site in &mut entry.sites {
            site.id = None;
            site.measurement = None;
        }
        assert!(cache.put(NET, entry));
        let r = select(&Config::default(), blocked(&[FakeTtl]), cache);
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        assert!(!r.w.lock().unwrap().pause_calls.contains(&true));
        assert_eq!(r.sites.iter().filter_map(|s| s.id.clone()).collect::<Vec<_>>(),
            sites::exam(&Config::default()).into_iter().map(|s| s.id).collect::<Vec<_>>());
    }

    #[test]
    fn a_cache_missing_one_site_is_only_a_strategy_hint() {
        let mut cache = remembers(FakeTtl);
        let mut entry = cache.get(NET).unwrap().clone();
        entry.sites.pop();
        assert!(cache.put(NET, entry));
        let r = select(&Config::default(), blocked(&[FakeTtl]), cache);
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        assert!(r.w.lock().unwrap().pause_calls.contains(&true));
        assert_eq!(r.sites.len(), sites::prefilled().len());
    }

    #[test]
    fn broken_strategy_skipped() {
        let mut net = blocked(&[FakeTtl]);
        net.broken = vec![FakeTtlSplit];
        let r = go(net);
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let w = r.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls, vec![FakeTtlSplit, FakeTtl]);
        assert!(!w.paused);
    }

    #[test]
    fn a_strategy_that_breaks_one_control_host_is_skipped() {
        // fake-ttl-split and fake-ttl both unblock the targets, but fake-ttl-split breaks example.com: the
        // other control host still answers, which used to hide it.
        let mut net = blocked(&[FakeTtlSplit, FakeTtl]);
        net.breaks_example = vec![FakeTtlSplit];
        let r = go(net);
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let w = r.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls, vec![FakeTtlSplit, FakeTtl]);
        assert!(!w.paused);
        assert_eq!(r.cache.get(NET).unwrap().strategy, FakeTtl);
    }

    #[test]
    fn no_strategy_is_chosen_when_every_working_one_breaks_a_control_host() {
        let mut net = blocked(&[SplitSni, Disorder]);
        net.breaks_example = vec![SplitSni, Disorder];
        let r = go(net);
        assert_eq!(r.outcome, SelectOutcome::NoneWorks);
        assert!(r.cache.get(NET).is_none());
        assert!(r.w.lock().unwrap().paused);
    }

    #[test]
    fn a_cached_strategy_that_breaks_a_control_host_is_not_kept() {
        // No baseline for the cached try: the failed control host is asked again with the engine
        // paused, and it answers there, so the cached strategy is dropped.
        let mut net = blocked(&[FakeTtlSplit, FakeTtl]);
        net.breaks_example = vec![FakeTtlSplit];
        let r = run_with(
            net,
            remembers(FakeTtlSplit),
            Arc::new(AtomicBool::new(false)),
            None,
        );
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let w = r.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls, vec![FakeTtlSplit, FakeTtlSplit, FakeTtl]);
        assert!(!w.paused);
        assert_eq!(r.cache.get(NET).unwrap().strategy, FakeTtl);
    }

    #[test]
    fn a_cached_strategy_is_kept_when_the_failed_control_host_is_dead_anyway() {
        // The control host is dead with and without the strategy: not held against it. The
        // engine is paused for the question and runs again afterwards.
        struct DeadExample;
        impl Prober for DeadExample {
            fn probe(&self, host: &str, _t: Duration) -> ProbeResult {
                if host == "example.com" {
                    ProbeResult::Timeout
                } else {
                    ProbeResult::Ok
                }
            }
            fn probe_large(&self, host: &str, t: Duration) -> ProbeResult {
                self.probe(host, t)
            }
        }
        let w: Shared = Arc::new(Mutex::new(World::default()));
        let mut eng = MockEngine {
            w: w.clone(),
            cancel_after_sets: None,
        };
        let (cfg, isp, cancel) = (Config::default(), isp(), AtomicBool::new(false));
        let out = run(
            &mut eng,
            &DeadExample,
            &ask(&cfg, &isp, NET, &cancel),
            &mut remembers(SplitSni),
        );
        assert_eq!(out.outcome, SelectOutcome::Chosen(SplitSni));
        let w = w.lock().unwrap();
        assert_eq!(
            w.pause_calls,
            vec![false, true, false],
            "one paused question"
        );
        assert!(!w.paused);
    }
    #[test]
    fn not_blocked_is_not_cached() {
        let r = go(Net::default());
        assert_eq!(r.outcome, SelectOutcome::NotBlocked);
        assert_eq!(r.cache.len(), 0);
        let w = r.w.lock().unwrap();
        assert_eq!(w.strategy, None);
        assert!(w.paused);
    }

    #[test]
    fn offline_at_baseline_keeps_pass_through() {
        let r = go(Net {
            offline: true,
            ..Net::default()
        });
        assert_eq!(r.outcome, SelectOutcome::Offline);
        let w = r.w.lock().unwrap();
        assert!(w.paused);
        assert_eq!(w.strategy, None);
        drop(w);
        assert_eq!(r.cache.len(), 0);
    }

    #[test]
    fn offline_mid_run() {
        let mut net = blocked(&[FakeTtl]);
        net.down_after_sets = Some(1);
        let r = go(net);
        assert_eq!(r.outcome, SelectOutcome::Offline);
        let w = r.w.lock().unwrap();
        assert!(w.paused);
        assert_eq!(w.strategy, Some(FakeTtlSplit));
        assert_eq!(
            w.set_strategy_calls.len(),
            1,
            "stopped at the first Broken, then restored"
        );
        assert_eq!(r.cache.len(), 0);
    }

    #[test]
    fn none_works_keeps_cache() {
        let r = run_with(
            blocked(&[]),
            remembers(FakeTtl),
            Arc::new(AtomicBool::new(false)),
            None,
        );
        assert_eq!(r.outcome, SelectOutcome::NoneWorks);
        assert_eq!(
            r.cache.get(NET).map(|e| e.strategy),
            Some(FakeTtl),
            "a target outage must not erase a good strategy"
        );
        let w = r.w.lock().unwrap();
        assert!(w.paused);
    }

    #[test]
    fn cancel_stops_early() {
        // Cancelled before anything happened.
        let r = run_with(
            blocked(&[FakeTtl]),
            Cache::in_memory(),
            Arc::new(AtomicBool::new(true)),
            None,
        );
        assert_eq!(r.outcome, SelectOutcome::Cancelled);
        assert!(r.w.lock().unwrap().set_strategy_calls.is_empty());
        // Cancelled after the second candidate was set.
        let r = run_with(
            blocked(&[SplitSni]),
            Cache::in_memory(),
            Arc::new(AtomicBool::new(false)),
            Some(2),
        );
        assert_eq!(r.outcome, SelectOutcome::Cancelled);
        let w = r.w.lock().unwrap();
        assert!(
            w.set_strategy_calls.len() <= 3,
            "{:?}",
            w.set_strategy_calls
        );
        assert!(w.paused);
        assert_eq!(r.cache.len(), 0);
    }

    #[test]
    fn only_chosen_strategy_is_active() {
        let cases: Vec<(&str, Net, bool)> = vec![
            ("chosen", blocked(&[Disorder]), false),
            ("not blocked", Net::default(), true),
            ("none works", blocked(&[]), true),
            (
                "broken then none",
                Net {
                    broken: vec![Split1, Disorder],
                    ..blocked(&[])
                },
                true,
            ),
            (
                "offline",
                Net {
                    offline: true,
                    ..Net::default()
                },
                true,
            ),
        ];
        for (name, net, paused_at_end) in cases {
            let r = go(net);
            let paused = r.w.lock().unwrap().paused;
            assert_eq!(paused, paused_at_end, "{name}: {:?}", r.outcome);
        }
    }

    #[test]
    fn unknown_netid_is_never_cached() {
        let w: Shared = Arc::new(Mutex::new(World::default()));
        let mut eng = MockEngine {
            w: w.clone(),
            cancel_after_sets: None,
        };
        let prober = MockProber {
            w,
            net: blocked(&[Disorder]),
        };
        let mut cache = Cache::in_memory();
        let (cfg, isp, cancel) = (Config::default(), isp(), AtomicBool::new(false));
        let o = run(
            &mut eng,
            &prober,
            &ask(&cfg, &isp, "unknown", &cancel),
            &mut cache,
        );
        assert_eq!(o.outcome, SelectOutcome::Chosen(Disorder));
        assert_eq!(cache.len(), 0);
    }

    // ---- the user's list is the exam ----

    use SiteState::*;

    #[test]
    fn the_strategy_that_opens_the_most_sites_wins() {
        let cfg = cfg(&["a.example", "b.example", "c.example"]);
        let net = Net {
            needs: vec![
                ("a.example", vec![FakeTtlSplit, Disorder]),
                ("b.example", vec![FakeTtl, Disorder]),
                ("c.example", vec![Split1]),
            ],
            ..Net::default()
        };
        let r = select(&cfg, net.clone(), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(Disorder));
        let w = r.w.lock().unwrap();
        assert_eq!((w.strategy, w.paused), (Some(Disorder), false));
        drop(w);
        assert_eq!(
            ["a.example", "b.example", "c.example"].map(|h| r.state(h)),
            [Opened, Opened, NotOpened]
        );
        assert_eq!(watched(&r.sites), ["a.example", "b.example"]);
        // The next connection asks only those, so the closed one starts no new search.
        let again = select(&cfg, net.clone(), r.cache);
        assert_eq!(again.outcome, SelectOutcome::Chosen(Disorder));
        assert_eq!(again.sites, r.sites);
        let w = again.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls, [Disorder]);
        assert!(!w.pause_calls.contains(&true) && !w.asked.contains("c.example"));
        drop(w);
        // A day later it gets another chance.
        let mut cache = again.cache;
        let mut e = cache.get(NET).unwrap().clone();
        e.searched_at -= TRY_AGAIN_SECS + 1;
        cache.put(NET, e);
        let later = select(&cfg, net, cache);
        assert!(later.w.lock().unwrap().asked.contains("c.example"));
        // Of two equal ones the first in the order wins.
        let net = Net {
            needs: vec![
                ("a.example", vec![FakeTtl]),
                ("b.example", vec![Disorder]),
                ("c.example", vec![]),
            ],
            ..Net::default()
        };
        let r = select(&cfg, net, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        assert_eq!(r.w.lock().unwrap().strategy, Some(FakeTtl));
    }

    #[test]
    fn a_site_that_cannot_be_reached_is_left_out() {
        let cfg = cfg(&["a.example", "dead.example"]);
        let net = |dead: &[&'static str]| Net {
            dead: dead.to_vec(),
            ..blocked(&[Disorder])
        };
        let both = ["dead.example", "www.dead.example"];
        let r = select(&cfg, net(&both), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(Disorder));
        assert_eq!(r.state("dead.example"), Unjudged);
        assert_eq!(watched(&r.sites), ["a.example"]);
        // Still so on the next connection, so it is asked again later.
        let again = select(&cfg, net(&both), r.cache);
        assert_eq!(again.state("dead.example"), Unjudged);
        assert!(!again.w.lock().unwrap().pause_calls.contains(&true));
        // It answers only as www: judged by that name.
        let r = select(&cfg, net(&["dead.example"]), Cache::in_memory());
        assert_eq!(r.state("www.dead.example"), Opened);
        let again = select(&cfg, net(&["dead.example"]), r.cache);
        assert_eq!(again.state("www.dead.example"), Opened);
        // Nothing on the list can be reached: not the same as "not blocked".
        let only_dead = super::tests::cfg(&["dead.example"]);
        let r = select(&only_dead, net(&both), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::NoneWorks);
        assert!(r.w.lock().unwrap().paused);
    }

    #[test]
    fn an_unreachable_member_never_makes_a_multi_host_site_fully_open() {
        let cfg = Config::default();
        let net = Net {
            dead: vec!["gateway.discord.gg", "www.gateway.discord.gg"],
            ..blocked(&[Disorder])
        };
        let r = select(&cfg, net.clone(), Cache::in_memory());
        let discord = r.sites.iter().find(|s| s.name == "Discord").unwrap();
        assert_eq!(discord.probes, ["discord.com", "gateway.discord.gg"]);
        assert_eq!(discord.hosts, discord.probes);
        assert_eq!(discord.state, Partial);
        assert_eq!(discord.open_hosts, ["discord.com"]);
        assert_eq!(discord.unjudged_hosts, ["gateway.discord.gg"]);
        assert!(!r.cache.get(NET).unwrap().complete);
        // No other strategy could do better, so none was tried after it.
        assert_eq!(r.w.lock().unwrap().set_strategy_calls.last(), Some(&Disorder));
        assert!(r.w.lock().unwrap().set_strategy_calls.len() < candidate_order(None, None).len());
        let again = select(&cfg, net, r.cache);
        assert_eq!(again.sites, r.sites);
    }

    /// Run on `cache`; returns whether the cached strategy was taken without a new search.
    fn recalled(cache: &mut Cache, isp: &IspInfo, now: u64, same_network: bool) -> bool {
        let (cfg, cancel, w) = (Config::default(), AtomicBool::new(false), Shared::default());
        let mut eng = MockEngine { w: w.clone(), cancel_after_sets: None };
        let ask = Ask { now, same_network: &|| same_network, ..ask(&cfg, isp, NET, &cancel) };
        let found = run(&mut eng, &MockProber { w: w.clone(), net: blocked(&[Disorder]) }, &ask, cache);
        assert_eq!(found.outcome, SelectOutcome::Chosen(Disorder));
        let searched = w.lock().unwrap().pause_calls.contains(&true);
        !searched
    }

    #[test]
    fn a_failed_look_at_the_provider_keeps_the_cache() {
        let nobody = IspInfo { asn: 0, org: String::new(), known: None, https_asn: false };
        let mut cache = remembers(Disorder);
        assert!(recalled(&mut cache, &nobody, crate::auto::cache::now_secs(), true));
    }

    #[test]
    fn a_result_is_not_stored_for_a_network_that_was_left() {
        let mut cache = Cache::in_memory();
        assert!(!recalled(&mut cache, &isp(), 5000, false));
        assert_eq!(cache.get(NET), None);
        assert!(!recalled(&mut cache, &isp(), 5000, true));
        assert!(cache.get(NET).is_some());
    }

    #[test]
    fn a_search_from_the_future_is_an_old_one() {
        let mut cache = remembers(Disorder);
        let mut entry = cache.get(NET).unwrap().clone();
        (entry.complete, entry.searched_at) = (false, 10_000_000);
        cache.put(NET, entry);
        assert!(!recalled(&mut cache, &isp(), 9_000_000, true), "measured anew");
        assert_eq!(cache.get(NET).unwrap().searched_at, 9_000_000);
        assert!(recalled(&mut cache, &isp(), 9_000_100, true));
    }

    #[test]
    fn a_method_must_protect_the_open_member_of_a_blocked_site() {
        let net = Net {
            needs: vec![("discord.com", vec![SplitSni, Disorder])],
            open: vec![("gateway.discord.gg", vec![SplitSni])],
            ..Net::default()
        };
        let r = select(&Config::default(), net, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(Disorder));
        assert_eq!(r.state("discord.com"), Opened);
    }

    #[test]
    fn a_dead_site_does_not_cost_the_cached_strategy() {
        let cfg = cfg(&["a.example", "b.example"]);
        let all = select(&cfg, blocked(&[Disorder]), Cache::in_memory());
        assert_eq!(watched(&all.sites).len(), 2);
        let net = Net {
            dead: vec!["b.example", "www.b.example"],
            ..blocked(&[Disorder])
        };
        let r = select(&cfg, net, all.cache);
        assert_eq!(r.outcome, SelectOutcome::Chosen(Disorder));
        // Re-evaluated after measuring the new baseline.
        assert_eq!(r.w.lock().unwrap().set_strategy_calls, [Disorder, Disorder]);
        assert_eq!(watched(&r.sites), ["a.example"]);
    }

    #[test]
    fn after_a_change_of_the_list_the_cached_strategy_is_only_the_first_candidate() {
        let one = cfg(&["a.example"]);
        let two = cfg(&["a.example", "b.example"]);
        let net = Net {
            needs: vec![
                ("a.example", vec![FakeTtl, Split1]),
                ("b.example", vec![Split1]),
            ],
            ..Net::default()
        };
        let r = select(&one, net.clone(), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let r = select(&two, net, r.cache);
        assert_eq!(r.outcome, SelectOutcome::Chosen(Split1));
        let w = r.w.lock().unwrap();
        assert_eq!(w.set_strategy_calls[0], FakeTtl);
        assert!(w.pause_calls[0], "measured anew");
    }

    #[test]
    fn failed_partial_cache_measures_every_judged_site_again() {
        let cfg = cfg(&["a.example", "b.example", "c.example"]);
        let initial = Net {
            needs: vec![
                ("a.example", vec![FakeTtl]),
                ("b.example", vec![FakeTtl]),
                ("c.example", vec![]),
            ],
            ..Net::default()
        };
        let r = select(&cfg, initial, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        let changed = Net {
            needs: vec![
                ("a.example", vec![]),
                ("b.example", vec![FakeTtl]),
                ("c.example", vec![FakeTtl]),
            ],
            ..Net::default()
        };
        let r = select(&cfg, changed, r.cache);
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        assert_eq!(r.state("c.example"), SiteState::Opened);
        assert_eq!(r.state("a.example"), SiteState::NotOpened);
    }

    #[test]
    fn changed_engine_options_require_a_new_baseline() {
        let mut cfg = cfg(&["a.example"]);
        let net = blocked(&[Disorder]);
        let r = select(&cfg, net.clone(), Cache::in_memory());
        cfg.quic_block = !cfg.quic_block;
        let r = select(&cfg, net, r.cache);
        assert_eq!(r.outcome, SelectOutcome::Chosen(Disorder));
        assert!(r.w.lock().unwrap().pause_calls.contains(&true));
    }

    #[test]
    fn a_strategy_must_not_break_a_site_that_is_open() {
        let cfg = cfg(&["a.example", "open.example"]);
        let net = Net {
            needs: vec![("a.example", vec![SplitSni, FakeTtl])],
            open: vec![("open.example", vec![SplitSni])],
            ..Net::default()
        };
        let r = select(&cfg, net, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(FakeTtl));
        assert_eq!(r.state("open.example"), Open);
        // One that dies by itself meanwhile is not held against anyone.
        let net = Net {
            needs: vec![("a.example", vec![SplitSni])],
            open: vec![("open.example", vec![])],
            dies: vec!["open.example"],
            ..Net::default()
        };
        let r = select(&cfg, net, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(SplitSni));
        assert_eq!(r.state("open.example"), Unjudged);
    }

    #[test]
    fn an_empty_list_needs_no_strategy() {
        let r = select(&cfg(&[]), blocked(&[]), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::NotBlocked);
        assert!(r.sites.is_empty() && r.w.lock().unwrap().paused);
        let offline = Net {
            offline: true,
            ..Net::default()
        };
        let r = select(&cfg(&[]), offline, Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Offline);
    }

    #[test]
    fn every_site_is_examined_and_cached() {
        let names: Vec<String> = (0..225).map(|i| format!("s{i}.example")).collect();
        let mut c = Config::default();
        for n in &names {
            sites::add(&mut c.sites, n).unwrap();
        }
        let r = select(&c, blocked(&[Disorder]), Cache::in_memory());
        assert_eq!(r.outcome, SelectOutcome::Chosen(Disorder));
        assert_eq!(r.sites.len(), names.len() + sites::prefilled().len());
        assert_eq!(r.sites.iter().filter(|s| s.own).count(), names.len());
        assert!(r.sites.iter().all(|s| s.state == Opened));
        let again = select(&c, blocked(&[Disorder]), r.cache);
        assert_eq!(again.sites, r.sites);
    }

    #[test]
    fn a_manual_strategy_is_judged_but_never_replaced() {
        let one = |net: Net, s| {
            let w: Shared = Arc::default();
            let mut eng = MockEngine {
                w: w.clone(),
                cancel_after_sets: None,
            };
            let (cfg, isp) = (cfg(&["a.example", "b.example"]), isp());
            let cancel = AtomicBool::new(false);
            let prober = MockProber { w: w.clone(), net };
            let r = judge(&mut eng, &prober, &ask(&cfg, &isp, NET, &cancel), s);
            assert!(w.lock().unwrap().set_strategy_calls.iter().all(|x| *x == s));
            assert!(!w.lock().unwrap().paused);
            r.outcome
        };
        let half = Net {
            needs: vec![("a.example", vec![FakeTtl]), ("b.example", vec![])],
            ..Net::default()
        };
        assert_eq!(one(half.clone(), FakeTtl), SelectOutcome::Chosen(FakeTtl));
        assert_eq!(one(half, Disorder), SelectOutcome::NoneWorks);
        assert_eq!(
            one(Net::default(), Disorder),
            SelectOutcome::Chosen(Disorder)
        );
        let breaks = Net {
            broken: vec![Disorder],
            ..Net::default()
        };
        assert_eq!(one(breaks, Disorder), SelectOutcome::NoneWorks);
        let offline = Net {
            offline: true,
            ..Net::default()
        };
        assert_eq!(one(offline, Disorder), SelectOutcome::Offline);
    }

    /// Small lists complete within the expected probe rounds.
    #[test]
    fn the_worst_case_stays_within_the_time_bound() {
        let (t, s) = (Duration::from_millis(60), Duration::from_millis(10));
        let mut c = Config::default();
        for i in 0..20 {
            sites::add(&mut c.sites, &format!("s{i}.example")).unwrap();
        }
        // The cached strategy fails, then every other one breaks a control host, and the other
        // control host is dead, so each paused question needs its second round too.
        let mut cache = select(&c, blocked(&[FakeTtl]), Cache::in_memory()).cache;
        let net = Net {
            timeout: t,
            breaks_example: StrategyId::all().to_vec(),
            dead: vec!["www.microsoft.com"],
            ..blocked(&[])
        };
        let w: Shared = Arc::default();
        let mut eng = MockEngine {
            w: w.clone(),
            cancel_after_sets: None,
        };
        let (isp, cancel) = (isp(), AtomicBool::new(false));
        let mut ask = ask(&c, &isp, NET, &cancel);
        (ask.timeout, ask.settle) = (t, s);
        let start = std::time::Instant::now();
        let r = run(&mut eng, &MockProber { w, net }, &ask, &mut cache);
        let took = start.elapsed();
        assert_eq!(r.outcome, SelectOutcome::NoneWorks);
        let bound = 21 * (s + 2 * t) + s + t;
        // Some room for a busy machine.
        assert!(took < bound * 2, "{took:?}, bound {bound:?}");
        assert!(took > bound * 3 / 4, "{took:?}: not the worst case");
    }
}
