//! Diagnostics report (`--diag`): one plain text file a tester can send back.
//!
//! The report says what this PC and network do: Windows build, driver, ISP, whether the system
//! resolver and secure DNS agree, and which strategy gets through (a matrix of every strategy
//! against every probe host, run on a real engine in the current mode). Everything the tester
//! might not want to share is masked by [`redact`]; the DNS check section is exempt because the
//! address the ISP answers with is exactly the evidence we need.
//!
//! # Safety properties
//!
//! * No cache, no config and no `select::run`: the matrix only calls `set_options` on its own
//!   engine, so nothing saved changes ([`recommend`] reads the matrix, it does not select).
//! * Everything is stopped at the end (the engine is dropped before the report is written).
//! * Time: the DNS comparisons and each matrix row run bounded batches of hosts, stopping
//!   before the next batch would exceed the budget ([`Deps::budget`], 100 s). Unmeasured
//!   hosts and rows are identified in the report.
//! * The DNS check runs before the engine starts, so the system resolver is not intercepted.
//!
//! The environment (system calls, network, engine) comes in through [`Env`], so the whole flow is
//! tested with mocks.

use crate::auto::probe::{control_list, NetProber, Prober};
use crate::auto::select::candidate_order;
use crate::cli::ProbeResult;
use crate::config::{Config, DnsChoice, Mode, StrategyChoice};
use crate::dns::doh::DohClient;
use crate::dns::intercept::DnsStats;
use crate::engine::{Engine, EngineOptions, StatsSnapshot, StrategyId};
use crate::net::isp::{self, IspInfo};
use crate::platform::driver::{self, DriverError};
use crate::platform::paths;
use crate::sites;
use anyhow::{Context, Result};
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Reports kept in the reports folder (the newest ones).
pub const KEEP_REPORTS: usize = 10;
/// Lines of the log copied into the report.
pub const LOG_LINES: usize = 200;
/// Hard time budget for the whole run; later matrix rows are skipped after it.
pub const BUDGET: Duration = Duration::from_secs(100);
/// Longest wait for the system resolver in the DNS check.
const SYSTEM_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// At most this many DNS comparisons or paired TLS probes run at once.
const HOSTS_PER_BATCH: usize = 16;
/// File name prefix and suffix of a report.
const PREFIX: &str = "karasu-diag-";
const SUFFIX: &str = ".txt";

// ---------------------------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------------------------

/// Names that must not appear in a report: the computer and the Windows user.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub computer: Option<String>,
    pub user: Option<String>,
}

impl Names {
    pub fn from_env() -> Names {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Names {
            computer: get("COMPUTERNAME"),
            user: get("USERNAME"),
        }
    }
}

/// Mask what a tester would not want to share: profile paths, the computer and user name, IPv4
/// and IPv6 addresses, MAC addresses, 16-digit network ids and URLs (a custom DoH URL can carry a
/// token). Pure except that the names come from the environment; see [`redact_with`].
pub fn redact(text: &str) -> String {
    redact_with(text, &Names::from_env())
}

/// [`redact`] with explicit names (tests).
pub fn redact_with(text: &str, names: &Names) -> String {
    let mut s = rewrite(text, url_at);
    s = rewrite(&s, user_path_at);
    for (name, label) in [(&names.computer, "<computer>"), (&names.user, "<user>")] {
        if let Some(n) = name
            .as_deref()
            .map(str::trim)
            .filter(|n| n.chars().count() >= 3)
        {
            let needle: Vec<char> = n.chars().map(lower).collect();
            s = rewrite(&s, |c, i| name_at(c, i, &needle, label));
        }
    }
    s = rewrite(&s, mac_at);
    s = rewrite(&s, netid_at);
    s = rewrite(&s, ipv6_at);
    rewrite(&s, ipv4_at)
}

/// Scan `text`; where `f(chars, i)` returns `(consumed, replacement)` put the replacement there.
fn rewrite(text: &str, f: impl Fn(&[char], usize) -> Option<(usize, String)>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        match f(&chars, i) {
            Some((n, rep)) if n > 0 => {
                out.push_str(&rep);
                i += n;
            }
            _ => {
                out.push(chars[i]);
                i += 1;
            }
        }
    }
    out
}

fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn before(c: &[char], i: usize) -> Option<char> {
    i.checked_sub(1).map(|k| c[k])
}

fn starts_ci(c: &[char], i: usize, pat: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    c.len() >= i + p.len()
        && c[i..i + p.len()]
            .iter()
            .zip(&p)
            .all(|(a, b)| lower(*a) == *b)
}

fn url_at(c: &[char], i: usize) -> Option<(usize, String)> {
    if before(c, i).is_some_and(is_word) {
        return None;
    }
    let scheme = if starts_ci(c, i, "https://") {
        8
    } else if starts_ci(c, i, "http://") {
        7
    } else {
        return None;
    };
    let mut j = i + scheme;
    while j < c.len() && !c[j].is_whitespace() && !"\"'<>)".contains(c[j]) {
        j += 1;
    }
    while j > i + scheme && ".,;:!?".contains(c[j - 1]) {
        j -= 1;
    }
    (j > i + scheme).then(|| (j - i, "<url>".to_owned()))
}

/// `X:\Users\name` or `X:/Users/name` -> `X:\Users\<user>` (the separators found are kept).
fn user_path_at(c: &[char], i: usize) -> Option<(usize, String)> {
    if !c[i].is_ascii_alphabetic() || before(c, i).is_some_and(is_word) {
        return None;
    }
    if c.get(i + 1) != Some(&':') || !matches!(c.get(i + 2), Some('\\' | '/')) {
        return None;
    }
    if !starts_ci(c, i + 3, "users") || !matches!(c.get(i + 8), Some('\\' | '/')) {
        return None;
    }
    let start = i + 9;
    let mut j = start;
    while j < c.len() && !c[j].is_whitespace() && !"\\/\"'<>|*?:".contains(c[j]) {
        j += 1;
    }
    if j == start {
        return None;
    }
    let prefix: String = c[i..start].iter().collect();
    Some((j - i, format!("{prefix}<user>")))
}

fn name_at(c: &[char], i: usize, needle: &[char], label: &str) -> Option<(usize, String)> {
    let end = i + needle.len();
    if end > c.len() || before(c, i).is_some_and(is_word) || c.get(end).is_some_and(|x| is_word(*x))
    {
        return None;
    }
    c[i..end]
        .iter()
        .zip(needle)
        .all(|(a, b)| lower(*a) == *b)
        .then(|| (needle.len(), label.to_owned()))
}

fn mac_at(c: &[char], i: usize) -> Option<(usize, String)> {
    if before(c, i).is_some_and(is_word)
        || c.len() < i + 17
        || c.get(i + 17).is_some_and(|x| is_word(*x))
    {
        return None;
    }
    let sep = c[i + 2];
    if sep != ':' && sep != '-' {
        return None;
    }
    for k in 0..6 {
        let p = i + 3 * k;
        if !c[p].is_ascii_hexdigit() || !c[p + 1].is_ascii_hexdigit() {
            return None;
        }
        if k < 5 && c[p + 2] != sep {
            return None;
        }
    }
    Some((17, "<mac>".to_owned()))
}

fn netid_at(c: &[char], i: usize) -> Option<(usize, String)> {
    if before(c, i).is_some_and(is_word) || c.len() < i + 16 {
        return None;
    }
    if !c[i..i + 16].iter().all(char::is_ascii_hexdigit)
        || c.get(i + 16).is_some_and(|x| is_word(*x))
    {
        return None;
    }
    Some((16, "<netid>".to_owned()))
}

fn ipv6_at(c: &[char], i: usize) -> Option<(usize, String)> {
    let run_char = |x: char| x.is_ascii_hexdigit() || x == ':' || x == '.';
    if !run_char(c[i]) || before(c, i).is_some_and(|p| is_word(p) || run_char(p)) {
        return None;
    }
    let mut j = i;
    while j < c.len() && run_char(c[j]) {
        j += 1;
    }
    // The longest candidate that parses: the whole run, or the run without trailing `.` / `:`.
    let mut end = j;
    loop {
        let text: String = c[i..end].iter().collect();
        if text.matches(':').count() >= 2 && text.parse::<std::net::Ipv6Addr>().is_ok() {
            let mut k = end;
            if c.get(k) == Some(&'%') {
                k += 1;
                while k < c.len() && c[k].is_alphanumeric() {
                    k += 1;
                }
            }
            if c.get(k).is_some_and(|x| is_word(*x)) {
                return None;
            }
            return Some((k - i, "<ip>".to_owned()));
        }
        if end > i && (c[end - 1] == '.' || c[end - 1] == ':') {
            end -= 1;
        } else {
            return None;
        }
    }
}

fn ipv4_at(c: &[char], i: usize) -> Option<(usize, String)> {
    if !c[i].is_ascii_digit() {
        return None;
    }
    if let Some(p) = before(c, i) {
        let dotted = p == '.' && i >= 2 && c[i - 2].is_ascii_digit();
        if is_word(p) || dotted {
            return None;
        }
    }
    let mut j = i;
    for k in 0..4 {
        let start = j;
        while j < c.len() && c[j].is_ascii_digit() && j - start < 4 {
            j += 1;
        }
        let n = j - start;
        if n == 0 || n > 3 {
            return None;
        }
        let value: u32 = c[start..j].iter().collect::<String>().parse().ok()?;
        if value > 255 {
            return None;
        }
        if k < 3 {
            if c.get(j) != Some(&'.') {
                return None;
            }
            j += 1;
        }
    }
    // Not the head of a longer dotted number (`1.2.3.4.5`), and not glued to a word.
    let next = c.get(j).copied();
    let more = next == Some('.') && c.get(j + 1).is_some_and(char::is_ascii_digit);
    if more || next.is_some_and(is_word) {
        return None;
    }
    Some((j - i, "<ip>".to_owned()))
}

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

/// Delete the oldest reports so that at most `keep` remain. Only `karasu-diag-*.txt` files are
/// touched; the names sort by time. Returns how many were removed.
pub fn prune_reports(dir: &Path, keep: usize) -> Result<usize> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(PREFIX) && n.ends_with(SUFFIX))
        .collect();
    names.sort();
    names.reverse(); // newest first
    let mut removed = 0;
    for old in names.into_iter().skip(keep) {
        match std::fs::remove_file(dir.join(&old)) {
            Ok(()) => removed += 1,
            Err(e) => tracing::warn!("cannot remove old report {old}: {e}"),
        }
    }
    Ok(removed)
}

/// Write `text` to a new `karasu-diag-<stamp>.txt` in `dir` (never overwrites: a second report in
/// the same second gets `-2`, `-3`, ...).
fn write_report(dir: &Path, stamp: &str, text: &str) -> Result<PathBuf> {
    use std::io::Write;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for n in 1..100 {
        let name = if n == 1 {
            format!("{PREFIX}{stamp}{SUFFIX}")
        } else {
            format!("{PREFIX}{stamp}-{n}{SUFFIX}")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                f.write_all(text.as_bytes())
                    .with_context(|| format!("writing {}", path.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
    }
    anyhow::bail!("too many reports with the same time stamp")
}

/// The last `n` lines of the newest log files in `dir` (oldest first). Reads at most 512 KiB of
/// each file.
pub fn tail_log_lines(dir: &Path, n: usize) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0)); // newest first
    let mut lines: Vec<String> = Vec::new();
    for (_, path) in files {
        if lines.len() >= n {
            break;
        }
        let Some(text) = read_tail(&path, 512 * 1024) else {
            continue;
        };
        let mut part: Vec<String> = text.lines().map(str::to_owned).collect();
        part.append(&mut lines);
        lines = part;
    }
    let skip = lines.len().saturating_sub(n);
    lines.split_off(skip)
}

/// The last `max` bytes of a file as text (a cut first line is dropped).
fn read_tail(path: &Path, max: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let cut = len > max;
    if cut {
        f.seek(SeekFrom::Start(len - max)).ok()?;
    }
    let mut buf = Vec::new();
    f.take(max).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    if cut {
        text.split_once('\n').map(|(_, rest)| rest.to_owned())
    } else {
        Some(text)
    }
}

// ---------------------------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------------------------

/// A running engine used by the matrix. Dropping it stops it.
pub trait DiagEngine {
    fn set_options(&self, opts: EngineOptions);
    fn stats(&self) -> StatsSnapshot;
    fn dns_stats(&self) -> Option<DnsStats>;
}

impl DiagEngine for Engine {
    fn set_options(&self, opts: EngineOptions) {
        Engine::set_options(self, opts);
    }
    fn stats(&self) -> StatsSnapshot {
        Engine::stats(self)
    }
    fn dns_stats(&self) -> Option<DnsStats> {
        Engine::dns_stats(self)
    }
}

/// Everything the report reads from the machine and the network.
pub trait Env: Sync {
    fn windows_version(&self) -> String;
    fn is_elevated(&self) -> bool;
    /// Extract and load the WinDivert driver (the same check as running without arguments).
    fn driver_check(&self) -> std::result::Result<(), DriverError>;
    fn isp(&self, cfg: &Config) -> Result<IspInfo>;
    /// Addresses the system resolver gives for `host` (`None` when it fails or times out).
    fn system_resolve(&self, host: &str, timeout: Duration) -> Option<Vec<IpAddr>>;
    /// IPv4 addresses a built-in DoH provider gives for `host`.
    fn doh_resolve(&self, provider: &DnsChoice, host: &str) -> Result<Vec<IpAddr>>;
    fn prober(&self) -> &dyn Prober;
    fn start_engine(&self, opts: EngineOptions) -> Result<Box<dyn DiagEngine>>;
    fn recent_log_lines(&self, n: usize) -> Vec<String>;
    /// Local time as `YYYYMMDD-HHMMSS`.
    fn timestamp(&self) -> String;
}

/// Inputs of a run.
pub struct Deps {
    pub env: Box<dyn Env>,
    /// Where the report goes (`%ProgramData%\KarasuDPI\reports`).
    pub out_dir: PathBuf,
    /// Per-probe timeout of the matrix.
    pub probe_timeout: Duration,
    /// Wait after changing the engine before probing.
    pub settle: Duration,
    /// Rows that would start after this much time are skipped.
    pub budget: Duration,
    /// Raise it to end the run early: [`run`] returns an error at the next step, with its
    /// engine already stopped and no report written.
    pub cancel: Arc<AtomicBool>,
}

impl Deps {
    /// The real machine.
    pub fn real(probe_timeout: Duration) -> Deps {
        Deps {
            env: Box::new(SystemEnv),
            out_dir: paths::reports_dir(),
            probe_timeout: probe_timeout.min(crate::auto::monitor::PROBE_TIMEOUT),
            settle: crate::auto::select::SETTLE,
            budget: BUDGET,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Deps {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn bail_if_cancelled(&self) -> Result<()> {
        anyhow::ensure!(!self.cancelled(), "cancelled");
        Ok(())
    }
}

/// One step of the run, for a progress display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    /// 1-based number of the step now starting.
    pub step: usize,
    pub total: usize,
    pub message: String,
}

/// The real [`Env`].
pub struct SystemEnv;

impl Env for SystemEnv {
    fn windows_version(&self) -> String {
        // Not from `cmd /C ver`: cmd runs the user's AutoRun command first, with our rights.
        crate::platform::windows_version()
    }

    fn is_elevated(&self) -> bool {
        crate::platform::is_elevated()
    }

    fn driver_check(&self) -> std::result::Result<(), DriverError> {
        driver::ensure_extracted().map_err(|e| DriverError {
            code: None,
            message: format!("cannot prepare the driver files: {e:#}"),
        })?;
        driver::check_load()
    }

    fn isp(&self, cfg: &Config) -> Result<IspInfo> {
        isp::resolve(&cfg.isp, Duration::from_secs(4))
    }

    fn system_resolve(&self, host: &str, timeout: Duration) -> Option<Vec<IpAddr>> {
        let mut ips: Vec<_> = crate::cli::resolve_bounded(host, timeout)?
            .into_iter()
            .map(|addr| addr.ip())
            .collect();
        ips.dedup();
        (!ips.is_empty()).then_some(ips)
    }

    fn doh_resolve(&self, provider: &DnsChoice, host: &str) -> Result<Vec<IpAddr>> {
        use hickory_proto::op::{Message, Query};
        use hickory_proto::rr::{Name, RData, RecordType};
        use std::str::FromStr;
        let client = DohClient::new(provider)?;
        let mut q = Message::query();
        q.metadata.id = 0x4b44;
        q.metadata.recursion_desired = true;
        let name = Name::from_str(&format!("{}.", host.trim_end_matches('.')))
            .with_context(|| format!("bad host name {host:?}"))?;
        q.add_query(Query::query(name, RecordType::A));
        let wire = q.to_vec().context("cannot build the DNS query")?;
        let answer = client.resolve(&wire)?;
        let msg = Message::from_vec(&answer).context("bad DNS answer")?;
        let ips: Vec<IpAddr> = msg
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                _ => None,
            })
            .collect();
        if ips.is_empty() {
            anyhow::bail!("the answer has no IPv4 address");
        }
        Ok(ips)
    }

    fn prober(&self) -> &dyn Prober {
        &NetProber
    }

    fn start_engine(&self, opts: EngineOptions) -> Result<Box<dyn DiagEngine>> {
        Ok(Box::new(Engine::start(opts)?))
    }

    fn recent_log_lines(&self, n: usize) -> Vec<String> {
        tail_log_lines(&paths::logs_dir(), n)
    }

    fn timestamp(&self) -> String {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        let mut t = SYSTEMTIME {
            wYear: 0,
            wMonth: 0,
            wDayOfWeek: 0,
            wDay: 0,
            wHour: 0,
            wMinute: 0,
            wSecond: 0,
            wMilliseconds: 0,
        };
        // SAFETY: `t` is a valid out-pointer for the duration of the call.
        unsafe { GetLocalTime(&mut t) };
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------------------------

/// Do the system resolver and DoH agree about a host?
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsVerdict {
    /// At least one IPv4 address in common.
    Same,
    /// No IPv4 address in common (the ISP may be answering with a block address; a CDN that
    /// rotates addresses can look like this too).
    Different,
    /// One of the two lookups failed.
    Failed { system_ok: bool, doh_ok: bool },
    /// The diagnostic budget was exhausted before the lookup.
    Skipped,
}

/// Compare the two answers. Only IPv4 addresses count (DoH was asked for `A`).
pub fn compare_dns(system: Option<&[IpAddr]>, doh: Option<&[IpAddr]>) -> DnsVerdict {
    let (Some(system), Some(doh)) = (system, doh) else {
        return DnsVerdict::Failed {
            system_ok: system.is_some(),
            doh_ok: doh.is_some(),
        };
    };
    let v4 =
        |s: &[IpAddr]| -> BTreeSet<IpAddr> { s.iter().copied().filter(IpAddr::is_ipv4).collect() };
    if v4(system).intersection(&v4(doh)).next().is_some() {
        DnsVerdict::Same
    } else {
        DnsVerdict::Different
    }
}

#[derive(Debug, Clone)]
struct DnsRow {
    host: String,
    verdict: DnsVerdict,
    /// The system answer, kept only when it differs and the site is not the user's own.
    system: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
struct Reach {
    provider: &'static str,
    choice: DnsChoice,
    outcome: std::result::Result<u128, String>,
}

#[derive(Debug, Clone)]
struct Cell {
    host: String,
    control: bool,
    result: ProbeResult,
    ms: u128,
    /// The large-hello probe (browser-sized hello); `None` for control hosts, which only get the
    /// normal probe.
    large: Option<(ProbeResult, u128)>,
}

#[derive(Debug, Clone)]
enum RowState {
    Probed {
        cells: Vec<Cell>,
        /// Host labels whose probes did not fit in the budget.
        skipped: Vec<String>,
        /// ClientHellos the engine rewrote during this row.
        modified: u64,
    },
    Skipped(String),
}

#[derive(Debug, Clone)]
struct MatrixRow {
    label: String,
    /// `None` for the baseline.
    strategy: Option<StrategyId>,
    state: RowState,
}

impl Cell {
    /// A browser gets through: the normal and the browser-sized hello.
    fn open(&self) -> bool {
        self.result == ProbeResult::Ok && self.large.is_none_or(|(r, _)| r == ProbeResult::Ok)
    }

    /// No method can help here.
    fn unreachable(&self) -> bool {
        self.result.unreachable()
    }
}

impl MatrixRow {
    fn sites(&self) -> Vec<&Cell> {
        match &self.state {
            RowState::Probed { cells, .. } => cells.iter().filter(|c| !c.control).collect(),
            RowState::Skipped(_) => Vec::new(),
        }
    }

    /// How many of the hosts that are blocked without a strategy (`exam`) open here. 0 when the
    /// strategy breaks a control host or a site that is open without it.
    fn score(&self, exam: &Baseline) -> usize {
        let sites: HashSet<&str> = self
            .sites()
            .into_iter()
            .filter(|c| c.open())
            .map(|c| c.host.as_str())
            .collect();
        let open = |label: &String| sites.contains(label.as_str());
        if !self.broken_controls(&exam.controls).is_empty() || !exam.open.iter().all(open) {
            return 0;
        }
        exam.blocked.iter().filter(|l| open(l)).count()
    }

    fn complete(&self) -> bool {
        matches!(&self.state, RowState::Probed { skipped, .. } if skipped.is_empty())
    }

    /// Control hosts that answered in the baseline row (`base`) but not in this one: the
    /// strategy broke them.
    fn broken_controls(&self, base: &[String]) -> Vec<String> {
        match &self.state {
            RowState::Probed { cells, .. } => base
                .iter()
                .filter(|h| {
                    !cells
                        .iter()
                        .any(|c| c.control && &c.host == *h && c.result == ProbeResult::Ok)
                })
                .cloned()
                .collect(),
            RowState::Skipped(_) => Vec::new(),
        }
    }

    /// No control host answered: the strategy broke ordinary traffic, or the network is down.
    fn control_dead(&self) -> bool {
        match &self.state {
            RowState::Probed { cells, .. } => !cells
                .iter()
                .any(|c| c.control && c.result == ProbeResult::Ok),
            RowState::Skipped(_) => false,
        }
    }
}

struct Matrix {
    rows: Vec<MatrixRow>,
    /// Why the matrix did not run at all.
    note: Option<String>,
    stats: Option<(StatsSnapshot, Option<DnsStats>)>,
}

/// What the baseline row (no strategy) showed, by host name as the report writes it.
#[derive(Default)]
struct Baseline {
    /// Control hosts that answered.
    controls: Vec<String>,
    open: Vec<String>,
    /// Sites that can be reached but do not open: what a strategy is for.
    blocked: Vec<String>,
}

impl Matrix {
    /// `None` when the baseline was not measured.
    fn baseline(&self) -> Option<Baseline> {
        let row = self.rows.iter().find(|r| r.strategy.is_none())?;
        if !row.complete() {
            return None;
        }
        let RowState::Probed { cells, .. } = &row.state else {
            return None;
        };
        let names = |which: &dyn Fn(&Cell) -> bool| -> Vec<String> {
            let found = cells.iter().filter(|c| which(c));
            found.map(|c| c.host.clone()).collect()
        };
        Some(Baseline {
            controls: names(&|c| c.control && c.open()),
            open: names(&|c| !c.control && c.open()),
            blocked: names(&|c| !c.control && !c.open() && !c.unreachable()),
        })
    }
}

/// What to tell the tester to use, read from the matrix. Nothing is selected or saved.
fn recommend(m: &Matrix) -> String {
    if m.rows.iter().any(|r| !r.complete()) && m.note.is_none() {
        return "No recommendation: measurements are incomplete (see skipped hosts and rows)."
            .to_owned();
    }
    let Some(base) = m.baseline() else {
        return "No recommendation: the matrix did not run.".to_owned();
    };
    if base.controls.is_empty() {
        return "No recommendation: no control host answered without a strategy, so the network \
                looks offline."
            .to_owned();
    }
    let blocked = base.blocked.len();
    if blocked == 0 {
        return "No strategy needed: every site that can be reached opens without one.".to_owned();
    }
    // The first of the best, in the order tried for this ISP, as Auto does it.
    let mut best: Option<(StrategyId, usize)> = None;
    for row in &m.rows {
        let score = row.score(&base);
        if let Some(s) = row.strategy {
            if score > best.map_or(0, |(_, n)| n) {
                best = Some((s, score));
            }
        }
    }
    match best {
        Some((s, n)) if n == blocked => {
            format!("{s} (the first strategy that opens every blocked site, {n} of {blocked})")
        }
        Some((s, n)) => format!("{s} (opens {n} of {blocked} blocked sites, no other opens more)"),
        None => "None of the strategies opened a blocked site.".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

struct Section {
    title: &'static str,
    body: String,
    /// False for the DNS check: the block address must stay visible.
    mask: bool,
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn dns_label(d: &DnsChoice) -> &'static str {
    match d {
        DnsChoice::Off => "off",
        DnsChoice::Auto => "auto",
        DnsChoice::Cloudflare => "cloudflare",
        DnsChoice::Google => "google",
        DnsChoice::Quad9 => "quad9",
        DnsChoice::Custom(_) => "custom",
    }
}

/// A host of the user's list, and how the report calls it.
struct Asked {
    host: String,
    /// The host itself, or "own site 1" when the user put the site on the list: those names are
    /// private.
    label: String,
    own: bool,
}

/// What is tested: the sites Auto is judged by. Without any, the first prefilled one.
fn asked(cfg: &Config) -> Vec<Asked> {
    let public = |host: String| Asked {
        label: host.clone(),
        host,
        own: false,
    };
    let mut own = 0;
    let mut out = Vec::new();
    for site in sites::exam(cfg) {
        if site.own {
            own += 1;
            out.extend(site.hosts.into_iter().map(|host| Asked {
                host,
                label: format!("own site {own}"),
                own: true,
            }));
        } else {
            out.extend(site.hosts.into_iter().map(public));
        }
    }
    if out.is_empty() {
        out.extend(sites::first_hosts().into_iter().map(public));
    }
    out
}

fn config_summary(cfg: &Config) -> String {
    let strategy = match cfg.strategy {
        StrategyChoice::Auto => "auto".to_owned(),
        StrategyChoice::Manual(s) => format!("manual ({s})"),
    };
    let mode = match cfg.mode {
        Mode::Targeted => "targeted",
        Mode::General => "general",
    };
    format!(
        "Mode:        {mode}\nStrategy:    {strategy}\nSecure DNS:  {}\nQUIC block:  {}\nUDP fake:    {} (experimental)\nSites:       {}, {} of them own (names not shown)\nControl hosts: {}\n",
        dns_label(&cfg.dns),
        if cfg.quic_block { "on" } else { "off" },
        if cfg.udp_fake { "on" } else { "off" },
        cfg.sites.len(),
        sites::own_count(cfg),
        cfg.control_hosts.join(", "),
    )
}

fn system_section(env: &dyn Env, driver: &std::result::Result<(), DriverError>) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "App version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(s, "Windows:     {}", env.windows_version());
    let _ = writeln!(s, "Elevated:    {}", yes_no(env.is_elevated()));
    match driver {
        Ok(()) => {
            let _ = writeln!(s, "Driver:      OK (WinDivert loaded)");
        }
        Err(e) => {
            let code = e.code.map_or_else(|| "none".to_owned(), |c| c.to_string());
            let _ = writeln!(s, "Driver:      FAILED: {} (Win32 error {code})", e.message);
        }
    }
    s
}

fn isp_section(r: &Result<IspInfo>) -> String {
    match r {
        Ok(i) => {
            let known = i
                .known
                .map_or_else(|| "none".to_owned(), |k| format!("{k:?}"));
            format!(
                "ISP:         {}\nASN:         AS{}\nKnown ISP:   {known}\nSource:      {}\n",
                if i.org.is_empty() { "unknown" } else { &i.org },
                i.asn,
                if i.trusted {
                    "https"
                } else {
                    "secondary HTTPS provider (ordering only)"
                }
            )
        }
        Err(e) => format!("ISP detection failed: {e:#}\n"),
    }
}

fn reach_section(rows: &[Reach]) -> String {
    let mut s = String::new();
    for r in rows {
        match &r.outcome {
            Ok(ms) => {
                let _ = writeln!(s, "{:<11} reachable, {ms} ms", r.provider);
            }
            Err(e) => {
                let _ = writeln!(s, "{:<11} FAILED: {e}", r.provider);
            }
        }
    }
    s
}

fn dns_section(provider: Option<&str>, rows: &[DnsRow]) -> String {
    let mut s = String::new();
    match provider {
        Some(p) => {
            let _ = writeln!(s, "Compared with secure DNS ({p}). A different answer can be the ISP's block address; a CDN that rotates addresses can also look different.");
        }
        None => {
            let _ = writeln!(
                s,
                "No secure DNS provider was reachable, so nothing could be compared."
            );
        }
    }
    for r in rows {
        match &r.verdict {
            DnsVerdict::Same => {
                let _ = writeln!(s, "{:<28} same", r.host);
            }
            DnsVerdict::Different if r.system.is_empty() => {
                let _ = writeln!(s, "{:<28} different", r.host);
            }
            DnsVerdict::Different => {
                let list: Vec<String> = r.system.iter().map(ToString::to_string).collect();
                let _ = writeln!(
                    s,
                    "{:<28} different (system resolver answered: {})",
                    r.host,
                    list.join(", ")
                );
            }
            DnsVerdict::Failed { system_ok, doh_ok } => {
                let _ = writeln!(
                    s,
                    "{:<28} failed (system resolver: {}, secure DNS: {})",
                    r.host,
                    if *system_ok { "ok" } else { "no answer" },
                    if *doh_ok { "ok" } else { "no answer" },
                );
            }
            DnsVerdict::Skipped => {
                let _ = writeln!(s, "{:<28} skipped (time budget reached)", r.host);
            }
        }
    }
    s
}

fn matrix_section(m: &Matrix, mode: Mode) -> String {
    let mut s = String::new();
    let mode = match mode {
        Mode::Targeted => "targeted",
        Mode::General => "general",
    };
    let _ = writeln!(s, "Run in the current mode ({mode}). Result and time per host of a TLS handshake (certificate checked) and of a browser-sized (about 1.7 KB) ClientHello; \"control\" hosts are not blocked and show whether the network itself works.");
    let _ = writeln!(
        s,
        "The baseline pauses the DPI method while keeping the configured Secure DNS setting."
    );
    if let Some(n) = &m.note {
        let _ = writeln!(s, "NOT RUN: {n}");
    }
    let base = m.baseline().unwrap_or_default();
    for row in &m.rows {
        match &row.state {
            RowState::Skipped(why) => {
                let _ = writeln!(s, "{:<22} skipped ({why})", row.label);
            }
            RowState::Probed {
                cells,
                modified,
                skipped,
            } => {
                let broken = row.broken_controls(&base.controls);
                let blocked = base.blocked.len();
                let verdict = if !row.complete() {
                    format!("incomplete ({} hosts not measured)", skipped.len())
                } else if m.baseline().is_none() {
                    "measured (baseline incomplete)".to_owned()
                } else if row.control_dead() {
                    "control failed".to_owned()
                } else if !broken.is_empty() {
                    // The strategy breaks an ordinary host: not usable, whatever the probe hosts say.
                    format!(
                        "control broken ({} answered without a strategy)",
                        broken.join(", ")
                    )
                } else if row.strategy.is_none() {
                    format!(
                        "{} open, {blocked} blocked, {} not reachable",
                        base.open.len(),
                        row.sites().iter().filter(|c| c.unreachable()).count()
                    )
                } else if blocked > 0 && row.score(&base) == blocked {
                    "WORKS".to_owned()
                } else {
                    format!("opens {} of {blocked} blocked", row.score(&base))
                };
                let _ = writeln!(
                    s,
                    "{:<22} {verdict} (hellos rewritten: {modified})",
                    row.label
                );
                for c in cells {
                    let large = c.large.map_or_else(String::new, |(r, ms)| {
                        format!("  large-hello {:<8} {ms} ms", r.to_string())
                    });
                    let _ = writeln!(
                        s,
                        "    {}{:<28} {:<8} {} ms{large}",
                        if c.control { "control " } else { "" },
                        c.host,
                        c.result.to_string(),
                        c.ms
                    );
                }
                for label in skipped {
                    let _ = writeln!(s, "    {label:<28} skipped (time budget reached)");
                }
            }
        }
    }
    s
}

fn counters_section(m: &Matrix, cfg: &Config) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "QUIC block: {}, UDP fake: {}. Counters of the engine used for this report only; QUIC and UDP counters stay at 0 unless a browser or game used them during the run.",
        if cfg.quic_block { "on" } else { "off" },
        if cfg.udp_fake { "on" } else { "off" },
    );
    match &m.stats {
        Some((st, dns)) => {
            let _ = writeln!(
                s,
                "seen={} modified={} passed={} errors={} rst_after_hello={} hello_retransmits={} quic_dropped={} udp_fakes={}",
                st.seen, st.modified, st.passed, st.errors, st.rst_after_hello, st.hello_retransmits, st.quic_dropped, st.udp_fakes
            );
            if let Some(d) = dns {
                let _ = writeln!(
                    s,
                    "dns seen={} answered={} passed={} errors={} provider={} breaker_open={}",
                    d.seen, d.answered, d.passed, d.errors, d.provider, d.breaker_open
                );
            }
        }
        None => {
            let _ = writeln!(s, "No engine ran, so there are no counters.");
        }
    }
    s
}

fn header(stamp: &str) -> String {
    format!(
        "Karasu DPI diagnostics report\n\
         Created: {stamp} (local time)\n\
         \n\
         This file was made on your PC and nothing was uploaded. Please read it, then send it to the\n\
         Karasu DPI developers.\n\
         \n\
         Included: app and Windows version, whether the app is elevated, whether the driver loads,\n\
         your ISP name and ASN, the main settings, a comparison of DNS answers, which strategy gets\n\
         through, packet counters and the last {LOG_LINES} lines of the log.\n\
         Not included: your public IP address, network id, MAC address, gateway address, files, or\n\
         anything you typed. User name, computer name, IP and MAC addresses and links are masked\n\
         automatically (in the DNS comparison the ISP's answer is shown on purpose).\n\
         \n"
    )
}

fn assemble(stamp: &str, sections: &[Section]) -> String {
    let mut out = header(stamp);
    for (n, sec) in sections.iter().enumerate() {
        let _ = writeln!(out, "== {}. {} ==", n + 1, sec.title);
        let body = if sec.mask {
            redact(&sec.body)
        } else {
            sec.body.clone()
        };
        out.push_str(&body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

/// Probe one batch of hosts at once; the order of `hosts` is kept. Each probe host gets the normal
/// probe and the large-hello probe (at the same time); controls only the normal one. A
/// panicking probe counts as `Timeout`.
fn probe_batch(
    prober: &dyn Prober,
    hosts: &[Asked],
    controls: &[String],
    timeout: Duration,
) -> Vec<Cell> {
    let all: Vec<(&String, &String, bool)> = hosts
        .iter()
        .map(|a| (&a.host, &a.label, false))
        .chain(controls.iter().map(|h| (h, h, true)))
        .collect();
    std::thread::scope(|sc| {
        let handles: Vec<_> = all
            .iter()
            .map(|(h, _, control)| {
                let normal = sc.spawn(move || {
                    let t = Instant::now();
                    let r = prober.probe(h, timeout);
                    (r, t.elapsed().as_millis())
                });
                let large = (!control).then(|| {
                    sc.spawn(move || {
                        let t = Instant::now();
                        let r = prober.probe_large(h, timeout);
                        (r, t.elapsed().as_millis())
                    })
                });
                (normal, large)
            })
            .collect();
        handles
            .into_iter()
            .zip(&all)
            .map(|((normal, large), (_, label, control))| {
                let (result, ms) = normal.join().unwrap_or((ProbeResult::Timeout, 0));
                let large = large.map(|l| l.join().unwrap_or((ProbeResult::Timeout, 0)));
                Cell {
                    host: (*label).clone(),
                    control: *control,
                    result,
                    ms,
                    large,
                }
            })
            .collect()
    })
}

/// Numbers the progress steps.
struct Stepper {
    step: usize,
    total: usize,
}

impl Stepper {
    fn tick(&mut self, message: &str, progress: &mut dyn FnMut(&Progress)) {
        progress(&Progress {
            step: self.step,
            total: self.total,
            message: message.to_owned(),
        });
        self.step += 1;
    }
}

/// A matrix that did not run at all: every row skipped for the same reason.
fn skipped_matrix(
    labels: &[(Option<StrategyId>, String)],
    why: &str,
    st: &mut Stepper,
    progress: &mut dyn FnMut(&Progress),
) -> Matrix {
    let rows = labels
        .iter()
        .map(|(s, l)| {
            st.tick(&format!("Skipping {l}"), progress);
            MatrixRow {
                label: l.clone(),
                strategy: *s,
                state: RowState::Skipped(why.to_owned()),
            }
        })
        .collect();
    Matrix {
        rows,
        note: Some(why.to_owned()),
        stats: None,
    }
}

fn run_matrix(
    deps: &Deps,
    cfg: &Config,
    candidates: &[StrategyId],
    driver_ok: bool,
    started: Instant,
    st: &mut Stepper,
    progress: &mut dyn FnMut(&Progress),
) -> Matrix {
    let env = deps.env.as_ref();
    let hosts = asked(cfg);
    let controls: Vec<String> = control_list(cfg).into_iter().map(str::to_owned).collect();
    let labels: Vec<(Option<StrategyId>, String)> =
        std::iter::once((None, "baseline (paused)".to_owned()))
            .chain(candidates.iter().map(|s| (Some(*s), s.to_string())))
            .collect();
    if !driver_ok {
        return skipped_matrix(
            &labels,
            "the driver could not be loaded (see section 1)",
            st,
            progress,
        );
    }
    let base = EngineOptions {
        strategy: StrategyId::SplitSni,
        mode: cfg.mode,
        targets: hosts.iter().map(|a| a.host.clone()).collect(),
        dns: cfg.dns.clone(),
        quic_block: cfg.quic_block,
        udp_fake: cfg.udp_fake,
        paused: true,
        ..EngineOptions::default()
    };
    let engine = match env.start_engine(base.clone()) {
        Ok(e) => e,
        Err(e) => {
            return skipped_matrix(
                &labels,
                &format!("the engine did not start: {e:#}"),
                st,
                progress,
            );
        }
    };
    let row_cost = deps.settle + deps.probe_timeout + Duration::from_secs(2);
    let mut rows = Vec::new();
    for (strategy, label) in &labels {
        if deps.cancelled() {
            break;
        }
        st.tick(&format!("Testing {label}"), progress);
        if started.elapsed() + row_cost > deps.budget {
            rows.push(MatrixRow {
                label: label.clone(),
                strategy: *strategy,
                state: RowState::Skipped("time budget reached".to_owned()),
            });
            continue;
        }
        let mut opts = base.clone();
        match strategy {
            Some(s) => {
                opts.strategy = *s;
                opts.paused = false;
            }
            None => opts.paused = true,
        }
        engine.set_options(opts);
        std::thread::sleep(deps.settle);
        let before = engine.stats().modified;
        let mut cells = Vec::new();
        let mut tested = 0;
        for batch in hosts.chunks(HOSTS_PER_BATCH) {
            if deps.cancelled() || started.elapsed() + deps.probe_timeout > deps.budget {
                break;
            }
            let controls = if tested == 0 {
                controls.as_slice()
            } else {
                &[]
            };
            cells.extend(probe_batch(
                env.prober(),
                batch,
                controls,
                deps.probe_timeout,
            ));
            tested += batch.len();
        }
        let skipped = hosts[tested..].iter().map(|a| a.label.clone()).collect();
        let modified = engine.stats().modified.saturating_sub(before);
        rows.push(MatrixRow {
            label: label.clone(),
            strategy: *strategy,
            state: RowState::Probed {
                cells,
                modified,
                skipped,
            },
        });
    }
    let stats = Some((engine.stats(), engine.dns_stats()));
    drop(engine); // stops the engine; traffic is back to normal before the report is written
    Matrix {
        rows,
        note: None,
        stats,
    }
}

/// Build and write the report; returns its path. See the module docs for what it does and does
/// not touch. `progress` is called as each step starts (the UI shows it).
pub fn run(deps: &Deps, cfg: &Config, progress: &mut dyn FnMut(&Progress)) -> Result<PathBuf> {
    let started = Instant::now();
    let env = deps.env.as_ref();
    let stamp = env.timestamp();
    let hosts = asked(cfg);

    // Rows: the baseline plus every strategy, in the order auto-select would try them.
    let mut st = Stepper { step: 1, total: 0 };
    // total = 4 fixed steps + matrix rows + the final write
    let rows_n = 1 + candidate_order(None, None).len();
    st.total = 5 + rows_n;

    st.tick("Collecting system information", progress);
    let driver = env.driver_check();
    let mut sections = vec![
        Section {
            title: "System",
            body: system_section(env, &driver),
            mask: true,
        },
        Section {
            title: "Settings",
            body: config_summary(cfg),
            mask: true,
        },
    ];

    deps.bail_if_cancelled()?;
    st.tick("Detecting the ISP", progress);
    let isp_result = env.isp(cfg);
    sections.push(Section {
        title: "Network",
        body: isp_section(&isp_result),
        mask: true,
    });

    deps.bail_if_cancelled()?;
    st.tick("Checking secure DNS providers", progress);
    let builtin = [
        ("cloudflare", DnsChoice::Cloudflare),
        ("google", DnsChoice::Google),
        ("quad9", DnsChoice::Quad9),
    ];
    let reach: Vec<Reach> = std::thread::scope(|sc| {
        let handles: Vec<_> = builtin
            .iter()
            .map(|(name, choice)| {
                sc.spawn(move || {
                    let t = Instant::now();
                    let outcome = env
                        .doh_resolve(choice, "example.com")
                        .map(|_| t.elapsed().as_millis())
                        .map_err(|e| format!("{e:#}"));
                    Reach {
                        provider: name,
                        choice: choice.clone(),
                        outcome,
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .zip(&builtin)
            .map(|(h, (name, choice))| {
                h.join().unwrap_or(Reach {
                    provider: name,
                    choice: choice.clone(),
                    outcome: Err("check crashed".to_owned()),
                })
            })
            .collect()
    });
    sections.push(Section {
        title: "Secure DNS providers",
        body: reach_section(&reach),
        mask: true,
    });

    deps.bail_if_cancelled()?;
    st.tick("Comparing DNS answers", progress);
    // The configured provider first when it is a built-in one, then the others; the first that
    // answered is used for the comparison.
    let preferred = builtin.iter().find(|(_, c)| *c == cfg.dns).map(|(n, _)| *n);
    let chosen = reach
        .iter()
        .filter(|r| r.outcome.is_ok())
        .min_by_key(|r| Some(r.provider) != preferred);
    let mut dns_rows = Vec::new();
    for batch in hosts.chunks(HOSTS_PER_BATCH) {
        deps.bail_if_cancelled()?;
        if started.elapsed() + SYSTEM_RESOLVE_TIMEOUT + Duration::from_secs(3) > deps.budget {
            dns_rows.extend(batch.iter().map(|host| DnsRow {
                host: host.label.clone(),
                verdict: DnsVerdict::Skipped,
                system: Vec::new(),
            }));
            continue;
        }
        dns_rows.extend(std::thread::scope(|sc| {
            let handles: Vec<_> = batch
                .iter()
                .map(|h| {
                    let provider = chosen.map(|r| r.choice.clone());
                    sc.spawn(move || {
                        let system = env.system_resolve(&h.host, SYSTEM_RESOLVE_TIMEOUT);
                        let doh = provider.and_then(|p| env.doh_resolve(&p, &h.host).ok());
                        let verdict = compare_dns(system.as_deref(), doh.as_deref());
                        // The address would give an own site away.
                        let keep = if verdict == DnsVerdict::Different && !h.own {
                            system.unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        DnsRow {
                            host: h.label.clone(),
                            verdict,
                            system: keep,
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .zip(batch)
                .map(|(h, host)| {
                    h.join().unwrap_or(DnsRow {
                        host: host.label.clone(),
                        verdict: DnsVerdict::Failed {
                            system_ok: false,
                            doh_ok: false,
                        },
                        system: Vec::new(),
                    })
                })
                .collect::<Vec<_>>()
        }));
    }
    sections.push(Section {
        title: "DNS check (system resolver against secure DNS)",
        body: dns_section(chosen.map(|r| r.provider), &dns_rows),
        mask: false,
    });

    // The matrix: its own engine in the current mode; nothing saved, everything stopped after.
    let known = isp_result.as_ref().ok().and_then(|i| i.known);
    let candidates = candidate_order(None, known);
    deps.bail_if_cancelled()?;
    let matrix = run_matrix(
        deps,
        cfg,
        &candidates,
        driver.is_ok(),
        started,
        &mut st,
        progress,
    );
    deps.bail_if_cancelled()?;
    sections.push(Section {
        title: "Strategy matrix",
        body: matrix_section(&matrix, cfg.mode),
        mask: true,
    });
    sections.push(Section {
        title: "Recommended strategy",
        body: format!("{}\n", recommend(&matrix)),
        mask: true,
    });
    sections.push(Section {
        title: "QUIC / UDP and engine counters",
        body: counters_section(&matrix, cfg),
        mask: true,
    });
    let log = env.recent_log_lines(LOG_LINES);
    sections.push(Section {
        title: "Last log lines (masked)",
        body: if log.is_empty() {
            "(no log lines found)\n".to_owned()
        } else {
            let mut b = log.join("\n");
            b.push('\n');
            b
        },
        mask: true,
    });

    st.tick("Writing the report", progress);
    let text = assemble(&stamp, &sections);
    let path = write_report(&deps.out_dir, &stamp, &text)?;
    if let Err(e) = prune_reports(&deps.out_dir, KEEP_REPORTS) {
        tracing::warn!("cannot prune old reports: {e:#}");
    }
    tracing::info!(
        "diagnostics report written ({} s)",
        started.elapsed().as_secs()
    );
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn names() -> Names {
        Names {
            computer: Some("DESKTOP-9X7Q".into()),
            user: Some("Alice".into()),
        }
    }

    #[test]
    fn redact_table() {
        let n = names();
        let cases: &[(&str, &str)] = &[
            // profile paths, both slash styles, any case
            (
                r"C:\Users\Alice\AppData\x.log",
                r"C:\Users\<user>\AppData\x.log",
            ),
            ("c:/users/bob smith/f", "c:/users/<user> smith/f"),
            (r"\\?\D:\Users\carol", r"\\?\D:\Users\<user>"),
            (r"C:\Windows\System32", r"C:\Windows\System32"),
            // names, with word boundaries
            (
                "host DESKTOP-9X7Q, user alice.",
                "host <computer>, user <user>.",
            ),
            ("Alicen stays", "Alicen stays"),
            // IPv4
            (
                "peer 192.168.1.20:443 and 8.8.8.8.",
                "peer <ip>:443 and <ip>.",
            ),
            ("10.0.26300.5000", "10.0.26300.5000"),
            ("version 0.1.0 build 1.2.3", "version 0.1.0 build 1.2.3"),
            ("1.2.3.4.5", "1.2.3.4.5"),
            ("999.1.1.1", "999.1.1.1"),
            // IPv6
            ("addr 2001:db8::1 ok", "addr <ip> ok"),
            ("fe80::1%12 x", "<ip> x"),
            ("[2001:db8:0:0:0:0:0:1]:443", "[<ip>]:443"),
            ("::1", "<ip>"),
            ("::ffff:1.2.3.4", "<ip>"),
            (
                "karasu_dpi::engine::runtime ok",
                "karasu_dpi::engine::runtime ok",
            ),
            ("at 12:34:56.789 now", "at 12:34:56.789 now"),
            // MAC and network id
            ("mac aa:bb:cc:dd:ee:ff end", "mac <mac> end"),
            ("AA-BB-CC-DD-EE-FF", "<mac>"),
            ("id=0123456789abcdef,", "id=<netid>,"),
            ("0123456789abcdef0", "0123456789abcdef0"),
            ("0123456789abcde", "0123456789abcde"),
            // URLs (a custom DoH URL can carry a token)
            (
                "doh https://dns.example.net/q?t=abc. done",
                "doh <url>. done",
            ),
            ("HTTP://1.2.3.4/x", "<url>"),
            ("plain text", "plain text"),
        ];
        for (input, want) in cases {
            assert_eq!(&redact_with(input, &n), want, "input: {input}");
        }
        // Applying it twice changes nothing more.
        for (input, _) in cases {
            let once = redact_with(input, &n);
            assert_eq!(redact_with(&once, &n), once, "not idempotent: {input}");
        }
    }

    #[test]
    fn compare_dns_table() {
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "2.2.2.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(compare_dns(Some(&[a, b]), Some(&[b])), DnsVerdict::Same);
        assert_eq!(compare_dns(Some(&[a]), Some(&[b])), DnsVerdict::Different);
        assert_eq!(compare_dns(Some(&[v6]), Some(&[b])), DnsVerdict::Different);
        assert_eq!(compare_dns(Some(&[v6, b]), Some(&[b])), DnsVerdict::Same);
        assert_eq!(
            compare_dns(None, Some(&[b])),
            DnsVerdict::Failed {
                system_ok: false,
                doh_ok: true
            }
        );
        assert_eq!(
            compare_dns(Some(&[a]), None),
            DnsVerdict::Failed {
                system_ok: true,
                doh_ok: false
            }
        );
    }

    /// A matrix from (strategy, results of the sites, result of example.com); the second control
    /// host always answers.
    fn matrix_of(rows: &[(Option<StrategyId>, &[ProbeResult], ProbeResult)]) -> Matrix {
        let cell = |host: String, control: bool, result: ProbeResult| Cell {
            host,
            control,
            result,
            ms: 5,
            large: (!control).then_some((result, 7)),
        };
        let rows = rows.iter().map(|(strategy, results, example)| {
            let mut cells: Vec<Cell> = (1..)
                .zip(*results)
                .map(|(i, r)| cell(format!("site{i}"), false, *r))
                .collect();
            cells.push(cell("example.com".into(), true, *example));
            cells.push(cell("www.microsoft.com".into(), true, ProbeResult::Ok));
            MatrixRow {
                label: strategy.map_or("baseline".to_owned(), |s| s.to_string()),
                strategy: *strategy,
                state: RowState::Probed {
                    cells,
                    modified: 1,
                    skipped: Vec::new(),
                },
            }
        });
        Matrix {
            rows: rows.collect(),
            note: None,
            stats: None,
        }
    }

    #[test]
    fn recommend_table() {
        use ProbeResult::{NoConnect, Ok as Y, Reset as N};
        use StrategyId::*;
        let r = |rows: &[(Option<StrategyId>, &[ProbeResult], ProbeResult)]| {
            recommend(&matrix_of(rows))
        };
        // Open, and one that no method can reach.
        assert!(r(&[(None, &[Y, NoConnect], Y)]).starts_with("No strategy needed"));
        let all = r(&[
            (None, &[N, N, NoConnect], Y),
            (Some(Split1), &[N, Y, NoConnect], Y),
            (Some(Disorder), &[Y, Y, NoConnect], Y),
        ]);
        assert!(all.starts_with("disorder (the first strategy"), "{all}");
        let some = r(&[
            (None, &[N, N], Y),
            (Some(Split1), &[N, Y], Y),
            (Some(Disorder), &[Y, N], Y),
        ]);
        assert!(some.starts_with("split1 (opens 1 of 2"), "{some}");
        // One that breaks a control host or an open site is not recommended.
        let none = r(&[
            (None, &[N, Y], Y),
            (Some(Split1), &[Y, Y], N),
            (Some(Disorder), &[Y, N], Y),
        ]);
        assert!(none.starts_with("None of"), "{none}");
        assert!(r(&[]).contains("did not run"));
        let mut offline = matrix_of(&[(None, &[N], N)]);
        if let RowState::Probed { cells, .. } = &mut offline.rows[0].state {
            cells.iter_mut().for_each(|c| c.result = N);
        }
        assert!(recommend(&offline).contains("offline"));
    }

    #[test]
    fn own_sites_are_tested_without_their_names() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = MockEnv::new();
        let ip = |s: &str| -> Vec<IpAddr> { vec![s.parse().unwrap()] };
        env.system
            .insert("secret.example".into(), ip("198.51.100.77"));
        env.doh.insert("secret.example".into(), ip("198.51.100.78"));
        let d = deps(env, dir.path());
        let mut cfg = Config::default();
        sites::add(&mut cfg.sites, "hidden.example").unwrap();
        sites::add(&mut cfg.sites, "secret.example").unwrap();
        let text = read(&run(&d, &cfg, &mut |_| {}).unwrap());
        for private in ["secret.example", "hidden.example", "198.51.100.77"] {
            assert!(!text.contains(private), "{private} in:\n{text}");
        }
        assert!(
            text.contains("own site 1                   different\n"),
            "{text}"
        );
        assert!(text.contains("    own site 2 "), "{text}");
        assert!(text.contains("Sites:       8, 2 of them own"), "{text}");
    }

    #[test]
    fn keeps_newest_ten() {
        let dir = tempfile::tempdir().unwrap();
        for d in 1..=13 {
            std::fs::write(
                dir.path()
                    .join(format!("karasu-diag-202612{d:02}-120000.txt")),
                "x",
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("notes.txt"), "keep me").unwrap();
        std::fs::write(dir.path().join("karasu-diag-old.bin"), "keep me").unwrap();
        let removed = prune_reports(dir.path(), 10).unwrap();
        assert_eq!(removed, 3);
        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert!(left.contains(&"notes.txt".to_owned()));
        assert!(left.contains(&"karasu-diag-old.bin".to_owned()));
        assert!(!left.contains(&"karasu-diag-20261201-120000.txt".to_owned()));
        assert!(!left.contains(&"karasu-diag-20261203-120000.txt".to_owned()));
        assert!(left.contains(&"karasu-diag-20261204-120000.txt".to_owned()));
        assert!(left.contains(&"karasu-diag-20261213-120000.txt".to_owned()));
        assert_eq!(left.len(), 12);
        // Fewer than the limit: nothing happens.
        assert_eq!(prune_reports(dir.path(), 50).unwrap(), 0);
    }

    #[test]
    fn tail_lines_takes_the_newest() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.log"), "old1\nold2\n").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        std::fs::write(dir.path().join("b.log"), "new1\nnew2\nnew3\n").unwrap();
        assert_eq!(tail_log_lines(dir.path(), 2), vec!["new2", "new3"]);
        assert_eq!(
            tail_log_lines(dir.path(), 4),
            vec!["old2", "new1", "new2", "new3"]
        );
        assert!(tail_log_lines(&dir.path().join("missing"), 5).is_empty());
    }

    // ---- mocks ----

    #[derive(Default)]
    struct World {
        strategy: Option<StrategyId>,
        paused: bool,
        calls: Vec<String>,
        engines_started: usize,
        engines_stopped: usize,
    }

    struct MockEngine(Arc<Mutex<World>>);
    impl DiagEngine for MockEngine {
        fn set_options(&self, o: EngineOptions) {
            let mut w = self.0.lock().unwrap();
            w.strategy = Some(o.strategy);
            w.paused = o.paused;
            w.calls.push(format!("{}:{}", o.strategy, o.paused));
        }
        fn stats(&self) -> StatsSnapshot {
            StatsSnapshot::default()
        }
        fn dns_stats(&self) -> Option<DnsStats> {
            None
        }
    }
    impl Drop for MockEngine {
        fn drop(&mut self) {
            self.0.lock().unwrap().engines_stopped += 1;
        }
    }

    /// `disorder` is the only strategy that unblocks discord; everything else is blocked.
    struct MockProber(Arc<Mutex<World>>);
    impl Prober for MockProber {
        fn probe(&self, host: &str, _t: Duration) -> ProbeResult {
            let w = self.0.lock().unwrap();
            if host == "example.com" || host == "www.microsoft.com" {
                return ProbeResult::Ok;
            }
            if !w.paused && w.strategy == Some(StrategyId::Disorder) {
                ProbeResult::Ok
            } else {
                ProbeResult::Reset
            }
        }

        fn probe_large(&self, host: &str, t: Duration) -> ProbeResult {
            self.probe(host, t)
        }
    }

    struct MockEnv {
        world: Arc<Mutex<World>>,
        prober: MockProber,
        driver: std::result::Result<(), (Option<u32>, String)>,
        log: Vec<String>,
        system: HashMap<String, Vec<IpAddr>>,
        doh: HashMap<String, Vec<IpAddr>>,
    }

    impl MockEnv {
        fn new() -> MockEnv {
            let world = Arc::new(Mutex::new(World::default()));
            let ip = |s: &str| -> Vec<IpAddr> { vec![s.parse().unwrap()] };
            MockEnv {
                prober: MockProber(Arc::clone(&world)),
                world,
                driver: Ok(()),
                log: vec![],
                // The ISP answers discord.com with a block address; the other host agrees.
                system: HashMap::from([
                    ("discord.com".to_owned(), ip("198.51.100.9")),
                    ("gateway.discord.gg".to_owned(), ip("162.159.1.1")),
                ]),
                doh: HashMap::from([
                    ("discord.com".to_owned(), ip("162.159.2.2")),
                    ("gateway.discord.gg".to_owned(), ip("162.159.1.1")),
                    ("example.com".to_owned(), ip("93.184.216.34")),
                ]),
            }
        }
    }

    impl Env for MockEnv {
        fn windows_version(&self) -> String {
            "Microsoft Windows [Version 10.0.26300.1]".to_owned()
        }
        fn is_elevated(&self) -> bool {
            true
        }
        fn driver_check(&self) -> std::result::Result<(), DriverError> {
            self.driver
                .clone()
                .map_err(|(code, message)| DriverError { code, message })
        }
        fn isp(&self, _cfg: &Config) -> Result<IspInfo> {
            Ok(IspInfo {
                asn: 64500,
                org: "Example Telecom".into(),
                known: None,
                trusted: true,
            })
        }
        fn system_resolve(&self, host: &str, _t: Duration) -> Option<Vec<IpAddr>> {
            self.system.get(host).cloned()
        }
        fn doh_resolve(&self, _p: &DnsChoice, host: &str) -> Result<Vec<IpAddr>> {
            self.doh
                .get(host)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no answer"))
        }
        fn prober(&self) -> &dyn Prober {
            &self.prober
        }
        fn start_engine(&self, _o: EngineOptions) -> Result<Box<dyn DiagEngine>> {
            self.world.lock().unwrap().engines_started += 1;
            Ok(Box::new(MockEngine(Arc::clone(&self.world))))
        }
        fn recent_log_lines(&self, n: usize) -> Vec<String> {
            self.log.iter().rev().take(n).rev().cloned().collect()
        }
        fn timestamp(&self) -> String {
            "20261218-120000".to_owned()
        }
    }

    fn deps(env: MockEnv, dir: &Path) -> Deps {
        Deps {
            env: Box::new(env),
            out_dir: dir.to_path_buf(),
            probe_timeout: Duration::from_millis(50),
            settle: Duration::ZERO,
            budget: BUDGET,
            cancel: Arc::default(),
        }
    }

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn cancel_stops_the_engine_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let env = MockEnv::new();
        let world = Arc::clone(&env.world);
        let d = deps(env, dir.path());
        let cancel = Arc::clone(&d.cancel);
        let mut rows = 0;
        let err = run(&d, &Config::default(), &mut |p| {
            if p.message.starts_with("Testing") {
                rows += 1;
                cancel.store(true, Ordering::SeqCst);
            }
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "cancelled");
        assert_eq!(rows, 1, "no further row after the cancel");
        {
            let w = world.lock().unwrap();
            assert_eq!((w.engines_started, w.engines_stopped), (1, 1));
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        // Cancelled before it begins: the engine never starts.
        assert!(run(&d, &Config::default(), &mut |_| {}).is_err());
        assert_eq!(world.lock().unwrap().engines_started, 1);
    }

    #[test]
    fn report_masks_ip_and_user_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = MockEnv::new();
        env.log = vec![
            r"2026-12-18T10:00:00Z INFO opened C:\Users\Alice\AppData\Local\x".into(),
            "2026-12-18T10:00:01Z WARN peer 203.0.113.77 reset, gateway fe80::abcd:1".into(),
            "2026-12-18T10:00:02Z INFO mac 00:11:22:33:44:55 net 0123456789abcdef".into(),
            "2026-12-18T10:00:03Z INFO doh https://dns.private.example/dns-query?k=SECRET".into(),
        ];
        let d = deps(env, dir.path());
        let mut steps = Vec::new();
        let path = run(&d, &Config::default(), &mut |p| steps.push(p.clone())).unwrap();
        let text = read(&path);
        for masked_value in [
            "Alice",
            "203.0.113.77",
            "fe80::abcd:1",
            "00:11:22:33:44:55",
            "0123456789abcdef",
            "SECRET",
            "dns.private.example",
        ] {
            assert!(!text.contains(masked_value), "diagnostic redaction failed");
        }
        assert!(text.contains(r"C:\Users\<user>\AppData"));
        // The DNS check keeps the ISP's block address on purpose, and says "different" for it.
        assert!(
            text.contains("different (system resolver answered: 198.51.100.9)"),
            "{text}"
        );
        assert!(text.contains("gateway.discord.gg") && text.contains("same"));
        // Header, the recommendation read from the matrix, and progress that ends at the last step.
        assert!(text.contains("Not included: your public IP address"));
        assert!(text.contains("== 7. Recommended strategy =="), "{text}");
        assert!(text.contains("disorder (the first strategy"), "{text}");
        assert!(text.contains("AS64500") && text.contains("Example Telecom"));
        assert_eq!(steps.first().unwrap().step, 1);
        let last = steps.last().unwrap();
        assert_eq!(last.step, last.total, "{steps:?}");
        assert!(steps.windows(2).all(|w| w[1].step == w[0].step + 1));
        assert!(path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("karasu-diag-20261218-120000"));
    }

    #[test]
    fn report_marks_failed_driver() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = MockEnv::new();
        env.driver = Err((Some(577), "WinDivertOpen failed".into()));
        let world = Arc::clone(&env.world);
        let d = deps(env, dir.path());
        let path = run(&d, &Config::default(), &mut |_| {}).unwrap();
        let text = read(&path);
        assert!(
            text.contains("Driver:      FAILED: WinDivertOpen failed (Win32 error 577)"),
            "{text}"
        );
        assert!(
            text.contains("NOT RUN: the driver could not be loaded"),
            "{text}"
        );
        assert_eq!(
            world.lock().unwrap().engines_started,
            0,
            "no engine without a driver"
        );
        assert!(text.contains("No recommendation"));
    }

    #[test]
    fn matrix_does_not_touch_cache() {
        let dir = tempfile::tempdir().unwrap();
        // A saved cache and config next to the reports: the diagnostics must leave both alone.
        let cache_path = dir.path().join("cache.toml");
        let mut cache = crate::auto::cache::Cache::load(&cache_path);
        assert!(cache.insert(
            "0123456789abcdef",
            StrategyId::FakeTtl,
            Some(64500),
            1_700_000_000
        ));
        cache.save().unwrap();
        let cfg_path = dir.path().join("config.toml");
        Config::default().save(&cfg_path).unwrap();
        let cache_before = std::fs::read(&cache_path).unwrap();
        let cfg_before = std::fs::read(&cfg_path).unwrap();

        let env = MockEnv::new();
        let world = Arc::clone(&env.world);
        let out = dir.path().join("reports");
        let d = deps(env, &out);
        let path = run(&d, &Config::default(), &mut |_| {}).unwrap();
        assert!(path.starts_with(&out));

        assert_eq!(
            std::fs::read(&cache_path).unwrap(),
            cache_before,
            "cache changed"
        );
        assert_eq!(
            std::fs::read(&cfg_path).unwrap(),
            cfg_before,
            "config changed"
        );
        let w = world.lock().unwrap();
        // One engine, every strategy once (baseline paused first), then stopped.
        assert_eq!(w.engines_started, 1);
        assert_eq!(w.engines_stopped, 1, "engine must be stopped at the end");
        assert_eq!(w.calls.len(), 7, "{:?}", w.calls);
        assert!(
            w.calls[0].ends_with(":true"),
            "baseline is paused: {:?}",
            w.calls
        );
        assert!(w.calls[1..].iter().all(|c| c.ends_with(":false")));
        let tried: BTreeSet<&str> = w.calls[1..]
            .iter()
            .map(|c| c.split(':').next().unwrap())
            .collect();
        assert_eq!(tried.len(), 6);
        assert!(!tried.contains("http-host"));
        // Only the report was added to the reports folder.
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
    }

    #[test]
    fn a_site_is_open_only_when_the_large_hello_passes_too() {
        use ProbeResult::{Ok as Y, Reset as N};
        let mut m = matrix_of(&[(None, &[N], Y), (Some(StrategyId::SplitSni), &[Y], Y)]);
        assert!(matrix_section(&m, Mode::General).contains("WORKS"));
        if let RowState::Probed { cells, .. } = &mut m.rows[1].state {
            cells[0].large = Some((N, 7));
        }
        let text = matrix_section(&m, Mode::General);
        assert!(
            text.contains("split-sni              opens 0 of 1 blocked"),
            "{text}"
        );
        assert!(
            text.contains("0 open, 1 blocked, 0 not reachable"),
            "{text}"
        );
    }

    #[test]
    fn a_control_host_broken_by_a_strategy_is_marked() {
        use ProbeResult::{Ok as Y, Reset as N, TlsError};
        let m = matrix_of(&[
            (None, &[N], Y),
            (Some(StrategyId::FakeTtl), &[Y], TlsError),
            (Some(StrategyId::SplitSni), &[Y], Y),
        ]);
        let text = matrix_section(&m, Mode::General);
        assert!(
            text.contains("control broken (example.com answered without a strategy)"),
            "{text}"
        );
        assert_eq!(text.matches("WORKS").count(), 1, "{text}");
    }

    #[test]
    fn matrix_stops_at_the_budget() {
        let dir = tempfile::tempdir().unwrap();
        let env = MockEnv::new();
        let world = Arc::clone(&env.world);
        let mut d = deps(env, dir.path());
        d.budget = Duration::ZERO;
        let text = read(&run(&d, &Config::default(), &mut |_| {}).unwrap());
        assert!(text.contains("skipped (time budget reached)"), "{text}");
        assert!(
            text.contains("discord.com                  skipped"),
            "{text}"
        );
        assert!(text.contains("measurements are incomplete"), "{text}");
        let w = world.lock().unwrap();
        assert!(w.calls.is_empty(), "no row may run after the budget");
        assert_eq!(w.engines_stopped, w.engines_started);
    }

    #[test]
    fn a_long_list_is_measured_and_reported_without_a_site_cutoff() {
        let dir = tempfile::tempdir().unwrap();
        let d = deps(MockEnv::new(), dir.path());
        let mut cfg = Config::default();
        for i in 0..25 {
            sites::add(&mut cfg.sites, &format!("private{i}.example")).unwrap();
        }
        let text = read(&run(&d, &cfg, &mut |_| {}).unwrap());
        // One DNS comparison and one cell in each of seven matrix rows.
        assert_eq!(text.matches("own site 25 ").count(), 8, "{text}");
        assert!(!text.contains("private0.example"));
        assert!(!text.contains("measurements are incomplete"));
    }

    #[test]
    fn a_partial_row_cannot_prove_a_strategy_works() {
        use ProbeResult::{Ok as Y, Reset as N};
        let mut m = matrix_of(&[(None, &[N, N], Y), (Some(StrategyId::Disorder), &[Y, Y], Y)]);
        if let RowState::Probed { cells, skipped, .. } = &mut m.rows[1].state {
            cells.remove(1);
            skipped.push("site2".to_owned());
        }
        let text = matrix_section(&m, Mode::General);
        assert!(text.contains("incomplete (1 hosts not measured)"), "{text}");
        assert!(!text.contains("WORKS"), "{text}");
        assert!(recommend(&m).contains("measurements are incomplete"));
    }
}
