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

use crate::auto::monitor::CancelProber;
use crate::auto::probe::{control_list, NetProber, Prober};
use crate::auto::select::candidate_order;
use crate::cli::ProbeResult;
use crate::config::{Config, DnsChoice, Mode, StrategyChoice};
use crate::dns::doh::DohClient;
use crate::dns::intercept::{DnsStats, ResolverReadiness};
use crate::engine::{Engine, EngineOptions, StatsSnapshot, StrategyId};
use crate::health::{self, DnsSeen, Internet, Line};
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

// ---------------------------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------------------------

/// Names that must not appear in a report: those of the computer and of the Windows user.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub computers: Vec<String>,
    /// The account's name and the name of its profile folder.
    pub users: Vec<String>,
}

impl Names {
    /// What Windows says, and what the environment says on top of it.
    pub fn of_this_pc() -> Names {
        Names::with_environment(|name| std::env::var(name).ok())
    }

    /// The variables only add: they can be missing, and any program can set them.
    fn with_environment(var: impl Fn(&str) -> Option<String>) -> Names {
        let mut names = Names {
            computers: crate::platform::computer_names(),
            users: crate::platform::user_name()
                .into_iter()
                .chain(crate::platform::profile_folder())
                .collect(),
        };
        names.computers.extend(var("COMPUTERNAME"));
        names.users.extend(var("USERNAME"));
        names
    }

    /// Each name with what replaces it, the longest first: "First Last" before "First".
    fn needles(&self) -> Vec<(Vec<char>, &'static str)> {
        let all = self
            .computers
            .iter()
            .map(|n| (n, "<computer>"))
            .chain(self.users.iter().map(|n| (n, "<user>")));
        let mut needles: Vec<(Vec<char>, &str)> = all
            .map(|(n, label)| {
                let letters = n.trim().chars().map(lower).filter(|c| *c != DOT_ABOVE);
                (letters.collect::<Vec<char>>(), label)
            })
            // Shorter ones would mask ordinary words.
            .filter(|(n, _)| n.len() >= 3)
            .collect();
        needles.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
        needles
    }
}

/// Mask what a tester would not want to share: profile paths, the computer and user name, IPv4
/// and IPv6 addresses, MAC addresses, 16-digit network ids and URLs (a custom DoH URL can carry a
/// token). Pure except that the names are those of this PC; see [`redact_with`].
pub fn redact(text: &str) -> String {
    redact_with(text, &Names::of_this_pc())
}

/// [`redact`] with explicit names (tests).
pub fn redact_with(text: &str, names: &Names) -> String {
    let needles = names.needles();
    let mut s = rewrite(text, url_at);
    // Before the names: a path shows where a name ends that is only partly known.
    s = rewrite(&s, |c, i| user_path_at(c, i, &needles));
    // All names in one pass, so that none of them is looked for in the labels already put in.
    s = rewrite(&s, |c, i| {
        if let Some(label) = ["<user>", "<computer>", "<url>"].into_iter().find(|l| starts_ci(c, i, l)) {
            return Some((label.len(), label.to_owned()));
        }
        needles
            .iter()
            .find_map(|(needle, label)| Some((name_at(c, i, needle)?, (*label).to_owned())))
    });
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

/// What lower casing leaves beside the "i" of a capital dotted I.
const DOT_ABOVE: char = '\u{307}';

/// One character for all case variants of a letter. The four Turkish i's count as one: a name
/// with any of them may be written with another, depending on who changed its case.
fn lower(c: char) -> char {
    match c {
        'I' | '\u{130}' | '\u{131}' => 'i',
        _ => c.to_lowercase().next().unwrap_or(c),
    }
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

/// `Users\name` or `Users/name`, with a drive before it or without one -> `Users\<user>` (the
/// separators found are kept, also doubled ones, as in quoted text).
fn user_path_at(c: &[char], i: usize, names: &[(Vec<char>, &str)]) -> Option<(usize, String)> {
    if !starts_ci(c, i, "users") || !holds_user_folders(c, i) {
        return None;
    }
    let separator = |k: usize| matches!(c.get(k), Some('\\' | '/'));
    let after = i + "users".len();
    if !separator(after) {
        return None;
    }
    let start = (after..).find(|k| !separator(*k)).unwrap_or(after);
    if c.get(start).is_none_or(|x| x.is_whitespace()) {
        return None;
    }
    let end = user_folder_end(c, start, names);
    if end == start {
        return None;
    }
    let prefix: String = c[i..start].iter().collect();
    Some((end - i, format!("{prefix}<user>")))
}

/// Can the "users" at `i` be the folder of the users' folders? Not as the end of another word.
/// Behind a `/` it must also be near the start: the path starts with it, or with a drive or a share.
/// `/api/users/list` does neither.
fn holds_user_folders(c: &[char], i: usize) -> bool {
    // Windows paths, also those with spaces or without a drive letter.
    if before(c, i) != Some('/') {
        return !before(c, i).is_some_and(|x| is_word(x) || x == '-' || x == '.');
    }
    // Where the text around a path ends and the path begins.
    let around = |x: &char| x.is_whitespace() || "\"'`()[]{}<>=".contains(*x);
    let from = c[..i].iter().rposition(around).map_or(0, |k| k + 1);
    let path = &c[from..i];
    let separator = |x: &char| matches!(x, '\\' | '/');
    let share = path.len() > 1 && separator(&path[0]) && separator(&path[1]);
    let drive = path.windows(2).enumerate().any(|(k, w)| {
        w[0].is_ascii_alphabetic() && w[1] == ':' && (k == 0 || !path[k - 1].is_alphanumeric())
    });
    // As Git and WSL write a drive: `/c/`, `/mnt/c/`.
    let parts: Vec<String> = path.split(separator).filter(|p| !p.is_empty()).map(String::from_iter).collect();
    let mounted = match parts.as_slice() {
        [letter] => letter.len() == 1,
        [root, letter] => root == "mnt" && letter.len() == 1,
        _ => false,
    };
    // Behind a label, as in `path:/Users/name`.
    let labelled = path.iter().rposition(|x| *x == ':').is_some_and(|k| path[k + 1..].iter().all(separator));
    path.iter().all(separator)
        || share
        || drive
        || labelled
        || path.first().is_some_and(separator) && mounted
        || behind_a_drive(&c[..i])
}

/// Does a path with a drive reach up to the end of `c`, spaces in its folders' names included?
fn behind_a_drive(c: &[char]) -> bool {
    let ends = |x: &char| "\"'`<>|*?\r\n\t".contains(*x);
    let from = c.iter().rposition(ends).map_or(0, |k| k + 1);
    let line = &c[from..];
    let Some(colon) = line.iter().rposition(|x| *x == ':') else {
        return false;
    };
    colon > 0
        && line[colon - 1].is_ascii_alphabetic()
        && (colon == 1 || !is_word(line[colon - 2]))
        && matches!(line.get(colon + 1), Some('\\' | '/'))
}

/// Where the name of the user's folder that starts at `start` ends.
fn user_folder_end(c: &[char], start: usize, names: &[(Vec<char>, &str)]) -> usize {
    // What no folder name holds, or what ends the text around a path.
    let outside = |x: char| "\"<>|*?:\r\n\t".contains(x);
    let rest = &c[start..];
    // A separator follows: all up to it is the name, spaces included.
    let stop = rest.iter().position(|x| *x == '\\' || *x == '/' || outside(*x));
    if let Some(n) = stop.filter(|n| matches!(rest[*n], '\\' | '/')) {
        return start + n;
    }
    // The path ends here, and where the name ends cannot be told: one word, or a name we know
    // when that is longer.
    let known = names.iter().find_map(|(n, _)| name_at(c, start, n));
    let word = rest.iter().position(|x| x.is_whitespace() || *x == '\'' || *x == '\\' || *x == '/' || outside(*x));
    start + word.unwrap_or(rest.len()).max(known.unwrap_or(0))
}

/// How many characters from `i` on spell `needle` and stand on their own. Letters and digits join
/// a word, "_" does not: "ali_backup" holds the name "ali".
fn name_at(c: &[char], i: usize, needle: &[char]) -> Option<usize> {
    if before(c, i).is_some_and(char::is_alphanumeric) {
        return None;
    }
    let mut end = i;
    for want in needle {
        if lower(*c.get(end)?) != *want {
            return None;
        }
        end += 1;
        if *want == 'i' && c.get(end) == Some(&DOT_ABOVE) {
            end += 1;
        }
    }
    (!c.get(end).is_some_and(|x| x.is_alphanumeric())).then(|| end - i)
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
        .filter(|n| n.starts_with(paths::REPORT_PREFIX) && n.ends_with(paths::REPORT_SUFFIX))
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
pub(crate) fn write_report(dir: &Path, stamp: &str, text: &str) -> Result<PathBuf> {
    use std::io::Write;
    crate::platform::secure::create_dirs(dir)?;
    for n in 1..100 {
        let path = dir.join(paths::report_name(stamp, n));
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
    fn prober(&self) -> &Arc<dyn Prober + Send + Sync>;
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
    /// Where the [report code](crate::report_code) is kept.
    pub code_file: PathBuf,
    /// The connection itself is measured with this.
    pub line: Arc<dyn Line>,
    /// What Secure DNS saw in the last connection of the app.
    pub last_dns: Option<DnsSeen>,
    /// The last Scan the user has made.
    pub last_scan: Option<Arc<crate::method_scan::MethodScan>>,
    /// The last "Measure my Internet" of the app.
    pub last_speed: Option<Arc<crate::speed::Speed>>,
    /// Is the measurement part of this build? If not, the report does not speak of it.
    pub speed_offered: bool,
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
            code_file: paths::report_code_path(),
            line: Arc::new(health::SystemLine),
            last_dns: None,
            last_scan: None,
            last_speed: None,
            speed_offered: crate::speed::OFFERED,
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
        DohClient::new(provider)?.addresses(host)
    }

    fn prober(&self) -> &Arc<dyn Prober + Send + Sync> {
        static PROBER: std::sync::LazyLock<Arc<dyn Prober + Send + Sync>> =
            std::sync::LazyLock::new(|| Arc::new(NetProber));
        &PROBER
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
    /// The user's own site, with secure DNS off: nobody was asked.
    Private,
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
pub(crate) struct Cell {
    pub(crate) host: String,
    pub(crate) control: bool,
    pub(crate) result: ProbeResult,
    pub(crate) ms: u128,
    /// The large-hello probe (browser-sized hello); `None` for control hosts, which only get the
    /// normal probe.
    pub(crate) large: Option<(ProbeResult, u128)>,
}

#[derive(Debug, Clone)]
enum RowState {
    Probed {
        cells: Vec<Cell>,
        /// Host labels whose probes did not fit in the budget.
        skipped: Vec<String>,
        /// ClientHellos the engine rewrote during this row.
        modified: u64,
        /// Hellos that began unchanged because the address was not known.
        late: u64,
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
    /// Everything once more, the last row first, as far as there was time.
    again: Vec<MatrixRow>,
    /// Why the matrix did not run at all.
    note: Option<String>,
    /// Counters of its engine, and how long that ran.
    stats: Option<(StatsSnapshot, Option<DnsStats>, Duration)>,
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
        // What opened in one round only is not relied on.
        let again = m.again.iter().find(|r| r.strategy == row.strategy && r.complete());
        if again.is_none() && m.again.iter().any(|r| r.strategy.is_some()) && best.is_some() {
            // One that was measured twice comes before one that was not.
            continue;
        }
        let score = again.map_or(usize::MAX, |r| r.score(&base)).min(row.score(&base));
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
pub(crate) struct Asked {
    pub(crate) host: String,
    /// The host itself, or "own site 1" when the user put the site on the list: those names are
    /// private.
    pub(crate) label: String,
    pub(crate) own: bool,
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
                if i.https_asn {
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
                "No secure DNS provider that may be asked was reachable, so nothing could be compared."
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
            DnsVerdict::Private => {
                let _ = writeln!(s, "{:<28} not compared (secure DNS is off)", r.host);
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
    s + &matrix_rows(m)
}

/// The second round, in the format of the first.
fn second_round(m: &mut Matrix) -> String {
    let missing = m.rows.len() - m.again.len();
    let rows = std::mem::take(&mut m.again);
    let mut s = "Everything once more, the last row first. What differs from the first round changed by itself.\n".to_owned();
    if missing > 0 {
        let _ = writeln!(s, "{missing} rows were not measured again: time budget reached.");
    }
    s + &matrix_rows(&Matrix { rows, again: Vec::new(), note: None, stats: None })
}

fn matrix_rows(m: &Matrix) -> String {
    let mut s = String::new();
    let base = m.baseline().unwrap_or_default();
    for row in &m.rows {
        match &row.state {
            RowState::Skipped(why) => {
                let _ = writeln!(s, "{:<22} skipped ({why})", row.label);
            }
            RowState::Probed {
                cells,
                modified,
                late,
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
                if *late > 0 {
                    // Two reports can only be compared when this is the same in both.
                    let _ = writeln!(
                        s,
                        "    {late} large hellos began unchanged: nothing had told whose address it was"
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

/// The connection itself. `blocked` is how many hosts looked blocked in the matrix.
fn internet_section(internet: &Internet, blocked: Option<usize>) -> String {
    format!("Verdict:     {}\n{}", internet.sentence(blocked), internet.details())
}

/// Hosts that look blocked without a method. One wrong certificate alone proves nothing.
fn look_blocked(m: &Matrix) -> Option<usize> {
    let base = m.baseline()?;
    let row = m.rows.iter().find(|r| r.strategy.is_none())?;
    let one = base.blocked.len() == 1
        && row.sites().iter().any(|c| base.blocked.contains(&c.host) && c.result == ProbeResult::BadCert);
    Some(if one { 0 } else { base.blocked.len() })
}

fn dns_seen_lines(m: &Matrix, last: Option<&DnsSeen>) -> String {
    let mut s = String::new();
    if let Some((_, Some(d), ran)) = &m.stats {
        let here = DnsSeen {
            seen: d.seen,
            answered: d.answered,
            passed: d.passed,
            watched: *ran,
            // The matrix looked every site up.
            quiet: d.seen == 0 && matches!(d.readiness, ResolverReadiness::Ready { .. }),
        };
        let _ = writeln!(s, "Lookups in this report:       {}", here.line());
        if here.quiet {
            let _ = writeln!(s, "    {}", health::QUIET);
        }
    }
    if let Some(last) = last {
        let _ = writeln!(s, "Lookups while last connected: {}", last.line());
        if last.quiet {
            let _ = writeln!(s, "    {}", health::QUIET);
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
        Some((st, dns, _)) => {
            let _ = writeln!(
                s,
                "seen={} modified={} passed={} errors={} rst_after_hello={} hello_retransmits={} late_starts={} quic_dropped={} udp_fakes={}",
                st.seen, st.modified, st.passed, st.errors, st.rst_after_hello, st.hello_retransmits, st.late_starts, st.quic_dropped, st.udp_fakes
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

fn header(stamp: &str, code: Option<&str>, speed_offered: bool) -> String {
    let code = code.unwrap_or(crate::report_code::NONE);
    let speed = if speed_offered { " your last speed measurement," } else { "" };
    format!(
        "Karasu DPI diagnostics report\n\
         Created: {stamp} (local time)\n\
         Report code: {code}\n\
         \n\
         This file was made on your PC and nothing was uploaded. Please read it, then send it to the\n\
         Karasu DPI developers.\n\
         \n\
         Included: how well your Internet connection works, whether a VPN or another DPI tool runs,\n\
         app and Windows version, whether the app is elevated, whether the driver loads,\n\
         your ISP name and ASN, the main settings, a comparison of DNS answers, which strategy gets\n\
         through, your last Scan (own sites numbered, not named),{speed} packet counters and the last {LOG_LINES} lines of the log.\n\
         Not included: your public IP address, network id, MAC address, gateway address, files, or\n\
         anything you typed. User name, computer name, IP and MAC addresses and links are masked\n\
         automatically (in the DNS comparison the ISP's answer is shown on purpose).\n\
         The report code is random and was made on this PC. It only tells which reports come from\n\
         the same PC, so that they are not counted as different people.\n\
         \n"
    )
}

fn assemble(stamp: &str, code: Option<&str>, speed_offered: bool, sections: &[Section]) -> String {
    let mut out = header(stamp, code, speed_offered);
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
pub(crate) fn probe_batch(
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
        again: Vec::new(),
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
            "the driver could not be loaded (see System)",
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
    let ran = Instant::now();
    let row_cost = deps.settle + deps.probe_timeout + Duration::from_secs(2);
    let (mut rows, mut again) = (Vec::new(), Vec::new());
    for (n, (strategy, label)) in labels.iter().chain(labels.iter().rev()).enumerate() {
        if deps.cancelled() {
            break;
        }
        let second = n >= labels.len();
        st.tick(&format!("Testing {label}{}", if second { " again" } else { "" }), progress);
        if started.elapsed() + row_cost > deps.budget {
            if second {
                continue;
            }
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
        let before = engine.stats();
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
                env.prober().as_ref(),
                batch,
                controls,
                deps.probe_timeout,
            ));
            tested += batch.len();
        }
        let skipped = hosts[tested..].iter().map(|a| a.label.clone()).collect();
        let after = engine.stats();
        let modified = after.modified.saturating_sub(before.modified);
        let late = after.late_starts.saturating_sub(before.late_starts);
        if second { &mut again } else { &mut rows }.push(MatrixRow {
            label: label.clone(),
            strategy: *strategy,
            state: RowState::Probed {
                cells,
                modified,
                late,
                skipped,
            },
        });
    }
    let stats = Some((engine.stats(), engine.dns_stats(), ran.elapsed()));
    drop(engine); // stops the engine; traffic is back to normal before the report is written
    Matrix {
        rows,
        again,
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
    // total = 5 fixed steps + matrix rows, twice + the final write
    let rows_n = 2 * (1 + candidate_order(None, None).len());
    st.total = 6 + rows_n;

    st.tick("Checking the Internet connection", progress);
    // First, while nothing of the app runs.
    let prober = CancelProber {
        inner: env.prober(),
        cancel: &deps.cancel,
    };
    let gap = crate::compare::ROUND_GAP.min(deps.settle);
    let internet = health::measure(&deps.line, &prober, &control_list(cfg), gap, &deps.cancel);
    deps.bail_if_cancelled()?;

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
    let mut providers = vec![
        ("cloudflare", DnsChoice::Cloudflare),
        ("google", DnsChoice::Google),
        ("quad9", DnsChoice::Quad9),
    ];
    if matches!(cfg.dns, DnsChoice::Custom(_)) {
        providers.push(("custom", cfg.dns.clone()));
    }
    let reach: Vec<Reach> = std::thread::scope(|sc| {
        let handles: Vec<_> = providers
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
            .zip(&providers)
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
    // A provider chosen by hand is the only one this comparison asks about the sites. Otherwise
    // it is the first that answered; with secure DNS off it is not told of the user's own sites.
    let by_hand = !matches!(cfg.dns, DnsChoice::Auto | DnsChoice::Off);
    let chosen = reach
        .iter()
        .find(|r| r.outcome.is_ok() && (!by_hand || r.choice == cfg.dns));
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
                    let private = h.own && cfg.dns == DnsChoice::Off;
                    sc.spawn(move || {
                        if private {
                            return DnsRow {
                                host: h.label.clone(),
                                verdict: DnsVerdict::Private,
                                system: Vec::new(),
                            };
                        }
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
    let mut matrix = run_matrix(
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
    let advice = recommend(&matrix);
    if !matrix.again.is_empty() {
        sections.push(Section {
            title: "Strategy matrix, second round",
            body: second_round(&mut matrix),
            mask: true,
        });
    }
    sections.push(Section {
        title: "Recommended strategy",
        body: format!("{advice}\n"),
        mask: true,
    });
    sections.push(Section {
        title: "Last Scan of the methods",
        body: deps.last_scan.as_ref().map_or_else(
            || "not run since the app was started, or made with other settings\n".to_owned(),
            |scan| scan.report(crate::auto::cache::now_secs()),
        ),
        mask: true,
    });
    if deps.speed_offered {
        sections.push(Section {
            title: "Last measurement of the Internet",
            body: deps.last_speed.as_ref().map_or_else(
                || "not run since the app was started, or made with other settings\n".to_owned(),
                |speed| speed.report(),
            ),
            mask: true,
        });
    }
    sections.push(Section {
        title: "QUIC / UDP and engine counters",
        body: counters_section(&matrix, cfg) + &dns_seen_lines(&matrix, deps.last_dns.as_ref()),
        mask: true,
    });
    // It opens the report, but only the matrix knows about blocked sites.
    if let Some(internet) = &internet {
        sections.insert(0, Section {
            title: "Internet connection without the app",
            body: internet_section(internet, look_blocked(&matrix)),
            mask: true,
        });
    }
    crate::cli::log_refused_certificates();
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
    let code = crate::report_code::load_or_create(&deps.code_file);
    let text = assemble(&stamp, code.as_deref(), deps.speed_offered, &sections);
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
            computers: vec!["DESKTOP-9X7Q".into()],
            users: vec!["Alice".into()],
        }
    }

    #[test]
    fn the_names_come_from_windows_whatever_the_variables_say() {
        let windows = crate::platform::user_name().unwrap();
        let folder = crate::platform::profile_folder().unwrap();
        let computers = crate::platform::computer_names();
        // No variables, and wrong ones.
        for var in [None, Some("Somebody Else".to_owned())] {
            let names = Names::with_environment(|_| var.clone());
            assert!(names.users.contains(&windows) && names.users.contains(&folder), "{names:?}");
            assert!(computers.iter().all(|c| names.computers.contains(c)), "{names:?}");
            for name in names.users.iter().chain(&names.computers).filter(|n| n.chars().count() >= 3) {
                let masked = redact_with(&format!("by {name} on D:\\Data"), &names);
                assert!(masked.starts_with("by <"), "{masked}");
            }
        }
    }

    #[test]
    fn a_name_with_a_space_is_masked_whole() {
        let n = Names {
            computers: vec!["LIVING ROOM".into()],
            // The account's name and a shorter folder name.
            users: vec!["Alice".into(), "Alice Smith".into()],
        };
        let cases: &[(&str, &str)] = &[
            (r"C:\Users\Alice Smith\AppData\x", r"C:\Users\<user>\AppData\x"),
            (r"C:\Users\Alice Smith", r"C:\Users\<user>"),
            (r"C:\\Users\\Alice Smith\\x", r"C:\\Users\\<user>\\x"),
            ("opened 'C:/Users/Alice Smith' now", "opened 'C:/Users/<user>' now"),
            // Somebody else's folder, not among the known names.
            (r"C:\Users\carol Q Public\Desktop", r"C:\Users\<user>\Desktop"),
            (r"C:\Users\Alice Person\Desktop", r"C:\Users\<user>\Desktop"),
            (r"C:\Users\carol O'Brien\x", r"C:\Users\<user>\x"),
            (r"C:\Users\carol failed: D:\x", r"C:\Users\<user> failed: D:\x"),
            ("in D:/My Backup/Users/dave/x", "in D:/My Backup/Users/<user>/x"),
            ("path:/Users/dave, then", "path:/Users/<user> then"),
            ("took 3: GET /api/users/list", "took 3: GET /api/users/list"),
            ("\"D:/x\" GET /api/users/list", "\"D:/x\" GET /api/users/list"),
            ("alice smith on living room, ALICE too", "<user> on <computer>, <user> too"),
        ];
        for (input, want) in cases {
            let once = redact_with(input, &n);
            assert_eq!(&once, want, "input: {input}");
            assert_eq!(redact_with(&once, &n), once, "not idempotent: {input}");
        }
    }

    #[test]
    fn a_name_is_found_in_any_case_also_the_turkish_one() {
        let n = Names {
            computers: vec!["\u{130}ZM\u{130}R-PC".into()],
            users: vec!["\u{131}\u{15f}\u{131}l".into(), "Ismail".into()],
        };
        let cases: &[(&str, &str)] = &[
            ("by \u{131}\u{15f}\u{131}l, I\u{15e}IL, I\u{15f}\u{131}l and i\u{15f}il.", "by <user>, <user>, <user> and <user>."),
            // Also with the dot written on its own, as lower casing a capital dotted I does.
            ("\u{130}SMA\u{130}L ismail i\u{307}smail \u{131}sma\u{131}l", "<user> <user> <user> <user>"),
            ("izmir-pc IZMIR-PC \u{130}zmir-Pc", "<computer> <computer> <computer>"),
            // Letters whose other case is longer, before and after a name.
            ("\u{130}\u{130} \u{1e9e}\u{fb01} \u{130}SMA\u{130}L \u{1f600}\u{130}", "\u{130}\u{130} \u{1e9e}\u{fb01} <user> \u{1f600}\u{130}"),
            ("x\u{130}smail ismailo\u{11f}lu", "x\u{130}smail ismailo\u{11f}lu"),
            ("i\u{307}", "i\u{307}"),
        ];
        for (input, want) in cases {
            let once = redact_with(input, &n);
            assert_eq!(&once, want, "input: {input}");
            assert_eq!(redact_with(&once, &n), once, "not idempotent: {input}");
        }
    }

    #[test]
    fn names_joined_by_underscores_and_paths_without_a_drive_are_masked() {
        let n = Names {
            computers: vec!["HOME-PC".into()],
            users: vec!["ali".into(), "user".into(), "Al".into()],
        };
        let cases: &[(&str, &str)] = &[
            ("ali_backup backup_ali my_ALI_2 home-pc_old", "<user>_backup backup_<user> my_<user>_2 <computer>_old"),
            // Words that only hold the letters stay, as do report words and names under 3.
            ("quality valid alias ali2 Al rst_after_hello=0", "quality valid alias ali2 Al rst_after_hello=0"),
            // A label is not searched for names.
            ("user on home-pc", "<user> on <computer>"),
            // Folders of somebody not among the names, without a drive.
            ("/Users/carol/x", "/Users/<user>/x"),
            (r"Users\carol\x", r"Users\<user>\x"),
            (r"in \\host\Users\carol Q\x", r"in \\host\Users\<user>\x"),
            ("see users/carol now", "see users/<user> now"),
            ("C:/Users/ali_backup", "C:/Users/<user>"),
            // Where the path starts, and behind a drive or a share.
            (r"dir=Users\carol\x (/Users/carol/y)", r"dir=Users\<user>\x (/Users/<user>/y)"),
            (r"D:\Windows.old\Users\carol\x", r"D:\Windows.old\Users\<user>\x"),
            (r"\\host\c$\Users\carol\x", r"\\host\c$\Users\<user>\x"),
            ("file:///C:/Users/carol/x", "file:///C:/Users/<user>/x"),
            ("/c/Users/carol/x /mnt/d/Users/carol/y", "/c/Users/<user>/x /mnt/d/Users/<user>/y"),
            // Behind a backslash wherever it is.
            (r"D:\My Backup\Users\carol\x", r"D:\My Backup\Users\<user>\x"),
            (r"\Device\HarddiskVolume3\Users\carol\x", r"\Device\HarddiskVolume3\Users\<user>\x"),
            (r"\\host\old stuff\Users\carol\x", r"\\host\old stuff\Users\<user>\x"),
            // A part of another path.
            ("GET /api/users/list 3 ok/failed", "GET /api/users/list 3 ok/failed"),
            ("route v1/users/list, path=/srv/app/users/new", "route v1/users/list, path=/srv/app/users/new"),
            // Not a folder of a user.
            ("power-users/x, superusers/x, api.users/x, users / admins, users/ and/or",
             "power-users/x, superusers/x, api.users/x, users / admins, users/ and/or"),
        ];
        for (input, want) in cases {
            let once = redact_with(input, &n);
            assert_eq!(&once, want, "input: {input}");
            assert_eq!(redact_with(&once, &n), once, "not idempotent: {input}");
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
            ("c:/users/bob smith/f", "c:/users/<user>/f"),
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
                    late: 0,
                    skipped: Vec::new(),
                },
            }
        });
        Matrix {
            rows: rows.collect(),
            again: Vec::new(),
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
        // A method that opened in the first round only gives way to one that opened in both.
        let first = [(None, &[N, N][..], Y), (Some(Split1), &[Y, Y][..], Y), (Some(Overlap), &[Y, Y][..], Y)];
        let mut m = matrix_of(&first);
        m.again = matrix_of(&[(None, &[N, N], Y), (Some(Split1), &[N, Y], Y), (Some(Overlap), &[Y, Y], Y)]).rows;
        assert!(recommend(&m).starts_with("overlap "), "{}", recommend(&m));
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
        let mut d = deps(env, dir.path());
        let mut cfg = Config::default();
        sites::add(&mut cfg.sites, "hidden.example").unwrap();
        sites::add(&mut cfg.sites, "secret.example").unwrap();
        cfg.sites[0].set_label("My clinic");
        let world = crate::app::fake::World::new(Duration::ZERO);
        let scan = crate::method_scan::run(world.method_scan_deps(), &cfg, &AtomicBool::new(false), &mut |_, _| {});
        d.last_scan = scan.map(Arc::new);
        let text = read(&run(&d, &cfg, &mut |_| {}).unwrap());
        let scan = text.split(". Last Scan of the methods ==").nth(1).unwrap();
        assert!(scan.contains("own site 2") && scan.contains("Box:         plain=reset"), "{text}");
        assert!(text.contains(". Strategy matrix, second round =="), "{text}");
        for private in ["secret.example", "hidden.example", "clinic", "198.51.100.77"] {
            assert!(!text.contains(private), "{private} in:\n{text}");
        }
        assert!(
            text.contains("own site 1                   different\n"),
            "{text}"
        );
        assert!(text.contains("    own site 2 "), "{text}");
        assert!(text.contains("Sites:       8, 2 of them own"), "{text}");
    }

    /// Which provider learns the names of the sites is the user's choice.
    #[test]
    fn only_the_chosen_provider_is_asked_about_the_sites() {
        let custom = DnsChoice::Custom("https://dns.example/token".into());
        let asked_about = |dns: &DnsChoice, down: Option<&DnsChoice>| {
            let dir = tempfile::tempdir().unwrap();
            let env = MockEnv { down: down.cloned(), ..MockEnv::new() };
            let world = Arc::clone(&env.world);
            let mut cfg = Config { dns: dns.clone(), ..Config::default() };
            sites::add(&mut cfg.sites, "secret.example").unwrap();
            let text = read(&run(&deps(env, dir.path()), &cfg, &mut |_| {}).unwrap());
            assert!(!text.contains("dns.example"), "{text}");
            let lookups = std::mem::take(&mut world.lock().unwrap().lookups);
            let of = |own: bool| {
                let mut p: Vec<_> = lookups
                    .iter()
                    .filter(|(_, h)| h != "example.com" && (h == "secret.example") == own)
                    .map(|(p, _)| p.clone())
                    .collect();
                p.dedup();
                p
            };
            (of(true), of(false), text)
        };
        for by_hand in [&custom, &DnsChoice::Quad9] {
            let (own, others, _) = asked_about(by_hand, None);
            assert_eq!((own, others), (vec![by_hand.clone()], vec![by_hand.clone()]));
            // No other one takes its place.
            let (own, others, text) = asked_about(by_hand, Some(by_hand));
            assert_eq!((own, others), (vec![], vec![]));
            assert!(text.contains("No secure DNS provider that may be asked"), "{text}");
        }
        let first = vec![DnsChoice::Cloudflare];
        let (own, others, _) = asked_about(&DnsChoice::Auto, None);
        assert_eq!((own, others), (first.clone(), first.clone()));
        let (own, others, _) = asked_about(&DnsChoice::Auto, Some(&DnsChoice::Cloudflare));
        assert_eq!((own, others), (vec![DnsChoice::Google], vec![DnsChoice::Google]));
        let (own, others, text) = asked_about(&DnsChoice::Off, None);
        assert_eq!((own, others), (vec![], first));
        assert!(text.contains("not compared (secure DNS is off)"), "{text}");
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
        /// Which provider was asked for which name.
        lookups: Vec<(DnsChoice, String)>,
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
    #[derive(Clone)]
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
        prober: Arc<dyn Prober + Send + Sync>,
        driver: std::result::Result<(), (Option<u32>, String)>,
        log: Vec<String>,
        system: HashMap<String, Vec<IpAddr>>,
        doh: HashMap<String, Vec<IpAddr>>,
        /// This provider does not answer.
        down: Option<DnsChoice>,
    }

    impl MockEnv {
        fn new() -> MockEnv {
            let world = Arc::new(Mutex::new(World::default()));
            let ip = |s: &str| -> Vec<IpAddr> { vec![s.parse().unwrap()] };
            MockEnv {
                prober: Arc::new(MockProber(Arc::clone(&world))),
                world,
                driver: Ok(()),
                down: None,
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
                https_asn: true,
            })
        }
        fn system_resolve(&self, host: &str, _t: Duration) -> Option<Vec<IpAddr>> {
            self.system.get(host).cloned()
        }
        fn doh_resolve(&self, p: &DnsChoice, host: &str) -> Result<Vec<IpAddr>> {
            self.world.lock().unwrap().lookups.push((p.clone(), host.to_owned()));
            anyhow::ensure!(self.down.as_ref() != Some(p), "no answer");
            self.doh
                .get(host)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no answer"))
        }
        fn prober(&self) -> &Arc<dyn Prober + Send + Sync> {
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
            code_file: dir.join("data").join("report-code.txt"),
            line: Arc::new(crate::app::fake::World::new(Duration::ZERO)),
            last_dns: None,
            last_scan: None,
            last_speed: None,
            speed_offered: true,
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
        assert!(text.contains("== 1. Internet connection without the app ==\nVerdict:     Your Internet works. "), "{text}");
        assert!(text.contains("== 9. Recommended strategy =="), "{text}");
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
    fn the_last_connection_says_whether_lookups_came() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = deps(MockEnv::new(), dir.path());
        d.last_dns = Some(DnsSeen { watched: Duration::from_secs(600), quiet: true, ..DnsSeen::default() });
        let text = read(&run(&d, &Config::default(), &mut |_| {}).unwrap());
        assert!(text.contains("Lookups while last connected: seen 0, answered 0, passed on to the system 0, watched for 10 min"), "{text}");
        assert!(text.contains(health::QUIET));
    }

    #[test]
    fn a_build_without_the_measurement_does_not_speak_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = deps(MockEnv::new(), dir.path());
        let report = |d: &Deps| read(&run(d, &Config::default(), &mut |_| {}).unwrap());
        let text = report(&d);
        assert!(text.contains("Last measurement of the Internet") && text.contains("your last speed measurement,"), "{text}");
        d.speed_offered = false;
        // Even one that is there is left out.
        d.last_speed = Some(Arc::new(crate::speed::Speed::switched_off(crate::config::Mode::Targeted)));
        let text = report(&d).to_lowercase();
        assert!(!text.contains("measurement of the internet") && !text.contains("speed measurement"), "{text}");
        assert!(!text.contains("switched off at the moment"), "{text}");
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
        // One engine, every strategy twice (baseline paused first), then stopped.
        assert_eq!(w.engines_started, 1);
        assert_eq!(w.engines_stopped, 1, "engine must be stopped at the end");
        assert_eq!(w.calls.len(), 2 * (1 + StrategyId::all().len()), "{:?}", w.calls);
        assert!(
            w.calls[0].ends_with(":true"),
            "baseline is paused: {:?}",
            w.calls
        );
        // The second round goes backwards, so the baseline is last as well.
        let (last, rest) = w.calls[1..].split_last().unwrap();
        assert!(rest.iter().all(|c| c.ends_with(":false")) && last.ends_with(":true"));
        let tried: BTreeSet<&str> = w.calls[1..]
            .iter()
            .map(|c| c.split(':').next().unwrap())
            .collect();
        assert_eq!(tried.len(), StrategyId::all().len());
        // Only the report was added to the reports folder.
        assert_eq!(std::fs::read_dir(&out).unwrap().filter(|e| e.as_ref().unwrap().path().is_file()).count(), 1);
    }

    #[test]
    fn reports_of_one_pc_carry_one_code_and_none_is_written_without_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = deps(MockEnv::new(), dir.path());
        let code = || {
            let text = read(&run(&d, &Config::default(), &mut |_| {}).unwrap());
            text.lines().find_map(|l| l.strip_prefix("Report code: ")).unwrap().to_owned()
        };
        let first = code();
        assert_eq!(first.len(), 9, "{first}");
        assert_eq!(code(), first);
        assert_eq!(crate::report_code::load_or_create(&d.code_file), Some(first));
        d.code_file = dir.path().to_path_buf();
        let text = read(&run(&d, &Config::default(), &mut |_| {}).unwrap());
        assert!(text.contains("\nReport code: none\n"), "{text}");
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
        // One DNS comparison and one cell in each matrix row of both rounds.
        assert_eq!(text.matches("own site 25 ").count(), 1 + 2 * (1 + StrategyId::all().len()), "{text}");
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
