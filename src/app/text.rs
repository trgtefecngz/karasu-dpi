//! Every sentence the panel shows, as pure functions of the [`View`].

use super::control::{Note, Phase, ProfileNews, View};
use crate::auto::monitor::{DnsActivity, PacketActivity, State, ENGINE_IN_THE_WAY};
use crate::auto::select::{SiteResult, SiteState};
use crate::config::{DnsChoice, IspChoice, Mode, StrategyChoice, Trouble};
use crate::engine::StrategyId;
use crate::method_scan::{self, Doing, End, MethodScan};
use crate::net::isp::KnownIsp;
use crate::net::netid::LinkKind;
use crate::sites::{self, Site, SiteId};
use crate::speed::{self, Speed, Way};
use std::collections::HashMap;
use std::time::Duration;

/// The colour of the status and tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Off,
    Busy,
    Good,
    Warning,
    Error,
}

/// What the big button does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Connect,
    Disconnect,
    Retry,
    /// End the running test or report.
    Cancel,
}

/// Where the link in the status line leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Jump {
    None,
    /// To this site.
    Inspect(SiteId),
    Test,
    Sites,
}

/// The state of the connection in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Face {
    pub tone: Tone,
    pub title: &'static str,
    pub subtitle: String,
    pub status: String,
    pub jump: Jump,
    pub action: Action,
    pub action_text: &'static str,
    /// The button is the thing to do now.
    pub primary: bool,
    /// Nothing runs, whatever the colour of the dot.
    pub calm: bool,
}

/// Manual methods in the order Auto tries them, with a friendly name and what they do.
pub const METHODS: [(StrategyId, &str, &str); 10] = [
    (
        StrategyId::FakeTtlSplit,
        "Decoy and split",
        "Sends a decoy first, then the cut pieces",
    ),
    (
        StrategyId::FakeTtl,
        "Decoy, short range",
        "The decoy expires before it reaches the site",
    ),
    (
        StrategyId::FakeBadSum,
        "Decoy, bad checksum",
        "The site ignores the decoy as damaged",
    ),
    (
        StrategyId::Split1,
        "Split first byte",
        "Nothing false is sent; opened sites on Superonline",
    ),
    (
        StrategyId::Disorder,
        "Split, reversed",
        "Sends the cut pieces in reverse order",
    ),
    (
        StrategyId::SplitSni,
        "Split at site name",
        "Cuts the first message inside the site name",
    ),
    (
        StrategyId::Overlap,
        "Decoy in front",
        "New: the decoy and the first piece in one packet",
    ),
    (
        StrategyId::FakeSeq,
        "Decoy, out of place",
        "New: the site drops the decoy as old",
    ),
    (
        StrategyId::OverlapReversed,
        "Reversed, one byte twice",
        "New: some Windows servers may not open",
    ),
    (
        StrategyId::FakeCopy,
        "Decoy, look-alike",
        "New: the decoy looks like the browser's own message",
    ),
];

/// The row of a method in the list to choose from: its name, and what the reports say of it.
pub fn method_row(s: StrategyId) -> String {
    format!("{} · {}", strategy_name(s), s.standing().as_str())
}

pub fn strategy_name(s: StrategyId) -> &'static str {
    METHODS
        .iter()
        .find(|(id, ..)| *id == s)
        .map_or(s.as_str(), |(_, name, _)| name)
}

pub fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Targeted => "Targeted",
        Mode::General => "General",
    }
}

pub fn method_name(m: StrategyChoice) -> &'static str {
    match m {
        StrategyChoice::Auto => "Auto",
        StrategyChoice::Manual(s) => strategy_name(s),
    }
}

pub fn dns_name(d: &DnsChoice) -> &'static str {
    match d {
        DnsChoice::Off => "Off",
        DnsChoice::Auto => "Auto",
        DnsChoice::Cloudflare => "Cloudflare",
        DnsChoice::Google => "Google",
        DnsChoice::Quad9 => "Quad9",
        DnsChoice::Custom(_) => "Custom DoH",
    }
}

pub fn provider_name(provider: &str) -> &str {
    match provider {
        "cloudflare" => "Cloudflare",
        "google" => "Google",
        "quad9" => "Quad9",
        "custom" => "Custom DoH",
        other => other,
    }
}

/// The enabled sites that can be judged, and how they did.
#[derive(Debug, Default)]
pub struct Tally<'a> {
    pub open: usize,
    pub total: usize,
    /// Did not open or did not answer.
    pub closed: Vec<&'a Site>,
    pub unchecked: usize,
}

pub fn tally(v: &View) -> Tally<'_> {
    let index = ResultIndex::new(&v.results);
    let mut t = Tally::default();
    for site in v.sites.iter().filter(|s| s.probes_on()) {
        t.total += 1;
        match index.state(site) {
            Some(SiteState::Open | SiteState::Opened) => t.open += 1,
            Some(_) => t.closed.push(site),
            None => t.unchecked += 1,
        }
    }
    t
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// In the title row while changes wait for "Apply", or while they are applied.
pub fn waiting(v: &View) -> String {
    match v.waiting.count() {
        _ if v.applying => "Applying…".to_owned(),
        0 => String::new(),
        n => plural(n, "change", "changes"),
    }
}

/// Everything the panel and the tray say about the connection.
pub fn face(v: &View) -> Face {
    let v = &*v.running();
    let applying = matches!(v.phase, Phase::On(State::Starting | State::Searching) | Phase::Stopping { restart: true });
    if v.applying && applying {
        // One word from the end of the old connection to the new one, not three in two seconds.
        return Face {
            title: "Reconnecting…",
            subtitle: "Applying your changes…".to_owned(),
            ..connection(v)
        };
    }
    connection(v)
}

fn connection(v: &View) -> Face {
    let profile = &v.active_profile;
    let busy = |title, subtitle: &str, status: String| Face {
        tone: Tone::Busy,
        title,
        subtitle: subtitle.to_owned(),
        status,
        jump: Jump::None,
        action: Action::Disconnect,
        action_text: "Cancel",
        primary: false,
        calm: false,
    };
    let off = |tone, title, subtitle: &str, status: &str, jump| Face {
        tone,
        title,
        subtitle: subtitle.to_owned(),
        status: status.to_owned(),
        jump,
        action: Action::Connect,
        action_text: "Connect",
        primary: true,
        calm: true,
    };
    let nothing = v.network.mode == Mode::Targeted && !v.sites.iter().any(Site::any_on);
    let secure = v.network.dns != DnsChoice::Off;
    let state = match &v.phase {
        Phase::InternetLost | Phase::On(State::Offline) => {
            return off(
                Tone::Warning,
                "Disconnected",
                "Internet connection lost",
                "Connect again when the Internet is back",
                Jump::None,
            );
        }
        Phase::Off if nothing => {
            return off(
                Tone::Off,
                "Not connected",
                "Your traffic is untouched.",
                "No site is switched on",
                Jump::Sites,
            );
        }
        Phase::Off => {
            return off(
                Tone::Off,
                "Not connected",
                "Your traffic is untouched.",
                "Ready · Press Connect to start",
                Jump::None,
            );
        }
        Phase::Stopping { restart: true } => {
            return busy(
                "Reconnecting…",
                "Applying your choice.",
                format!("Applying {profile} profile…"),
            );
        }
        Phase::Stopping { restart: false } => {
            return Face {
                action: Action::None,
                action_text: "Disconnecting…",
                ..busy("Disconnecting…", "Putting everything back.", "Stopping the engine…".to_owned())
            };
        }
        Phase::Testing(stage) => {
            return Face {
                action: Action::Cancel,
                action_text: "Cancel test",
                ..busy(
                    "Testing…",
                    "The connection comes back as it was after the test.",
                    format!("Stage {}/3: {}", stage.index() + 1, stage.name()),
                )
            };
        }
        Phase::Scanning(at) => {
            return Face {
                action: Action::Cancel,
                action_text: "Cancel scan",
                ..busy(
                    "Scanning…",
                    "The connection comes back as it was after the scan.",
                    scan_step(at),
                )
            };
        }
        Phase::Measuring(at) => {
            return Face {
                action: Action::Cancel,
                action_text: "Cancel measuring",
                ..busy(
                    "Measuring…",
                    "The connection comes back as it was afterwards.",
                    measure_step(at),
                )
            };
        }
        Phase::Diag { step, total } => {
            return Face {
                action: Action::Cancel,
                action_text: "Cancel report",
                ..busy(
                    "Creating report…",
                    "This takes up to two minutes.",
                    format!("Step {step} of {total}"),
                )
            };
        }
        Phase::On(s) => s,
    };
    let t = tally(v);
    let dns = match v.runtime.dns {
        DnsActivity::Ready { latency_ms, .. } => format!(" · {latency_ms} ms DNS"),
        DnsActivity::Failed { .. } => " · Secure DNS unavailable".to_owned(),
        _ => String::new(),
    };
    let on = |tone, title, subtitle: String, status, jump| Face {
        tone,
        title,
        subtitle,
        status,
        jump,
        action: Action::Disconnect,
        action_text: "Disconnect",
        primary: false,
        calm: false,
    };
    match state {
        State::Starting if secure => busy(
            "Connecting…",
            "Starting Secure DNS & WinDivert…",
            format!("Applying {profile} profile…"),
        ),
        State::Starting => busy(
            "Connecting…",
            "Starting WinDivert…",
            format!("Applying {profile} profile…"),
        ),
        State::Searching if v.network.strategy == StrategyChoice::Auto => busy(
            "Connecting…",
            "Looking for the method that works on your network.",
            "Long site lists take longer".to_owned(),
        ),
        State::Searching => busy(
            "Connecting…",
            "Checking the chosen method.",
            format!("Trying {}", method_name(v.network.strategy)),
        ),
        State::Reconnecting => Face {
            tone: Tone::Warning,
            ..busy(
                "Reconnecting…",
                "Checking the network and Secure DNS.",
                format!("Detecting network · {profile}…"),
            )
        },
        State::Waiting => Face {
            tone: Tone::Warning,
            ..busy(
                "Waiting for the Internet…",
                "Goes on by itself if the Internet is back soon.",
                "No Internet connection".to_owned(),
            )
        },
        State::Active | State::NotBlocked if nothing => on(
            Tone::Warning,
            "Connected",
            "There is nothing to open. Add a site, or switch one on.".to_owned(),
            "No site is switched on".to_owned(),
            Jump::Sites,
        ),
        State::Active | State::NotBlocked if !t.closed.is_empty() => on(
            Tone::Warning,
            if t.open == 0 { "Not getting through" } else { "Partially reachable" },
            format!("{} did not open.", plural(t.closed.len(), "enabled site", "enabled sites")),
            match t.closed[..] {
                [one] => format!("{} unreachable", one.title()),
                _ => format!("{} / {} sites reachable", t.open, t.total),
            },
            Jump::Inspect(t.closed[0].id()),
        ),
        State::Active | State::NotBlocked => {
            let failed = matches!(v.runtime.dns, DnsActivity::Failed { .. });
            on(
                if failed { Tone::Warning } else { Tone::Good },
                "Connected",
                match (state, v.network.mode) {
                    (State::NotBlocked, _) => "Your sites open without a DPI method.",
                    (_, Mode::General) => "DPI bypass active on every site.",
                    (_, Mode::Targeted) => "DPI bypass active on selected sites.",
                }
                .to_owned(),
                if t.total == 0 || t.unchecked == t.total {
                    format!("Running{dns}")
                } else {
                    format!("{} / {} sites reachable{dns}", t.open, t.total)
                },
                Jump::None,
            )
        }
        State::NoneWorks if v.runtime.names_dead => on(
            Tone::Warning,
            "Not getting through",
            "The Internet answers, but no secure page opens. Check the date and time of this PC.".to_owned(),
            "Wrong clock, or DNS is down".to_owned(),
            Jump::Test,
        ),
        State::NoneWorks => {
            let unreachable = !v.results.is_empty() && v.results.iter().all(|r| r.state == SiteState::Unjudged);
            on(
                Tone::Warning,
                "Not getting through",
                if unreachable && !secure {
                    "No site could be reached. Switching Secure DNS on may help."
                } else if unreachable {
                    "No site could be reached. It keeps checking the connection."
                } else if v.network.strategy == StrategyChoice::Auto {
                    "No method opened your blocked sites. It keeps trying by itself."
                } else {
                    "This method does not open your blocked sites. Try Auto."
                }
                .to_owned(),
                if t.total == 0 {
                    format!("No site to check{dns}")
                } else {
                    format!("{} / {} sites reachable{dns}", t.open, t.total)
                },
                Jump::Test,
            )
        }
        State::Failed(m) if m == ENGINE_IN_THE_WAY => Face {
            tone: Tone::Error,
            title: "Connection failed",
            subtitle: "Another program is in the way, such as a VPN or an antivirus.".to_owned(),
            status: "It tries again by itself".to_owned(),
            jump: Jump::Test,
            action: Action::Retry,
            action_text: "Retry Connect",
            primary: true,
            calm: false,
        },
        State::Failed(m) => Face {
            tone: Tone::Error,
            title: "Connection failed",
            subtitle: short_failure(m),
            status: match win32_code(m) {
                Some(c) => format!("Driver error {c} · Run a health check"),
                None => "Run a health check".to_owned(),
            },
            jump: Jump::Test,
            action: Action::Retry,
            action_text: "Retry Connect",
            primary: true,
            calm: false,
        },
        State::Offline => unreachable!("handled above"),
    }
}

/// What the Scan does now.
pub fn scan_step(at: &method_scan::Step) -> String {
    let doing = match at.doing {
        Doing::Without => "Without a method",
        Doing::Asking => "Asking about the block",
        Doing::Method(m) => strategy_name(m),
    };
    format!("Step {} of {}: {doing}", at.step, at.total)
}

/// What "Measure my Internet" does now.
pub fn measure_step(at: &speed::Step) -> String {
    let doing = match at.doing {
        speed::Doing::Server => return format!("Step 1 of {}: Looking for a server", at.total),
        speed::Doing::Delay => "delay",
        speed::Doing::Transfer(Way::Down) => "download",
        speed::Doing::Transfer(Way::Up) => "upload",
    };
    format!("Step {} of {}: {} the app, {doing}", at.step, at.total, if at.with { "With" } else { "Without" })
}

/// Said before the start: what it costs, who is asked and what that server learns.
pub fn measure_offer() -> String {
    format!(
        "Uses up to {} MB, then stops. Takes one to two minutes; the connection stops meanwhile and comes back as it was. \
         On Start it first asks GitHub whether a server has been stopped. Then it asks a public LibreSpeed server in \
         Prague or Frankfurt (the next one if it does not answer), which sees your IP address like any website, but is \
         not told that you use this app.",
        speed::MOST_MB
    )
}

/// What the numbers with the app stand for.
pub fn measure_about(s: &Speed) -> String {
    if s.end == speed::End::Off {
        return "No measuring server was contacted, and your connection was left as it was.".to_owned();
    }
    let engine = match (s.method, s.mode) {
        (None, _) => "No method was in use, so the app let everything pass.".to_owned(),
        (Some(m), Mode::General) => format!("General mode: {} worked on this traffic too.", strategy_name(m)),
        (Some(_), Mode::Targeted) => "Targeted mode: this is ordinary traffic, not that of your sites.".to_owned(),
    };
    let used = s.bytes.div_ceil(1_000_000);
    let server = s.server.map_or_else(String::new, |x| format!(" Server: {}.", x.name));
    format!("{engine}{server} Used {used} MB. A very fast line may be faster than shown.")
}

/// "24.6 Mbit/s"
pub fn mbit(kbps: Option<u32>) -> String {
    match kbps {
        None => "–".to_owned(),
        Some(k) if k >= 100_000 => format!("{} Mbit/s", (k + 500) / 1000),
        Some(k) => format!("{}.{} Mbit/s", (k + 50) / 1000, (k + 50) % 1000 / 100),
    }
}

/// The result of a Scan in one line. The method goes by its friendly name.
pub fn scan_result(scan: &MethodScan) -> String {
    if scan.end == End::TimeUp {
        return format!("Time was up · {}", scan_result(&MethodScan { end: End::Done, ..scan.clone() }));
    }
    let all = scan.reachable();
    match (&scan.end, scan.best()) {
        (End::Done | End::TimeUp, Some(m)) if scan.blocked() > 0 => {
            let rounds = scan.rows.iter().find(|r| r.method == m).map_or(&[][..], |r| &r.rounds);
            format!("{} opens {} of {}", strategy_name(m), scan.fully_open(rounds), plural(all, "site", "sites"))
        }
        _ => scan.sentence().trim_end_matches('.').to_owned(),
    }
}

/// Said once after Connect. True of any program, so none is named and none is looked for.
const REOPEN: &str = "If a program still can't connect, close and reopen it.";

/// About the report that would be sent: whether there is one, how old it is, and whether it holds
/// the last Scan. The second value says whether it can be used.
pub fn report_state(made: Option<(Duration, Option<u64>)>, scan: Option<u64>) -> (String, bool) {
    let Some((age, with)) = made else {
        return ("Takes up to two minutes; the connection stops meanwhile".to_owned(), false);
    };
    if scan.is_some() && scan != with {
        return ("The last scan is not in it. Make a new one.".to_owned(), true);
    }
    let made = match age.as_secs() / 60 {
        0 => "Made just now".to_owned(),
        n if n < 60 => format!("Made {} ago", plural(n as usize, "minute", "minutes")),
        _ => "Made more than an hour ago".to_owned(),
    };
    (if with.is_some() { format!("{made}, with your scan") } else { made }, true)
}

/// About a choice that is not in use yet.
pub const WAITS: &str = "Waits for Apply";

/// What Auto does, and who learns what by it.
pub const DNS_AUTO: &str = "Auto compares Cloudflare, Google and Quad9 in the background. For that, all three see the names of your enabled sites.";

/// The Secure DNS choice in one line, with its state.
pub fn dns_state(v: &View) -> (String, Tone) {
    let chosen = dns_name(&v.network.dns);
    if v.waiting.dns {
        return (WAITS.to_owned(), Tone::Off);
    }
    match v.runtime.dns {
        DnsActivity::Off => ("Off · System DNS".to_owned(), Tone::Off),
        DnsActivity::Inactive if v.network.dns == DnsChoice::Off => ("Off · System DNS".to_owned(), Tone::Off),
        DnsActivity::Inactive => ("Starts when connected".to_owned(), Tone::Off),
        DnsActivity::Starting => ("Starting…".to_owned(), Tone::Busy),
        DnsActivity::Ready { .. } if v.runtime.dns_quiet => ("Ready · No lookups seen".to_owned(), Tone::Warning),
        DnsActivity::Ready { provider, latency_ms } => {
            let name = provider_name(provider);
            let via = if name == chosen { String::new() } else { format!("{name} · ") };
            (format!("Ready · {via}{latency_ms} ms"), Tone::Good)
        }
        DnsActivity::ProviderChanged { provider } => {
            (format!("{} · Re-checking…", provider_name(provider)), Tone::Warning)
        }
        DnsActivity::Failed { provider: "" } => ("No provider answered".to_owned(), Tone::Error),
        DnsActivity::Failed { provider } => (format!("{} unreachable", provider_name(provider)), Tone::Error),
    }
}

/// What the chosen method does now: for the small field, and for the Network page.
pub fn method_state(v: &View) -> (String, String, Tone) {
    let auto = v.network.strategy == StrategyChoice::Auto;
    if v.waiting.method {
        return (WAITS.to_owned(), WAITS.to_owned(), Tone::Off);
    }
    match (v.runtime.packets, &v.phase) {
        (PacketActivity::Dpi(s), Phase::On(State::Active)) if auto => (
            format!("Active: {}", strategy_name(s)),
            format!("Active via Auto: {}", strategy_name(s)),
            Tone::Busy,
        ),
        (PacketActivity::Dpi(s), Phase::On(State::Active)) => {
            {
            let note = format!("Active · Chosen by hand · {}", s.standing().as_str());
            ("Active · Manual".to_owned(), note, Tone::Busy)
        }
        }
        (_, Phase::On(State::NotBlocked)) => {
            ("Not needed now".to_owned(), "Not needed: your sites open without it".to_owned(), Tone::Off)
        }
        _ if auto => (
            "Picks what works".to_owned(),
            "Finds the one that works on your network".to_owned(),
            Tone::Off,
        ),
        _ => ("Manual choice".to_owned(), "Chosen by hand".to_owned(), Tone::Off),
    }
}

/// The providers the user can name, and how the config stores them.
pub const ISPS: [(&str, Option<&str>); 7] = [
    ("Auto-detect ISP", None),
    ("TurkNet", Some("turknet")),
    ("Türk Telekom (TTNET)", Some("ttnet")),
    ("Superonline", Some("superonline")),
    ("Vodafone", Some("vodafone")),
    ("Kablonet", Some("kablonet")),
    ("Other", Some("other")),
];

/// The place of a stored provider in [`ISPS`]; `None` for one the list does not offer.
pub fn isp_index(choice: &IspChoice) -> Option<usize> {
    let IspChoice::Manual(name) = choice else {
        return Some(0);
    };
    let known = KnownIsp::from_name(name)?;
    ISPS.iter()
        .position(|(_, stored)| stored.and_then(KnownIsp::from_name) == Some(known))
}

pub fn link_name(l: LinkKind) -> &'static str {
    match l {
        LinkKind::WiFi => "Wi-Fi",
        LinkKind::Ethernet => "Ethernet",
        LinkKind::Mobile => "Mobile",
        LinkKind::Other => "Other network",
    }
}

/// Index exact site identities, independent of fallback and overlapping hostnames.
pub struct ResultIndex<'a> {
    ids: HashMap<&'a sites::SiteId, SiteState>,
    legacy_names: HashMap<&'a str, SiteState>,
}

impl<'a> ResultIndex<'a> {
    pub fn new(results: &'a [SiteResult]) -> Self {
        Self {
            ids: results.iter().filter_map(|r| r.id.as_ref().map(|id| (id, r.state))).collect(),
            legacy_names: results.iter().filter(|r| r.id.is_none()).map(|r| (r.name.as_str(), r.state)).collect(),
        }
    }

    fn state(&self, site: &Site) -> Option<SiteState> {
        self.ids.get(&site.id()).or_else(|| self.legacy_names.get(site.name.as_str())).copied()
    }

    /// How a site did in the last search.
    pub fn label(&self, site: &Site) -> (&'static str, Tone) {
        if !site.enabled() {
            return ("Idle", Tone::Off);
        }
        if !site.probes_on() {
            return ("Main address off", Tone::Off);
        }
        match self.state(site) {
            Some(SiteState::Open | SiteState::Opened) => ("Reachable", Tone::Good),
            Some(SiteState::NotOpened) => ("Not opened", Tone::Warning),
            Some(SiteState::Partial) => ("Partly open", Tone::Warning),
            Some(SiteState::Unjudged) => ("No answer", Tone::Warning),
            None => ("Not checked", Tone::Off),
        }
    }
}

pub fn note(n: &Note) -> String {
    match n {
        Note::ReportSaved => "Report saved.".to_owned(),
        Note::ReportCancelled => "Report cancelled.".to_owned(),
        Note::TestDone => "Connection test complete.".to_owned(),
        Note::ScanDone => "Scan complete. Nothing was changed.".to_owned(),
        Note::ScanStopped => "The scan ended early. Nothing was changed.".to_owned(),
        Note::ScanCancelled => "Scan cancelled. Restored the previous state.".to_owned(),
        Note::TestCancelled => "Test cancelled. Restored the previous state.".to_owned(),
        Note::MeasureDone => "Your Internet was measured.".to_owned(),
        Note::MeasureStopped => "Measuring ended early.".to_owned(),
        Note::MeasureCancelled => "Measuring cancelled. Restored the previous state.".to_owned(),
        Note::MeasureOff => "The measurement is switched off at the moment.".to_owned(),
        Note::ReportFailed(e) => match win32_code(e) {
            Some(c) => format!("The report could not be written (error {c})."),
            None => "The report could not be written. See the logs.".to_owned(),
        },
        Note::AutostartFailed => {
            "Start with Windows could not be changed. See the logs.".to_owned()
        }
        Note::NotInstalled => "Install Karasu DPI first to start it with Windows.".to_owned(),
        Note::NotSaved => "This choice could not be saved for next time.".to_owned(),
        Note::Settings(Trouble::Damaged) => "Your settings file was damaged. A copy was kept.".to_owned(),
        Note::Settings(Trouble::Partly) => "Some settings were unreadable. A copy was kept.".to_owned(),
        Note::Settings(Trouble::Empty) => "Your settings file was empty. Defaults are in use.".to_owned(),
        Note::Settings(Trouble::Unread) => "Your settings are locked. Restart the app; nothing is saved now.".to_owned(),
        Note::InvalidDns => "Enter a valid HTTPS DNS endpoint.".to_owned(),
        Note::Discovered(0) => "No new addresses found.".to_owned(),
        Note::Discovered(1) => "1 address found for review.".to_owned(),
        Note::Discovered(n) => format!("{n} addresses found for review."),
        Note::ProfileRefused(why) => (*why).to_owned(),
        Note::Reopen => REOPEN.to_owned(),
        Note::Applied(n) => format!("{} applied. Connected again.", plural(*n, "change", "changes")),
        Note::Profile(news, name) => match news {
            ProfileNews::Used => format!("Profile: {name}"),
            ProfileNews::Detected => format!("Network recognised. Profile: {name}"),
            ProfileNews::Created => format!("Created profile \"{name}\""),
            ProfileNews::Renamed => format!("Renamed to \"{name}\""),
            ProfileNews::Saved => format!("Saved current settings to \"{name}\""),
            ProfileNews::Deleted => format!("Deleted \"{name}\". Using Default."),
        },
        Note::DiscoverFailed => "The site did not answer. Connect, then try again.".to_owned(),
    }
}

pub fn note_tone(n: &Note) -> Tone {
    match n {
        Note::TestDone | Note::ScanDone | Note::MeasureDone | Note::ReportSaved | Note::Applied(_) => Tone::Good,
        Note::Profile(ProfileNews::Used | ProfileNews::Detected, _) => Tone::Busy,
        Note::Profile(ProfileNews::Deleted, _) => Tone::Error,
        Note::Profile(..) => Tone::Good,
        Note::Discovered(0) | Note::TestCancelled | Note::ScanCancelled | Note::MeasureCancelled | Note::ReportCancelled => {
            Tone::Off
        }
        Note::Discovered(_) | Note::Reopen => Tone::Busy,
        Note::InvalidDns
        | Note::ProfileRefused(_)
        | Note::DiscoverFailed
        | Note::NotInstalled
        | Note::ScanStopped
        | Note::MeasureStopped
        | Note::MeasureOff => Tone::Warning,
        Note::NotSaved | Note::Settings(_) | Note::ReportFailed(_) | Note::AutostartFailed => Tone::Error,
    }
}

/// The last Win32 code in an error text: our own `win32 error N`, or `os error N` from std.
pub fn win32_code(text: &str) -> Option<u32> {
    ["win32 error ", "os error "]
        .iter()
        .filter_map(|marker| text.rfind(marker).map(|at| at + marker.len()))
        .max()
        .and_then(|at| {
            let rest = &text[at..];
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            rest[..end].parse().ok()
        })
}

/// A failure of the engine in at most two short lines.
fn short_failure(message: &str) -> String {
    let Some(code) = win32_code(message) else {
        return "The engine stopped. The logs have the details.".to_owned();
    };
    let what = match code {
        2 | 3 => "The network driver file is missing",
        5 => "Windows denied access to the network driver",
        225 | 226 | 1257 => "Security software blocked the network driver",
        654 => "Another app uses a different version of the driver",
        1058 | 1060 => "The network driver's service is off or missing",
        577 | 1275 => "Windows blocked the network driver",
        1753 => "The Windows filtering service is switched off",
        _ => "The network driver could not start",
    };
    format!("{what} (code {code}).")
}

/// A failure of the engine in plain words, with the code for a bug report.
pub fn explain_failure(message: &str) -> String {
    if message == ENGINE_IN_THE_WAY {
        return "The Internet works only while Karasu DPI is off. A VPN, an antivirus or another DPI tool may be in the way. It tries again by itself.".to_owned();
    }
    let Some(code) = win32_code(message) else {
        return "Something went wrong. The logs have the details.".to_owned();
    };
    let why = match code {
        2 | 3 => "The network driver file is missing. An antivirus may have removed it.",
        5 => "Windows denied access to the network driver. Run the app as administrator.",
        225 | 226 => "An antivirus blocked the network driver. Allow it there, then try again.",
        577 => "Windows does not accept the network driver's signature.",
        654 => "Another app has a different version of the network driver loaded. Close other DPI tools and restart Windows.",
        1058 | 1060 => "The network driver's service is switched off or missing. Restart Windows, then try again.",
        1257 => "Security software blocked the network driver. Allow it there, then try again.",
        1275 => "Windows blocked the network driver from loading. Memory integrity or another security setting may be the cause.",
        1753 => "The Windows service \"Base Filtering Engine\" is switched off. Turn it on, then try again.",
        _ => "The network driver could not start. The logs have the details.",
    };
    format!("{why} (error {code})")
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::app) fn view(phase: Phase) -> View {
        View {
            phase,
            network: crate::config::Config::default().network_settings(),
            preferences: crate::config::Preferences::default(),
            sites: sites::prefilled(),
            lists_taken: 0,
            results: Vec::new(),
            discovering: None,
            autostart: false,
            autostart_taken: 0,
            strategy: None,
            runtime: crate::auto::monitor::RuntimeStatus::default(),
            comparison: None,
            method_scan: None,
            speed: None,
            note: None,
            note_count: 0,
            profiles: vec!["Default".to_owned()],
            active_profile: "Default".to_owned(),
            profile_changed: false,
            auto_profile: false,
            link: None,
            custom_dns: None,
            waiting: crate::app::control::Waiting::default(),
            used: None,
            applying: false,
        }
    }

    #[test]
    fn a_choice_that_waits_is_not_said_to_be_in_use() {
        let mut v = view(Phase::On(State::Active));
        v.runtime.packets = PacketActivity::Dpi(StrategyId::Disorder);
        v.runtime.dns = DnsActivity::Ready { provider: "cloudflare", latency_ms: 14 };
        assert_eq!(waiting(&v), "");
        let before = face(&v);
        v.used = Some((v.network.clone(), v.sites.clone()));
        v.network.strategy = StrategyChoice::Manual(StrategyId::Split1);
        v.network.dns = DnsChoice::Off;
        v.network.mode = Mode::General;
        v.sites[0].set_enabled(false);
        v.waiting.method = true;
        assert_eq!(waiting(&v), "1 change");
        (v.waiting.dns, v.waiting.mode) = (true, true);
        v.waiting.sites = vec![v.sites[0].id()];
        assert_eq!(waiting(&v), "4 changes");
        let f = face(&v);
        assert_eq!((f.title, &f.subtitle, &f.status), (before.title, &before.subtitle, &before.status));
        assert_eq!(method_state(&v).0, WAITS);
        assert_eq!(dns_state(&v).0, WAITS);
        // From the end of the old connection to the new one it is one thing.
        v.applying = true;
        for phase in [Phase::Stopping { restart: true }, Phase::On(State::Starting), Phase::On(State::Searching)] {
            v.phase = phase;
            assert_eq!((face(&v).title, waiting(&v).as_str()), ("Reconnecting…", "Applying…"));
        }
        assert_eq!(note(&Note::Applied(1)), "1 change applied. Connected again.");
    }

    #[test]
    fn the_report_to_send_says_what_it_holds() {
        let age = Duration::from_secs;
        assert!(!report_state(None, None).1);
        assert_eq!(report_state(Some((age(20), None)), None).0, "Made just now");
        assert_eq!(report_state(Some((age(130), Some(7))), Some(7)).0, "Made 2 minutes ago, with your scan");
        assert_eq!(report_state(Some((age(9000), None)), None).0, "Made more than an hour ago");
        // A scan made since, or another one.
        for with in [None, Some(6)] {
            let (line, there) = report_state(Some((age(20), with)), Some(7));
            assert!(there && line.contains("not in it"), "{line}");
        }
    }

    #[test]
    fn before_measuring_the_user_hears_what_it_costs_and_who_learns_what() {
        let offer = measure_offer();
        for said in ["up to 100 MB", "comes back as it was", "asks GitHub", "LibreSpeed", "sees your IP address"] {
            assert!(offer.contains(said), "{said}: {offer}");
        }
        for s in &speed::SERVERS {
            let place = s.name.rsplit(", ").next().unwrap();
            assert!(offer.contains(place), "{place}");
        }
        assert_eq!(mbit(None), "–");
        assert_eq!((mbit(Some(24_960)), mbit(Some(240)), mbit(Some(312_400))), ("25.0 Mbit/s".into(), "0.2 Mbit/s".into(), "312 Mbit/s".into()));
    }

    #[test]
    fn finds_the_win32_code() {
        assert_eq!(
            win32_code("cannot start the engine: WinDivertOpen failed: win32 error 1275"),
            Some(1275)
        );
        // The shape std gives, with the innermost (last) cause winning.
        let io = std::io::Error::from_raw_os_error(225);
        assert_eq!(win32_code(&format!("prepare: {io}")), Some(225));
        assert_eq!(win32_code("win32 error 5: x (os error 2)"), Some(2));
        assert_eq!(win32_code("the engine stopped again after a restart"), None);
        assert_eq!(win32_code("win32 error "), None);
    }

    #[test]
    fn failures_are_explained_with_their_code() {
        for code in [2, 5, 225, 577, 654, 1060, 1257, 1275, 1753, 4242] {
            let t = explain_failure(&format!("WinDivertOpen failed: win32 error {code}"));
            assert!(t.ends_with(&format!("(error {code})")), "{t}");
            // Two lines of the small panel.
            let t = short_failure(&format!("win32 error {code}"));
            assert!(t.contains(&code.to_string()) && t.len() <= 70, "{t}");
        }
        assert!(!explain_failure("internal error").contains("internal"));
    }

    #[test]
    fn every_method_auto_tries_has_a_name() {
        for s in StrategyId::all() {
            let listed = METHODS.iter().any(|(id, ..)| id == s);
            assert!(listed, "{s}");
        }
    }

    #[test]
    fn an_empty_list_says_that_there_is_nothing_to_open() {
        for phase in [Phase::Off, Phase::On(State::NotBlocked)] {
            let mut v = view(phase);
            assert_eq!(face(&v).jump, Jump::None);
            v.sites.clear();
            assert_eq!(face(&v).jump, Jump::Sites);
            v.network.mode = Mode::General;
            assert_eq!(face(&v).jump, Jump::None);
        }
        let mut v = view(Phase::On(State::NoneWorks));
        v.sites.clear();
        v.network.mode = Mode::General;
        assert_eq!(face(&v).status, "No site to check");
    }

    fn result(name: &str, state: SiteState) -> SiteResult {
        SiteResult {
            id: None,
            name: name.to_owned(),
            probes: Vec::new(),
            hosts: Vec::new(),
            open_hosts: Vec::new(),
            unjudged_hosts: Vec::new(),
            own: false,
            state,
            measurement: None,
        }
    }

    #[test]
    fn the_result_is_shown_per_site() {
        let mut v = view(Phase::On(State::Active));
        v.runtime.dns = DnsActivity::Ready { provider: "cloudflare", latency_ms: 14 };
        v.results = v.sites.iter().map(|s| result(&s.name, SiteState::Opened)).collect();
        let f = face(&v);
        assert_eq!((f.title, f.tone), ("Connected", Tone::Good));
        assert_eq!(f.status, "6 / 6 sites reachable · 14 ms DNS");
        // One that did not open is named, by the title the user gave it.
        v.results[3].state = SiteState::Unjudged;
        v.sites[3].set_label("Notes");
        let f = face(&v);
        assert_eq!((f.title, f.tone), ("Partially reachable", Tone::Warning));
        assert_eq!((f.subtitle.as_str(), f.status.as_str()), ("1 enabled site did not open.", "Notes unreachable"));
        assert_eq!(f.jump, Jump::Inspect(v.sites[3].id()));
        v.results[4].state = SiteState::NotOpened;
        assert_eq!(face(&v).status, "4 / 6 sites reachable");
        // A site that is switched off counts nowhere.
        v.sites[3].set_enabled(false);
        assert_eq!((tally(&v).open, tally(&v).total), (4, 5));
        let index = ResultIndex::new(&v.results);
        let of = |i: usize| index.label(&v.sites[i]);
        assert_eq!(of(0), ("Reachable", Tone::Good));
        assert_eq!(of(3), ("Idle", Tone::Off));
        assert_eq!(of(4), ("Not opened", Tone::Warning));
        assert_eq!(ResultIndex::new(&[]).label(&v.sites[0]), ("Not checked", Tone::Off));
        // Nothing can be reached: not the method's fault.
        v.phase = Phase::On(State::NoneWorks);
        assert!(face(&v).subtitle.starts_with("No method"));
        v.results.retain(|r| r.state == SiteState::Unjudged);
        assert!(face(&v).subtitle.contains("No site could be reached"));
        v.network.dns = DnsChoice::Off;
        assert!(face(&v).subtitle.contains("Secure DNS"));
        // Exact card identity prevents a child domain's success from counting for its parent.
        let mut l = Vec::new();
        sites::add(&mut l, "child.other.example").unwrap();
        sites::add(&mut l, "other.example").unwrap();
        let child = [result("child.other.example", SiteState::Opened)];
        let index = ResultIndex::new(&child);
        assert_eq!((index.label(&l[0]).0, index.label(&l[1]).0), ("Not checked", "Reachable"));
        l[0].switch("other.example", false);
        assert_eq!(index.label(&l[0]).0, "Main address off");
    }

    #[test]
    fn a_method_is_claimed_only_while_it_acts() {
        let mut v = view(Phase::On(State::Active));
        v.runtime.packets = PacketActivity::Dpi(StrategyId::Disorder);
        assert_eq!(method_state(&v).1, "Active via Auto: Split, reversed");
        assert!(face(&v).subtitle.contains("bypass active on selected"));
        v.phase = Phase::On(State::NotBlocked);
        v.runtime.packets = PacketActivity::PassThrough;
        assert!(!face(&v).subtitle.contains("bypass active"));
        assert!(!method_state(&v).0.starts_with("Active"));
        v.phase = Phase::Off;
        v.runtime = crate::auto::monitor::RuntimeStatus::inactive(true);
        assert_eq!(dns_state(&v), ("Starts when connected".to_owned(), Tone::Off));
        v.runtime.dns = DnsActivity::Ready { provider: "google", latency_ms: 9 };
        assert_eq!(dns_state(&v).0, "Ready · Google · 9 ms", "not the chosen one");
    }

    #[test]
    fn stored_providers_find_their_row() {
        let of = |n: &str| isp_index(&IspChoice::Manual(n.into()));
        assert_eq!(isp_index(&IspChoice::Auto), Some(0));
        assert_eq!((of("ttnet"), of("Turkcell"), of("turksat")), (Some(2), Some(3), Some(5)));
        assert_eq!((of("Millenicom"), of("nonsense")), (None, None));
        for (i, (_, stored)) in ISPS.iter().enumerate().skip(1) {
            assert_eq!(of(stored.unwrap()), Some(i));
        }
    }

    #[test]
    fn every_state_has_a_button_that_fits() {
        for (phase, title, tone, action) in [
            (Phase::Off, "Not connected", Tone::Off, Action::Connect),
            (Phase::InternetLost, "Disconnected", Tone::Warning, Action::Connect),
            (Phase::On(State::Starting), "Connecting…", Tone::Busy, Action::Disconnect),
            (Phase::On(State::Searching), "Connecting…", Tone::Busy, Action::Disconnect),
            (Phase::On(State::Reconnecting), "Reconnecting…", Tone::Warning, Action::Disconnect),
            (Phase::On(State::Waiting), "Waiting for the Internet…", Tone::Warning, Action::Disconnect),
            (Phase::On(State::Active), "Connected", Tone::Good, Action::Disconnect),
            (Phase::On(State::NoneWorks), "Not getting through", Tone::Warning, Action::Disconnect),
            (Phase::On(State::Failed("win32 error 1275".into())), "Connection failed", Tone::Error, Action::Retry),
            (Phase::Stopping { restart: true }, "Reconnecting…", Tone::Busy, Action::Disconnect),
            (Phase::Stopping { restart: false }, "Disconnecting…", Tone::Busy, Action::None),
            (Phase::Testing(crate::compare::Stage::DnsOnly), "Testing…", Tone::Busy, Action::Cancel),
            (Phase::Diag { step: 1, total: 9 }, "Creating report…", Tone::Busy, Action::Cancel),
            (Phase::Measuring(speed::FIRST), "Measuring…", Tone::Busy, Action::Cancel),
        ] {
            let f = face(&view(phase.clone()));
            assert_eq!((f.title, f.tone, f.action), (title, tone, action), "{phase:?}");
        }
        let f = face(&view(Phase::InternetLost));
        assert_eq!(f.subtitle, "Internet connection lost");
        assert!(face(&view(Phase::On(State::Failed("win32 error 1275".into())))).subtitle.contains("1275"));
    }
}
