//! Every sentence the panel shows, as pure functions of the [`View`].

use super::control::{Note, Phase, View};
use crate::auto::monitor::State;
use crate::auto::select::{SiteResult, SiteState};
use crate::config::{DnsChoice, Mode, StrategyChoice};
use crate::engine::StrategyId;
use crate::sites::{self, Site};
use std::collections::HashMap;

/// The colour of the status and tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Off,
    Busy,
    Good,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headline {
    pub title: &'static str,
    pub detail: String,
    pub tone: Tone,
}

/// Manual methods in the order Auto tries them, with a friendly name and what they do.
/// `HttpHost` is not available yet.
pub const METHODS: [(StrategyId, &str, &str); 6] = [
    (
        StrategyId::SplitSni,
        "Split at site name",
        "Cuts the first message inside the site name",
    ),
    (
        StrategyId::Disorder,
        "Split, reversed",
        "Sends the cut pieces in reverse order",
    ),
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
        "Mild; works only against simple filters",
    ),
];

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
        DnsChoice::Cloudflare => "Cloudflare",
        DnsChoice::Google => "Google",
        DnsChoice::Quad9 => "Quad9",
        DnsChoice::Custom(_) => "Custom",
    }
}

pub fn headline(v: &View) -> Headline {
    let h = |title, detail: &str, tone| Headline {
        title,
        detail: detail.to_owned(),
        tone,
    };
    let auto = v.method == StrategyChoice::Auto;
    let nothing = v.mode == Mode::Targeted && !v.sites.iter().any(sites::Site::any_on);
    let state = match &v.phase {
        Phase::Off if nothing => {
            return h(
                "Not connected",
                "There is nothing to open. Add a site under My sites, or switch its addresses on.",
                Tone::Off,
            );
        }
        Phase::Off => {
            return h("Not connected", "Your traffic is untouched.", Tone::Off);
        }
        Phase::Stopping { restart: true } => {
            return h("Reconnecting", "Applying your choice.", Tone::Busy);
        }
        Phase::Stopping { restart: false } => {
            return h("Disconnecting", "Putting everything back.", Tone::Busy);
        }
        Phase::Diag { .. } => {
            return h(
                "Checking",
                "Creating a diagnostics report. This takes up to two minutes.",
                Tone::Busy,
            );
        }
        Phase::On(s) => s,
    };
    match state {
        State::Starting => h("Connecting", "Starting the engine.", Tone::Busy),
        State::Searching if auto => h(
            "Connecting",
            "Looking for the method that works on your network. Larger site lists take longer.",
            Tone::Busy,
        ),
        State::Searching => h("Connecting", "Checking the chosen method.", Tone::Busy),
        State::Active | State::NotBlocked if nothing => h(
            "Connected",
            "There is nothing to open. Add a site under My sites, or switch its addresses on.",
            Tone::Warning,
        ),
        State::Active => Headline {
            title: "Connected",
            detail: match v.strategy {
                Some(s) if auto => format!("Auto picked \"{}\".{}", strategy_name(s), open_of(v)),
                Some(s) => format!("Using \"{}\".{}", strategy_name(s), open_of(v)),
                None => open_of(v).trim_start().to_owned(),
            },
            tone: Tone::Good,
        },
        State::NotBlocked => h(
            "Connected",
            &format!(
                "Sites that answered open without a DPI method.{}{}",
                if v.dns != DnsChoice::Off {
                    " Secure DNS is enabled."
                } else {
                    ""
                },
                open_of(v)
            ),
            Tone::Good,
        ),
        State::NoneWorks if unreachable(v) && v.dns == DnsChoice::Off => h(
            "Not getting through",
            "No site could be judged during the check. Switching Secure DNS on may help.",
            Tone::Warning,
        ),
        State::NoneWorks if unreachable(v) => h(
            "Not getting through",
            "No site could be judged during the check. It keeps checking the connection.",
            Tone::Warning,
        ),
        State::NoneWorks if auto => h(
            "Not getting through",
            "No method opened your blocked sites. It keeps trying by itself.",
            Tone::Warning,
        ),
        State::NoneWorks => h(
            "Not getting through",
            "This method does not open your blocked sites. Try Auto.",
            Tone::Warning,
        ),
        State::Offline => h(
            "No internet",
            "It continues by itself when the connection is back.",
            Tone::Warning,
        ),
        State::Failed(m) => Headline {
            title: "Could not start",
            detail: explain_failure(m),
            tone: Tone::Error,
        },
    }
}

/// Counts describe the entire list, including sites without a verdict.
fn open_of(v: &View) -> String {
    if v.sites.is_empty() {
        return String::new();
    }
    let index = ResultIndex::new(&v.results);
    let mut open = 0;
    let mut unjudged = 0;
    for site in &v.sites {
        if !site.probes_on() {
            continue;
        }
        match index.state(site) {
            Some(SiteState::Open | SiteState::Opened) => open += 1,
            Some(SiteState::NotOpened) => {}
            Some(SiteState::Unjudged | SiteState::Partial) | None => unjudged += 1,
        }
    }
    let mut detail = format!(" {open} of {} sites open.", v.sites.len());
    if unjudged != 0 {
        detail.push_str(&format!(" {unjudged} without a verdict."));
    }
    detail
}

/// No site of the list can be reached, so it is not about the method.
fn unreachable(v: &View) -> bool {
    !v.results.is_empty() && v.results.iter().all(|r| r.state == SiteState::Unjudged)
}

/// Index exact site identities, independent of fallback and overlapping hostnames.
pub struct ResultIndex<'a>(HashMap<&'a str, SiteState>);

impl<'a> ResultIndex<'a> {
    pub fn new(results: &'a [SiteResult]) -> Self {
        Self(results.iter().map(|r| (r.name.as_str(), r.state)).collect())
    }

    fn state(&self, site: &Site) -> Option<SiteState> {
        self.0.get(site.name.as_str()).copied()
    }

    /// How a site did in the last search, and whether that is bad news.
    pub fn label(&self, site: &Site) -> (&'static str, bool) {
        if !site.probes_on() {
            return ("Check address is off", false);
        }
        match self.state(site) {
            Some(SiteState::Open) => ("Opens without DPI method", false),
            Some(SiteState::Opened) => ("Opened by the app", false),
            Some(SiteState::NotOpened) => ("Could not open", true),
            Some(SiteState::Partial) => ("Only some check addresses open", true),
            Some(SiteState::Unjudged) => ("No verdict from the check", true),
            None => ("Not checked", false),
        }
    }
}

/// The second line of a site's card.
pub fn site_detail(site: &Site) -> String {
    let all = site.addresses();
    let on = all.iter().filter(|a| a.on).count();
    let s = if all.len() == 1 { "" } else { "es" };
    if on < all.len() {
        format!("{on} of {} address{s} on", all.len())
    } else if site.known() {
        format!("{on} known address{s}")
    } else if !site.scanned() {
        "Looks for more when connected".to_owned()
    } else {
        format!("{on} address{s}")
    }
}

pub fn note(n: &Note) -> String {
    match n {
        Note::ReportSaved => "Report saved. Its folder is open.".to_owned(),
        Note::ReportFailed(e) => match win32_code(e) {
            Some(c) => format!("The report could not be written (error {c})."),
            None => "The report could not be written. See the logs.".to_owned(),
        },
        Note::AutostartFailed => {
            "Start with Windows could not be changed. See the logs.".to_owned()
        }
        Note::NotSaved => "This choice could not be saved for next time.".to_owned(),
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

/// A failure of the engine in plain words, with the code for a bug report.
pub fn explain_failure(message: &str) -> String {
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
mod tests {
    use super::*;

    fn view(phase: Phase) -> View {
        View {
            phase,
            mode: Mode::Targeted,
            method: StrategyChoice::Auto,
            dns: DnsChoice::Cloudflare,
            sites: sites::prefilled(),
            results: Vec::new(),
            autostart: false,
            strategy: None,
            dns_down: false,
            note: None,
        }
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
        }
        assert!(!explain_failure("internal error").contains("internal"));
    }

    #[test]
    fn every_method_auto_tries_has_a_name() {
        for s in StrategyId::all() {
            let listed = METHODS.iter().any(|(id, ..)| id == s);
            assert_eq!(listed, *s != StrategyId::HttpHost, "{s}");
        }
    }

    #[test]
    fn an_empty_list_says_that_there_is_nothing_to_open() {
        for phase in [Phase::Off, Phase::On(State::NotBlocked)] {
            let mut v = view(phase);
            assert!(!headline(&v).detail.contains("nothing"));
            v.sites.clear();
            assert!(headline(&v).detail.contains("My sites"));
            v.mode = Mode::General;
            assert!(!headline(&v).detail.contains("nothing"));
        }
    }

    #[test]
    fn the_result_is_shown_per_site() {
        let r = |name: &str, host: &str, state| SiteResult {
            name: name.to_owned(),
            probes: vec![host.to_owned()],
            hosts: vec![host.to_owned()],
            open_hosts: Vec::new(),
            unjudged_hosts: Vec::new(),
            own: false,
            state,
        };
        let mut v = view(Phase::On(State::Active));
        v.strategy = Some(StrategyId::Disorder);
        v.results = vec![
            r("Discord", "gateway.discord.gg", SiteState::Opened),
            r("Roblox", "www.roblox.com", SiteState::Open),
            r("Pastebin", "pastebin.com", SiteState::NotOpened),
            r("archive.today", "archive.ph", SiteState::Unjudged),
        ];
        let d = headline(&v).detail;
        assert_eq!(
            d,
            "Auto picked \"Split, reversed\". 2 of 6 sites open. 3 without a verdict."
        );
        let index = ResultIndex::new(&v.results);
        let of = |i: usize| index.label(&v.sites[i]);
        assert_eq!(of(0), ("Opened by the app", false));
        assert_eq!(of(1), ("Opens without DPI method", false));
        assert_eq!(of(2), ("Not checked", false));
        assert_eq!(of(3), ("Could not open", true));
        assert_eq!(of(5), ("No verdict from the check", true));
        // Nothing can be reached: not the method's fault.
        v.phase = Phase::On(State::NoneWorks);
        assert!(headline(&v).detail.starts_with("No method"));
        v.results.retain(|r| r.state == SiteState::Unjudged);
        assert!(headline(&v).detail.contains("No site could be judged"));
        v.dns = DnsChoice::Off;
        assert!(headline(&v).detail.contains("Secure DNS"));
        // General mode with an empty list: no count of sites the user does not have.
        v.phase = Phase::On(State::NotBlocked);
        v.mode = Mode::General;
        assert!(headline(&v).detail.contains("0 of 6 sites open"));
        v.sites.clear();
        assert!(!headline(&v).detail.contains("sites open."));
        // An own site that answers only as www.
        let mut l = Vec::new();
        sites::add(&mut l, "mine.example").unwrap();
        let www = [r("mine.example", "www.mine.example", SiteState::Opened)];
        assert_eq!(
            ResultIndex::new(&www).label(&l[0]),
            ("Opened by the app", false)
        );
        // Exact card identity prevents a child domain's success from counting for its parent.
        sites::add(&mut l, "child.other.example").unwrap();
        sites::add(&mut l, "other.example").unwrap();
        let child = [r(
            "child.other.example",
            "child.other.example",
            SiteState::Opened,
        )];
        assert_eq!(
            ResultIndex::new(&child).label(&l[0]),
            ("Not checked", false)
        );
        assert_eq!(
            ResultIndex::new(&child).label(&l[1]),
            ("Opened by the app", false)
        );
        l.remove(0);
        l.remove(0);
        l[0].switch("mine.example", false);
        assert_eq!(
            ResultIndex::new(&[]).label(&l[0]),
            ("Check address is off", false)
        );
    }

    #[test]
    fn a_card_counts_its_addresses() {
        let mut l = sites::prefilled();
        assert_eq!(site_detail(&l[0]), "28 known addresses");
        assert_eq!(site_detail(&l[3]), "1 known address");
        l[0].switch("discord.media", false);
        assert_eq!(site_detail(&l[0]), "27 of 28 addresses on");
        sites::add(&mut l, "mine.example").unwrap();
        assert_eq!(site_detail(&l[0]), "Looks for more when connected");
        l[0].scan_done(Vec::new());
        assert_eq!(site_detail(&l[0]), "1 address");
    }

    #[test]
    fn headline_follows_the_phase() {
        assert_eq!(headline(&view(Phase::Off)).tone, Tone::Off);
        let mut v = view(Phase::On(State::Active));
        v.strategy = Some(StrategyId::Disorder);
        let h = headline(&v);
        assert_eq!((h.title, h.tone), ("Connected", Tone::Good));
        assert!(h.detail.contains("Split, reversed"));
        let h = headline(&view(Phase::On(State::Failed("win32 error 1275".into()))));
        assert_eq!(h.tone, Tone::Error);
        assert!(h.detail.contains("1275"));
    }
}
