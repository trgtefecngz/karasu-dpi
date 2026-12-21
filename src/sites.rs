//! The user's one list ("My sites"): which sites the app opens, and which addresses belong to
//! each. It comes prefilled, and every row can be removed and added again.
//!
//! A site the catalogue knows is stored as the catalogue entry plus what the user switched, not
//! as addresses, so a later version can update them. Any other site stores its own addresses.
//!
//! The names the user typed are private: they must not reach the log or the diagnostics report
//! (the report writes "own site 1").

use crate::config::{Config, Mode};
use crate::scan::Found;
use crate::targets::{is_public_suffix, normalize_entry, SuffixSet};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Which addresses belong to which site: `res/catalogue.txt` (made by `scripts/make-catalogue.mjs`),
/// packed by `build.rs`.
const CATALOGUE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/catalogue"));
/// Most addresses stored for a site that is not in the catalogue.
pub const MAX_ADDRESSES: usize = 60;
/// Most addresses the user can switch per site.
const MAX_SWITCHED: usize = 2000;

/// A site on the list from the start: the catalogue entry, its title, and the hosts that must
/// answer for it to count as open.
struct Prefilled {
    entry: &'static str,
    title: &'static str,
    probes: &'static [&'static str],
}

const PREFILLED: [Prefilled; 6] = [
    Prefilled {
        entry: "discord",
        title: "Discord",
        probes: &["discord.com", "gateway.discord.gg"],
    },
    Prefilled {
        entry: "roblox",
        title: "Roblox",
        probes: &["www.roblox.com"],
    },
    Prefilled {
        entry: "wattpad",
        title: "Wattpad",
        probes: &["www.wattpad.com"],
    },
    Prefilled {
        entry: "pastebin",
        title: "Pastebin",
        probes: &["pastebin.com"],
    },
    Prefilled {
        entry: "bitly",
        title: "Bitly",
        probes: &["bit.ly"],
    },
    Prefilled {
        entry: "archivetoday",
        title: "archive.today",
        probes: &["archive.ph"],
    },
];

/// Addresses that many unrelated sites use. Acting on one of these would touch other sites,
/// so they are never switched on by themselves. Here: content networks, cloud storage and
/// platforms, where a sub-domain can belong to one site.
#[rustfmt::skip]
const HOSTING: &[&str] = &[
    // content networks
    "akadns.net", "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "azureedge.net",
    "azurefd.net", "b-cdn.net", "bunny.net", "cachefly.net", "cdn77.org",
    "cloudflare.net", "cloudfront.net",
    "cloudinary.com", "edgecastcdn.net", "edgekey.net", "edgesuite.net", "fastly.com", "fastly.net",
    "fastlylb.net", "gcdn.co", "gcore.com", "hwcdn.net", "imgix.net", "incapdns.net",
    "kxcdn.com", "llnwd.net", "llnwi.net", "stackpathcdn.com", "stackpathdns.com", "sucuri.net",
    // cloud storage and sites built on a platform
    "amazonaws.com", "appspot.com", "azure.com", "azurewebsites.net", "backblazeb2.com",
    "blogspot.com", "cloudfunctions.net", "digitaloceanspaces.com", "firebaseapp.com",
    "firebaseio.com", "fly.dev", "github.io", "gitlab.io", "herokuapp.com", "myshopify.com",
    "netlify.app", "netlify.com", "notion.site", "ondigitalocean.app", "onrender.com", "pages.dev",
    "r2.dev", "shopify.com", "squarespace.com", "substack.com", "translate.goog", "tumblr.com",
    "vercel.app", "web.app", "webflow.io", "weebly.com", "windows.net", "wixsite.com",
    "wixstatic.com", "wordpress.com", "workers.dev", "wpengine.com",
    "beehiiv.com", "bitbucket.io", "blogspot.com.tr", "bubbleapps.io", "carrd.co", "cloudapp.net",
    "codeberg.page", "deno.dev", "framer.app", "framer.website", "ghost.io", "gitbook.io",
    "glitch.me", "godaddysites.com", "hf.space", "itch.io", "jimdosite.com", "kinsta.app",
    "lovable.app", "medium.com", "mystrikingly.com", "neocities.org", "ngrok.app", "ngrok.io",
    "railway.app", "readthedocs.io", "repl.co", "replit.app", "softr.app", "streamlit.app",
    "surge.sh", "tilda.ws", "trycloudflare.com", "typepad.com", "webnode.com", "wordpress.org",
    "wp.com", "livejournal.com", "over-blog.com", "fandom.com", "business.site", "sharepoint.com",
];

/// Shared as well: sign-in, checks against bots, payment, advertising, statistics, buttons and
/// players. No part of these belongs to the site that uses them.
#[rustfmt::skip]
const SERVICES: &[&str] = &[
    // sign-in, checks against bots, payment, support
    "accounts.dev", "apple.com", "arkoselabs.com", "auth0.com", "cookielaw.org", "freshdesk.com",
    "funcaptcha.com", "google.com", "googleapis.com", "googleusercontent.com", "gravatar.com",
    "gstatic.com", "hcaptcha.com", "icloud.com", "intercom.io", "live.com", "microsoft.com",
    "microsoftonline.com", "msauth.net", "msecnd.net", "msftauth.net", "okta.com", "onetrust.com", "paypal.com", "recaptcha.net", "stripe.com",
    "typekit.net", "zendesk.com",
    // advertising and statistics
    "2mdn.net", "adnxs.com", "adsrvr.org", "amazon-adsystem.com", "amplitude.com", "app.link",
    "appsflyer.com", "branch.io", "braze.com", "chartbeat.com", "criteo.com", "criteo.net",
    "datadoghq.com", "demdex.net", "doubleclick.net", "google-analytics.com",
    "googleadservices.com", "googlesyndication.com", "googletagmanager.com",
    "googletagservices.com", "hotjar.com", "mixpanel.com", "moatads.com", "newrelic.com",
    "nr-data.net", "onesignal.com", "optimizely.com", "outbrain.com", "pubmatic.com",
    "quantserve.com", "rubiconproject.com", "scorecardresearch.com", "segment.com", "segment.io",
    "sentry.io", "taboola.com",
    // script libraries, checks and names of formats
    "bootstrapcdn.com", "cdnjs.com", "cloudflare.com", "cloudflareinsights.com", "gmpg.org",
    "jsdelivr.net", "ogp.me", "purl.org", "schema.org", "unpkg.com", "w3.org",
    // used by buttons and players on other sites
    "facebook.com", "facebook.net", "t.co", "twitter.com", "x.com", "youtube.com", "ytimg.com",
];

/// Shared addresses that are a site of their own as well: typing one means the whole site.
#[rustfmt::skip]
const ALSO_A_SITE: &[&str] = &[
    "facebook.com", "fandom.com", "itch.io", "livejournal.com", "medium.com", "paypal.com",
    "shopify.com", "t.co", "tumblr.com", "twitter.com", "wordpress.com", "x.com", "youtube.com",
];

pub(crate) fn is_shared(address: &str) -> bool {
    HOSTING.contains(&address) || SERVICES.contains(&address)
}

/// The shared address that `host` is a sub-domain of, if any (`me.github.io`: `github.io`).
pub(crate) fn under_shared(host: &str) -> Option<&'static str> {
    HOSTING
        .iter()
        .chain(SERVICES)
        .copied()
        .find(|s| host != *s && is_part_of(host, s))
}

/// Does `host` belong to a shared service, whole or in part?
pub(crate) fn is_service(host: &str) -> bool {
    SERVICES.iter().any(|s| is_part_of(host, s))
}

/// Is `host` known as a part of some other site, seen from a site that is not in the catalogue?
pub(crate) fn known_elsewhere(host: &str) -> bool {
    let rented = HOSTING.iter().any(|s| host != *s && is_part_of(host, s));
    !rented
        && catalogue()
            .iter()
            .any(|e| e.addresses.iter().any(|a| is_part_of(host, a)))
}

/// Is `host` a whole site, not a part of something larger (`story.com.tr`, not `me.carrd.co`)? When
/// in doubt it is a part: our list of endings such as `com.tr` is not complete.
pub(crate) fn is_whole_site(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    match labels.len() {
        2 => under_shared(host).is_none(),
        3 => is_public_suffix(&labels[1..]) && under_shared(host).is_none(),
        _ => false,
    }
}

/// The word a site is known by: `story` for `www.story.com.tr`, `me` for `me.github.io`.
pub(crate) fn name_label(host: &str) -> Option<&str> {
    let rest = match under_shared(host) {
        Some(s) => host.strip_suffix(s)?.strip_suffix('.')?,
        None => {
            let (rest, last) = host.rsplit_once('.')?;
            match rest.rsplit_once('.') {
                Some((before, second)) if is_public_suffix(&[second, last]) => before,
                _ => rest,
            }
        }
    };
    rest.rsplit('.').next()
}

/// Is `host` the address itself or a sub-domain of it?
pub(crate) fn is_part_of(host: &str, address: &str) -> bool {
    host.strip_suffix(address)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

struct Entry {
    name: &'static str,
    addresses: Vec<&'static str>,
}

fn catalogue() -> &'static [Entry] {
    static TEXT: OnceLock<String> = OnceLock::new();
    static ALL: OnceLock<Vec<Entry>> = OnceLock::new();
    ALL.get_or_init(|| {
        TEXT.get_or_init(|| {
            // Our own data, checked by the tests; without it every site is just its own address.
            let bytes = miniz_oxide::inflate::decompress_to_vec(CATALOGUE).unwrap_or_default();
            String::from_utf8(bytes).unwrap_or_default()
        })
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            Some(Entry {
                name: words.next()?,
                addresses: words.collect(),
            })
        })
        .collect()
    })
}

fn entry(name: &str) -> Option<&'static Entry> {
    catalogue().iter().find(|e| e.name == name)
}

/// The smallest catalogue entry that covers `host`. Someone's page on a shared platform is not
/// the platform, and a shared address alone stands for itself.
fn lookup(host: &str) -> Option<&'static Entry> {
    let alone = is_shared(host) && !ALSO_A_SITE.contains(&host);
    let page =
        under_shared(host).is_some_and(|s| !ALSO_A_SITE.contains(&s) || HOSTING.contains(&s));
    if alone || page {
        return None;
    }
    catalogue()
        .iter()
        .filter(|e| e.addresses.iter().any(|a| is_part_of(host, a)))
        .min_by_key(|e| e.addresses.len())
}

/// One card of the list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Site {
    /// A title (prefilled sites) or the address the user typed.
    pub name: String,
    /// The catalogue entry its addresses come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<String>,
    /// Without an entry: the typed address, then the ones that were found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    /// Switched on by the user although it is off by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    on: Vec<String>,
    /// Switched off although it is on by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    off: Vec<String>,
    /// The site was asked for more addresses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scanned: bool,
}

/// An address of a site and whether the app acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub host: String,
    pub on: bool,
}

impl Site {
    fn prefilled(p: &Prefilled) -> Site {
        Site {
            name: p.title.to_owned(),
            entry: Some(p.entry.to_owned()),
            ..Site::default()
        }
    }

    fn preset(&self) -> Option<&'static Prefilled> {
        let e = self.entry.as_deref()?;
        PREFILLED.iter().find(|p| p.entry == e)
    }

    /// In the catalogue, so its addresses are known without asking the site.
    pub fn known(&self) -> bool {
        self.entry.is_some()
    }

    /// The site was asked for more addresses.
    pub fn scanned(&self) -> bool {
        self.scanned
    }

    /// The hosts that must answer for the site to count as open.
    pub(crate) fn probes(&self) -> Vec<&str> {
        match self.preset() {
            Some(p) => p.probes.to_vec(),
            None => vec![&self.name],
        }
    }

    fn hosts(&self) -> Vec<&str> {
        match &self.entry {
            Some(e) => entry(e).map(|e| e.addresses.clone()).unwrap_or_default(),
            None => self.addresses.iter().map(String::as_str).collect(),
        }
    }

    fn on_by_default(&self, host: &str) -> bool {
        !is_shared(host) || self.probes().iter().any(|p| is_part_of(p, host))
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.hosts()
            .into_iter()
            .map(|h| Address {
                on: if self.on_by_default(h) {
                    !self.off.iter().any(|o| o == h)
                } else {
                    self.on.iter().any(|o| o == h)
                },
                host: h.to_owned(),
            })
            .collect()
    }

    /// The host to ask for more addresses: the typed one, once.
    pub fn to_scan(&self) -> Option<&str> {
        (!self.known() && !self.scanned).then_some(&self.name)
    }

    /// Take over what the site answered.
    pub fn scan_done(&mut self, found: Vec<Found>) {
        if self.known() {
            return;
        }
        self.scanned = true;
        for f in found {
            let covered = self.addresses.iter().any(|a| is_part_of(&f.host, a));
            if !covered && self.addresses.len() < MAX_ADDRESSES {
                self.switch(&f.host, f.on);
                self.addresses.push(f.host);
            }
        }
    }

    /// Does this host stand for the site in a check?
    pub fn is_judged_by(&self, host: &str) -> bool {
        self.probes().iter().any(|p| is_part_of(host, p))
    }

    pub fn any_on(&self) -> bool {
        self.addresses().iter().any(|a| a.on)
    }

    /// Whether an enabled address covers any of the hosts used to judge the site.
    pub fn probes_on(&self) -> bool {
        let probes = self.probes();
        self.addresses()
            .iter()
            .any(|a| a.on && probes.iter().any(|p| is_part_of(p, &a.host)))
    }

    /// Switch one address on or off.
    pub fn switch(&mut self, host: &str, on: bool) {
        self.on.retain(|h| h != host);
        self.off.retain(|h| h != host);
        if on != self.on_by_default(host) {
            let list = if on { &mut self.on } else { &mut self.off };
            list.push(host.to_owned());
        }
    }

    /// Make a hand-edited entry safe to use; `None` when nothing is left of it.
    fn cleaned(mut self) -> Option<Site> {
        fn clean(list: &mut Vec<String>, max: usize) {
            let mut seen = HashSet::new();
            *list = std::mem::take(list)
                .iter()
                .filter_map(|h| normalize_entry(h).ok())
                .filter(|h| seen.insert(h.clone()))
                .take(max)
                .collect();
        }
        clean(&mut self.on, MAX_SWITCHED);
        clean(&mut self.off, MAX_SWITCHED);
        if self.preset().is_some_and(|p| p.title == self.name) {
            self.addresses.clear();
            return Some(self);
        }
        self.name = normalize_entry(&self.name).ok()?;
        // An entry that a later catalogue no longer has, or that is about something else.
        let covers = |e: &Entry| e.addresses.iter().any(|a| is_part_of(&self.name, a));
        if self.entry.as_deref().and_then(entry).is_some_and(covers) {
            self.addresses.clear();
        } else {
            self.entry = None;
            self.addresses.insert(0, self.name.clone());
            clean(&mut self.addresses, MAX_ADDRESSES);
        }
        Some(self)
    }
}

/// The list a new user starts with.
pub fn prefilled() -> Vec<Site> {
    PREFILLED.iter().map(Site::prefilled).collect()
}

/// The list of a config file that may have been edited by hand.
pub(crate) fn cleaned(list: Vec<Site>) -> Vec<Site> {
    let mut seen = HashSet::new();
    list.into_iter()
        .filter_map(Site::cleaned)
        .filter(|s| seen.insert(s.entry.clone().unwrap_or_else(|| s.name.clone())))
        .collect()
}

/// Put what the user typed or pasted on the list, at the top, or say in plain words why not.
/// Returns its place. `www.` goes, so the whole site is covered. An address that is on the list
/// but switched off is switched on.
pub fn add(list: &mut Vec<Site>, raw: &str) -> Result<usize, &'static str> {
    // On a Turkish keyboard the I key types a dotless ı; no one means it in a site address.
    let raw = raw.replace(['ı', 'İ'], "i");
    let host = normalize_entry(&raw).map_err(|why| match why {
        "empty" => "Type a site address first.",
        "looks like an IP address" => "Type the site's name, not an IP address.",
        "public suffix" | "single label" => "Type the whole address, for example example.com.",
        _ => "This does not look like a site address.",
    })?;
    let host = match host.strip_prefix("www.").map(normalize_entry) {
        Some(Ok(bare)) => bare,
        _ => host,
    };
    let found = lookup(&host);
    let mut switched_off = None;
    for (i, site) in list.iter().enumerate() {
        for a in site.addresses() {
            if !is_part_of(&host, &a.host) {
                continue;
            }
            if a.on {
                return Err("This site is on the list already.");
            }
            // In another site's card it may be there only as a suggestion.
            if found.is_none_or(|e| site.entry.as_deref() == Some(e.name)) {
                switched_off = Some((i, a.host));
            }
        }
    }
    if let Some((i, address)) = switched_off {
        list[i].switch(&address, true);
        return Ok(i);
    }
    let site = match found {
        Some(e) => match PREFILLED.iter().find(|p| p.entry == e.name) {
            Some(p) => Site::prefilled(p),
            None => Site {
                name: host,
                entry: Some(e.name.to_owned()),
                ..Site::default()
            },
        },
        None => Site {
            addresses: vec![host.clone()],
            name: host,
            ..Site::default()
        },
    };
    list.insert(0, site);
    Ok(0)
}

/// Every address the app acts on in Targeted mode, without duplicates. The address each site is
/// known by comes first, because only the first few names are looked up in advance.
pub fn targets(cfg: &Config) -> Vec<String> {
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for site in &cfg.sites {
        let probes = site.probes();
        for a in site.addresses().into_iter().filter(|a| a.on) {
            if probes.iter().any(|p| is_part_of(p, &a.host)) {
                first.push(a.host);
            } else {
                rest.push(a.host);
            }
        }
    }
    let mut seen = HashSet::new();
    first.append(&mut rest);
    first.retain(|h| seen.insert(h.clone()));
    first
}

/// A site Auto may be judged by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exam {
    /// Identifies this card independently of its probe names.
    pub name: String,
    /// All of these must answer.
    pub hosts: Vec<String>,
    /// Put on the list by the user, so its name is private.
    pub own: bool,
}

/// The sites Auto is judged by: the user's own first, then the prefilled ones. A site whose main
/// address is switched off is not asked: no method acts on it. General mode acts on every site,
/// so with an empty list the prefilled sites stand in.
pub fn exam(cfg: &Config) -> Vec<Exam> {
    let of = |list: &[Site], on: Option<&SuffixSet>| {
        let mut out: Vec<Exam> = list
            .iter()
            .filter(|s| on.is_none() || s.probes_on())
            .map(|s| Exam {
                name: s.name.clone(),
                hosts: s
                    .probes()
                    .into_iter()
                    .filter(|h| on.is_none_or(|on| on.matches(h)))
                    .map(str::to_owned)
                    .collect(),
                own: s.preset().is_none(),
            })
            .filter(|e| !e.hosts.is_empty())
            .collect();
        out.sort_by_key(|e| !e.own);
        out
    };
    let found = of(&cfg.sites, Some(&SuffixSet::new(&targets(cfg))));
    if found.is_empty() && cfg.mode == Mode::General {
        return of(&prefilled(), None);
    }
    found
}

/// The hosts of the first prefilled site, for a report about an empty list.
pub fn first_hosts() -> Vec<String> {
    let p = &PREFILLED[0];
    p.probes.iter().map(|h| (*h).to_owned()).collect()
}

/// How many sites on the list are the user's own.
pub fn own_count(cfg: &Config) -> usize {
    cfg.sites.iter().filter(|s| s.preset().is_none()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(sites: Vec<Site>) -> Config {
        Config {
            sites,
            ..Config::default()
        }
    }

    fn added(raw: &str) -> Site {
        let mut l = Vec::new();
        add(&mut l, raw).unwrap();
        l.remove(0)
    }

    fn on(c: &Config, host: &str) -> bool {
        SuffixSet::new(&targets(c)).matches(host)
    }

    fn asked(c: &Config, part: &str) -> bool {
        exam(c)
            .iter()
            .flat_map(|e| &e.hosts)
            .any(|h| h.contains(part))
    }

    #[test]
    fn the_catalogue_is_usable() {
        let mut names = HashSet::new();
        for e in catalogue() {
            assert!(names.insert(e.name), "{} twice", e.name);
            assert!(!e.addresses.is_empty(), "{}", e.name);
            for a in &e.addresses {
                // "public suffix" is our own rough check; a few real sites look like one.
                let n = normalize_entry(a);
                assert!(n == Ok((*a).to_owned()) || n == Err("public suffix"), "{a}");
            }
        }
        for p in &PREFILLED {
            let e = entry(p.entry).expect(p.entry);
            for h in p.probes {
                assert!(e.addresses.iter().any(|a| is_part_of(h, a)), "{h}");
            }
        }
        for s in ALSO_A_SITE {
            assert!(is_shared(s) && lookup(s).is_some(), "{s}");
        }
    }

    #[test]
    fn a_typed_site_brings_its_other_addresses() {
        for (typed, name, count) in [
            ("https://discord.com/app", "Discord", 28),
            ("cdn.discordapp.com", "Discord", 28),
            ("roblox.com", "Roblox", 51),
            ("pastebin.com", "Pastebin", 1),
            ("archive.ph", "archive.today", 7),
            // Its owner's list is larger and about other sites.
            ("www.wattpad.com", "Wattpad", 2),
            ("no-such-site.example", "no-such-site.example", 1),
        ] {
            let s = added(typed);
            assert_eq!((s.name.as_str(), s.addresses().len()), (name, count));
        }
        assert!(added("imgur.com").known());
        assert!(!added("no-such-site.example").known());
    }

    #[test]
    fn shared_addresses_are_never_on_by_themselves() {
        // A site on a platform is not the platform, and Google alone is not all of Google.
        for typed in [
            "me.github.io",
            "shop.myshopify.com",
            "someone.tumblr.com",
            "me.itch.io",
            "someone.medium.com",
            "google.com",
            "a.cloudfront.net",
        ] {
            let s = added(typed);
            assert_eq!(s.addresses().len(), 1, "{typed}");
            assert!(!s.known());
        }
        for e in catalogue() {
            let s = Site {
                name: "none.example".into(),
                entry: Some(e.name.into()),
                ..Site::default()
            };
            for a in s.addresses() {
                assert!(!(a.on && is_shared(&a.host)), "{} in {}", a.host, e.name);
            }
        }
        // Typed itself it is on, with the rest of the site.
        for typed in ["facebook.com", "m.facebook.com"] {
            let s = added(typed).addresses();
            for h in ["facebook.com", "fbcdn.net"] {
                assert!(s.iter().any(|a| a.host == h && a.on), "{h} for {typed}");
            }
        }
    }

    #[test]
    fn a_scan_adds_addresses_once() {
        let mut s = added("story.example");
        assert_eq!(s.to_scan(), Some("story.example"));
        let found = |host: &str, on| Found {
            host: host.into(),
            on,
        };
        s.scan_done(vec![
            found("st.ory", true),
            found("cdn.example.net", false),
            found("img.story.example", true),
        ]);
        let of =
            |s: &Site| -> Vec<_> { s.addresses().into_iter().map(|a| (a.host, a.on)).collect() };
        assert_eq!(
            of(&s),
            [
                ("story.example".to_owned(), true),
                ("st.ory".to_owned(), true),
                ("cdn.example.net".to_owned(), false)
            ]
        );
        assert_eq!(s.to_scan(), None);
        // It survives the config file, and a known site is never asked.
        assert_eq!(cleaned(vec![s.clone()]), [s]);
        assert_eq!(prefilled()[0].to_scan(), None);
        let mut many = added("story.example");
        many.scan_done(
            (0..500)
                .map(|i| found(&format!("a{i}.example"), true))
                .collect(),
        );
        assert_eq!(many.addresses().len(), MAX_ADDRESSES);
    }

    #[test]
    fn the_word_a_site_is_known_by() {
        for (host, label) in [
            ("story.example", "story"),
            ("www.story.com.tr", "story"),
            ("a.b.story.co.uk", "story"),
            ("me.github.io", "me"),
            ("x.me.github.io", "me"),
        ] {
            assert_eq!(name_label(host), Some(label), "{host}");
        }
    }

    #[test]
    fn a_removed_site_is_really_gone_and_can_come_back() {
        let mut c = cfg(prefilled());
        assert!(on(&c, "gateway.discord.gg") && on(&c, "www.roblox.com"));
        c.sites.retain(|s| s.name != "Discord");
        assert!(!targets(&c).iter().any(|h| h.contains("discord")));
        assert!(!asked(&c, "discord"));
        assert_eq!(add(&mut c.sites, "discord.gg"), Ok(0));
        assert_eq!(c.sites[0], prefilled()[0]);
        assert!(on(&c, "gateway.discord.gg"));
    }

    #[test]
    fn an_address_can_be_switched_off_and_on() {
        let mut c = cfg(prefilled());
        c.sites[0].switch("discord.media", false);
        assert!(!on(&c, "x.discord.media") && on(&c, "discord.com"));
        // Typing it again switches it on.
        assert_eq!(add(&mut c.sites, "discord.media"), Ok(0));
        assert_eq!(c.sites, prefilled());
        // Without its main address a site cannot be judged.
        for h in ["discord.com", "discord.gg"] {
            c.sites[0].switch(h, false);
        }
        assert!(!asked(&c, "discord"));
        c.sites[0].switch("discord.com", true);
        assert!(exam(&c).iter().any(|e| e.hosts == ["discord.com"]));
    }

    #[test]
    fn what_is_on_the_list_is_not_added_twice() {
        let mut l = prefilled();
        assert!(add(&mut l, "https://discord.com/app").is_err());
        assert!(add(&mut l, "discordapp.net").is_err());
        assert_eq!(add(&mut l, "example.com"), Ok(0));
        assert!(add(&mut l, "cdn.example.com").is_err());
        assert_eq!(add(&mut l, "notexample.com"), Ok(0));
        assert_eq!(l.len(), 8);
    }

    #[test]
    fn typed_text_is_cleaned() {
        let name = |raw: &str| added(raw).name;
        assert_eq!(
            name("  https://www.Example.com/watch?v=1#t "),
            "example.com"
        );
        assert_eq!(name("forum.example.com.tr"), "forum.example.com.tr");
        assert_eq!(name("www.com.example"), "com.example");
        assert_eq!(name("dıscord.example"), "discord.example");
        assert_eq!(name("EXAMPLİNG.EXAMPLE"), "exampling.example");
        // "www.com.tr" without www would be every site under com.tr.
        assert_eq!(name("www.com.tr"), "www.com.tr");
        for bad in [
            "",
            "example",
            "com.tr",
            "1.2.3.4",
            "no spaces.com",
            "https://",
        ] {
            assert!(add(&mut Vec::new(), bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn own_sites_lead_the_exam() {
        let mut c = cfg(prefilled());
        add(&mut c.sites, "mine.example").unwrap();
        c.sites.rotate_left(1);
        let e = exam(&c);
        assert_eq!(e[0].hosts, ["mine.example"]);
        assert!(e[0].own && e[1..].iter().all(|e| !e.own));
        assert_eq!(own_count(&c), 1);
    }

    #[test]
    fn large_lists_survive_config_and_all_enabled_sites_enter_the_exam() {
        let mut c = cfg(prefilled());
        for i in 0..201 {
            add(&mut c.sites, &format!("site{i}.example")).unwrap();
        }
        assert_eq!(c.sites.len(), 207);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        c.save(&path).unwrap();
        assert_eq!(Config::load_or_default(&path), c);
        assert_eq!(exam(&c).len(), 207);
        assert!(asked(&c, "site0.example"));
        c.sites[0].switch("site200.example", false);
        assert!(!c.sites[0].probes_on());
        assert_eq!(exam(&c).len(), 206);
        assert!(!asked(&c, "site200.example"));
    }

    #[test]
    fn an_empty_list_targets_nothing() {
        let mut c = cfg(Vec::new());
        assert!(targets(&c).is_empty() && exam(&c).is_empty());
        c.mode = Mode::General;
        assert!(targets(&c).is_empty());
        assert_eq!(exam(&c).len(), PREFILLED.len());
    }

    #[test]
    fn a_hand_edited_list_is_made_safe() {
        let site = |name: &str, entry: Option<&str>, addresses: &[&str]| Site {
            name: name.into(),
            entry: entry.map(Into::into),
            addresses: addresses.iter().map(|s| (*s).to_owned()).collect(),
            ..Site::default()
        };
        let l = cleaned(vec![
            site("Discord", Some("discord"), &[]),
            site("discord.gg", Some("discord"), &[]),
            site("not a site", None, &[]),
            site(
                "a.example",
                Some("gone"),
                &["B.example", "com", "*.c.example"],
            ),
            site("b.example", Some("roblox"), &[]),
        ]);
        let names: Vec<_> = l.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Discord", "a.example", "b.example"]);
        assert_eq!(l[1].addresses, ["a.example", "b.example", "c.example"]);
        assert_eq!(l[2].addresses().len(), 1);
    }
}
