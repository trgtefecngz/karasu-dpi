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
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Which addresses belong to which site: `res/catalogue.txt` (made by `scripts/make-catalogue.mjs`),
/// packed by `build.rs`.
const CATALOGUE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/catalogue"));
/// Most addresses stored for a site that is not in the catalogue.
pub const MAX_ADDRESSES: usize = 60;
/// Most addresses the user can switch per site.
const MAX_SWITCHED: usize = 2000;
/// Longest title the user can give a site, in characters.
const MAX_LABEL: usize = 40;
/// Why [`add`] refuses a site that is there.
pub(crate) const ON_THE_LIST: &str = "This site is on the list already.";

/// Other words people know a site or its app by, and its catalogue entry.
const ALIASES: &[(&str, &str)] = &[
    ("dc", "discord"),
    ("rbx", "roblox"),
    ("bit.ly", "bitly"),
    ("archive.is", "archivetoday"),
    ("archive.ph", "archivetoday"),
    ("archive today", "archivetoday"),
    ("x", "twitter"),
    ("fb", "facebook"),
    ("ig", "instagram"),
    ("insta", "instagram"),
    ("yt", "youtube"),
    ("wp", "whatsapp"),
    ("tg", "telegram"),
    ("epic", "epicgames"),
    ("chatgpt", "openai"),
    ("hoyo", "hoyoverse"),
    ("genshin", "hoyoverse"),
];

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

/// Stable, local identity for a card, independent of the displayed name and address toggles.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SiteId(String);

impl SiteId {
    fn from_key(entry: Option<&str>, name: &str) -> Self {
        let key = match entry {
            Some(entry) => format!("catalogue:{entry}"),
            None => format!("custom:{name}"),
        };
        let digest = Sha256::digest(key.as_bytes());
        Self(digest[..16].iter().map(|b| format!("{b:02x}")).collect())
    }

    fn valid(&self) -> bool {
        self.0.len() == 32
            && self.0.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddressSource {
    Catalogue,
    Custom,
    Discovered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ExtraAddress {
    host: String,
    source: AddressSource,
}

/// An unapproved address found by the bounded site probe. Relationship evidence can be
/// displayed for review without granting permission to modify traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryCandidate {
    pub host: String,
    pub clearly_related: bool,
}

/// One card of the list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Site {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<SiteId>,
    /// A title (prefilled sites) or the address the user typed.
    pub name: String,
    /// What the user calls it. Only for the screen: it identifies nothing and is private.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    /// The catalogue entry its addresses come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<String>,
    /// Without an entry: the typed address, then the ones that were found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    /// Explicit extra addresses are retained independently of catalogue updates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_addresses: Vec<ExtraAddress>,
    /// Suggestions waiting for explicit approval never enter the effective target list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending: Vec<DiscoveryCandidate>,
    /// Suggestions the user turned down; they are not made again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dismissed: Vec<String>,
    /// Catalogue addresses the user took off the card. They are in `off` as well, so an earlier
    /// version, which does not know this list, at least leaves them alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    disabled: bool,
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
    pub source: AddressSource,
    /// Everything but the main address, which the site is known and checked by.
    pub removable: bool,
}

impl Address {
    pub fn editable(&self) -> bool {
        self.removable && self.source == AddressSource::Custom
    }
}

impl Site {
    fn prefilled(p: &Prefilled) -> Site {
        Site {
            name: p.title.to_owned(),
            entry: Some(p.entry.to_owned()),
            id: Some(SiteId::from_key(Some(p.entry), p.title)),
            ..Site::default()
        }
    }

    pub fn id(&self) -> SiteId {
        self.id.clone().unwrap_or_else(|| SiteId::from_key(self.entry.as_deref(), &self.name))
    }

    fn ensure_id(&mut self) {
        if self.id.as_ref().is_none_or(|id| !id.valid()) {
            self.id = Some(SiteId::from_key(self.entry.as_deref(), &self.name));
        }
    }

    pub fn enabled(&self) -> bool {
        !self.disabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.disabled = !enabled;
    }

    /// What the screen calls the site.
    pub fn title(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }

    /// Give the site a title of its own; an empty one brings back the default.
    pub fn set_label(&mut self, raw: &str) {
        let clean: String = raw
            .chars()
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .filter(|c| !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
            .take(MAX_LABEL)
            .collect();
        let clean = clean.trim();
        self.label = (!clean.is_empty() && clean != self.name).then(|| clean.to_owned());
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

    fn hosts(&self) -> Vec<(&str, AddressSource)> {
        let mut hosts: Vec<_> = match &self.entry {
            Some(e) => entry(e)
                .into_iter()
                .flat_map(|e| e.addresses.iter())
                .filter(|h| !self.removed.iter().any(|r| r == *h))
                .map(|h| (*h, AddressSource::Catalogue))
                .collect(),
            None => self.addresses.iter().enumerate().map(|(i, h)| {
                let source = if i == 0 {
                    AddressSource::Custom
                } else {
                    AddressSource::Discovered
                };
                (h.as_str(), source)
            }).collect(),
        };
        if !self.extra_addresses.is_empty() {
            let mut seen: HashSet<_> = hosts.iter().map(|(h, _)| *h).collect();
            hosts.extend(self.extra_addresses.iter()
                .filter(|a| seen.insert(a.host.as_str()))
                .map(|a| (a.host.as_str(), a.source)));
        }
        hosts
    }

    fn on_by_default(&self, host: &str) -> bool {
        !is_shared(host) || self.probes().iter().any(|p| is_part_of(p, host))
    }

    pub fn addresses(&self) -> Vec<Address> {
        let main = self.probes()[0];
        self.hosts()
            .into_iter()
            .map(|(h, source)| Address {
                on: if self.on_by_default(h) {
                    !self.off.iter().any(|o| o == h)
                } else {
                    self.on.iter().any(|o| o == h)
                },
                removable: !is_part_of(main, h),
                host: h.to_owned(),
                source,
            })
            .collect()
    }

    /// Take back what makes this site do less, or something else, than `old`: its switches, and
    /// addresses that were taken off. What was added since stays, and so do title and suggestions.
    pub fn back_to(&mut self, old: &Site) {
        self.disabled = old.disabled;
        self.removed.retain(|h| old.removed.contains(h));
        let here: HashSet<String> = self.hosts().iter().map(|(h, _)| (*h).to_owned()).collect();
        self.addresses.extend(old.addresses.iter().filter(|h| !here.contains(*h)).cloned());
        self.extra_addresses.extend(old.extra_addresses.iter().filter(|a| !here.contains(&a.host)).cloned());
        for a in old.addresses() {
            self.dismissed.retain(|h| *h != a.host);
            self.switch(&a.host, a.on);
        }
    }

    /// The host to ask for more addresses: the typed one, once.
    pub fn to_scan(&self) -> Option<&str> {
        (!self.known() && !self.scanned).then_some(&self.name)
    }

    /// The host an explicit search for more addresses asks, whatever is known already.
    pub fn discovery_host(&self) -> String {
        self.probes()[0].to_owned()
    }

    /// The site answered. What it named waits for the user; nothing is acted on by itself.
    pub fn scan_done(&mut self, found: Vec<Found>) {
        self.scanned = true;
        self.queue_discoveries(found);
    }

    /// Add an explicitly chosen address to a card, including a catalogue card.
    pub fn add_manual_address(&mut self, raw: &str) -> Result<(), &'static str> {
        self.add_extra(&fold(raw), AddressSource::Custom)
    }

    fn add_extra(&mut self, raw: &str, source: AddressSource) -> Result<(), &'static str> {
        let host = normalize_entry(raw).map_err(plain_reason)?;
        if self.hosts().iter().any(|(h, _)| *h == host) {
            return Err("This address is on the list already.");
        }
        if self.removed.contains(&host) {
            self.removed.retain(|h| *h != host);
            self.switch(&host, true);
            return Ok(());
        }
        if self.extra_addresses.len() >= MAX_ADDRESSES {
            return Err("This site has too many additional addresses.");
        }
        self.switch(&host, true);
        self.pending.retain(|candidate| candidate.host != host);
        self.dismissed.retain(|h| *h != host);
        self.extra_addresses.push(ExtraAddress { host, source });
        Ok(())
    }

    /// Catalogue addresses that were taken off the card.
    pub fn removed_count(&self) -> usize {
        self.removed.len()
    }

    /// Put every catalogue address back that was taken off, switched on where that is the default.
    pub fn restore_removed(&mut self) {
        for host in std::mem::take(&mut self.removed) {
            self.off.retain(|h| *h != host);
        }
    }

    /// Take an address off the card. One that was approved is not suggested again; one of the
    /// catalogue stays away when the catalogue is updated.
    pub fn remove_address(&mut self, host: &str) -> Result<(), &'static str> {
        let Some(address) = self.addresses().into_iter().find(|a| a.host == host) else {
            return Err("This address is no longer on the list.");
        };
        if !address.removable {
            return Err("The main address can only be switched off.");
        }
        if address.source == AddressSource::Catalogue {
            self.switch(host, false);
            self.removed.push(host.to_owned());
            return Ok(());
        }
        self.addresses.retain(|h| h != host);
        self.extra_addresses.retain(|a| a.host != host);
        self.on.retain(|h| h != host);
        self.off.retain(|h| h != host);
        if address.source == AddressSource::Discovered {
            self.turn_down(host);
        }
        Ok(())
    }

    /// Correct an address the user added. It keeps its place and its switch.
    pub fn edit_address(&mut self, old: &str, raw: &str) -> Result<(), &'static str> {
        let host = normalize_entry(&fold(raw)).map_err(plain_reason)?;
        if host == old {
            return Ok(());
        }
        let all = self.addresses();
        let Some(address) = all.iter().find(|a| a.host == old && a.editable()) else {
            return Err("This address cannot be edited.");
        };
        if all.iter().any(|a| a.host == host) {
            return Err("This address is on the list already.");
        }
        let on = address.on;
        self.on.retain(|h| h != old);
        self.off.retain(|h| h != old);
        if let Some(extra) = self.extra_addresses.iter_mut().find(|a| a.host == old) {
            extra.host.clone_from(&host);
        }
        self.pending.retain(|candidate| candidate.host != host);
        self.dismissed.retain(|h| *h != host);
        self.switch(&host, on);
        Ok(())
    }

    /// Store discoveries for review. No address or toggle is changed by a suggestion.
    pub fn queue_discoveries(&mut self, found: Vec<Found>) {
        for f in found {
            let Ok(host) = normalize_entry(&f.host) else {
                continue;
            };
            if self.hosts().iter().any(|(h, _)| is_part_of(&host, h))
                || self.dismissed.contains(&host)
                || self.removed.contains(&host)
            {
                continue;
            }
            if let Some(candidate) = self.pending.iter_mut().find(|candidate| candidate.host == host) {
                candidate.clearly_related |= f.on;
            } else if self.pending.len() < MAX_ADDRESSES {
                self.pending.push(DiscoveryCandidate {
                    host,
                    clearly_related: f.on,
                });
            }
        }
    }

    pub fn discovery_candidates(&self) -> &[DiscoveryCandidate] {
        &self.pending
    }

    pub fn approve_discovery(&mut self, host: &str) -> Result<(), &'static str> {
        if !self.pending.iter().any(|candidate| candidate.host == host) {
            return Err("This address is no longer awaiting review.");
        }
        self.add_extra(host, AddressSource::Discovered)
    }

    /// Approve every suggestion that fits; an error says that some are left.
    pub fn approve_all(&mut self) -> Result<(), &'static str> {
        let hosts: Vec<String> = self.pending.iter().map(|c| c.host.clone()).collect();
        let mut result = Ok(());
        for host in hosts {
            if self.hosts().iter().any(|(h, _)| is_part_of(&host, h)) {
                self.pending.retain(|c| c.host != host);
            } else if let Err(why) = self.approve_discovery(&host) {
                result = Err(why);
            }
        }
        result
    }

    pub fn dismiss_discovery(&mut self, host: &str) {
        let before = self.pending.len();
        self.pending.retain(|candidate| candidate.host != host);
        if self.pending.len() < before {
            self.turn_down(host);
        }
    }

    fn turn_down(&mut self, host: &str) {
        if !self.dismissed.iter().any(|h| h == host) {
            // The oldest goes first.
            if self.dismissed.len() >= MAX_ADDRESSES {
                self.dismissed.remove(0);
            }
            self.dismissed.push(host.to_owned());
        }
    }

    /// Does the site match what the user types in the search field? By title, app or brand
    /// name, or address; a pasted link finds the site it belongs to.
    pub fn matches(&self, query: &str) -> bool {
        let q = fold(query);
        if q.is_empty() {
            return true;
        }
        let entry = self.entry.as_deref();
        let words = [Some(self.name.as_str()), self.label.as_deref(), entry];
        words.into_iter().flatten().any(|w| fold(w).contains(&q))
            || ALIASES.iter().any(|(a, e)| Some(*e) == entry && a.starts_with(q.as_str()))
            || {
                let link = normalize_entry(&q).ok();
                self.hosts().iter().any(|(h, _)| {
                    h.contains(&q) || link.as_ref().is_some_and(|l| is_part_of(l, h))
                })
            }
    }

    /// Does this host stand for the site in a check?
    pub fn is_judged_by(&self, host: &str) -> bool {
        self.probes().iter().any(|p| is_part_of(host, p))
    }

    pub fn any_on(&self) -> bool {
        self.enabled() && self.addresses().iter().any(|a| a.on)
    }

    /// Whether an enabled address covers any of the hosts used to judge the site.
    pub fn probes_on(&self) -> bool {
        let probes = self.probes();
        self.enabled()
            && self.addresses().iter().any(|a| a.on && probes.iter().any(|p| is_part_of(p, &a.host)))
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
        clean(&mut self.dismissed, MAX_ADDRESSES);
        clean(&mut self.removed, MAX_SWITCHED);
        if let Some(label) = self.label.take() {
            self.set_label(&label);
        }
        let mut seen_candidates = HashSet::new();
        self.pending.retain_mut(|candidate| {
            let Ok(host) = normalize_entry(&candidate.host) else {
                return false;
            };
            candidate.host = host;
            seen_candidates.insert(candidate.host.clone())
        });
        self.pending.truncate(MAX_ADDRESSES);
        let mut seen = HashSet::new();
        self.extra_addresses.retain_mut(|a| {
            let Ok(host) = normalize_entry(&a.host) else {
                return false;
            };
            a.host = host;
            a.source != AddressSource::Catalogue && seen.insert(a.host.clone())
        });
        self.extra_addresses.truncate(MAX_ADDRESSES);
        if self.preset().is_some_and(|p| p.title == self.name) {
            self.addresses.clear();
            self.ensure_id();
            self.drop_covered();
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
        self.ensure_id();
        self.drop_covered();
        Some(self)
    }

    /// Suggestions that a newer catalogue has on the card anyway.
    fn drop_covered(&mut self) {
        if self.entry.is_none() {
            self.removed.clear();
        }
        let main = self.probes()[0].to_owned();
        self.removed.retain(|h| !is_part_of(&main, h));
        let hosts: Vec<String> = self.hosts().iter().map(|(h, _)| (*h).to_owned()).collect();
        self.pending.retain(|c| !hosts.iter().any(|h| is_part_of(&c.host, h)));
    }
}

/// The list a new user starts with.
pub fn prefilled() -> Vec<Site> {
    PREFILLED.iter().map(Site::prefilled).collect()
}

/// The list of a config file that may have been edited by hand.
pub(crate) fn cleaned(list: Vec<Site>) -> Vec<Site> {
    let mut seen = HashSet::new();
    let mut ids = HashSet::new();
    list.into_iter()
        .filter_map(Site::cleaned)
        .filter(|s| seen.insert(s.entry.clone().unwrap_or_else(|| s.name.clone())))
        .map(|mut s| {
            if !ids.insert(s.id()) {
                s.id = Some(SiteId::from_key(s.entry.as_deref(), &s.name));
                let mut suffix = 1;
                while !ids.insert(s.id()) {
                    s.id = Some(SiteId::from_key(None, &format!("{}:{suffix}", s.name)));
                    suffix += 1;
                }
            }
            s
        })
        .collect()
}

/// Carry over what the worker learned while the user was editing an older copy of the list:
/// suggestions that arrived meanwhile, and that a site was asked.
pub(crate) fn keep_discoveries(edited: &mut [Site], current: &[Site]) {
    for site in edited {
        let Some(known) = current.iter().find(|s| s.id() == site.id()) else {
            continue;
        };
        site.scanned |= known.scanned;
        site.queue_discoveries(
            known
                .pending
                .iter()
                .map(|c| Found { host: c.host.clone(), on: c.clearly_related })
                .collect(),
        );
    }
}

/// Lower case, with the Turkish dotted and dotless i as a plain one.
fn fold(text: &str) -> String {
    text.trim().replace(['ı', 'İ'], "i").to_lowercase()
}

/// The main address of a catalogue entry known by this brand or app name.
fn brand_host(word: &str) -> Option<&'static str> {
    let word = fold(word);
    let name = ALIASES
        .iter()
        .find(|(a, _)| *a == word)
        .map_or(word.as_str(), |(_, e)| e);
    if let Some(p) = PREFILLED.iter().find(|p| p.entry == name || fold(p.title) == name) {
        return Some(p.probes[0]);
    }
    let e = entry(name)?;
    // Its address with the same name, `.com` first; otherwise one that is not shared.
    let same = |a: &&&str| name_label(a) == Some(e.name) && lookup(a).is_some_and(|l| l.name == e.name);
    e.addresses
        .iter()
        .filter(same)
        .min_by_key(|a| (!a.ends_with(".com"), a.len()))
        .copied()
}

/// Why an address was refused, for the screen.
fn plain_reason(why: &'static str) -> &'static str {
    match why {
        "empty" => "Type a site address first.",
        "looks like an IP address" => "Type the site's name, not an IP address.",
        "public suffix" | "single label" => "Type the whole address, for example example.com.",
        _ => "This does not look like a site address.",
    }
}

/// Put what the user typed or pasted on the list, at the top, or say in plain words why not.
/// Returns its place. `www.` goes, so the whole site is covered. An address that is on the list
/// but switched off is switched on. The brand or app name of a catalogue entry works as well.
pub fn add(list: &mut Vec<Site>, raw: &str) -> Result<usize, &'static str> {
    // On a Turkish keyboard the I key types a dotless ı; no one means it in a site address.
    let raw = raw.replace(['ı', 'İ'], "i");
    let raw = brand_host(&raw).map_or(raw, str::to_owned);
    let host = normalize_entry(&raw).map_err(plain_reason)?;
    let host = match host.strip_prefix("www.").map(normalize_entry) {
        Some(Ok(bare)) => bare,
        _ => host,
    };
    let found = lookup(&host);
    // On its card once, and taken off: it comes back there, not as a second card.
    if let Some(i) = list.iter().position(|s| s.removed.iter().any(|r| is_part_of(&host, r))) {
        let site = &mut list[i];
        if let Some(address) = site.removed.iter().find(|r| is_part_of(&host, r)).cloned() {
            site.removed.retain(|r| *r != address);
            site.set_enabled(true);
            site.switch(&address, true);
            return Ok(i);
        }
    }
    let mut switched_off = None;
    for (i, site) in list.iter().enumerate() {
        for a in site.addresses() {
            if !is_part_of(&host, &a.host) {
                continue;
            }
            if a.on && site.enabled() {
                return Err(ON_THE_LIST);
            }
            // In another site's card it may be there only as a suggestion.
            if found.is_none_or(|e| site.entry.as_deref() == Some(e.name)) {
                switched_off = Some((i, a.host));
            }
        }
    }
    if let Some((i, address)) = switched_off {
        list[i].set_enabled(true);
        list[i].switch(&address, true);
        return Ok(i);
    }
    let mut site = match found {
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
    site.id = Some(site.id());
    list.insert(0, site);
    Ok(0)
}

/// Every address the app acts on in Targeted mode, without duplicates. The address each site is
/// known by comes first, because only the first few names are looked up in advance.
pub fn targets(cfg: &Config) -> Vec<String> {
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for site in cfg.sites.iter().filter(|s| s.enabled()) {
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
    pub id: SiteId,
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
                id: s.id(),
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
    fn a_scan_only_suggests() {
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
        assert_eq!(s.addresses().len(), 1);
        assert_eq!(s.discovery_candidates().len(), 2);
        assert_eq!(s.to_scan(), None);
        // It survives the config file, and a known site is never asked by itself.
        assert_eq!(cleaned(vec![s.clone()]), [s]);
        assert_eq!(prefilled()[0].to_scan(), None);
        assert_eq!(prefilled()[0].discovery_host(), "discord.com");
        let mut many = added("story.example");
        many.scan_done(
            (0..500)
                .map(|i| found(&format!("a{i}.example"), true))
                .collect(),
        );
        assert_eq!(many.discovery_candidates().len(), MAX_ADDRESSES);
    }

    #[test]
    fn addresses_an_older_version_found_stay_in_use() {
        let old: Site = toml::from_str(
            "name = 'story.example'\naddresses = ['story.example', 'st.ory', 'cdn.example.net']\noff = ['cdn.example.net']\nscanned = true",
        )
        .unwrap();
        let mut s = cleaned(vec![old]).remove(0);
        let of = |s: &Site| -> Vec<_> {
            s.addresses().into_iter().map(|a| (a.host, a.on, a.removable)).collect()
        };
        assert_eq!(
            of(&s),
            [
                ("story.example".to_owned(), true, false),
                ("st.ory".to_owned(), true, true),
                ("cdn.example.net".to_owned(), false, true)
            ]
        );
        // A removed one is gone, with its switch, and does not come back as a suggestion.
        s.remove_address("cdn.example.net").unwrap();
        s.scan_done(vec![Found { host: "cdn.example.net".into(), on: true }]);
        assert_eq!(of(&s).len(), 2);
        assert!(s.off.is_empty() && s.discovery_candidates().is_empty());
        assert!(s.remove_address("story.example").is_err());
        assert_eq!(cleaned(vec![s.clone()]), [s]);
    }

    #[test]
    fn manual_addresses_can_be_edited_and_removed() {
        let mut s = prefilled().remove(0);
        let before = s.clone();
        s.add_manual_address(" https://My-Bot.example/x ").unwrap();
        assert!(s.add_manual_address("my-bot.example").is_err());
        assert!(s.add_manual_address("nonsense").is_err());
        s.switch("my-bot.example", false);
        assert!(s.edit_address("my-bot.example", "discord.gg").is_err());
        assert!(s.edit_address("discord.gg", "other.example").is_err());
        assert!(s.edit_address("my-bot.example", "1.2.3.4").is_err());
        s.edit_address("my-bot.example", "bot2.example").unwrap();
        let a = s.addresses().into_iter().find(|a| a.host == "bot2.example").unwrap();
        assert!(!a.on && a.editable());
        assert!(!s.addresses().iter().any(|a| a.host == "my-bot.example"));
        assert_eq!(cleaned(vec![s.clone()]), [s.clone()]);
        assert!(s.remove_address("discord.com").is_err());
        s.remove_address("bot2.example").unwrap();
        assert_eq!(s, before);
    }

    #[test]
    fn catalogue_addresses_can_be_taken_off_and_come_back() {
        let mut l = prefilled();
        for h in ["discord.gift", "discord.gg"] {
            l[0].remove_address(h).unwrap();
        }
        let shown = |s: &Site, h: &str| s.addresses().iter().any(|a| a.host == h);
        assert_eq!((l[0].addresses().len(), l[0].removed_count()), (26, 2));
        assert!(!shown(&l[0], "discord.gift"));
        let c = cfg(l.clone());
        assert!(!on(&c, "discord.gift") && on(&c, "discord.com"));
        // It stays away after a restart, is not suggested, and an earlier version sees it as off.
        assert_eq!(cleaned(l.clone()), l);
        l[0].scan_done(vec![Found { host: "discord.gift".into(), on: true }]);
        assert!(l[0].discovery_candidates().is_empty());
        assert!(l[0].off.contains(&"discord.gift".to_owned()));
        // Typed on the card or on the list it comes back, without a second card.
        l[0].add_manual_address("discord.gift").unwrap();
        assert_eq!(add(&mut l, "discord.gg"), Ok(0));
        assert_eq!((l.len(), l[0].removed_count()), (6, 0));
        assert!(on(&cfg(l.clone()), "gateway.discord.gg"));
        l[0].remove_address("discord.gift").unwrap();
        l[0].restore_removed();
        assert_eq!(l[0].addresses(), prefilled()[0].addresses());
        // The main address stays, also when the file says otherwise.
        l[0].removed.push("discord.com".into());
        assert!(shown(&cleaned(l).remove(0), "discord.com"));
    }

    #[test]
    fn a_stale_edit_does_not_lose_or_revive_suggestions() {
        let found = |h: &str| vec![Found { host: h.into(), on: true }];
        let mut current = vec![added("story.example")];
        current[0].scan_done([found("a.example"), found("b.example"), found("c.example")].concat());
        let mut edited = current.clone();
        edited[0].dismiss_discovery("a.example");
        edited[0].approve_discovery("b.example").unwrap();
        edited[0].approve_discovery("c.example").unwrap();
        edited[0].remove_address("c.example").unwrap();
        // Arrives while the user is editing.
        current[0].scan_done(found("late.example"));
        keep_discoveries(&mut edited, &current);
        let left: Vec<_> = edited[0].discovery_candidates().iter().map(|c| c.host.as_str()).collect();
        assert_eq!(left, ["late.example"]);
        assert_eq!(edited[0].addresses().len(), 2);
    }

    #[test]
    fn approving_all_keeps_what_fits() {
        let mut s = added("story.example");
        for i in 0..MAX_ADDRESSES - 1 {
            s.add_manual_address(&format!("m{i}.example")).unwrap();
        }
        let found = ["a.example", "b.example"].map(|h| Found { host: h.into(), on: true });
        s.scan_done(found.to_vec());
        assert!(s.approve_all().is_err());
        assert_eq!((s.addresses().len(), s.discovery_candidates().len()), (MAX_ADDRESSES + 1, 1));
        // One that the catalogue has by now is no suggestion any more.
        let mut d = prefilled().remove(0);
        d.pending.push(DiscoveryCandidate { host: "cdn.discord.gg".into(), clearly_related: true });
        assert!(cleaned(vec![d]).remove(0).discovery_candidates().is_empty());
    }

    #[test]
    fn search_finds_brand_app_and_address() {
        let mut l = prefilled();
        add(&mut l, "imgur.com").unwrap();
        add(&mut l, "forum.example").unwrap();
        l[0].set_label("  My\nforum\u{202e} ");
        assert_eq!((l[0].title(), l[0].name.as_str()), ("My forum", "forum.example"));
        let hits = |q: &str| -> Vec<&str> { l.iter().filter(|s| s.matches(q)).map(Site::title).collect() };
        assert_eq!(hits("").len(), 8);
        for (q, title) in [
            ("DISCORD", "Discord"),
            ("dıscord", "Discord"),
            ("dc", "Discord"),
            ("discordapp.net", "Discord"),
            ("https://cdn.discordapp.com/x", "Discord"),
            ("rbxcdn", "Roblox"),
            ("bit.ly", "Bitly"),
            ("my for", "My forum"),
            ("forum.ex", "My forum"),
            ("Imgur", "imgur.com"),
        ] {
            assert!(hits(q).contains(&title), "{q}: {:?}", hits(q));
        }
        assert!(hits("no such thing").is_empty());
        // The title is only for the screen.
        assert_eq!(exam(&cfg(l.clone()))[0].name, "forum.example");
        assert_eq!(cleaned(l.clone()), l);
    }

    #[test]
    fn a_brand_name_adds_the_catalogue_site() {
        for (typed, name) in [
            ("Twitch", "twitch.tv"),
            ("imgur", "imgur.com"),
            ("fb", "facebook.com"),
            ("Discord", "Discord"),
            ("archive.today", "archive.today"),
        ] {
            let s = added(typed);
            assert_eq!(s.name, name, "{typed}");
            assert!(s.known(), "{typed}");
        }
        for (_, e) in ALIASES {
            assert!(entry(e).is_some(), "{e}");
        }
        assert!(add(&mut Vec::new(), "no-such-brand").is_err());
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

    #[test]
    fn legacy_cards_keep_toggles_and_get_stable_identities() {
        let old: Site = toml::from_str("name = 'Discord'\nentry = 'discord'\noff = ['discord.media']").unwrap();
        let mut site = cleaned(vec![old]).remove(0);
        let id = site.id();
        assert_eq!(id, prefilled()[0].id());
        site.add_manual_address("private-addon.example").unwrap();
        site.set_enabled(false);
        let saved = toml::to_string(&site).unwrap();
        let mut site = cleaned(vec![toml::from_str(&saved).unwrap()]).remove(0);
        assert_eq!(site.id(), id);
        assert!(!site.enabled());
        assert!(!site.any_on());
        assert!(targets(&cfg(vec![site.clone()])).is_empty());
        site.set_enabled(true);
        let addresses = site.addresses();
        assert!(addresses.iter().any(|a| a.host == "private-addon.example" && a.on && a.source == AddressSource::Custom));
        assert!(addresses.iter().any(|a| a.host == "discord.media" && !a.on && a.source == AddressSource::Catalogue));
    }

    #[test]
    fn discoveries_are_inactive_until_approved_and_survive_config() {
        let mut site = added("story.example");
        site.queue_discoveries(vec![
            Found { host: "cdn.story.example".into(), on: true },
            Found { host: "New-Address.example".into(), on: true },
            Found { host: "unwanted.example".into(), on: false },
            Found { host: "com".into(), on: true },
        ]);
        assert_eq!(site.discovery_candidates(), [
            DiscoveryCandidate { host: "new-address.example".into(), clearly_related: true },
            DiscoveryCandidate { host: "unwanted.example".into(), clearly_related: false },
        ]);
        let save = toml::to_string(&site).unwrap();
        let mut site = cleaned(vec![toml::from_str(&save).unwrap()]).remove(0);
        assert!(!on(&cfg(vec![site.clone()]), "new-address.example"));
        site.approve_discovery("new-address.example").unwrap();
        site.dismiss_discovery("unwanted.example");
        assert!(site.discovery_candidates().is_empty());
        assert!(site.addresses().iter().any(|a| a.host == "new-address.example" && a.on && a.source == AddressSource::Discovered));
        assert!(on(&cfg(vec![site]), "new-address.example"));
    }
}
