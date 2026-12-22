//! User configuration stored as TOML.

use crate::engine::StrategyId;
use crate::sites::{self, Site};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    Targeted,
    General,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StrategyChoice {
    #[default]
    Auto,
    Manual(StrategyId),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IspChoice {
    #[default]
    Auto,
    Manual(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DnsChoice {
    Off,
    Auto,
    #[default]
    Cloudflare,
    Google,
    Quad9,
    Custom(String),
}

/// Only built-in providers may be remembered as an automatic network preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProvider {
    Cloudflare,
    Google,
    Quad9,
}

impl DnsProvider {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "cloudflare" => Some(Self::Cloudflare),
            "google" => Some(Self::Google),
            "quad9" => Some(Self::Quad9),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Quad9 => "quad9",
        }
    }
}

/// A profile's engine settings. Sites and application preferences are shared across profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkSettings {
    pub mode: Mode,
    pub strategy: StrategyChoice,
    pub isp: IspChoice,
    pub dns: DnsChoice,
    pub quic_block: bool,
    pub udp_fake: bool,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Config::default().network_settings()
    }
}

/// The profile that always exists. It cannot be renamed or deleted.
pub const DEFAULT_PROFILE: &str = "Default";
pub const MAX_PROFILES: usize = 20;
const MAX_PROFILE_NAME: usize = 32;
/// Most networks remembered for one profile; the oldest goes first.
const MAX_NETWORKS: usize = 32;

/// Named engine settings the user can go back to. The settings in use stay in the top-level keys
/// of the file, as in earlier versions; a profile changes only when the user saves to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    /// Ids of the networks this profile belongs to (hashes, see `net::netid`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    pub settings: NetworkSettings,
}

/// Is this the id of one certain network, and not a fallback?
fn certain_network(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A name as it is stored, or why it cannot be used.
fn profile_name(raw: &str) -> Result<String, &'static str> {
    let name: String = raw
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect();
    let name = name.trim();
    if name.is_empty() {
        return Err("Type a profile name first.");
    }
    if name.chars().count() > MAX_PROFILE_NAME {
        return Err("This name is too long.");
    }
    Ok(name.to_owned())
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// One site or profile that cannot be read (from a later version, say) must not cost the whole
/// file.
fn readable<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let all = Vec::<toml::Value>::deserialize(d)?;
    let count = all.len();
    let good: Vec<T> = all.into_iter().filter_map(|v| v.try_into().ok()).collect();
    if good.len() < count {
        tracing::warn!("{} entries of a list in the config cannot be read", count - good.len());
    }
    Ok(good)
}

fn readable_preferences<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Preferences, D::Error> {
    Ok(toml::Value::deserialize(d)?.try_into().unwrap_or_default())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeChoice {
    #[default]
    System,
    Obsidian,
    Paper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub theme: ThemeChoice,
    pub auto_check_updates: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            theme: ThemeChoice::System,
            auto_check_updates: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub mode: Mode,
    pub strategy: StrategyChoice,
    pub isp: IspChoice,
    pub dns: DnsChoice,
    /// The user's list. A file without this key gets the prefilled one; an empty list stays empty.
    #[serde(deserialize_with = "readable")]
    pub sites: Vec<Site>,
    /// The own sites of version 0.1.0. Read once into `sites`, never written.
    #[serde(skip_serializing)]
    pub(crate) my_sites: Vec<String>,
    /// Hosts that are not blocked; they tell a bad strategy from a dead network. The control is
    /// fine when any one of them answers, so one dead host does not look like "offline". Old
    /// files with a single `control_host` still load (see [`control_hosts_compat`]).
    #[serde(alias = "control_host", deserialize_with = "control_hosts_compat")]
    pub control_hosts: Vec<String>,
    /// Drop outbound QUIC Initial packets so browsers fall back from HTTP/3 to TCP, where the
    /// strategies apply. Only real QUIC Initials are dropped; the rest of UDP 443 passes.
    pub quic_block: bool,
    /// EXPERIMENTAL: send one fake datagram before each new UDP flow to a target IP on the
    /// Discord voice port ranges. Off by default; there is no evidence that it is needed.
    pub udp_fake: bool,
    /// The last custom DNS address, so that trying another provider does not lose it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_dns: Option<String>,
    /// Only in the file: `dns` is [`DnsChoice::Auto`]. Earlier versions do not know that choice and
    /// would drop the whole file, so `dns` itself then names a provider they can use.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) dns_auto: bool,
    #[serde(deserialize_with = "readable_preferences")]
    pub preferences: Preferences,
    /// The profile the settings above were taken from.
    pub active_profile: String,
    /// Switch to the profile that belongs to the network the PC is on.
    pub auto_profile: bool,
    /// Empty until the tray app runs for the first time, see [`Config::prepare_profiles`].
    #[serde(deserialize_with = "readable", skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<Profile>,
}

fn default_control_hosts() -> Vec<String> {
    vec!["example.com".into(), "www.microsoft.com".into()]
}

/// Accepts the new list, or the old single string. The old default `example.com` alone becomes
/// the new default list: a saved default must not keep the single point of failure.
fn control_hosts_compat<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(h) if h == "example.com" => default_control_hosts(),
        OneOrMany::One(h) => vec![h],
        OneOrMany::Many(v) => v,
    })
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::default(),
            strategy: StrategyChoice::default(),
            isp: IspChoice::default(),
            dns: DnsChoice::default(),
            sites: sites::prefilled(),
            my_sites: Vec::new(),
            control_hosts: default_control_hosts(),
            quic_block: true,
            udp_fake: false,
            custom_dns: None,
            dns_auto: false,
            preferences: Preferences::default(),
            active_profile: DEFAULT_PROFILE.to_owned(),
            auto_profile: false,
            // Not made here: a profile's own default settings are taken from this function.
            profiles: Vec::new(),
        }
    }
}

impl Config {
    pub fn network_settings(&self) -> NetworkSettings {
        NetworkSettings {
            mode: self.mode,
            strategy: self.strategy,
            isp: self.isp.clone(),
            dns: self.dns.clone(),
            quic_block: self.quic_block,
            udp_fake: self.udp_fake,
        }
    }

    /// Apply the complete profile in one operation. Existing TOML engine keys stay compatible.
    pub fn apply_network_settings(&mut self, settings: NetworkSettings) -> bool {
        if self.network_settings() == settings {
            return false;
        }
        self.mode = settings.mode;
        self.strategy = settings.strategy;
        self.isp = settings.isp;
        self.dns = settings.dns;
        self.remember_custom_dns();
        self.quic_block = settings.quic_block;
        self.udp_fake = settings.udp_fake;
        true
    }

    pub fn remember_custom_dns(&mut self) {
        if let DnsChoice::Custom(url) = &self.dns {
            self.custom_dns = Some(url.clone());
        }
    }

    // ---- profiles ----

    /// Make sure there is a Default profile and that the active one exists. A file of an earlier
    /// version has none: its settings become Default and stay in use.
    pub fn prepare_profiles(&mut self) {
        let mut seen: Vec<String> = Vec::new();
        let mut networks: Vec<String> = Vec::new();
        self.profiles.retain_mut(|p| {
            let Ok(name) = profile_name(&p.name) else {
                return false;
            };
            if seen.iter().any(|s| same_name(s, &name)) || seen.len() >= MAX_PROFILES {
                return false;
            }
            p.networks.retain(|n| certain_network(n) && !networks.contains(n));
            p.networks.truncate(MAX_NETWORKS);
            networks.extend(p.networks.iter().cloned());
            seen.push(name.clone());
            p.name = name;
            true
        });
        match self.profiles.iter().position(|p| same_name(&p.name, DEFAULT_PROFILE)) {
            Some(i) => {
                let mut default = self.profiles.remove(i);
                default.name = DEFAULT_PROFILE.to_owned();
                self.profiles.insert(0, default);
            }
            None => self.profiles.insert(
                0,
                Profile {
                    name: DEFAULT_PROFILE.to_owned(),
                    networks: Vec::new(),
                    settings: self.network_settings(),
                },
            ),
        }
        self.active_profile = match self.profile(&self.active_profile) {
            Some(p) => p.name.clone(),
            None => DEFAULT_PROFILE.to_owned(),
        };
        self.remember_custom_dns();
    }

    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| same_name(&p.name, name))
    }

    /// The settings in use differ from what the active profile holds.
    pub fn profile_changed(&self) -> bool {
        self.profile(&self.active_profile)
            .is_some_and(|p| p.settings != self.network_settings())
    }

    /// Use a profile. Returns whether the engine settings changed.
    pub fn use_profile(&mut self, name: &str) -> Result<bool, &'static str> {
        let Some(p) = self.profile(name).cloned() else {
            return Err("This profile no longer exists.");
        };
        self.active_profile = p.name;
        Ok(self.apply_network_settings(p.settings))
    }

    /// A new profile with the settings in use; it becomes the active one.
    pub fn create_profile(&mut self, raw: &str) -> Result<(), &'static str> {
        let name = profile_name(raw)?;
        if self.profile(&name).is_some() {
            return Err("A profile with this name exists already.");
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err("There are too many profiles. Delete one first.");
        }
        self.profiles.push(Profile {
            name: name.clone(),
            networks: Vec::new(),
            settings: self.network_settings(),
        });
        self.active_profile = name;
        Ok(())
    }

    /// Give the active profile another name.
    pub fn rename_profile(&mut self, raw: &str) -> Result<(), &'static str> {
        let name = profile_name(raw)?;
        if self.active_profile == DEFAULT_PROFILE {
            return Err("Default cannot be renamed.");
        }
        let active = self.active_profile.clone();
        if self.profile(&name).is_some_and(|p| p.name != active) {
            return Err("A profile with this name exists already.");
        }
        if let Some(p) = self.profiles.iter_mut().find(|p| p.name == active) {
            p.name.clone_from(&name);
            self.active_profile = name;
        }
        Ok(())
    }

    /// Store the settings in use in the active profile.
    pub fn save_profile(&mut self) {
        let settings = self.network_settings();
        let active = self.active_profile.clone();
        if let Some(p) = self.profiles.iter_mut().find(|p| p.name == active) {
            p.settings = settings;
        }
    }

    /// Delete the active profile and go back to Default. Returns whether the engine settings
    /// changed.
    pub fn delete_profile(&mut self) -> Result<bool, &'static str> {
        if self.active_profile == DEFAULT_PROFILE {
            return Err("Default cannot be deleted.");
        }
        let active = self.active_profile.clone();
        self.profiles.retain(|p| p.name != active);
        self.use_profile(DEFAULT_PROFILE)
    }

    /// From now on the active profile belongs to this network, and no other one does.
    pub fn bind_network(&mut self, id: &str) -> bool {
        if !certain_network(id) || self.profile_of(id) == Some(self.active_profile.as_str()) {
            return false;
        }
        let active = self.active_profile.clone();
        for p in &mut self.profiles {
            p.networks.retain(|n| n != id);
            if p.name == active {
                if p.networks.len() >= MAX_NETWORKS {
                    p.networks.remove(0);
                }
                p.networks.push(id.to_owned());
            }
        }
        true
    }

    /// The profile that belongs to this network.
    pub fn profile_of(&self, id: &str) -> Option<&str> {
        self.profiles
            .iter()
            .find(|p| p.networks.iter().any(|n| n == id))
            .map(|p| p.name.as_str())
    }

    /// Load the config. A missing or corrupt file yields defaults (corruption is logged).
    pub fn load_or_default(path: &Path) -> Config {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!("cannot read config {}: {e}; using defaults", path.display());
                }
                return Config::default();
            }
        };
        let mut cfg: Config = match toml::from_str(&text) {
            Ok(c) => c,
            Err(e) => {
                // Only the place: the whole error quotes the file, with the user's sites in it.
                tracing::warn!(
                    "corrupt config {} (at byte {:?}); using defaults",
                    path.display(),
                    e.span().map(|s| s.start)
                );
                // The next save replaces the file; what was in it can still be rescued.
                if let Err(e) = std::fs::copy(path, path.with_extension("unreadable.toml")) {
                    tracing::warn!("cannot keep a copy of it: {e}");
                }
                return Config::default();
            }
        };
        if std::mem::take(&mut cfg.dns_auto) {
            cfg.dns = DnsChoice::Auto;
        }
        cfg.sites = sites::cleaned(cfg.sites);
        for site in std::mem::take(&mut cfg.my_sites) {
            let _ = sites::add(&mut cfg.sites, &site);
        }
        cfg
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut file = self.clone();
        if file.dns == DnsChoice::Auto {
            file.dns = DnsChoice::default();
            file.dns_auto = true;
        }
        let text = toml::to_string_pretty(&file).context("serializing config")?;
        crate::targets::write_atomic(path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("KarasuDPI").join("config.toml");
        let cfg = Config {
            mode: Mode::General,
            strategy: StrategyChoice::Manual(StrategyId::FakeTtlSplit),
            isp: IspChoice::Manual("ttnet".into()),
            dns: DnsChoice::Custom("https://dns.example/dns-query".into()),
            sites: {
                let mut l = sites::prefilled();
                sites::add(&mut l, "site.example").unwrap();
                l[1].switch("discord.media", false);
                l
            },
            my_sites: Vec::new(),
            control_hosts: vec!["b.example".into(), "c.example".into()],
            quic_block: false,
            udp_fake: true,
            preferences: Preferences {
                theme: ThemeChoice::Paper,
                auto_check_updates: false,
            },
            custom_dns: Some("https://dns.example/dns-query".into()),
            dns_auto: false,
            active_profile: "Home".into(),
            auto_profile: true,
            profiles: vec![
                Profile {
                    name: DEFAULT_PROFILE.into(),
                    networks: Vec::new(),
                    settings: NetworkSettings::default(),
                },
                Profile {
                    name: "Home".into(),
                    networks: vec!["0123456789abcdef".into()],
                    settings: NetworkSettings {
                        isp: IspChoice::Manual("ttnet".into()),
                        ..NetworkSettings::default()
                    },
                },
            ],
        };
        cfg.save(&path).unwrap();
        assert_eq!(Config::load_or_default(&path), cfg);
    }

    #[test]
    fn config_corrupt_file_gives_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "not toml {{").unwrap();
        let cfg = Config::load_or_default(&path);
        assert_eq!(cfg, Config::default());
        assert_eq!(cfg.mode, Mode::Targeted);
    }

    #[test]
    fn defaults_match_spec() {
        let c = Config::default();
        assert_eq!(c.mode, Mode::Targeted);
        assert_eq!(c.strategy, StrategyChoice::Auto);
        assert_eq!(c.isp, IspChoice::Auto);
        assert_eq!(c.dns, DnsChoice::Cloudflare);
        assert_eq!(c.sites, sites::prefilled());
        assert!(c.quic_block);
        assert!(!c.udp_fake);
    }

    #[test]
    fn legacy_config_keeps_engine_choices_and_gets_only_new_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "mode = 'General'\ndns = 'Quad9'\nquic_block = false\nudp_fake = true\nsites = []\n",
        )
        .unwrap();
        let cfg = Config::load_or_default(&path);
        assert_eq!(cfg.mode, Mode::General);
        assert_eq!(cfg.dns, DnsChoice::Quad9);
        assert!(!cfg.quic_block && cfg.udp_fake);
        assert!(cfg.sites.is_empty());
        assert_eq!(cfg.preferences, Preferences::default());
        cfg.save(&path).unwrap();
        assert_eq!(Config::load_or_default(&path), cfg);
    }

    #[test]
    fn settings_of_an_earlier_version_become_the_default_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "mode = 'General'\nquic_block = false\n[strategy]\nManual = 'disorder'\n[isp]\nManual = 'Millenicom'\n[dns]\nCustom = 'https://dns.example/q'\n",
        )
        .unwrap();
        let mut c = Config::load_or_default(&path);
        let live = c.network_settings();
        assert_eq!(live.isp, IspChoice::Manual("Millenicom".into()));
        assert!(!live.quic_block && live.mode == Mode::General);
        c.prepare_profiles();
        assert_eq!(c.network_settings(), live, "what runs does not change");
        assert_eq!(c.profiles.len(), 1);
        assert_eq!((c.profiles[0].name.as_str(), &c.profiles[0].settings), ("Default", &live));
        assert!(!c.profile_changed() && !c.auto_profile);
        assert_eq!(c.custom_dns.as_deref(), Some("https://dns.example/q"));
        c.save(&path).unwrap();
        let mut again = Config::load_or_default(&path);
        assert_eq!(again, c);
        again.prepare_profiles();
        assert_eq!(again, c);
        // The engine keys are still where an earlier version looks for them.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("mode = \"General\""), "{text}");
    }

    #[test]
    fn profiles_are_made_used_saved_and_deleted() {
        let mut c = Config::default();
        c.prepare_profiles();
        assert!(c.rename_profile("x").is_err() && c.delete_profile().is_err());
        assert!(c.create_profile("  ").is_err() && c.create_profile("DEFAULT").is_err());
        assert!(c.create_profile(&"x".repeat(33)).is_err());
        c.create_profile(" Home ").unwrap();
        c.dns = DnsChoice::Quad9;
        assert!(c.profile_changed());
        c.save_profile();
        assert!(!c.profile_changed());
        // Unsaved changes are left behind.
        c.quic_block = false;
        assert_eq!(c.use_profile("Default"), Ok(true));
        assert_eq!((&c.dns, c.quic_block), (&DnsChoice::Cloudflare, true));
        assert_eq!(c.use_profile("home"), Ok(true));
        assert_eq!((&c.dns, c.quic_block), (&DnsChoice::Quad9, true));
        c.rename_profile("HOME").unwrap();
        assert_eq!(c.active_profile, "HOME");
        assert!(c.rename_profile("default").is_err());
        assert_eq!(c.delete_profile(), Ok(true));
        assert_eq!((c.active_profile.as_str(), &c.dns), ("Default", &DnsChoice::Cloudflare));
        assert!(c.use_profile("HOME").is_err());
        for i in 1..MAX_PROFILES {
            c.create_profile(&format!("p{i}")).unwrap();
        }
        assert!(c.create_profile("one more").is_err());
    }

    #[test]
    fn a_network_belongs_to_one_profile() {
        let (a, b) = ("0123456789abcdef", "fedcba9876543210");
        let mut c = Config::default();
        c.prepare_profiles();
        assert!(c.bind_network(a) && !c.bind_network(a));
        c.create_profile("Home").unwrap();
        assert!(c.bind_network(b) && c.bind_network(a));
        assert_eq!((c.profile_of(a), c.profile_of(b)), (Some("Home"), Some("Home")));
        assert!(c.profiles[0].networks.is_empty());
        // The fallback ids stand for many networks.
        assert!(!c.bind_network("unknown") && !c.bind_network("asn:9121"));
        c.delete_profile().unwrap();
        assert_eq!(c.profile_of(a), None);
    }

    #[test]
    fn broken_profiles_cost_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "mode = 'General'\nactive_profile = 'gone'\n\
             [[profiles]]\nname = 'Later'\n[profiles.settings]\ndns = 'NoSuchProvider'\n\
             [[profiles]]\nname = ' Work '\nnetworks = ['unknown', '0123456789abcdef']\n[profiles.settings]\ndns = 'Google'\n\
             [[profiles]]\nname = 'work'\n[profiles.settings]\n",
        )
        .unwrap();
        let mut c = Config::load_or_default(&path);
        assert_eq!(c.mode, Mode::General, "the rest of the file is kept");
        c.prepare_profiles();
        let names: Vec<_> = c.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["Default", "Work"]);
        assert_eq!(c.profiles[1].networks, ["0123456789abcdef"]);
        assert_eq!(c.profiles[1].settings.dns, DnsChoice::Google);
        assert!(c.profiles[1].settings.quic_block, "missing keys get the defaults");
        assert_eq!(c.active_profile, "Default");
    }

    #[test]
    fn automatic_dns_is_stored_so_that_earlier_versions_read_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut c = Config { dns: DnsChoice::Auto, ..Config::default() };
        c.prepare_profiles();
        c.save(&path).unwrap();
        assert_eq!(Config::load_or_default(&path), c);
        let file: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(file["dns"].as_str(), Some("Cloudflare"));
        // Choosing a provider ends it.
        c.dns = DnsChoice::Quad9;
        c.save(&path).unwrap();
        assert_eq!(Config::load_or_default(&path).dns, DnsChoice::Quad9);
    }

    #[test]
    fn an_unreadable_part_costs_only_itself_and_an_unreadable_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "dns = 'Quad9'\n[[sites]]\nname = 'a.example'\n[[sites]]\nname = 5\n[preferences]\ntheme = 'Later'\n",
        )
        .unwrap();
        let c = Config::load_or_default(&path);
        assert_eq!((&c.dns, c.sites.len(), c.preferences), (&DnsChoice::Quad9, 1, Preferences::default()));
        let text = "dns = 'Later'\nmode = 'General'\n";
        std::fs::write(&path, text).unwrap();
        let c = Config::load_or_default(&path);
        c.save(&path).unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("config.unreadable.toml")).unwrap(), text);
    }

    #[test]
    fn missing_file_gives_default() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::load_or_default(&dir.path().join("nope.toml")),
            Config::default()
        );
    }

    #[test]
    fn the_file_of_0_1_0_keeps_its_own_sites_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "my_sites = [\"mine.example\", \"discord.com\", \"not valid\"]\n\
             probe_hosts = [\"discord.com\", \"gateway.discord.gg\"]\n",
        )
        .unwrap();
        let mut c = Config::load_or_default(&path);
        let names: Vec<_> = c.sites.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names[..2], ["mine.example", "Discord"]);
        assert_eq!(names.len(), 7);
        // Removed stays removed, also when nothing is left.
        c.sites.remove(0);
        c.save(&path).unwrap();
        assert_eq!(Config::load_or_default(&path).sites, sites::prefilled());
        c.sites.clear();
        c.save(&path).unwrap();
        assert!(Config::load_or_default(&path).sites.is_empty());
    }

    #[test]
    fn old_config_without_control_hosts_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "mode = \"General\"\nautostart = true\n").unwrap();
        let c = Config::load_or_default(&path);
        assert_eq!(c.mode, Mode::General);
        assert_eq!(c.control_hosts, default_control_hosts());
    }

    #[test]
    fn old_single_control_host_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        // The old saved default becomes the new default list.
        std::fs::write(&path, "control_host = \"example.com\"\n").unwrap();
        assert_eq!(
            Config::load_or_default(&path).control_hosts,
            default_control_hosts()
        );
        // A host the user chose is kept.
        std::fs::write(&path, "control_host = \"b.example\"\n").unwrap();
        assert_eq!(
            Config::load_or_default(&path).control_hosts,
            vec!["b.example"]
        );
        // The new key takes a list.
        std::fs::write(&path, "control_hosts = [\"x.example\", \"y.example\"]\n").unwrap();
        assert_eq!(
            Config::load_or_default(&path).control_hosts,
            vec!["x.example", "y.example"]
        );
    }
}
