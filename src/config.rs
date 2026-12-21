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
    #[default]
    Cloudflare,
    Google,
    Quad9,
    Custom(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub mode: Mode,
    pub strategy: StrategyChoice,
    pub isp: IspChoice,
    pub dns: DnsChoice,
    /// The user's list. A file without this key gets the prefilled one; an empty list stays empty.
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
        }
    }
}

impl Config {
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
                return Config::default();
            }
        };
        cfg.sites = sites::cleaned(cfg.sites);
        for site in std::mem::take(&mut cfg.my_sites) {
            let _ = sites::add(&mut cfg.sites, &site);
        }
        cfg
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).context("serializing config")?;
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
