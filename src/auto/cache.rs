//! Per-network cache of the strategy that worked, stored at `%ProgramData%\KarasuDPI\cache.toml`.
//!
//! Format: `[networks."<network id>"]` tables with `strategy`, optional `isp_asn`, `verified_at`
//! (unix seconds) and what the search found for which list of sites. The file is treated as untrusted input: it is size-capped,
//! entries are validated one by one (bad ones are skipped, `http-host` is rejected), at most
//! [`MAX_NETWORKS`] networks are kept (the oldest are dropped) and a corrupt file gives an
//! empty cache. Writes are atomic (temp file + rename). Nothing is ever stored under `unknown`.

use crate::config::DnsProvider;
use crate::engine::StrategyId;
use crate::targets::normalize_entry;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Largest cache file read (bytes).
pub const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Most networks kept.
pub const MAX_NETWORKS: usize = 64;
/// Longest accepted network id.
const MAX_KEY_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub strategy: StrategyId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp_asn: Option<u32>,
    /// Unix seconds when the strategy was last verified to work.
    pub verified_at: u64,
    /// Unix seconds of the search that chose it.
    #[serde(default)]
    pub searched_at: u64,
    /// Every site of the list opened then.
    #[serde(default)]
    pub complete: bool,
    /// Stands for the list of sites it was chosen for. Empty in files of version 0.1.0.
    #[serde(default)]
    pub list: String,
    /// The hosts of each site that opened without a strategy.
    #[serde(default)]
    pub open: Vec<Vec<String>>,
    /// The hosts of each site that it opened.
    #[serde(default)]
    pub opened: Vec<Vec<String>>,
    /// The hosts of each blocked site that it did not open. A site in none of the three could not
    /// be judged.
    #[serde(default)]
    pub closed: Vec<Vec<String>>,
    /// Exact card identities and full probe groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<super::select::SiteResult>,
}

impl Entry {
    /// An entry about which only the strategy is known.
    pub fn of(strategy: StrategyId, isp_asn: Option<u32>, verified_at: u64) -> Entry {
        Entry {
            strategy,
            isp_asn,
            verified_at,
            searched_at: 0,
            complete: false,
            list: String::new(),
            open: Vec::new(),
            opened: Vec::new(),
            closed: Vec::new(),
            sites: Vec::new(),
        }
    }

    /// The file can be edited: keep only plausible host names.
    fn cleaned(mut self) -> Entry {
        for groups in [&mut self.open, &mut self.opened, &mut self.closed] {
            for g in groups.iter_mut() {
                g.retain(|h| normalize_entry(h).as_deref() == Ok(h.as_str()));
            }
            groups.retain(|g| !g.is_empty());
        }
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cache {
    path: Option<PathBuf>,
    map: BTreeMap<String, Entry>,
    dns: BTreeMap<String, DnsEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct DnsEntry {
    provider: DnsProvider,
    verified_at: u64,
    /// When the providers were last compared here, if this one is the result. Version 26.12.2
    /// neither writes nor misses these two.
    #[serde(default, skip_serializing_if = "is_zero")]
    compared_at: u64,
    /// Stands for the sites and the method they were compared with.
    #[serde(default, skip_serializing_if = "is_zero")]
    compared_with: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct FileOut<'a> {
    networks: &'a BTreeMap<String, Entry>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    dns_networks: &'a BTreeMap<String, DnsEntry>,
}

/// A network id is a 16-hex hash or `asn:<n>`; anything else (and `unknown`) is refused.
fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k != "unknown"
        && k.len() <= MAX_KEY_LEN
        && k.bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b':')
}

fn valid_entry(e: &Entry) -> bool {
    e.strategy != StrategyId::HttpHost
}

/// Current time in unix seconds (0 if the clock is before 1970).
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// How old something from `at` is. A time in the future is from a clock that was wrong, so it is
/// as old as can be: it would not grow old for a long while otherwise.
pub fn age_secs(now: u64, at: u64) -> u64 {
    if at > now + 300 { u64::MAX } else { now.saturating_sub(at) }
}

impl Cache {
    /// A cache that is never written to disk (tests, `unknown` networks).
    pub fn in_memory() -> Cache {
        Cache::default()
    }

    /// Load the cache. A missing file gives an empty cache; a corrupt, oversize or unreadable
    /// one gives an empty cache and a warning. `save` later writes to the same `path`.
    pub fn load(path: &Path) -> Cache {
        let mut c = Cache {
            path: Some(path.to_path_buf()),
            map: BTreeMap::new(),
            dns: BTreeMap::new(),
        };
        match read_capped(path) {
            Ok(Some(text)) => (c.map, c.dns) = parse(&text, path),
            Ok(None) => {}
            Err(e) => tracing::warn!("ignoring cache {}: {e:#}", path.display()),
        }
        c
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn get(&self, netid: &str) -> Option<&Entry> {
        self.map.get(netid)
    }

    pub fn dns_provider(&self, netid: &str) -> Option<DnsProvider> {
        self.dns.get(netid).map(|e| e.provider)
    }

    /// Store only a verified built-in provider, independently of the DPI selection cache.
    pub fn remember_dns(&mut self, netid: &str, provider: DnsProvider, at: u64) -> bool {
        if !valid_key(netid) || self.dns_provider(netid) == Some(provider) {
            return false;
        }
        // Another provider than the compared one: the comparison no longer speaks for it.
        self.dns.insert(netid.to_owned(), DnsEntry { provider, verified_at: at, compared_at: 0, compared_with: 0 });
        while self.dns.len() > MAX_NETWORKS {
            let oldest = self.dns.iter().filter(|(k, _)| k.as_str() != netid)
                .min_by_key(|(k, e)| (e.verified_at, *k)).map(|(k, _)| k.clone());
            if let Some(k) = oldest { self.dns.remove(&k); } else { break; }
        }
        true
    }

    /// This provider was compared with the others here and is the one to use.
    pub fn compared_dns(&mut self, netid: &str, provider: DnsProvider, with: u64, at: u64) {
        self.remember_dns(netid, provider, at);
        if let Some(e) = self.dns.get_mut(netid) {
            (e.verified_at, e.compared_at, e.compared_with) = (at, at, with);
        }
    }

    /// When and with what the remembered provider was compared here.
    pub fn dns_comparison(&self, netid: &str) -> Option<(u64, u64)> {
        self.dns.get(netid).filter(|e| e.compared_at > 0).map(|e| (e.compared_at, e.compared_with))
    }

    /// [`Cache::put`] for an entry about which only the strategy is known.
    pub fn insert(
        &mut self,
        netid: &str,
        strategy: StrategyId,
        isp_asn: Option<u32>,
        verified_at: u64,
    ) -> bool {
        self.put(netid, Entry::of(strategy, isp_asn, verified_at))
    }

    /// The strategy still works now; what is known about the sites stays.
    pub fn verified(&mut self, netid: &str, isp_asn: Option<u32>, at: u64) {
        if let Some(e) = self.map.get_mut(netid) {
            e.isp_asn = isp_asn;
            e.verified_at = at;
        }
    }

    /// More is known about the sites of the entry for this strategy. Returns whether all of them
    /// open. The caller saves.
    pub fn update_sites(&mut self, netid: &str, strategy: StrategyId, sites: &[super::select::SiteResult]) -> bool {
        use super::select::SiteState;
        let complete = sites.iter().all(|s| matches!(s.state, SiteState::Open | SiteState::Opened));
        if let Some(e) = self.map.get_mut(netid).filter(|e| e.strategy == strategy) {
            e.sites = sites.to_vec();
            e.complete = complete;
        }
        complete
    }

    /// Store a result. Returns false (and stores nothing) for an invalid network id such as
    /// `unknown`, or for `http-host`. Past [`MAX_NETWORKS`] the oldest other entry is dropped.
    pub fn put(&mut self, netid: &str, e: Entry) -> bool {
        if !valid_key(netid) || !valid_entry(&e) {
            return false;
        }
        self.map.insert(netid.to_owned(), e);
        while self.map.len() > MAX_NETWORKS {
            let oldest = self
                .map
                .iter()
                .filter(|(k, _)| k.as_str() != netid)
                .min_by_key(|(k, e)| (e.verified_at, (*k).clone()))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.map.remove(&k),
                None => break,
            };
        }
        true
    }

    pub fn remove(&mut self, netid: &str) -> bool {
        self.map.remove(netid).is_some()
    }

    /// Write the cache atomically (temp file in the same folder, then rename). A cache created
    /// with [`Cache::in_memory`] has no path and does nothing.
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        // A file we write must fit the next load's byte limit. For oversized histories,
        // keep older strategies as hints; their next connection measures all sites anew.
        let mut persisted = self.map.clone();
        let text = loop {
            let text = toml::to_string_pretty(&FileOut {
                networks: &persisted,
                dns_networks: &self.dns,
            })
            .context("serializing cache")?;
            if text.len() as u64 <= MAX_FILE_BYTES {
                break text;
            }
            let Some((_, entry)) = persisted
                .iter_mut()
                .filter(|(_, e)| {
                    !e.list.is_empty()
                        || !e.open.is_empty()
                        || !e.opened.is_empty()
                        || !e.closed.is_empty()
                        || !e.sites.is_empty()
                })
                .min_by_key(|(_, e)| e.verified_at)
            else {
                anyhow::bail!("strategy cache exceeds its disk size limit");
            };
            *entry = Entry::of(entry.strategy, entry.isp_asn, entry.verified_at);
        };
        crate::platform::secure::write_file(path, text.as_bytes())
    }
}

/// Read at most [`MAX_FILE_BYTES`]; `Ok(None)` when the file does not exist.
fn read_capped(path: &Path) -> Result<Option<String>> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("cannot open"),
    };
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .context("cannot read")?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        anyhow::bail!("file larger than {MAX_FILE_BYTES} bytes");
    }
    Ok(Some(String::from_utf8(buf).context("not UTF-8")?))
}

fn parse(text: &str, path: &Path) -> (BTreeMap<String, Entry>, BTreeMap<String, DnsEntry>) {
    let table: toml::Table = match toml::from_str(text) {
        Ok(t) => t,
        Err(e) => {
            // Only the place: the whole error quotes the file, with the user's sites in it.
            tracing::warn!(
                "corrupt cache {} (at byte {:?}); starting empty",
                path.display(),
                e.span().map(|s| s.start)
            );
            return (BTreeMap::new(), BTreeMap::new());
        }
    };
    let mut out = BTreeMap::new();
    match table.get("networks") {
        None => {}
        Some(toml::Value::Table(nets)) => {
            for (k, v) in nets {
                let entry = v.clone().try_into::<Entry>().ok().filter(valid_entry);
                match entry {
                    Some(e) if valid_key(k) => {
                        out.insert(k.clone(), e.cleaned());
                    }
                    _ => tracing::warn!("skipping invalid cache entry in {}", path.display()),
                }
            }
        }
        Some(_) => tracing::warn!("cache {}: `networks` is not a table", path.display()),
    }
    // Keep the newest MAX_NETWORKS.
    while out.len() > MAX_NETWORKS {
        let oldest = out
            .iter()
            .min_by_key(|(k, e)| (e.verified_at, (*k).clone()))
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => out.remove(&k),
            None => break,
        };
    }
    let mut dns: BTreeMap<String, DnsEntry> = table.get("dns_networks")
        .and_then(toml::Value::as_table)
        .into_iter().flatten()
        .filter(|(k, _)| valid_key(k))
        .filter_map(|(k, v)| v.clone().try_into().ok().map(|e| (k.clone(), e)))
        .collect();
    while dns.len() > MAX_NETWORKS {
        let oldest = dns.iter().min_by_key(|(k, e)| (e.verified_at, *k)).map(|(k, _)| k.clone());
        if let Some(k) = oldest { dns.remove(&k); } else { break; }
    }
    (out, dns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::StrategyId;

    #[test]
    fn cache_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("cache.toml");
        let mut c = Cache::load(&path);
        assert_eq!(c.len(), 0);
        assert!(c.insert("0123456789abcdef", StrategyId::Disorder, Some(9121), 1000));
        assert!(c.insert("asn:47331", StrategyId::FakeTtl, None, 2000));
        assert!(!c.insert("unknown", StrategyId::Disorder, None, 3000));
        assert_eq!(Cache::load(&path).len(), 0, "nothing written before save");
        c.save().unwrap();
        let mut c2 = Cache::load(&path);
        assert_eq!(c2.len(), 2);
        let e = c2.get("0123456789abcdef").unwrap();
        assert_eq!(e.strategy, StrategyId::Disorder);
        assert_eq!(e.isp_asn, Some(9121));
        assert_eq!(e.verified_at, 1000);
        assert_eq!(c2.get("asn:47331").unwrap().isp_asn, None);
        assert!(c2.get("unknown").is_none());
        assert!(!dir.path().join("sub").join("cache.toml.tmp").exists());
        assert!(c2.remove("asn:47331"));
        assert!(!c2.remove("asn:47331"));
    }

    #[test]
    fn dns_preferences_are_independent_and_per_network() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.toml");
        let mut c = Cache::load(&path);
        assert!(c.remember_dns("0123456789abcdef", DnsProvider::Quad9, 10));
        assert!(c.remember_dns("abcdef0123456789", DnsProvider::Google, 11));
        assert!(!c.remember_dns("unknown", DnsProvider::Cloudflare, 12));
        assert_eq!(c.len(), 0);
        c.save().unwrap();
        let c = Cache::load(&path);
        assert_eq!(c.dns_provider("0123456789abcdef"), Some(DnsProvider::Quad9));
        assert_eq!(c.dns_provider("abcdef0123456789"), Some(DnsProvider::Google));
        assert!(c.dns_provider("unknown").is_none());
    }

    #[test]
    fn disk_roundtrip_preserves_large_exam() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.toml");
        let mut cache = Cache::load(&path);
        let entry = Entry {
            list: "large".into(),
            complete: true,
            opened: (0..225).map(|i| vec![format!("s{i}.example")]).collect(),
            ..Entry::of(StrategyId::Disorder, None, 1000)
        };
        cache.put("asn:1", entry.clone());
        cache.save().unwrap();
        assert_eq!(Cache::load(&path).get("asn:1"), Some(&entry));
    }

    #[test]
    fn what_the_search_found_survives_and_is_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.toml");
        let mut c = Cache::load(&path);
        let e = Entry {
            searched_at: 900,
            complete: true,
            list: "ab12".into(),
            open: vec![vec!["open.example".into()]],
            opened: vec![vec!["a.example".into(), "b.example".into()]],
            closed: vec![vec!["c.example".into()]],
            ..Entry::of(StrategyId::Disorder, None, 1000)
        };
        assert!(c.put("asn:1", e.clone()));
        c.save().unwrap();
        assert_eq!(Cache::load(&path).get("asn:1"), Some(&e));
        c.verified("asn:1", Some(7), 2000);
        let got = c.get("asn:1").unwrap();
        assert_eq!((got.verified_at, got.searched_at), (2000, 900));
        assert_eq!(got.opened, e.opened);
        std::fs::write(
            &path,
            "[networks.\"asn:1\"]\nstrategy = \"split1\"\nverified_at = 1\n\
             opened = [[\"ok.example\", \"not a host\", \"UPPER.example\"], [\"x\"], []]\n",
        )
        .unwrap();
        let c = Cache::load(&path);
        assert_eq!(c.get("asn:1").unwrap().opened, [["ok.example"]]);
    }

    #[test]
    fn cache_untrusted_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.toml");
        let write = |s: &str| std::fs::write(&path, s).unwrap();

        // Oversize file: ignored as a whole.
        let mut big =
            String::from("[networks.\"asn:1\"]\nstrategy = \"split1\"\nverified_at = 1\n");
        big.push_str(&"# pad\n".repeat(100_000));
        write(&big);
        assert_eq!(Cache::load(&path).len(), 0);

        // Corrupt file.
        write("not toml {{");
        assert_eq!(Cache::load(&path).len(), 0);

        // Bad entries are skipped, good ones kept; http-host and `unknown` rejected.
        write(
            r#"
[networks."asn:1"]
strategy = "disorder"
verified_at = 5
[networks."asn:2"]
strategy = "http-host"
verified_at = 5
[networks."asn:3"]
strategy = "no-such"
verified_at = 5
[networks."asn:4"]
strategy = "split1"
verified_at = "yesterday"
[networks."unknown"]
strategy = "split1"
verified_at = 5
[networks."bad key!"]
strategy = "split1"
verified_at = 5
[networks."asn:5"]
strategy = "split1"
isp_asn = -4
verified_at = 5
[networks."asn:6"]
verified_at = 5
"#,
        );
        let c = Cache::load(&path);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c.get("asn:1").unwrap().strategy, StrategyId::Disorder);

        // `networks` of the wrong type.
        write("networks = 5\n");
        assert_eq!(Cache::load(&path).len(), 0);

        // Too many networks: the 64 newest survive.
        let mut many = String::new();
        for i in 0..100u32 {
            many.push_str(&format!(
                "[networks.\"asn:{}\"]\nstrategy = \"split1\"\nverified_at = {}\n",
                i + 1,
                i + 1
            ));
        }
        write(&many);
        let c = Cache::load(&path);
        assert_eq!(c.len(), 64);
        assert!(c.get("asn:100").is_some());
        assert!(c.get("asn:37").is_some());
        assert!(c.get("asn:36").is_none());

        // Inserting past the cap evicts the oldest.
        let mut c = c;
        assert!(c.insert("asn:999", StrategyId::Split1, None, 5000));
        assert_eq!(c.len(), 64);
        assert!(c.get("asn:37").is_none());
        assert!(c.get("asn:999").is_some());
    }
}
