//! Host names: cleaning what people type, and matching a host against a set of suffixes. The
//! list itself is in [`crate::sites`].

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Write a file so that a crash leaves the old or the new content, never half of it.
pub(crate) fn write_atomic(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replacing {}", path.display()));
    }
    Ok(())
}

/// Second-level labels that are registry suffixes under a country code (`com.tr`, `co.uk`).
const SLD_LABELS: &[&str] = &[
    "com", "net", "org", "edu", "gov", "mil", "co", "ac", "or", "ne", "go", "gen", "web", "biz",
    "info", "k12", "bel", "tsk", "pol", "bbs", "kep", "av", "dr", "name", "nom", "sch", "ltd",
    "plc", "me", "id",
];

/// A hard-coded check for names that are (or look like) public suffixes. Not a full list.
pub(crate) fn is_public_suffix(labels: &[&str]) -> bool {
    match labels {
        [_] => true,
        [first, tld] => tld.len() == 2 && SLD_LABELS.contains(first),
        _ => false,
    }
}

/// Clean one user entry into a bare lowercase host suffix, or say why it is rejected.
pub fn normalize_entry(raw: &str) -> std::result::Result<String, &'static str> {
    let mut s = raw.trim().to_lowercase();
    if let Some(i) = s.find("://") {
        s = s.get(i + 3..).unwrap_or("").to_owned();
    }
    let end = s.find(['/', '?', '#']).unwrap_or(s.len());
    s.truncate(end);
    if let Some((h, port)) = s.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("bad port");
        }
        s = h.to_owned();
    }
    let s = s.strip_prefix("*.").unwrap_or(&s);
    let s = s.trim_start_matches('.').trim_end_matches('.');
    if s.is_empty() {
        return Err("empty");
    }
    if s.len() > 253 {
        return Err("too long");
    }
    let labels: Vec<&str> = s.split('.').collect();
    for l in &labels {
        let ok = !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !ok {
            return Err("invalid host name");
        }
    }
    if labels.len() < 2 {
        return Err("single label");
    }
    if labels
        .last()
        .is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("looks like an IP address");
    }
    if is_public_suffix(&labels) {
        return Err("public suffix");
    }
    Ok(s.to_owned())
}

/// Suffix set with an `O(labels)` lookup, independent of how many suffixes it holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuffixSet(HashSet<String>);

impl SuffixSet {
    /// Entries are trimmed of spaces and dots and lowercased; empty ones are ignored.
    pub fn new<S: AsRef<str>>(suffixes: &[S]) -> SuffixSet {
        SuffixSet(
            suffixes
                .iter()
                .map(|t| t.as_ref().trim().trim_matches('.').to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect(),
        )
    }

    /// Whether `host` equals a suffix or is a sub-domain of one (label-boundary aware).
    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = host.as_str();
        loop {
            if self.0.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_public_suffixes_and_junk() {
        let long = format!("{}.com", "a".repeat(64));
        let junk = [
            "com",
            "com.tr",
            "co.uk",
            "localhost",
            "",
            "   ",
            ".",
            "*.",
            "a b.com",
            "bad_name.com",
            "-a.com",
            "a-.com",
            "a..com",
            "1.2.3.4",
            "[::1]",
            "host:abc",
            "exämple.com",
            long.as_str(),
        ];
        for j in junk {
            assert!(normalize_entry(j).is_err(), "{j:?} accepted");
        }
        assert!(normalize_entry("dis.gd").is_ok());
        assert!(normalize_entry("sub.com.tr").is_ok());
    }

    #[test]
    fn cleans_the_forms_of_one_name() {
        for raw in [
            "  Discord.COM ",
            "https://discord.com/app?x=1",
            "*.discord.com.",
            "discord.com:443",
            ".discord.com",
        ] {
            assert_eq!(normalize_entry(raw).unwrap(), "discord.com", "{raw:?}");
        }
        assert!(normalize_entry("xn--80ak6aa92e.com").is_ok());
    }

    #[test]
    fn suffix_set_matches_on_label_boundaries() {
        let s = SuffixSet::new(&["Discord.com", ".discord.gg.", ""]);
        assert!(s.matches("discord.com"));
        assert!(s.matches("A.B.DISCORD.gg."));
        assert!(!s.matches("notdiscord.com"));
        assert!(!s.matches("discord.com.evil.org"));
        assert!(!s.matches(""));
        assert!(!s.matches("."));
    }
}
