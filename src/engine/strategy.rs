//! Bypass strategy identifiers. Strategy logic arrives in later items.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StrategyId {
    Split1,
    SplitSni,
    Disorder,
    FakeTtl,
    FakeBadSum,
    FakeTtlSplit,
    HttpHost,
}

impl StrategyId {
    /// Every strategy, in the order Auto tries them when nothing else is known (`HttpHost` is
    /// never tried by Auto). All but the last hide the name from a
    /// DPI that reads one segment, by cutting the hello or adding a decoy:
    ///
    /// * `SplitSni` cuts inside the host name: beats a DPI that matches the name in one segment
    ///   and does not reassemble.
    /// * `Disorder` sends the pieces in reverse order: also beats a DPI that reassembles only
    ///   in arrival order.
    /// * `FakeTtlSplit` adds a decoy hello (dies before the server) before the cut: beats a DPI
    ///   that reassembles but trusts the first hello it saw.
    /// * `FakeTtl` and `FakeBadSum` send the decoy only (TTL or checksum makes the server ignore
    ///   it): beat a DPI that judges only the first hello of a flow.
    /// * `Split1` cuts after the first byte and leaves the name whole in the second segment: it
    ///   beats only a DPI that needs a full record header in segment 1, so it goes last.
    ///
    /// These orders are guesses, not measured on real ISPs.
    pub fn all() -> &'static [StrategyId] {
        &[
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeTtlSplit,
            StrategyId::FakeTtl,
            StrategyId::FakeBadSum,
            StrategyId::Split1,
            StrategyId::HttpHost,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            StrategyId::Split1 => "split1",
            StrategyId::SplitSni => "split-sni",
            StrategyId::Disorder => "disorder",
            StrategyId::FakeTtl => "fake-ttl",
            StrategyId::FakeBadSum => "fake-bad-sum",
            StrategyId::FakeTtlSplit => "fake-ttl-split",
            StrategyId::HttpHost => "http-host",
        }
    }
}

impl fmt::Display for StrategyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unknown strategy name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseStrategyError(pub String);

impl fmt::Display for ParseStrategyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown strategy `{}` (expected one of: {})",
            self.0,
            StrategyId::all()
                .iter()
                .map(StrategyId::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

impl std::error::Error for ParseStrategyError {}

impl FromStr for StrategyId {
    type Err = ParseStrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        StrategyId::all()
            .iter()
            .copied()
            .find(|id| id.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| ParseStrategyError(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_matches_serde_kebab_case() {
        for s in StrategyId::all() {
            let ser = toml::Value::try_from(s).map(|v| v.as_str().map(str::to_owned));
            assert_eq!(ser.ok().flatten().as_deref(), Some(s.to_string().as_str()));
        }
        assert_eq!(StrategyId::all().len(), 7);
    }

    #[test]
    fn from_str_roundtrip() {
        for s in StrategyId::all() {
            assert_eq!(s.to_string().parse::<StrategyId>(), Ok(*s));
        }
        assert_eq!("SPLIT-SNI".parse::<StrategyId>(), Ok(StrategyId::SplitSni));
        assert!("nope".parse::<StrategyId>().is_err());
    }
}
