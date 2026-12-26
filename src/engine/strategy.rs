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
    Overlap,
    FakeSeq,
    OverlapReversed,
    FakeCopy,
}

/// What the reports say of a method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Opened most blocked sites on at least two PCs.
    Proven,
    /// New: no report has tried it.
    Experimental,
    /// No such evidence; kept for providers nobody has reported from.
    Reserve,
}

impl Standing {
    pub fn as_str(self) -> &'static str {
        match self {
            Standing::Proven => "Proven",
            Standing::Reserve => "Reserve",
            Standing::Experimental => "Experimental",
        }
    }
}

impl StrategyId {
    /// Every strategy, in the order Auto tries them when nothing is known about the provider. The
    /// order follows what the testers' reports say:
    ///
    /// * `FakeTtlSplit` and `FakeTtl` send a decoy hello that dies before the server: beat a DPI
    ///   that believes the first complete hello. They opened every blocked site in every report.
    /// * `FakeBadSum` sends the decoy with a broken checksum: the same, where nobody checks it.
    /// * `Split1` cuts after the first byte: beats a DPI that gives a connection up when its first
    ///   piece is too short to be TLS. Needs no decoy.
    /// * `Disorder` and `SplitSni` cut inside the site name, in reverse and in order: beat a DPI
    ///   that does not put the pieces together. No report shows such a one so far.
    ///
    /// The new ones, tried only when none of those opens anything:
    ///
    /// * `Overlap` puts the decoy in front of the first piece in one packet, so far down in the
    ///   sequence that every server throws it away as old. Needs no TTL.
    /// * `FakeSeq` sends the decoy with a sequence number far below the window. Needs no TTL.
    /// * `OverlapReversed` sends the second piece first, beginning one byte early with a wrong byte;
    ///   the first piece then brings the right one. Windows servers keep the wrong one.
    /// * `FakeCopy` is `FakeTtlSplit` with a decoy that looks like the client's own hello, for a DPI
    ///   that knows our one decoy.
    pub const fn all() -> &'static [StrategyId] {
        &[
            StrategyId::FakeTtlSplit,
            StrategyId::FakeTtl,
            StrategyId::FakeBadSum,
            StrategyId::Split1,
            StrategyId::Disorder,
            StrategyId::SplitSni,
            StrategyId::Overlap,
            StrategyId::FakeSeq,
            StrategyId::OverlapReversed,
            StrategyId::FakeCopy,
        ]
    }

    /// How much the testers' reports say for this method.
    pub fn standing(self) -> Standing {
        match self {
            StrategyId::FakeTtlSplit | StrategyId::FakeTtl | StrategyId::FakeBadSum => Standing::Proven,
            StrategyId::Split1 | StrategyId::Disorder | StrategyId::SplitSni => Standing::Reserve,
            StrategyId::Overlap | StrategyId::FakeSeq | StrategyId::OverlapReversed | StrategyId::FakeCopy => Standing::Experimental,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            StrategyId::Split1 => "split1",
            StrategyId::SplitSni => "split-sni",
            StrategyId::Disorder => "disorder",
            StrategyId::FakeTtl => "fake-ttl",
            StrategyId::FakeBadSum => "fake-bad-sum",
            StrategyId::FakeTtlSplit => "fake-ttl-split",
            StrategyId::Overlap => "overlap",
            StrategyId::FakeSeq => "fake-seq",
            StrategyId::OverlapReversed => "overlap-reversed",
            StrategyId::FakeCopy => "fake-copy",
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
        assert_eq!(StrategyId::all().len(), 10);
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
