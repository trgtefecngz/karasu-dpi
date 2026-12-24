//! ISP detection by ASN.
//!
//! Everything fetched here is untrusted input. Bodies are capped, parsed strictly and the
//! organisation name is stripped of control characters before it can reach a log. Both
//! services use HTTPS. The secondary provider remains a strategy-ordering hint only, so
//! changing providers cannot silently change the network identity. This module never stores
//! or logs the public IP: the response bodies are parsed into the ASN and organisation only
//! and then dropped.

use std::io::Read;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client;
use serde::Deserialize;

use crate::config::IspChoice;
use crate::engine::StrategyId;

/// Largest response body accepted from either lookup service.
const MAX_BODY: usize = 16 * 1024;
/// Upper bound for the per-request timeout (the caller may ask for less).
const MAX_TIMEOUT: Duration = Duration::from_secs(4);
/// Longest organisation name kept (characters).
const MAX_ORG_CHARS: usize = 64;
/// Longest `org` / `as` string accepted before parsing.
const MAX_ORG_INPUT: usize = 256;

const IPINFO_URL: &str = "https://ipinfo.io/json";
const IP_SB_URL: &str = "https://api.ip.sb/geoip";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownIsp {
    TurkTelekom,
    Superonline,
    Vodafone,
    TurkNet,
    Turksat,
    Millenicom,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IspInfo {
    pub asn: u32,
    /// Organisation name, already sanitised (no control characters, length capped).
    pub org: String,
    pub known: Option<KnownIsp>,
    /// False when the data came from the secondary provider. Such data may only be
    /// used to order strategies, nothing else (cache keys, network id, ...).
    pub https_asn: bool,
}

impl IspInfo {
    /// The ASN, only when it may be used for anything beyond strategy ordering.
    pub fn https_asn(&self) -> Option<u32> {
        (self.https_asn && self.asn != 0).then_some(self.asn)
    }
}

impl KnownIsp {
    /// Map an ASN to a known ISP. Every number below was confirmed against RIPEstat
    /// `as-overview` on 2026-12-18; the holder name it returned is in the comment.
    pub fn from_asn(asn: u32) -> KnownIsp {
        match asn {
            9121 => KnownIsp::TurkTelekom, // TTNet Turk Telekomunikasyon Anonim Sirketi
            47331 => KnownIsp::TurkTelekom, // TTNET TTNet A.S.
            20978 => KnownIsp::TurkTelekom, // TT_Mobil TT Mobil Iletisim Hizmetleri A.S
            34984 => KnownIsp::Superonline, // TELLCOM-AS Superonline Iletisim Hizmetleri A.S.
            16135 => KnownIsp::Superonline, // TURKCELL-AS TURKCELL ILETISIM HIZMETLERI A.S.
            15924 => KnownIsp::Vodafone,   // BORUSANTELEKOM-AS Vodafone Net Iletisim Hizmetler AS
            15897 => KnownIsp::Vodafone,   // VodafoneTurkey Vodafone Telekomunikasyon A.S.
            12735 => KnownIsp::TurkNet,    // ASTurkNet TurkNet Iletisim Hizmetleri A.S.
            47524 => KnownIsp::Turksat, // AS-TURKSAT Turksat Uydu Haberlesme Kablo TV ve Isletme A.S.
            34296 => KnownIsp::Millenicom, // MILLENICOM-AS Millenicom Telekomunikasyon Hizmetleri Anonim Sirketi
            _ => KnownIsp::Other,
        }
    }

    /// Parse a manual ISP name from the config (case-insensitive, a few aliases).
    pub fn from_name(name: &str) -> Option<KnownIsp> {
        let n: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        Some(match n.as_str() {
            "turktelekom" | "ttnet" | "tt" | "ttmobil" => KnownIsp::TurkTelekom,
            "superonline" | "turkcell" => KnownIsp::Superonline,
            "vodafone" | "vodafonetr" => KnownIsp::Vodafone,
            "turknet" => KnownIsp::TurkNet,
            "turksat" | "kablonet" | "turksatkablonet" => KnownIsp::Turksat,
            "millenicom" => KnownIsp::Millenicom,
            "other" => KnownIsp::Other,
            _ => return None,
        })
    }

    /// Starting order for auto-select: the methods that opened blocked sites most often on this
    /// provider, according to the testers' reports (`res/measured.txt`); with too few PCs the
    /// same over all providers; without those the guess. The order only decides what is tried
    /// first, every method is still tried.
    pub fn preferred_order(&self) -> Vec<StrategyId> {
        self.order_from(&measured(MEASURED))
    }

    fn order_from(&self, all: &[Measured]) -> Vec<StrategyId> {
        let mut order = self.guessed_order();
        let own: Vec<&Measured> = all.iter().filter(|m| m.isp == *self).collect();
        let every: Vec<&Measured> = all.iter().collect();
        let Some(rows) = [own, every].into_iter().find(|r| enough(r)) else {
            return order;
        };
        // Methods with the same rate keep the guessed order.
        order.sort_by_key(|s| {
            let of = || rows.iter().filter(|m| m.method == *s);
            let (opened, tried) = of().fold((0u64, 0u64), |(o, t), m| {
                (o + u64::from(m.opened), t + u64::from(m.tried))
            });
            std::cmp::Reverse((opened * 1000).checked_div(tried).unwrap_or(0))
        });
        order
    }

    /// These orders are GUESSES, not measurements, and have not been verified on a real ISP. The
    /// rest follows [`StrategyId::all`] (see there for which DPI model each
    /// strategy beats). One rule holds for every ISP: a strategy that cuts inside the host name
    /// comes before `Split1`, which leaves the name whole in the second segment and goes last. `HttpHost` is never
    /// included (it does nothing on port 443); every other strategy appears exactly once.
    fn guessed_order(&self) -> Vec<StrategyId> {
        use StrategyId::*;
        let head: &[StrategyId] = match self {
            KnownIsp::TurkTelekom => &[FakeTtlSplit, Disorder, SplitSni],
            // Two reports, but from one PC: still a guess.
            KnownIsp::Superonline => &[FakeTtl, FakeTtlSplit, Disorder, SplitSni],
            KnownIsp::Vodafone => &[Disorder, SplitSni, FakeTtl],
            _ => &[],
        };
        let mut order: Vec<StrategyId> = head.to_vec();
        for s in StrategyId::all() {
            if *s != HttpHost && !order.contains(s) {
                order.push(*s);
            }
        }
        order
    }
}

const MEASURED: &str = include_str!("../../res/measured.txt");
/// A site must have been tried on this many PCs before the counts are believed.
const MIN_PCS: u32 = 3;

/// One line of `res/measured.txt`. The site is kept in the file only: one box of a provider
/// treats all blocked sites alike, and the counts per site can prove that wrong.
struct Measured {
    isp: KnownIsp,
    method: StrategyId,
    opened: u32,
    tried: u32,
    /// Number of PCs whose reports contribute to this row.
    pcs: u32,
}

fn measured(text: &str) -> Vec<Measured> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let [isp, _site, method, opened, tried, pcs] = w[..] else {
                return None;
            };
            let (opened, tried, pcs) = (
                opened.parse().ok()?,
                tried.parse().ok()?,
                pcs.parse().ok()?,
            );
            if opened > tried || pcs > tried {
                return None;
            }
            Some(Measured {
                isp: KnownIsp::from_name(isp)?,
                method: method.parse().ok()?,
                opened,
                tried,
                pcs,
            })
        })
        .collect()
}

fn enough(rows: &[&Measured]) -> bool {
    rows.iter().any(|m| m.pcs >= MIN_PCS)
}

/// Remove control characters and bidi overrides, collapse nothing else, cap the length.
fn sanitize_org(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(MAX_ORG_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parse `"AS<digits>[ <name>]"` strictly. Returns the ASN and the sanitised name.
pub(crate) fn parse_ipinfo_org(org: &str) -> Option<(u32, String)> {
    if org.len() > MAX_ORG_INPUT {
        return None;
    }
    let rest = org.strip_prefix("AS")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > 10 {
        return None;
    }
    let (num, tail) = rest.split_at(digits);
    if !(tail.is_empty() || tail.starts_with(' ')) {
        return None;
    }
    let asn: u32 = num.parse().ok().filter(|n| *n != 0)?;
    Some((asn, sanitize_org(tail)))
}

#[derive(Deserialize)]
struct IpinfoBody {
    org: Option<String>,
}

#[derive(Deserialize)]
struct IpSbBody {
    asn: u32,
    asn_organization: Option<String>,
    isp: Option<String>,
}

/// Parse the ipinfo.io body. Only `org` is deserialised; the public IP is never read.
pub(crate) fn parse_ipinfo_json(body: &[u8]) -> Option<(u32, String)> {
    let b: IpinfoBody = serde_json::from_slice(body).ok()?;
    parse_ipinfo_org(&b.org?)
}

/// Parse only the ASN and organisation fields from IP.SB, ignoring location and IP fields.
fn parse_ip_sb_json(body: &[u8]) -> Option<(u32, String)> {
    let b: IpSbBody = serde_json::from_slice(body).ok()?;
    if b.asn == 0 {
        return None;
    }
    let org = b
        .asn_organization
        .as_deref()
        .map_or_else(String::new, sanitize_org);
    let org = if org.is_empty() {
        sanitize_org(b.isp.as_deref().unwrap_or_default())
    } else {
        org
    };
    Some((b.asn, org))
}

fn http_client(timeout: Duration) -> Result<Client> {
    crate::dns::doh::install_crypto_provider();
    Client::builder()
        .https_only(true)
        .timeout(timeout)
        .connect_timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("karasu-dpi")
        .build()
        .context("cannot build HTTP client")
}

/// GET `url` and return at most `MAX_BODY` bytes. Errors never include the body.
fn fetch_capped(client: &Client, url: &str) -> Result<Vec<u8>> {
    let resp = client
        .get(url)
        .send()
        .map_err(|e| anyhow!("request failed: {}", e.without_url()))?;
    if !resp.status().is_success() {
        bail!("HTTP status {}", resp.status().as_u16());
    }
    if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
        bail!("response too large");
    }
    let mut buf = Vec::new();
    resp.take(MAX_BODY as u64 + 1)
        .read_to_end(&mut buf)
        .context("cannot read response")?;
    if buf.len() > MAX_BODY {
        bail!("response too large");
    }
    Ok(buf)
}

fn info_from(asn: u32, org: String, https_asn: bool) -> IspInfo {
    IspInfo {
        asn,
        org,
        known: Some(KnownIsp::from_asn(asn)),
        https_asn,
    }
}

/// Detect the ISP over HTTPS: ipinfo.io first, then IP.SB as a strategy-ordering hint.
/// The public IP is never kept or logged.
pub fn detect(timeout: Duration) -> Result<IspInfo> {
    let timeout = timeout.min(MAX_TIMEOUT);
    let client = http_client(timeout)?;
    let first = fetch_capped(&client, IPINFO_URL)
        .and_then(|b| parse_ipinfo_json(&b).ok_or_else(|| anyhow!("unexpected response")));
    match first {
        Ok((asn, org)) => Ok(info_from(asn, org, true)),
        Err(e1) => {
            tracing::debug!("ipinfo lookup failed: {e1:#}");
            let second = fetch_capped(&client, IP_SB_URL)
                .and_then(|b| parse_ip_sb_json(&b).ok_or_else(|| anyhow!("unexpected response")));
            match second {
                Ok((asn, org)) => Ok(info_from(asn, org, false)),
                Err(e2) => bail!("ISP detection failed (ipinfo: {e1:#}; ip.sb: {e2:#})"),
            }
        }
    }
}

/// Apply the config choice: a manual name skips detection entirely.
pub fn resolve(choice: &IspChoice, timeout: Duration) -> Result<IspInfo> {
    resolve_with(choice, || detect(timeout))
}

pub(crate) fn resolve_with(
    choice: &IspChoice,
    detect: impl FnOnce() -> Result<IspInfo>,
) -> Result<IspInfo> {
    match choice {
        IspChoice::Auto => detect(),
        IspChoice::Manual(name) => Ok(IspInfo {
            asn: 0,
            org: sanitize_org(name),
            known: Some(KnownIsp::from_name(name).unwrap_or(KnownIsp::Other)),
            https_asn: true,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_mapping() {
        for a in [9121, 47331, 20978] {
            assert_eq!(KnownIsp::from_asn(a), KnownIsp::TurkTelekom, "AS{a}");
        }
        for a in [34984, 16135] {
            assert_eq!(KnownIsp::from_asn(a), KnownIsp::Superonline, "AS{a}");
        }
        for a in [15924, 15897] {
            assert_eq!(KnownIsp::from_asn(a), KnownIsp::Vodafone, "AS{a}");
        }
        assert_eq!(KnownIsp::from_asn(12735), KnownIsp::TurkNet);
        assert_eq!(KnownIsp::from_asn(47524), KnownIsp::Turksat);
        assert_eq!(KnownIsp::from_asn(34296), KnownIsp::Millenicom);
        assert_eq!(KnownIsp::from_asn(13335), KnownIsp::Other);
        assert_eq!(KnownIsp::from_asn(0), KnownIsp::Other);
    }

    #[test]
    fn parse_ipinfo_org() {
        assert_eq!(
            super::parse_ipinfo_org("AS34984 Superonline"),
            Some((34984, "Superonline".into()))
        );
        assert_eq!(
            super::parse_ipinfo_org("AS9121 Turk Telekom"),
            Some((9121, "Turk Telekom".into()))
        );
        assert_eq!(
            super::parse_ipinfo_org("AS9121"),
            Some((9121, String::new()))
        );
        // malformed
        for bad in [
            "",
            "AS",
            "ASx Foo",
            "9121 Foo",
            "as9121 Foo",
            "AS0 Foo",
            "AS-5 Foo",
            "AS9121Foo",
            "AS99999999999 Foo",
            "AS 9121 Foo",
            " AS9121 Foo",
        ] {
            assert_eq!(super::parse_ipinfo_org(bad), None, "{bad:?}");
        }
        // oversized
        assert_eq!(
            super::parse_ipinfo_org(&format!("AS1 {}", "x".repeat(10_000))),
            None
        );
        // control characters are stripped from the org
        let (asn, org) =
            super::parse_ipinfo_org("AS9121 Tu\u{1b}[31mrk\r\nTele\u{202e}kom\0").unwrap();
        assert_eq!(asn, 9121);
        assert!(
            !org.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{org:?}"
        );
        // the org length is capped
        let (_, org) = super::parse_ipinfo_org(&format!("AS1 {}", "y".repeat(200))).unwrap();
        assert!(org.chars().count() <= 64);
    }

    #[test]
    fn parse_ipinfo_json_ignores_ip_and_bad_bodies() {
        let ok = br#"{"ip":"203.0.113.9","city":"X","org":"AS9121 Turk Telekom"}"#;
        assert_eq!(parse_ipinfo_json(ok), Some((9121, "Turk Telekom".into())));
        assert_eq!(parse_ipinfo_json(br#"{"ip":"1.2.3.4"}"#), None);
        assert_eq!(parse_ipinfo_json(br#"{"org":5}"#), None);
        assert_eq!(parse_ipinfo_json(b"not json"), None);
        assert_eq!(parse_ipinfo_json(&[0xff, 0xfe, 0x00]), None);
        assert_eq!(parse_ipinfo_json(b""), None);
    }

    #[test]
    fn parse_ip_sb_json() {
        let ok = br#"{"ip":"203.0.113.9","asn":15924,"asn_organization":"Vodafone Net Iletisim","isp":"Vodafone"}"#;
        assert_eq!(
            super::parse_ip_sb_json(ok),
            Some((15924, "Vodafone Net Iletisim".into()))
        );
        assert_eq!(super::parse_ip_sb_json(br#"{"asn":0,"isp":"x"}"#), None);
        assert_eq!(super::parse_ip_sb_json(br#"{"asn":"15924"}"#), None);
        assert_eq!(super::parse_ip_sb_json(br#"{"status":"fail"}"#), None);
        assert_eq!(super::parse_ip_sb_json(b"<html>captive portal</html>"), None);
        assert_eq!(
            super::parse_ip_sb_json(br#"{"asn":9121,"isp":"TTNET"}"#),
            Some((9121, "TTNET".into()))
        );
        let evil = br#"{"asn":1,"asn_organization":"a\u001b[2Jb\u202e"}"#;
        let (_, org) = super::parse_ip_sb_json(evil).unwrap();
        assert!(!org.chars().any(|c| c.is_control() || c == '\u{202e}'));
    }

    #[test]
    fn isp_client_rejects_plain_http() {
        let client = http_client(Duration::from_secs(1)).unwrap();
        let err = client.get("http://127.0.0.1/").send().unwrap_err();
        assert!(err.is_builder());
    }

    #[test]
    fn manual_override_skips_detect() {
        let info = resolve_with(&IspChoice::Manual("ttnet".into()), || {
            panic!("detect must not run for a manual choice")
        })
        .unwrap();
        assert_eq!(info.known, Some(KnownIsp::TurkTelekom));
        assert!(info.https_asn);
        // An unknown manual name falls back to Other without detecting.
        let info = resolve_with(&IspChoice::Manual("nonsense\u{7}".into()), || {
            panic!("detect must not run")
        })
        .unwrap();
        assert_eq!(info.known, Some(KnownIsp::Other));
        assert!(!info.org.chars().any(char::is_control));
        // Auto does call detect.
        let called = std::cell::Cell::new(false);
        let _ = resolve_with(&IspChoice::Auto, || {
            called.set(true);
            anyhow::bail!("offline")
        });
        assert!(called.get());
    }

    #[test]
    fn untrusted_info_hides_asn() {
        let mut i = IspInfo {
            asn: 9121,
            org: String::new(),
            known: None,
            https_asn: false,
        };
        assert_eq!(i.https_asn(), None);
        i.https_asn = true;
        assert_eq!(i.https_asn(), Some(9121));
    }

    #[test]
    fn the_measured_order_goes_before_the_guess() {
        use StrategyId::*;
        let tt = KnownIsp::TurkTelekom;
        let first = |isp: KnownIsp, text: &str| {
            let o = isp.order_from(&measured(text));
            assert_eq!(o.len(), StrategyId::all().len() - 1, "nothing is left out");
            o[..2].to_vec()
        };
        assert_eq!(first(tt, ""), [FakeTtlSplit, Disorder]);
        // Too few PCs change nothing.
        let few =
            "TurkTelekom discord.com fake-bad-sum 2 2 2\nTurkTelekom own fake-bad-sum 60 60 1";
        assert_eq!(first(tt, few), [FakeTtlSplit, Disorder]);
        let many = "TurkTelekom discord.com split-sni 2 8 8\n\
                    TurkTelekom discord.com disorder 1 8 8\n\
                    TurkTelekom discord.com fake-bad-sum 8 8 8\n\
                    TurkTelekom own split-sni 8 8 4\nbroken line\nTurkTelekom x nope 1 1 1";
        assert_eq!(first(tt, many), [FakeBadSum, SplitSni]);
        // A provider without reports of its own uses those of all the others.
        assert_eq!(first(KnownIsp::Vodafone, many), [FakeBadSum, SplitSni]);
        // Its own count more.
        let both = format!("{many}\nVodafone discord.com fake-ttl 3 3 3");
        assert_eq!(first(KnownIsp::Vodafone, &both), [FakeTtl, Disorder]);
        assert_eq!(first(tt, &both), [FakeBadSum, SplitSni]);
    }

    #[test]
    fn the_shipped_counts_are_readable() {
        let lines = MEASURED.lines().filter(|l| !l.starts_with('#')).count();
        assert_eq!(measured(MEASURED).len(), lines);
    }

    #[test]
    fn preferred_order_complete_without_http_host() {
        let all = [
            KnownIsp::TurkTelekom,
            KnownIsp::Superonline,
            KnownIsp::Vodafone,
            KnownIsp::TurkNet,
            KnownIsp::Turksat,
            KnownIsp::Millenicom,
            KnownIsp::Other,
        ];
        for k in all {
            let order = k.guessed_order();
            assert!(!order.contains(&StrategyId::HttpHost), "{k:?}");
            for s in StrategyId::all()
                .iter()
                .filter(|s| **s != StrategyId::HttpHost)
            {
                assert_eq!(order.iter().filter(|o| *o == s).count(), 1, "{k:?} {s:?}");
            }
            assert_eq!(order.len(), StrategyId::all().len() - 1, "{k:?}");
        }
        assert_eq!(
            KnownIsp::TurkTelekom.guessed_order()[0],
            StrategyId::FakeTtlSplit
        );
        assert_eq!(
            KnownIsp::Vodafone.preferred_order(),
            vec![
                StrategyId::Disorder,
                StrategyId::SplitSni,
                StrategyId::FakeTtl,
                StrategyId::FakeTtlSplit,
                StrategyId::FakeBadSum,
                StrategyId::Split1,
            ]
        );
        assert_eq!(
            KnownIsp::Superonline.preferred_order(),
            vec![
                StrategyId::FakeTtl,
                StrategyId::FakeTtlSplit,
                StrategyId::Disorder,
                StrategyId::SplitSni,
                StrategyId::FakeBadSum,
                StrategyId::Split1,
            ]
        );
        // Unknown ISP: the order is the default one, mildest cutter inside the name first.
        assert_eq!(
            KnownIsp::Other.guessed_order(),
            vec![
                StrategyId::SplitSni,
                StrategyId::Disorder,
                StrategyId::FakeTtlSplit,
                StrategyId::FakeTtl,
                StrategyId::FakeBadSum,
                StrategyId::Split1,
            ]
        );
        // `Split1` leaves the name whole in the second segment: it is last everywhere.
        for k in all {
            assert_eq!(k.guessed_order().last(), Some(&StrategyId::Split1), "{k:?}");
        }
    }

    #[test]
    #[ignore = "live network"]
    fn detect_live() {
        let info = detect(Duration::from_secs(4)).expect("detect");
        assert!(info.asn > 0);
        assert!(info.known.is_some());
        println!("known={:?} https_asn={}", info.known, info.https_asn);
    }
}
