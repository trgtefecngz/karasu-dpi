//! Network environment: which ISP we are on (by ASN) and a stable id for the current
//! network, used by auto-select to order strategies and to cache the winner per network.

pub mod isp;
pub mod netid;
pub mod suffixes;

use std::time::Duration;

use crate::config::IspChoice;

/// Text for `--isp-info`: ASN, organisation, known ISP and network id. No public IP, no MAC.
/// Returns the text and whether detection succeeded.
pub fn info_report(timeout: Duration) -> (String, bool) {
    match isp::resolve(&IspChoice::Auto, timeout) {
        Ok(info) => {
            let known = info
                .known
                .map_or_else(|| "none".to_string(), |k| format!("{k:?}"));
            let text = format!(
                "asn: {}\norg: {}\nknown isp: {}\nsource: {}\nnetwork id: {}",
                info.asn,
                info.org,
                known,
                if info.https_asn {
                    "https"
                } else {
                    "secondary HTTPS provider (ordering only)"
                },
                netid::current(info.https_asn()),
            );
            (text, true)
        }
        Err(e) => (
            format!(
                "isp detection failed: {e:#}\nnetwork id: {}",
                netid::current(None)
            ),
            false,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "live network"]
    fn info_report_live() {
        let (text, ok) = info_report(Duration::from_secs(4));
        assert!(ok, "{text}");
        assert!(text.contains("network id: "));
        // Live check that no dotted-quad IPv4 address leaks into the report.
        assert!(
            !text
                .split_whitespace()
                .any(|w| w.parse::<std::net::Ipv4Addr>().is_ok()),
            "report must not contain an IP"
        );
        println!(
            "{}",
            text.lines()
                .filter(|l| l.starts_with("known") || l.starts_with("source"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
