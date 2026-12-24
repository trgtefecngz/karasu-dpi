//! Is there a newer release? Asks GitHub's public list and compares version numbers. Nothing is
//! downloaded or installed, and the answer only ever adds a hint with a link to the fixed release
//! page; no address from the answer is used.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::io::Read;
use std::time::Duration;

const LATEST: &str = "https://api.github.com/repos/trgtefecngz/karasu-dpi/releases/latest";
/// Where the user is sent.
pub const PAGE: &str = "https://github.com/trgtefecngz/karasu-dpi/releases/latest";
const MAX_BODY: u64 = 512 * 1024;
const TIME_LIMIT: Duration = Duration::from_secs(8);

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

/// `26.12.2` or `v26.12.2`, strictly three numbers.
fn numbers(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.strip_prefix('v').unwrap_or(version).split('.');
    let mut next = || {
        let p = parts.next()?;
        let plain = !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit());
        plain.then(|| p.parse().ok()).flatten()
    };
    let found = [next()?, next()?, next()?];
    parts.next().is_none().then_some(found)
}

/// The version in the answer when it is newer than `current`, rebuilt from its numbers.
fn newer(body: &[u8], current: &str) -> Result<Option<String>> {
    let release: Release = serde_json::from_slice(body).context("unexpected answer")?;
    let theirs = numbers(&release.tag_name).context("unexpected version")?;
    // A trial build is called `26.12.3-trial`; the release of that number is newer than it.
    let (plain, trial) = current.split_once('-').map_or((current, false), |(v, _)| (v, true));
    let ours = numbers(plain).context("own version")?;
    Ok((theirs > ours || trial && theirs == ours).then(|| format!("{}.{}.{}", theirs[0], theirs[1], theirs[2])))
}

/// Blocks for some seconds at most.
pub fn check() -> Result<Option<String>> {
    crate::dns::doh::install_crypto_provider();
    let answer = reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(TIME_LIMIT)
        .connect_timeout(TIME_LIMIT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("karasu-dpi")
        .build()?
        .get(LATEST)
        .send()?;
    anyhow::ensure!(answer.status().is_success(), "HTTP status {}", answer.status().as_u16());
    let mut body = Vec::new();
    answer.take(MAX_BODY + 1).read_to_end(&mut body)?;
    anyhow::ensure!(body.len() as u64 <= MAX_BODY, "the answer is too large");
    newer(&body, env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        let ask = |tag: &str, current: &str| {
            newer(format!(r#"{{"tag_name":"{tag}","html_url":"https://evil.example"}}"#).as_bytes(), current).ok()
        };
        for (tag, current, expected) in [
            ("v26.12.3", "26.12.2", Some("26.12.3")),
            ("v26.12.10", "26.12.9", Some("26.12.10")),
            ("27.1.1", "26.12.9", Some("27.1.1")),
            ("v26.12.2", "26.12.2", None),
            ("v26.12.1", "26.12.2", None),
            ("v26.12.2", "26.12.3-trial", None),
            ("v26.12.3", "26.12.3-trial", Some("26.12.3")),
        ] {
            assert_eq!(ask(tag, current), Some(expected.map(str::to_owned)), "{tag}");
        }
        for odd in ["latest", "v26.12", "v26.12.3.4", "v26.12.3-beta", "v26.12.99999999999", "v26..3"] {
            assert_eq!(ask(odd, "26.12.2"), None, "{odd}");
        }
        assert!(newer(b"not json", "26.12.2").is_err());
        // This very build can compare itself.
        assert_eq!(ask("v1.0.0", env!("CARGO_PKG_VERSION")), Some(None));
    }

    #[test]
    #[ignore = "live network"]
    fn check_live() {
        println!("{:?}", check());
    }
}
