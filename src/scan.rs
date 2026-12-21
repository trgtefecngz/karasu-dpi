//! Asks a site that is not in the catalogue which other addresses belong to it: the names in its
//! certificate and the names its start page mentions.
//!
//! Everything read here comes from outside and is read by an elevated process, so:
//! * only the typed site is contacted, over verified HTTPS, without a proxy; a redirect is
//!   followed only inside the site; no script runs and nothing a page names is loaded (Windows
//!   itself may ask the certificate's issuer whether it was revoked);
//! * time, page size and the number of names are limited;
//! * a page can only suggest. A name is switched on by itself only when the site's own
//!   certificate carries it or when it is the same name under another ending, and never when
//!   other sites share it. Around a typed sub-domain nothing is: it may be someone's page
//!   on a platform, and the rest belongs to other people.
//!
//! Site names are private: errors and log lines carry none.

use crate::sites::{is_part_of, is_service, is_shared, is_whole_site, known_elsewhere, name_label};
use crate::targets::normalize_entry;
use std::collections::HashSet;
use std::io::Read;
use std::time::{Duration, Instant};

/// Time for one attempt, all in all.
const TIME_LIMIT: Duration = Duration::from_secs(8);
/// No single wait for the network is longer than this.
const STEP_LIMIT: Duration = Duration::from_secs(4);
/// Most of the page that is read; names are near the top.
const MAX_PAGE: usize = 512 * 1024;
const MAX_REDIRECTS: usize = 3;
/// Most names looked at in one page, and most in one certificate.
const MAX_SEEN: usize = 3000;
/// Most addresses suggested for a site.
const MAX_FOUND: usize = 40;
/// A certificate for more sites than this belongs to a hosting company, not to one owner.
const MAX_CERT_SITES: usize = 10;

/// An address that may belong to the site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub host: String,
    /// It clearly belongs to the site.
    pub on: bool,
}

/// What a site sent back, before anything is concluded from it.
#[derive(Debug, Default)]
struct Answer {
    certificate: Vec<String>,
    policy: String,
    page: Vec<u8>,
    /// An error page or a check against bots instead of the site.
    refused: bool,
}

/// Ask `site` (a cleaned host name). `None` when it did not answer; that is not the same as an
/// answer without other addresses. Blocks for at most about two [`TIME_LIMIT`]s.
pub fn ask(site: &str) -> Option<Vec<Found>> {
    let base = site.strip_prefix("www.").unwrap_or(site);
    let answer = fetch(base, base).or_else(|| fetch(&format!("www.{base}"), base))?;
    let found = judge(base, &answer);
    // Without the real page only the certificate helps; if it does not, ask again another time.
    (!answer.refused || !found.is_empty()).then_some(found)
}

/// One request to `host`; redirects stay inside `base`.
fn fetch(host: &str, base: &str) -> Option<Answer> {
    use reqwest::redirect::Policy;
    let end = Instant::now() + TIME_LIMIT;
    crate::dns::doh::install_crypto_provider();
    let inside = base.to_owned();
    let client = reqwest::blocking::Client::builder()
        .timeout(STEP_LIMIT)
        .connect_timeout(STEP_LIMIT)
        .no_proxy()
        .referer(false)
        .https_only(true)
        .tls_info(true)
        .user_agent("Mozilla/5.0")
        .redirect(Policy::custom(move |next| {
            let url = next.url();
            let same =
                url.port().is_none() && url.host_str().is_some_and(|h| is_part_of(h, &inside));
            if same && next.previous().len() <= MAX_REDIRECTS {
                next.follow()
            } else {
                next.stop()
            }
        }))
        .build()
        .ok()?;
    let mut answer = client.get(format!("https://{host}/")).send().ok()?;
    let certificate = answer
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|t| t.peer_certificate())
        .map(certificate_names)
        .unwrap_or_default();
    let refused = !answer.status().is_success() && !answer.status().is_redirection();
    let policy = answer
        .headers()
        .get_all(reqwest::header::CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(";");
    let mut page = Vec::new();
    if answer.status().is_success() {
        let mut chunk = [0u8; 16 * 1024];
        // A page that arrives too slowly or is cut off is used as far as it came.
        while page.len() < MAX_PAGE && Instant::now() < end {
            match answer.read(&mut chunk) {
                Ok(n) if n > 0 => page.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
    }
    Some(Answer {
        certificate,
        // The policy of an error page is about that page.
        policy: if refused { String::new() } else { policy },
        page,
        refused,
    })
}

/// The host names in a certificate. It has been verified already; this only reads it.
fn certificate_names(der: &[u8]) -> Vec<String> {
    let der = rustls::pki_types::CertificateDer::from(der);
    webpki::EndEntityCert::try_from(&der)
        .map(|c| {
            c.valid_dns_names()
                .take(MAX_SEEN)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Every host name that follows `//` in a page, also in the `\/\/` form scripts use. Not after
/// a space and the like: that is a comment in a script.
fn page_names(page: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < page.len() && out.len() < MAX_SEEN {
        let start = if page[i..].starts_with(b"//")
            && i > 0
            && matches!(page[i - 1], b':' | b'"' | b'\'' | b'=' | b'(' | b'`')
        {
            i + 2
        } else if page[i..].starts_with(b"\\/\\/") {
            i + 4
        } else {
            i += 1;
            continue;
        };
        let len = page[start..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            .count();
        if len <= 253 {
            out.push(String::from_utf8_lossy(&page[start..start + len]).into_owned());
        }
        i = start + len;
    }
    out
}

/// The host names in a Content-Security-Policy; everything else in it is not a host name.
fn policy_names(policy: &str) -> Vec<String> {
    policy
        .split([' ', ';', ','])
        .filter(|w| w.contains('.') && !w.starts_with('\''))
        .take(MAX_SEEN)
        .map(str::to_owned)
        .collect()
}

/// Decide what the names of an answer mean for `base`.
fn judge(base: &str, answer: &Answer) -> Vec<Found> {
    let clean = |names: Vec<String>| -> Vec<String> {
        let mut seen = HashSet::new();
        names
            .iter()
            .filter_map(|n| normalize_entry(n).ok())
            .map(|n| match n.strip_prefix("www.").map(normalize_entry) {
                Some(Ok(bare)) => bare,
                _ => n,
            })
            .filter(|n| !is_part_of(n, base) && !is_shared(n) && !is_service(n))
            .filter(|n| seen.insert(n.clone()))
            .collect()
    };
    let label = name_label(base);
    let same_name = |n: &str| label.is_some_and(|l| l.len() > 2 && name_label(n) == Some(l));

    let certificate = clean(answer.certificate.clone());
    let owners: HashSet<_> = certificate.iter().map(|n| name_label(n)).collect();
    // The certificate of a platform or a hosting company names its other customers.
    let own_certificate = owners.len() <= MAX_CERT_SITES;
    let whole = is_whole_site(base);

    let mut found: Vec<Found> = certificate
        .into_iter()
        .filter(|n| own_certificate || same_name(n))
        .map(|host| Found { host, on: whole })
        .collect();
    let mut named = policy_names(&answer.policy);
    named.extend(page_names(&answer.page));
    for host in clean(named) {
        let same = same_name(&host);
        // Links to other well-known sites are not part of this one.
        if same || !known_elsewhere(&host) {
            found.push(Found {
                host,
                on: same && whole,
            });
        }
    }
    // A parent before its sub-domains, which it covers.
    found.sort_by_key(|f| (!f.on, f.host.matches('.').count()));
    let mut out: Vec<Found> = Vec::new();
    for f in found {
        if out.len() < MAX_FOUND && !out.iter().any(|o| is_part_of(&f.host, &o.host)) {
            out.push(f);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(certificate: &[&str], policy: &str, page: &str) -> Answer {
        Answer {
            certificate: certificate.iter().map(|s| (*s).to_owned()).collect(),
            policy: policy.to_owned(),
            page: page.as_bytes().to_vec(),
            refused: false,
        }
    }

    fn hosts(found: &[Found], on: bool) -> Vec<&str> {
        found
            .iter()
            .filter(|f| f.on == on)
            .map(|f| f.host.as_str())
            .collect()
    }

    #[test]
    fn the_certificate_and_the_same_name_are_on_the_rest_is_a_suggestion() {
        let a = answer(
            &["*.story.example", "story.example", "*.st.ory"],
            "default-src 'self' https://*.story-cdn.example; img-src https://pics.example.net data:",
            r#"<a href="https://www.story.com.tr/x"><img src='//img.story.example/a.png'>
               "https:\/\/read.short.example\/1" https://www.facebook.com/story
               https://www.tiktok.com/@story https://google.com/?q=1 https://accounts.google.com
               https://securepubads.g.doubleclick.net/x https://d1.cloudfront.net/s.js
               https://cloudfront.net/ http://127.0.0.1/ https://localhost/ https://"#,
        );
        let f = judge("story.example", &a);
        assert_eq!(hosts(&f, true), ["st.ory", "story.com.tr"]);
        assert_eq!(
            hosts(&f, false),
            [
                "story-cdn.example",
                "pics.example.net",
                "read.short.example",
                "d1.cloudfront.net"
            ]
        );
    }

    #[test]
    fn google_is_never_switched_on() {
        // Not even when the certificate or the own name says so.
        let a = answer(
            &["google.com", "*.googleapis.com", "other.example"],
            "https://google.com",
            "https://www.google.com/ https://fonts.gstatic.com",
        );
        for base in ["google.example", "story.example"] {
            let f = judge(base, &a);
            assert_eq!(hosts(&f, true), ["other.example"], "{base}");
            assert!(!f.iter().any(|f| f.host.contains("google.com")));
        }
    }

    #[test]
    fn a_certificate_of_many_owners_proves_nothing() {
        let many: Vec<String> = (0..30).map(|i| format!("customer{i}.example")).collect();
        let mut names: Vec<&str> = many.iter().map(String::as_str).collect();
        names.push("story.net");
        let f = judge("story.example", &answer(&names, "", ""));
        assert_eq!(hosts(&f, true), ["story.net"]);
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn around_a_typed_sub_domain_nothing_is_switched_on() {
        // Platforms our list knows and ones it does not, and endings it does not know.
        for (typed, certificate, page) in [
            ("me.github.io", ["*.github.io", "github.com"], ""),
            ("me.carrd.co", ["*.carrd.co", "carrd.com"], ""),
            (
                "me.no-such-platform.example",
                ["*.no-such-platform.example", "no-such-platform.net"],
                "https://no-such-platform.example/ https://me.example/",
            ),
            (
                "sat.gob.mx",
                ["sat.gob.mx", "*.sat.gob.mx"],
                "https://gob.mx/ https://www.gob.mx/x",
            ),
            (
                "impots.gouv.fr",
                ["impots.gouv.fr", "x.gouv.fr"],
                "https://education.gouv.fr/",
            ),
        ] {
            let f = judge(typed, &answer(&certificate, page, page));
            assert!(f.iter().all(|f| !f.on), "{typed}: {f:?}");
        }
        assert!(is_whole_site("story.com.tr") && is_whole_site("story.example"));
    }

    #[test]
    fn hostile_pages_are_bounded_and_switch_nothing_on() {
        let mut page = "https://a.b-cdn.example/ ".to_owned();
        for i in 0..20_000 {
            page.push_str(&format!("<a href=https://x{i}.evil{i}.example/>"));
        }
        let f = judge("story.example", &answer(&[], &page, &page));
        assert!(f.len() <= MAX_FOUND && f.iter().all(|f| !f.on));
        for junk in [
            "://".repeat(100_000),
            "\\/\\/".repeat(100_000),
            format!("://{}", "a".repeat(1_000_000)),
            format!("://{}", "a.".repeat(500_000)),
            "://com ://com.tr ://.. ://-.- ://1.2.3.4 ://[::1] //console.log".to_owned(),
            "\u{0}://\u{202e}moc.elgoog".to_owned(),
        ] {
            assert_eq!(judge("story.example", &answer(&[], &junk, &junk)), []);
        }
        // Bytes that are not text.
        let raw = Answer {
            page: (0..=255u8).cycle().take(100_000).collect(),
            ..Answer::default()
        };
        assert_eq!(judge("story.example", &raw), []);
        assert!(certificate_names(b"not a certificate").is_empty());
    }

    #[test]
    #[ignore = "live network"]
    fn ask_live() {
        for site in [
            "wattpad.com",
            "grindr.com",
            "t24.com.tr",
            "expired.badssl.com",
        ] {
            println!("{site}: {:?}", ask(site));
        }
    }
}
