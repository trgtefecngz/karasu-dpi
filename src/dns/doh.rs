//! DNS-over-HTTPS client (RFC 8484, POST with `application/dns-message`).
//!
//! Providers are addressed by IP literal so no bootstrap DNS is needed. The certificates of
//! 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) and 9.9.9.9 (Quad9) all carry the IP as a SAN, so
//! `https://<ip>/dns-query` validates normally (checked live by `doh_live_providers`).
//! `DnsChoice::Off` is rejected: callers should not construct a client when DoH is disabled.

use std::io::Read;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use hickory_proto::op::{Message, MessageType};
use reqwest::blocking::Client;
use reqwest::Url;

use crate::config::DnsChoice;

const DNS_MESSAGE: &str = "application/dns-message";
const TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for a DNS message (64 KiB is the wire maximum over TCP/HTTP).
const MAX_BODY: usize = 65_535;

/// The HTTPS exchange failed (timeout, connect or TLS error, broken body).
#[derive(Debug)]
pub struct TransportFailure(pub String);

impl std::fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportFailure {}

/// The server was reached but did not provide a usable DoH service.
#[derive(Debug)]
pub struct ProviderFailure(anyhow::Error);

impl std::fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for ProviderFailure {}

pub struct DohClient {
    client: Client,
    url: Url,
    /// A refused certificate was logged; once is enough.
    refused: AtomicBool,
}

/// Is a refused certificate the reason of this error?
fn certificate_refused(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(e);
    while let Some(e) = cause {
        // An `io::Error` hides the error it carries from `source`.
        let inner = e
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.get_ref())
            .map(|e| e as &(dyn std::error::Error + 'static));
        if [Some(e), inner].into_iter().flatten().any(|e| {
            matches!(e.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(_)))
        }) {
            return true;
        }
        cause = inner.or_else(|| e.source());
    }
    false
}

impl std::fmt::Debug for DohClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DohClient").finish_non_exhaustive()
    }
}

pub(crate) fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Err means a provider is already installed, which is fine.
        // Deprecated only because it lacks post-quantum kx; plain ring is enough for DoH.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

impl DohClient {
    pub fn new(choice: &DnsChoice) -> Result<DohClient> {
        let url_text = match choice {
            DnsChoice::Off => bail!("DoH is disabled (DnsChoice::Off)"),
            DnsChoice::Auto => bail!("Auto DNS must select a concrete provider"),
            DnsChoice::Cloudflare => "https://1.1.1.1/dns-query",
            DnsChoice::Google => "https://8.8.8.8/dns-query",
            DnsChoice::Quad9 => "https://9.9.9.9/dns-query",
            DnsChoice::Custom(u) => u.as_str(),
        };
        Self::from_url(url_text)
    }

    fn from_url(url_text: &str) -> Result<DohClient> {
        let url = validate_url(url_text)?;
        let host = url.host_str().expect("validated URL has a host");
        install_crypto_provider();
        // No User-Agent: the provider need not know which program asks.
        let mut builder = Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(TIMEOUT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if bare.parse::<std::net::IpAddr>().is_err() {
            let name = host;
            // Resolve once with the system resolver and pin the result.
            let port = url.port_or_known_default().unwrap_or(443);
            let mut addrs: Vec<SocketAddr> = crate::cli::resolve_bounded(name, Duration::from_secs(2))
                .context("cannot resolve DoH host within the bootstrap deadline")?;
            for addr in &mut addrs {
                addr.set_port(port);
            }
            if addrs.is_empty() {
                bail!("DoH host resolved to no addresses");
            }
            builder = builder.resolve_to_addrs(name, &addrs);
        }
        let client = builder.build().context("cannot build HTTPS client")?;
        Ok(DohClient { client, url, refused: AtomicBool::new(false) })
    }

    /// The IPv4 addresses of `host`; an error when there is none.
    pub fn addresses(&self, host: &str) -> Result<Vec<std::net::IpAddr>> {
        let ips = self.lookup(host)?;
        if ips.is_empty() {
            bail!("the answer has no IPv4 address");
        }
        Ok(ips)
    }

    /// The IPv4 addresses in the answer, which can be none; an error only without an answer.
    pub fn lookup(&self, host: &str) -> Result<Vec<std::net::IpAddr>> {
        use hickory_proto::op::Query;
        use hickory_proto::rr::{Name, RData, RecordType};
        use std::str::FromStr;
        let mut q = Message::query();
        q.metadata.id = 0x4b44;
        q.metadata.recursion_desired = true;
        let name = Name::from_str(&format!("{}.", host.trim_end_matches('.'))).context("bad host name")?;
        q.add_query(Query::query(name, RecordType::A));
        let answer = self.resolve(&q.to_vec().context("cannot build the DNS query")?)?;
        let msg = Message::from_vec(&answer).context("bad DNS answer")?;
        let ips: Vec<std::net::IpAddr> = msg
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(std::net::IpAddr::V4(a.0)),
                _ => None,
            })
            .collect();
        Ok(ips)
    }

    /// Resolve a DNS query in wire format. The query goes out with id 0 (RFC 8484 section 4.1)
    /// and the original id is restored in the returned message.
    pub fn resolve(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let (wire_query, original_id) = rewrite_id(query_wire, 0)?;
        Message::from_vec(&wire_query).context("invalid DNS query")?;
        let resp = self
            .client
            .post(self.url.clone())
            .header("Content-Type", DNS_MESSAGE)
            .header("Accept", DNS_MESSAGE)
            .body(wire_query.clone())
            .send()
            .map_err(|e| {
                let refused = certificate_refused(&e);
                if refused && !self.refused.swap(true, Ordering::Relaxed) {
                    // Not the address: a custom one can carry a private token.
                    tracing::warn!("dns: a DoH server showed a certificate that is not valid for it");
                }
                anyhow::Error::new(TransportFailure(format!(
                    "DoH request failed: {}{}",
                    e.without_url(),
                    if refused { " (certificate refused)" } else { "" }
                )))
            })?;
        let status = resp.status();
        let ctype = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        validate_headers(status.as_u16(), ctype.as_deref())?;
        let body = read_body(resp.content_length(), resp)?;
        validate_response(status.as_u16(), ctype.as_deref(), &wire_query, &body)
            .map_err(ProviderFailure)?;
        let (restored, _) = rewrite_id(&body, original_id)?;
        Ok(restored)
    }
}

/// Validate a custom encrypted DNS endpoint without performing DNS or network requests.
/// Errors never echo the user's URL, which can contain a private token.
pub fn validate_url(text: &str) -> Result<Url> {
    let url = Url::parse(text).context("invalid DoH URL")?;
    if url.scheme() != "https" || url.host_str().is_none() {
        bail!("DoH URL must use HTTPS and have a host");
    }
    Ok(url)
}

fn read_body(length: Option<u64>, body: impl Read) -> Result<Vec<u8>> {
    if length.is_some_and(|n| n > MAX_BODY as u64) {
        return Err(ProviderFailure(anyhow!("DoH response too large")).into());
    }
    let mut bytes = Vec::new();
    body.take(MAX_BODY as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| TransportFailure(format!("cannot read DoH response: {e}")))?;
    if bytes.len() > MAX_BODY {
        return Err(ProviderFailure(anyhow!("DoH response too large")).into());
    }
    Ok(bytes)
}

fn validate_headers(status: u16, content_type: Option<&str>) -> Result<()> {
    if status != 200 {
        let error = anyhow!("DoH server returned HTTP {status}");
        // A provider may reject a specific query. Other failures, including redirection,
        // mean that this endpoint is not providing DoH service.
        if matches!(status, 400 | 413 | 414 | 422) {
            return Err(error);
        }
        return Err(ProviderFailure(error).into());
    }
    let essence = content_type
        .and_then(|c| c.split(';').next())
        .map(|c| c.trim().to_ascii_lowercase());
    if essence.as_deref() != Some(DNS_MESSAGE) {
        return Err(ProviderFailure(anyhow!("unexpected DoH content-type")).into());
    }
    Ok(())
}

/// Replace the transaction id of a DNS wire message; returns the new bytes and the old id.
pub(crate) fn rewrite_id(wire: &[u8], new_id: u16) -> Result<(Vec<u8>, u16)> {
    if wire.len() < 12 {
        bail!("DNS message too short ({} bytes)", wire.len());
    }
    let old = u16::from_be_bytes([wire[0], wire[1]]);
    let mut out = wire.to_vec();
    out[0..2].copy_from_slice(&new_id.to_be_bytes());
    Ok((out, old))
}

/// Check an HTTP response against the query that was sent (`sent_query` carries the wire id).
pub(crate) fn validate_response(
    status: u16,
    content_type: Option<&str>,
    sent_query: &[u8],
    body: &[u8],
) -> Result<()> {
    validate_headers(status, content_type)?;
    if body.len() > MAX_BODY {
        bail!("DoH response too large");
    }
    let query = Message::from_vec(sent_query).context("sent query is not a DNS message")?;
    let resp = Message::from_vec(body).context("DoH body is not a DNS message")?;
    if resp.metadata.message_type != MessageType::Response {
        bail!("DoH body is not a DNS response");
    }
    if resp.metadata.op_code != query.metadata.op_code {
        bail!("DNS opcode mismatch between query and response");
    }
    if resp.metadata.id != query.metadata.id {
        bail!(
            "DNS id mismatch: sent {}, got {}",
            query.metadata.id,
            resp.metadata.id
        );
    }
    let q_of = |m: &Message| {
        m.queries
            .iter()
            .map(|q| {
                (
                    q.name().to_ascii().to_ascii_lowercase(),
                    u16::from(q.query_type()),
                    q.query_class(),
                )
            })
            .collect::<Vec<_>>()
    };
    if q_of(&query) != q_of(&resp) {
        bail!("DNS question mismatch between query and response");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;

    fn query_wire(id: u16, name: &str) -> Vec<u8> {
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m.to_vec().unwrap()
    }

    fn response_wire(id: u16, name: &str) -> Vec<u8> {
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.message_type = MessageType::Response;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m.to_vec().unwrap()
    }

    #[test]
    fn doh_id_zero_and_restored() {
        let q = query_wire(0xBEEF, "example.com.");
        let (zeroed, old) = rewrite_id(&q, 0).unwrap();
        assert_eq!(old, 0xBEEF);
        assert_eq!(&zeroed[0..2], &[0, 0]);
        assert_eq!(&zeroed[2..], &q[2..]);
        let (back, was) = rewrite_id(&zeroed, old).unwrap();
        assert_eq!(was, 0);
        assert_eq!(back, q);
        assert!(rewrite_id(&[1, 2, 3], 0).is_err());
    }

    #[test]
    fn rejects_non_https_custom() {
        assert!(DohClient::new(&DnsChoice::Custom("http://1.1.1.1/dns-query".into())).is_err());
        assert!(DohClient::new(&DnsChoice::Custom("not a url".into())).is_err());
        assert!(DohClient::new(&DnsChoice::Off).is_err());
        assert!(DohClient::new(&DnsChoice::Custom("https://1.1.1.1/dns-query".into())).is_ok());
        assert!(DohClient::new(&DnsChoice::Quad9).is_ok());
    }

    #[test]
    fn rejects_mismatched_response() {
        let q = query_wire(0, "example.com.");
        let ok = response_wire(0, "example.com.");
        assert!(validate_response(200, Some("application/dns-message"), &q, &ok).is_ok());
        assert!(validate_response(200, Some("application/dns-message; x=1"), &q, &ok).is_ok());
        // wrong id
        let bad_id = response_wire(7, "example.com.");
        assert!(validate_response(200, Some("application/dns-message"), &q, &bad_id).is_err());
        // wrong question
        let bad_q = response_wire(0, "evil.com.");
        assert!(validate_response(200, Some("application/dns-message"), &q, &bad_q).is_err());
        // not a response (QR bit clear)
        assert!(validate_response(200, Some("application/dns-message"), &q, &q).is_err());
        // status / content type / garbage
        assert!(validate_response(503, Some("application/dns-message"), &q, &ok).is_err());
        assert!(validate_response(200, Some("text/html"), &q, &ok).is_err());
        assert!(validate_response(200, None, &q, &ok).is_err());
        assert!(validate_response(200, Some("application/dns-message"), &q, b"junk").is_err());
    }

    #[test]
    fn response_body_limit_without_content_length() {
        assert_eq!(
            read_body(None, std::io::repeat(0).take(MAX_BODY as u64))
                .unwrap()
                .len(),
            MAX_BODY
        );
        assert!(read_body(None, std::io::repeat(0))
            .unwrap_err()
            .is::<ProviderFailure>());
        assert!(read_body(Some(MAX_BODY as u64 + 1), std::io::empty()).is_err());
    }

    #[test]
    fn rejects_provider_redirect_and_classifies_provider_errors() {
        use crate::dns::breaker::{classify, Outcome};
        for status in [301, 307, 401, 429, 503] {
            let error = validate_headers(status, Some(DNS_MESSAGE)).unwrap_err();
            assert_eq!(classify(&Err(error)), Outcome::Failure);
        }
        assert!(!validate_headers(400, Some(DNS_MESSAGE))
            .unwrap_err()
            .is::<ProviderFailure>());
        assert!(validate_headers(200, Some("text/html"))
            .unwrap_err()
            .is::<ProviderFailure>());
    }

    #[test]
    fn client_does_not_follow_redirects_or_name_the_app() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let destination = format!("{url}/redirected");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            // Consume the headers before responding, avoiding a reset if unread data remains.
            let mut request = std::io::BufReader::new(&mut stream);
            use std::io::BufRead;
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if request.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                head += &line.to_lowercase();
            }
            write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            head
        });
        let client = DohClient::new(&DnsChoice::Cloudflare).unwrap();
        let response = client.client.post(url).send().unwrap();
        assert_eq!(response.status().as_u16(), 307);
        let head = server.join().unwrap();
        assert!(head.starts_with("post / "), "{head}");
        assert!(!head.contains("user-agent") && !head.contains("karasu"), "{head}");
    }

    fn live(choice: DnsChoice) {
        let client = DohClient::new(&choice).unwrap();
        let q = query_wire(0x1234, "example.com.");
        let resp = client.resolve(&q).unwrap();
        let m = Message::from_vec(&resp).unwrap();
        assert_eq!(m.metadata.id, 0x1234);
        assert!(!m.answers.is_empty(), "no answers from {choice:?}: {m:?}");
    }

    #[test]
    #[ignore = "network"]
    fn doh_live_cloudflare() {
        live(DnsChoice::Cloudflare);
    }

    #[test]
    #[ignore = "network"]
    fn doh_live_providers() {
        live(DnsChoice::Google);
        live(DnsChoice::Quad9);
    }
}
