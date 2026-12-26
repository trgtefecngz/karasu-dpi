//! Console probe: TCP connect + TLS handshake to `host:443`, classified into a small result
//! set, so a developer can see from the command line whether a strategy gets through a DPI.

use crate::auto::dns_rounds::Shot;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use rustls_platform_verifier::BuilderVerifierExt;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// Default per-probe timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeResult {
    /// TLS handshake completed.
    Ok,
    /// The connection was reset (RST) before the handshake finished.
    Reset,
    /// The connection was made, but the handshake did not finish in time.
    Timeout,
    /// No connection to any address of the host: no answer, refused, or no route. The packets
    /// that carry the name were never sent, so no strategy changes this.
    NoConnect,
    /// The host name did not resolve.
    DnsFail,
    /// Someone answered with a certificate that is not valid for the host: a block page, or a
    /// fault of the site.
    BadCert,
    /// Anything else (early close, protocol error).
    TlsError,
}

impl ProbeResult {
    /// The host could not be reached at all, so this says nothing about a strategy.
    pub fn unreachable(self) -> bool {
        matches!(self, ProbeResult::DnsFail | ProbeResult::NoConnect)
    }
}

impl fmt::Display for ProbeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProbeResult::Ok => "Ok",
            ProbeResult::Reset => "Reset",
            ProbeResult::Timeout => "Timeout",
            ProbeResult::NoConnect => "NoConnect",
            ProbeResult::DnsFail => "DnsFail",
            ProbeResult::BadCert => "BadCert",
            ProbeResult::TlsError => "TlsError",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub result: ProbeResult,
    pub ms: u128,
}

/// Refused certificates since the last [`log_refused_certificates`].
static REFUSED: AtomicU32 = AtomicU32::new(0);

/// Write one line for all certificates that probes refused since the last call. Without the names
/// of the sites: they can be private.
pub fn log_refused_certificates() {
    if let Some(line) = refused_line(REFUSED.swap(0, Ordering::Relaxed)) {
        tracing::info!("{line}");
    }
}

fn refused_line(n: u32) -> Option<String> {
    (n > 0).then(|| {
        format!("{n} test connections got a certificate that does not belong to the site (a block page or a fault of the site; no proof of a block by itself)")
    })
}

/// Map an I/O error to a probe result. A rustls error wrapped in an `io::Error` is a TLS error.
pub fn classify_io(e: &std::io::Error) -> ProbeResult {
    if let Some(e) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        if matches!(e, rustls::Error::InvalidCertificate(_)) {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            return ProbeResult::BadCert;
        }
        return ProbeResult::TlsError;
    }
    match e.kind() {
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionRefused => ProbeResult::Reset,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => ProbeResult::Timeout,
        ErrorKind::UnexpectedEof | ErrorKind::InvalidData => ProbeResult::TlsError,
        _ => ProbeResult::Timeout,
    }
}

/// `strategy=<name|none> host=<h> result=<R> ms=<n>`
pub fn format_line(strategy: Option<&str>, host: &str, o: &ProbeOutcome) -> String {
    format!(
        "strategy={} host={} result={} ms={}",
        strategy.unwrap_or("none"),
        host,
        o.result,
        o.ms
    )
}

/// Resolve `name` through the system resolver. Returns (success, `resolve name=.. result=.. ms=..`).
pub fn resolve_line(name: &str) -> (bool, String) {
    let start = Instant::now();
    let mut ips: Vec<String> = match (name, 443u16).to_socket_addrs() {
        Ok(a) => a.map(|s| s.ip().to_string()).collect(),
        Err(_) => Vec::new(),
    };
    ips.dedup();
    format_resolve(name, &ips, start.elapsed().as_millis())
}

/// Format a resolve result; the bool says whether it succeeded.
pub fn format_resolve(name: &str, ips: &[String], ms: u128) -> (bool, String) {
    let result = if ips.is_empty() {
        "fail".to_owned()
    } else {
        ips.join(",")
    };
    (
        !ips.is_empty(),
        format!("resolve name={name} result={result} ms={ms}"),
    )
}

pub(crate) fn tls_config() -> Result<Arc<ClientConfig>, rustls::Error> {
    // Deprecated only because it lacks post-quantum kx; plain ring is enough for a probe.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Resolve `host`, connect to port 443 and complete a TLS handshake within `timeout`
/// (DNS, connect and handshake share one deadline).
pub fn probe(host: &str, timeout: Duration) -> ProbeOutcome {
    let start = Instant::now();
    let result = probe_inner(host, timeout, start);
    ProbeOutcome {
        result,
        ms: start.elapsed().as_millis(),
    }
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left)
}

/// Bound DNS workers globally. Timed-out system lookups cannot be interrupted, so their slots
/// remain occupied until they finish.
const MAX_RESOLVERS: usize = 64;
static RESOLVERS: AtomicUsize = AtomicUsize::new(0);

struct ResolverSlot;
impl Drop for ResolverSlot {
    fn drop(&mut self) {
        RESOLVERS.fetch_sub(1, Ordering::Release);
    }
}

/// DNS shares the probe deadline, including any wait for a resolver slot.
pub(crate) fn resolve_bounded(host: &str, wait: Duration) -> Option<Vec<SocketAddr>> {
    let deadline = Instant::now() + wait;
    loop {
        if RESOLVERS
            .try_update(Ordering::Acquire, Ordering::Relaxed, |n| {
                (n < MAX_RESOLVERS).then_some(n + 1)
            })
            .is_ok()
        {
            break;
        }
        std::thread::sleep(remaining(deadline)?.min(Duration::from_millis(10)));
    }
    let slot = ResolverSlot;
    let (tx, rx) = mpsc::channel();
    let name = host.to_owned();
    std::thread::Builder::new()
        .name("probe-dns".into())
        .spawn(move || {
            let _slot = slot;
            let r = (name.as_str(), 443u16)
                .to_socket_addrs()
                .map(|a| a.collect::<Vec<_>>());
            let _ = tx.send(r);
        })
        .ok()?;
    rx.recv_timeout(remaining(deadline)?).ok()?.ok()
}

/// Alternate address families (keeping resolver order inside each family) so one dead family,
/// typically an unreachable IPv6 route, is never the only thing tried first.
fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_is_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv6);
    let (mut a, mut b) = if first_is_v6 { (v6, v4) } else { (v4, v6) };
    a.reverse();
    b.reverse();
    let mut out = Vec::with_capacity(a.len() + b.len());
    while !a.is_empty() || !b.is_empty() {
        out.extend(a.pop());
        out.extend(b.pop());
    }
    out
}

/// Try the addresses in turn until one connects before `deadline`. Each attempt gets an equal
/// share of the time left, so a black-holed address cannot starve the ones after it. On
/// failure the result is `NoConnect`.
fn connect_any(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, ProbeResult> {
    for (i, a) in addrs.iter().enumerate() {
        let Some(left) = remaining(deadline) else {
            break;
        };
        let n = u32::try_from(addrs.len() - i).unwrap_or(1).max(1);
        let share = (left / n).max(Duration::from_millis(1));
        if let Ok(s) = TcpStream::connect_timeout(a, share) {
            return Ok(s);
        }
    }
    Err(ProbeResult::NoConnect)
}

fn probe_inner(host: &str, timeout: Duration, start: Instant) -> ProbeResult {
    let deadline = start + timeout;
    let addrs = match resolve_bounded(host, timeout) {
        Some(a) if !a.is_empty() => interleave_families(a),
        _ => return ProbeResult::DnsFail,
    };
    match connect_any(&addrs, deadline) {
        Ok(mut sock) => handshake(&mut sock, host, deadline),
        Err(r) => r,
    }
}

/// Complete a TLS handshake for `host` on an open connection.
fn handshake(sock: &mut TcpStream, host: &str, deadline: Instant) -> ProbeResult {
    let Ok(name) = ServerName::try_from(host.to_owned()) else {
        return ProbeResult::TlsError;
    };
    let Ok(cfg) = tls_config() else {
        return ProbeResult::TlsError;
    };
    let Ok(mut conn) = ClientConnection::new(cfg, name) else {
        return ProbeResult::TlsError;
    };
    while conn.is_handshaking() {
        let Some(left) = remaining(deadline) else {
            return ProbeResult::Timeout;
        };
        if sock.set_read_timeout(Some(left)).is_err() || sock.set_write_timeout(Some(left)).is_err()
        {
            return ProbeResult::TlsError;
        }
        if let Err(e) = conn.complete_io(sock) {
            return classify_io(&e);
        }
    }
    ProbeResult::Ok
}

/// Classify the first bytes a server sent back for the large hello. Only the start of a
/// handshake record that carries a ServerHello (or HelloRetryRequest) is `Ok`: 0x16, version
/// 0x03xx, then (after the 2-byte length) handshake type 0x02, at least 6 bytes in all. A TLS
/// alert (which a DPI can forge), a lone byte, other bytes, or nothing is `TlsError`.
pub fn classify_reply(first: &[u8]) -> ProbeResult {
    if first.len() >= 6 && first[0] == 0x16 && first[1] == 0x03 && first[5] == 0x02 {
        ProbeResult::Ok
    } else {
        ProbeResult::TlsError
    }
}

/// Like [`probe`], but sends a hand-built ClientHello of about 1.7 KB (two TCP segments on a
/// normal path, the host name in the second) instead of a TLS handshake, as browsers do. It
/// does not finish the handshake and does not check the certificate: it only asks whether the
/// path lets such a hello through and the server answers it. `Ok` means a TLS record came
/// back; a reset is `Reset`; silence is `Timeout`; other bytes are `TlsError`.
pub fn probe_large(host: &str, timeout: Duration) -> ProbeOutcome {
    let start = Instant::now();
    let result = probe_large_inner(host, timeout, start);
    ProbeOutcome {
        result,
        ms: start.elapsed().as_millis(),
    }
}

fn probe_large_inner(host: &str, timeout: Duration, start: Instant) -> ProbeResult {
    match resolve_bounded(host, timeout) {
        Some(a) if !a.is_empty() => probe_large_to(&interleave_families(a), host, timeout, start),
        _ => ProbeResult::DnsFail,
    }
}

/// The part of [`probe_large`] after name resolution (also used by the local-server tests).
fn probe_large_to(
    addrs: &[SocketAddr],
    host: &str,
    timeout: Duration,
    start: Instant,
) -> ProbeResult {
    let deadline = start + timeout;
    match connect_any(addrs, deadline) {
        Ok(mut sock) => large_hello(&mut sock, host, deadline),
        Err(r) => r,
    }
}

/// Send the browser-sized hello on an open connection and look at the answer.
fn large_hello(sock: &mut TcpStream, host: &str, deadline: Instant) -> ProbeResult {
    // Real random values and a real X25519 public key, so an ordinary server answers normally.
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    #[allow(deprecated)] // only lacks post-quantum kx, which a probe does not need
    let provider = rustls::crypto::ring::default_provider();
    if provider.secure_random.fill(&mut random).is_err()
        || provider.secure_random.fill(&mut session_id).is_err()
    {
        return ProbeResult::TlsError;
    }
    let Ok(kx) = rustls::crypto::ring::kx_group::X25519.start() else {
        return ProbeResult::TlsError;
    };
    let Ok(key) = <[u8; 32]>::try_from(kx.pub_key()) else {
        return ProbeResult::TlsError;
    };
    let hello = crate::proto::tls::probe_client_hello(host, &random, &session_id, &key);
    let Some(left) = remaining(deadline) else {
        return ProbeResult::Timeout;
    };
    if sock.set_write_timeout(Some(left)).is_err() {
        return ProbeResult::TlsError;
    }
    if let Err(e) = sock.write_all(&hello) {
        return classify_io(&e);
    }
    let mut got = [0u8; 6];
    let mut n = 0usize;
    while n < got.len() {
        let Some(left) = remaining(deadline) else {
            return ProbeResult::Timeout;
        };
        if sock.set_read_timeout(Some(left)).is_err() {
            return ProbeResult::TlsError;
        }
        match sock.read(&mut got[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if n == 0 => return classify_io(&e),
            Err(_) => break,
        }
    }
    classify_reply(&got[..n])
}

/// Open `host` at these addresses and nowhere else: the plain handshake with the certificate
/// checked, then the browser-sized hello. The first address that takes a connection is used.
/// Each connection has `timeout` for itself.
pub fn open_at(host: &str, addresses: &[IpAddr], timeout: Duration) -> Shot {
    let mut shot = Shot {
        result: ProbeResult::NoConnect,
        connect_ms: 0,
        flows: Vec::new(),
    };
    for ip in addresses {
        let to = SocketAddr::new(*ip, 443);
        let start = Instant::now();
        let Ok(mut sock) = TcpStream::connect_timeout(&to, timeout) else {
            continue;
        };
        shot.connect_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
        let port = |s: &TcpStream| s.local_addr().map_or(0, |a| a.port());
        shot.flows.push((port(&sock), to));
        shot.result = handshake(&mut sock, host, start + timeout);
        if shot.result == ProbeResult::Ok {
            let start = Instant::now();
            shot.result = match TcpStream::connect_timeout(&to, timeout) {
                Ok(mut sock) => {
                    shot.flows.push((port(&sock), to));
                    large_hello(&mut sock, host, start + timeout)
                }
                // It took one a moment ago.
                Err(_) => ProbeResult::Timeout,
            };
        }
        break;
    }
    shot
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    /// `cargo test -- --ignored large_hello_live --nocapture`: ordinary servers must answer a
    /// browser-sized hello with a TLS record (needs the network and no DPI in the way).
    #[test]
    #[ignore = "live network"]
    fn large_hello_live() {
        for host in [
            "discord.com",
            "gateway.discord.gg",
            "example.com",
            "www.microsoft.com",
        ] {
            let o = probe_large(host, Duration::from_secs(5));
            println!("{}", format_line(Some("large-hello"), host, &o));
            assert_eq!(o.result, ProbeResult::Ok, "{host}");
        }
    }
    #[test]
    fn reply_classification() {
        assert_eq!(classify_reply(&[0x16, 3, 3, 0, 90, 2]), ProbeResult::Ok);
        assert_eq!(classify_reply(&[0x16, 3, 1, 0, 90, 2, 0]), ProbeResult::Ok);
        assert_eq!(
            classify_reply(&[0x15, 3, 3, 0, 2, 2]),
            ProbeResult::TlsError
        );
        assert_eq!(classify_reply(&[0x15, 3, 3, 0, 2]), ProbeResult::TlsError);
        assert_eq!(classify_reply(&[0x16]), ProbeResult::TlsError);
        assert_eq!(classify_reply(&[0x16, 3, 3, 0, 90]), ProbeResult::TlsError);
        assert_eq!(
            classify_reply(&[0x16, 3, 3, 0, 90, 1]),
            ProbeResult::TlsError
        );
        assert_eq!(
            classify_reply(&[0x16, 2, 3, 0, 90, 2]),
            ProbeResult::TlsError
        );
        assert_eq!(classify_reply(&[]), ProbeResult::TlsError);
        assert_eq!(classify_reply(b"HTTP/1.1 403"), ProbeResult::TlsError);
        assert_eq!(classify_reply(&[0x16, 0x01]), ProbeResult::TlsError);
        assert_eq!(classify_reply(&[0x17, 3, 3]), ProbeResult::TlsError);
    }

    /// Run a one-shot local server, probe it with `probe_large` against the address, and
    /// return the result. `serve` gets the accepted socket after it read the whole hello.
    fn local_probe(serve: impl FnOnce(TcpStream) + Send + 'static, t: Duration) -> ProbeResult {
        use std::io::Read;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 1700];
            // The hello is at least 1650 bytes; read it fully before answering.
            let mut got = 0;
            while got < 1650 {
                match s.read(&mut buf[got..]) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => got += k,
                }
            }
            assert!(got >= 1650, "short hello: {got}");
            assert_eq!(buf[0], 0x16);
            serve(s);
        });
        let start = Instant::now();
        let addrs = vec![SocketAddr::from(([127, 0, 0, 1], port))];
        let r = probe_large_to(&addrs, "localhost", t, start);
        let _ = h.join();
        r
    }

    #[test]
    fn large_probe_against_local_servers() {
        use std::io::Write;
        let t = Duration::from_millis(1500);
        let r = local_probe(
            |mut s| {
                let _ = s.write_all(&[0x16, 3, 3, 0, 4, 2, 0, 0, 0]);
            },
            t,
        );
        assert_eq!(r, ProbeResult::Ok);
        let r = local_probe(
            |mut s| {
                let _ = s.write_all(&[0x15, 3, 3, 0, 2, 2, 40]);
            },
            t,
        );
        assert_eq!(r, ProbeResult::TlsError, "a forged alert is not an answer");
        let r = local_probe(
            |mut s| {
                let _ = s.write_all(&[0x16]);
            },
            t,
        );
        assert_eq!(r, ProbeResult::TlsError, "a lone byte then close");
        let r = local_probe(
            |mut s| {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            },
            t,
        );
        assert_eq!(r, ProbeResult::TlsError);
        // Silence: the server holds the socket open and sends nothing.
        let r = local_probe(
            |s| {
                std::thread::sleep(Duration::from_millis(900));
                drop(s);
            },
            Duration::from_millis(400),
        );
        assert_eq!(r, ProbeResult::Timeout);
        // Closed without an answer: an early close (FIN) or a reset, never `Ok`.
        let r = local_probe(drop, t);
        assert!(
            matches!(r, ProbeResult::Reset | ProbeResult::TlsError),
            "{r}"
        );
    }

    #[test]
    fn probe_falls_back_to_next_address() {
        use std::net::TcpListener;
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let live = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let s = connect_any(&[dead, live_addr], deadline).expect("fallback connect");
        assert_eq!(s.peer_addr().unwrap(), live_addr);
        assert_eq!(
            connect_any(&[dead], deadline).err(),
            Some(ProbeResult::NoConnect)
        );
    }

    #[test]
    fn interleave_alternates_families() {
        let v6: SocketAddr = "[::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[::2]:443".parse().unwrap();
        let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert_eq!(interleave_families(vec![v6, v6b, v4]), vec![v6, v4, v6b]);
    }

    #[test]
    fn classify_maps_kinds() {
        assert_eq!(
            classify_io(&Error::from(ErrorKind::ConnectionReset)),
            ProbeResult::Reset
        );
        assert_eq!(
            classify_io(&Error::from(ErrorKind::ConnectionAborted)),
            ProbeResult::Reset
        );
        assert_eq!(
            classify_io(&Error::from(ErrorKind::TimedOut)),
            ProbeResult::Timeout
        );
        assert_eq!(
            classify_io(&Error::from(ErrorKind::WouldBlock)),
            ProbeResult::Timeout
        );
        assert_eq!(
            classify_io(&Error::from(ErrorKind::UnexpectedEof)),
            ProbeResult::TlsError
        );
        let wrapped = Error::new(ErrorKind::InvalidData, rustls::Error::HandshakeNotComplete);
        assert_eq!(classify_io(&wrapped), ProbeResult::TlsError);
    }

    #[test]
    fn line_format() {
        let o = ProbeOutcome {
            result: ProbeResult::Reset,
            ms: 42,
        };
        assert_eq!(
            format_line(None, "discord.com", &o),
            "strategy=none host=discord.com result=Reset ms=42"
        );
        assert_eq!(
            format_line(Some("split-sni"), "a.b", &o),
            "strategy=split-sni host=a.b result=Reset ms=42"
        );
    }

    #[test]
    fn unresolvable_host_is_dns_fail() {
        let o = probe("nonexistent.invalid", Duration::from_millis(2000));
        assert_eq!(o.result, ProbeResult::DnsFail);
    }

    #[test]
    fn resolve_format() {
        let (ok, l) = format_resolve("a.b", &["1.2.3.4".into(), "::1".into()], 7);
        assert!(ok);
        assert_eq!(l, "resolve name=a.b result=1.2.3.4,::1 ms=7");
        let (ok, l) = format_resolve("a.b", &[], 3);
        assert!(!ok);
        assert_eq!(l, "resolve name=a.b result=fail ms=3");
    }

    #[test]
    fn tls_config_builds() {
        assert!(tls_config().is_ok());
    }
}
