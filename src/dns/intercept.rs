//! DNS interception: outbound plain DNS (UDP/53) is answered over DoH so ISP DNS poisoning
//! cannot block target hosts.
//!
//! Design
//! - One WinDivert handle (network layer, **priority 50**: above the packet engine at 0 and the
//!   simulator at -100; the filters never overlap, the number only fixes the order against other
//!   tools) diverts `outbound and udp and udp.DstPort == 53 and !loopback`, IPv4 and IPv6. The
//!   destination may be a private resolver (the router): that is intended, the answer comes from
//!   DoH either way.
//! - The recv thread never blocks on the network: each query goes into a bounded queue (256
//!   jobs) served by [`WORKERS`] threads.
//! - A worker resolves the query over DoH and injects the answer as an **inbound** packet:
//!   addresses and ports swapped, TTL 64, fresh IP/UDP checksums, and a copy of the original
//!   WinDivert address with `Outbound = false` (IfIdx/SubIfIdx kept, which is how WinDivert
//!   routes an injected inbound packet to the right interface). The query is dropped.
//! - Any failure (DoH error/timeout, unparsable packet, send error, panic), a full queue and a
//!   query that waited longer than [`MAX_AGE`] re-inject the original query unchanged: the PC never
//!   ends up without DNS.
//! - Except for the user's sites while Secure DNS works at all: the system resolver may give a
//!   false address, and Windows would keep it. Another provider is asked, and if that fails too the
//!   answer is SERVFAIL, which is not kept.
//! - Answers for target hosts feed [`TargetIps`] (A/AAAA, following CNAME chains within the
//!   answer, TTL clamped to 60 s..1 h).
//! - Size rule: a client without EDNS gets at most 512 bytes, one with EDNS gets
//!   `min(advertised, 1232)`. A larger answer is replaced by an empty answer with TC=1 (the
//!   question and OPT are kept); the client retries over TCP.
//!
//! Not handled: DNS over TCP/53 (only UDP is intercepted; a TC retry goes to the system
//! resolver untouched), IPv4 fragments and IPv6 extension headers (passed through unchanged).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::RData;
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::WinDivertShutdownMode;

use super::breaker::FailoverResolver;
use super::doh::DohClient;
use crate::config::Mode;
use crate::engine::inject::{fold, sum_words};
use crate::engine::plan::{decide_set, Decision};
use crate::engine::runtime::{
    LogLimiter, RawHandle, Win32Error, ERROR_NO_DATA, MAX_CONSECUTIVE_RECV_ERRORS, RECV_BUF,
};
use crate::engine::targets::TargetIps;
use crate::targets::SuffixSet;

/// WinDivert priority of the DNS handle (documented above).
pub const PRIORITY: i16 = 50;
/// WinDivert filter of the DNS handle.
pub const FILTER: &str = "outbound and udp and udp.DstPort == 53 and !loopback";
const WORKERS: usize = 16;
/// A query older than this has been repeated by the client already.
const MAX_AGE: Duration = Duration::from_secs(2);
const QUEUE_CAPACITY: usize = 256;
/// Queries with a larger UDP payload are not queued (real queries are far smaller).
const MAX_QUERY_PAYLOAD: usize = 4096;
const TTL_MIN: Duration = Duration::from_secs(60);
const TTL_MAX: Duration = Duration::from_secs(3600);
const NO_EDNS_LIMIT: usize = 512;
const EDNS_LIMIT: usize = 1232;
const RESPONSE_TTL: u8 = 64;
const WORKER_POLL: Duration = Duration::from_millis(100);
/// How long `stop` waits for in-flight DoH calls (DoH timeout 3 s + 2 s).
const JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Anything that can answer a DNS query in wire format (the DoH client; a mock in tests).
pub trait Resolver: Send + Sync {
    fn resolve(&self, query_wire: &[u8]) -> Result<Vec<u8>>;

    /// Ask another provider than the one in use, for one query that failed there.
    fn resolve_elsewhere(&self, _query_wire: &[u8]) -> Result<Vec<u8>> {
        anyhow::bail!("there is no other provider")
    }

    /// Provider and circuit-breaker state for [`DnsStats`]. Plain resolvers have none.
    fn status(&self) -> ResolverStatus {
        ResolverStatus::default()
    }

    /// Advance a background recovery check, even when the desktop is idle.
    fn poll(&self) {}

    /// Use this provider from now on; false when that is not possible.
    fn prefer(&self, _provider: &str, _latency_ms: u64) -> bool {
        false
    }
}

/// State a resolver reports for the UI and the stats line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ResolverReadiness {
    #[default]
    Starting,
    Ready { latency_ms: u64 },
    ProviderChanged,
    Failed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResolverStatus {
    /// DoH is given up on: queries pass through to the system resolver (which may be poisoned).
    pub breaker_open: bool,
    /// Provider in use ("cloudflare", "google", "quad9", "custom"); empty if unknown.
    pub provider: &'static str,
    pub readiness: ResolverReadiness,
}

impl Resolver for DohClient {
    fn resolve(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        DohClient::resolve(self, query_wire)
    }
}

/// What to do with one intercepted query.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Inject this complete inbound packet and drop the query.
    Respond(Vec<u8>),
    /// Re-inject the query unchanged.
    PassOriginal,
}

/// A parsed UDP/IP packet.
#[derive(Debug)]
struct UdpPacket<'a> {
    v6: bool,
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &'a [u8],
}

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(i)?,
        *b.get(i + 1)?,
    ])))
}

/// Parse an IPv4/IPv6 UDP packet. Fragments and IPv6 extension headers yield `None`.
fn parse_udp(p: &[u8]) -> Option<UdpPacket<'_>> {
    let version = p.first()? >> 4;
    let (v6, ip_hlen, end, src, dst) = match version {
        4 => {
            let ihl = usize::from(p[0] & 0x0F) * 4;
            let total = be16(p, 2)?;
            if ihl < 20 || p.len() < ihl + 8 || p[9] != 17 || be16(p, 6)? & 0x3FFF != 0 {
                return None;
            }
            let s: [u8; 4] = p.get(12..16)?.try_into().ok()?;
            let d: [u8; 4] = p.get(16..20)?.try_into().ok()?;
            (
                false,
                ihl,
                total.min(p.len()),
                IpAddr::V4(Ipv4Addr::from(s)),
                IpAddr::V4(Ipv4Addr::from(d)),
            )
        }
        6 => {
            if p.len() < 48 || p[6] != 17 {
                return None;
            }
            let plen = be16(p, 4)?;
            let s: [u8; 16] = p.get(8..24)?.try_into().ok()?;
            let d: [u8; 16] = p.get(24..40)?.try_into().ok()?;
            (
                true,
                40,
                (40 + plen).min(p.len()),
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
            )
        }
        _ => return None,
    };
    let udp_len = be16(p, ip_hlen + 4)?;
    if end < ip_hlen + 8 || udp_len < 8 {
        return None;
    }
    let udp_end = (ip_hlen + udp_len).min(end);
    Some(UdpPacket {
        v6,
        src,
        dst,
        sport: be16(p, ip_hlen)? as u16,
        dport: be16(p, ip_hlen + 2)? as u16,
        payload: p.get(ip_hlen + 8..udp_end)?,
    })
}

fn udp_checksum(src: &[u8], dst: &[u8], udp: &[u8]) -> u16 {
    let mut acc = sum_words(0, src);
    acc = sum_words(acc, dst);
    acc += (udp.len() >> 16) as u32 + (udp.len() & 0xFFFF) as u32;
    acc += 17;
    let c = !fold(sum_words(acc, udp));
    if c == 0 {
        0xFFFF
    } else {
        c
    }
}

/// Build the inbound response packet for `query_pkt` (a full IP packet) carrying `dns` as the
/// UDP payload: same IP version, addresses and ports swapped, TTL/hop limit 64, valid lengths
/// and checksums. `None` when the query is not a plain UDP packet or the answer does not fit.
pub fn build_response_packet(query_pkt: &[u8], dns: &[u8]) -> Option<Vec<u8>> {
    let q = parse_udp(query_pkt)?;
    let udp_len = 8 + dns.len();
    let ip_hlen = if q.v6 { 40 } else { 20 };
    let total = ip_hlen + udp_len;
    if total > usize::from(u16::MAX) {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    // Response source = query destination, response destination = query source.
    let (rsrc, rdst): (Vec<u8>, Vec<u8>) = match (q.dst, q.src) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.octets().to_vec(), b.octets().to_vec()),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.octets().to_vec(), b.octets().to_vec()),
        _ => return None,
    };
    if q.v6 {
        out.extend_from_slice(&[0x60, 0, 0, 0]);
        out.extend_from_slice(&(udp_len as u16).to_be_bytes());
        out.push(17);
        out.push(RESPONSE_TTL);
    } else {
        out.extend_from_slice(&[0x45, 0]);
        out.extend_from_slice(&(total as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0x40, 0]); // id 0, DF
        out.push(RESPONSE_TTL);
        out.push(17);
        out.extend_from_slice(&[0, 0]); // checksum, filled below
    }
    out.extend_from_slice(&rsrc);
    out.extend_from_slice(&rdst);
    if !q.v6 {
        let c = !fold(sum_words(0, &out[..20]));
        out[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let udp_start = out.len();
    out.extend_from_slice(&q.dport.to_be_bytes());
    out.extend_from_slice(&q.sport.to_be_bytes());
    out.extend_from_slice(&(udp_len as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(dns);
    let c = udp_checksum(&rsrc, &rdst, &out[udp_start..]);
    out[udp_start + 6..udp_start + 8].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

/// Largest UDP answer the client of `query` accepts (see the module docs).
fn size_limit(query: &Message) -> usize {
    match query.edns {
        Some(_) => usize::from(query.max_payload()).min(EDNS_LIMIT),
        None => NO_EDNS_LIMIT,
    }
}

/// Return `resp` if it fits `query`'s limit. Otherwise shrink it: drop authority and
/// additional records (OPT stays); a non-EDNS client that still does not fit loses trailing
/// answer records as long as an A/AAAA remains (TC=0). If that is not enough or not possible,
/// an empty answer with TC=1. `None` if the oversized answer cannot be parsed.
fn fit_response(query: &Message, resp: Vec<u8>) -> Option<Vec<u8>> {
    let limit = size_limit(query);
    if resp.len() <= limit {
        return Some(resp);
    }
    let mut parsed = Message::from_vec(&resp).ok()?;
    parsed.authorities.clear();
    parsed.additionals.clear();
    let wire = parsed.to_vec().ok()?;
    if wire.len() <= limit {
        return Some(wire);
    }
    if query.edns.is_none() {
        let is_addr =
            |r: &hickory_proto::rr::Record| matches!(r.data, RData::A(_) | RData::AAAA(_));
        // Without its first address an answer is of no use, so nothing up to it is dropped.
        if let Some(first) = parsed.answers.iter().position(is_addr) {
            // The size grows with every record, so the most that fit is found by halving.
            let mut trimmed = parsed.clone();
            let (mut low, mut high) = (first + 1, parsed.answers.len());
            let mut best = None;
            while low <= high {
                let kept = low + (high - low) / 2;
                trimmed.answers = parsed.answers[..kept].to_vec();
                let wire = trimmed.to_vec().ok()?;
                if wire.len() <= limit {
                    best = Some(wire);
                    low = kept + 1;
                } else {
                    high = kept - 1;
                }
            }
            if best.is_some() {
                return best;
            }
        }
    }
    parsed.truncate().to_vec().ok()
}

const PRIVATE_SUFFIXES: &[&str] = &[
    "lan",
    "local",
    "home.arpa",
    "internal",
    "localdomain",
    "corp",
    "home",
    "intranet",
];

/// Names that routers and repeaters answer themselves, for their settings page. Many of them exist
/// on the Internet too: asked there, the user would type the router's password on the page of
/// somebody else's server.
const ROUTER_NAMES: &[&str] = &[
    // TP-Link, Mercusys
    "tplinkwifi.net", "tplinklogin.net", "tplinkmodem.net", "tplinkap.net", "tplinkrepeater.net",
    "tplinkextender.net", "tplinkdeco.net", "tplinkmifi.net", "tplinkplclogin.net", "tplogin.cn", "mwlogin.net",
    "melogin.cn", "falogin.cn",
    // Netgear
    "routerlogin.net", "routerlogin.com", "mywifiext.net", "mywifiext.com", "orbilogin.net", "orbilogin.com",
    // Asus
    "router.asus.com", "repeater.asus.com", "asusrouter.com", "asusnetwork.net",
    // AVM, Telekom, Vodafone
    "fritz.box", "fritz.nas", "speedport.ip", "easy.box",
    // Keenetic, common in Turkey
    "my.keenetic.net",
    // Linksys, D-Link, Tenda, Netis, Xiaomi, Edimax, Belkin, Zyxel
    "linksyssmartwifi.com", "myrouter.info", "dlinkrouter.com", "dlinkap.com", "tendawifi.com",
    "tendawifi.net", "netis.cc", "miwifi.com", "edimax.setup", "router.edimax",
    "zyxelwifi.com", "hi.link",
];

/// `true` when the dotted lowercase `labels` (reverse order, as in `.arpa`) denote private space.
fn private_v4_ptr(prefix: &str) -> bool {
    // `prefix` is the part before `.in-addr.arpa`, least significant octet first.
    let mut o: Vec<u16> = Vec::new();
    for l in prefix.rsplit('.') {
        match l.parse::<u16>() {
            Ok(v) if v < 256 => o.push(v),
            _ => return true, // malformed: keep it local
        }
    }
    match (o.first().copied(), o.get(1).copied()) {
        (Some(10 | 127), _) => true,
        (Some(172), Some(b)) => (16..=31).contains(&b),
        (Some(192), Some(b)) => b == 168,
        (Some(169), Some(b)) => b == 254,
        // Ambiguous partial zone (one octet): leave it to the system resolver.
        (Some(172 | 192 | 169), None) => true,
        _ => false,
    }
}

fn private_v6_ptr(prefix: &str) -> bool {
    let nibbles: Vec<char> = prefix
        .rsplit('.')
        .filter_map(|l| l.chars().next())
        .collect();
    if prefix
        .rsplit('.')
        .any(|l| l.len() != 1 || !l.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return true;
    }
    let first_two: String = nibbles.iter().take(2).collect();
    let third = nibbles.get(2).copied();
    let loopback =
        nibbles.len() == 32 && nibbles[..31].iter().all(|c| *c == '0') && nibbles[31] == '1';
    loopback
        || first_two == "fc"
        || first_two == "fd"
        || (first_two == "fe" && third.is_none_or(|c| matches!(c, '8' | '9' | 'a' | 'b')))
        || first_two == "f"
}

/// A name that means something only in the user's own network: it must not leave it.
pub(crate) fn local_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let under = |suffix: &str| name.strip_suffix(suffix).is_some_and(|r| r.is_empty() || r.ends_with('.'));
    !name.contains('.') || PRIVATE_SUFFIXES.iter().chain(ROUTER_NAMES).any(|s| under(s))
}

/// Queries that must stay on the system resolver: not plain `QUERY`, names that only exist
/// locally (single label, private suffixes, routers, private reverse ranges, names under the DNS
/// `suffixes` of the user's networks) and AD service lookups. A site on the user's list is asked
/// over Secure DNS, whatever suffix the network hands out.
fn keep_local(query: &Message, suffixes: &[String], targets: &SuffixSet) -> bool {
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::RecordType;
    if query.metadata.op_code != OpCode::Query {
        return true;
    }
    query.queries.iter().any(|q| {
        let name = q.name().to_ascii().to_ascii_lowercase();
        let name = name.trim_end_matches('.');
        if local_name(name) {
            return true;
        }
        let inside = |s: &String| name.strip_suffix(s.as_str()).is_some_and(|r| r.is_empty() || r.ends_with('.'));
        if suffixes.iter().any(inside) && !is_target(targets, name) {
            return true;
        }
        if q.query_type() == RecordType::PTR {
            if let Some(p) = name.strip_suffix(".in-addr.arpa") {
                if private_v4_ptr(p) {
                    return true;
                }
            }
            if let Some(p) = name.strip_suffix(".ip6.arpa") {
                if private_v6_ptr(p) {
                    return true;
                }
            }
        }
        q.query_type() == RecordType::SRV
            && name
                .split('.')
                .any(|l| matches!(l, "_ldap" | "_kerberos" | "_msdcs"))
    })
}

fn is_target(targets: &SuffixSet, name: &str) -> bool {
    decide_set(Mode::Targeted, targets, name) == Decision::Modify
}

fn clamp_ttl(ttl: u32) -> Duration {
    Duration::from_secs(u64::from(ttl)).clamp(TTL_MIN, TTL_MAX)
}

/// Learn target and non-target A/AAAA evidence from question names and the CNAME chains reachable
/// from them (in any order). Returns the number of target addresses observed.
pub fn learn_targets(resp: &Message, targets: &SuffixSet, sink: &TargetIps) -> usize {
    if resp.metadata.message_type != MessageType::Response
        || resp.metadata.response_code != hickory_proto::op::ResponseCode::NoError
    {
        return 0;
    }
    let lower = |n: &hickory_proto::rr::Name| n.to_ascii().to_ascii_lowercase();
    let (mut allowed, mut other): (HashSet<String>, HashSet<String>) = resp
        .queries
        .iter()
        .map(|q| lower(q.name()))
        .partition(|n| is_target(targets, n));
    // Chains can be listed in any order: iterate to a fixed point (bounded).
    for names in [&mut allowed, &mut other] {
        for _ in 0..16 {
            let before = names.len();
            for r in &resp.answers {
                if let RData::CNAME(c) = &r.data {
                    if names.contains(&lower(&r.name)) {
                        names.insert(lower(&c.0));
                    }
                }
            }
            if names.len() == before {
                break;
            }
        }
    }
    let mut added = 0;
    for r in &resp.answers {
        let name = lower(&r.name);
        let target = allowed.contains(&name);
        let outside = other.contains(&name);
        if !target && !outside {
            continue;
        }
        let ip = match &r.data {
            RData::A(a) => IpAddr::V4(a.0),
            RData::AAAA(a) => IpAddr::V6(a.0),
            _ => continue,
        };
        if outside {
            sink.observe_other(ip, clamp_ttl(r.ttl));
        }
        if target {
            sink.insert(ip, clamp_ttl(r.ttl));
            added += 1;
        }
    }
    added
}

/// A query that is not going to be answered over DoH. One for a site of the user's gets an error
/// instead of the system resolver, unless Secure DNS has given up altogether.
fn give_up(resolver: &dyn Resolver, targets: &SuffixSet, suffixes: &[String], packet: &[u8]) -> Action {
    let query = parse_udp(packet)
        .filter(|q| q.dport == 53 && q.payload.len() <= MAX_QUERY_PAYLOAD)
        .and_then(|q| Message::from_vec(q.payload).ok())
        .filter(|m| m.metadata.message_type == MessageType::Query);
    match query {
        Some(m) if !keep_local(&m, suffixes, targets) => refuse(resolver, targets, &m, packet),
        _ => Action::PassOriginal,
    }
}

fn refuse(resolver: &dyn Resolver, targets: &SuffixSet, query: &Message, packet: &[u8]) -> Action {
    if !asks_for_target(query, targets) || resolver.status().breaker_open {
        return Action::PassOriginal;
    }
    let mut answer = query.clone();
    answer.metadata.message_type = MessageType::Response;
    answer.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
    answer.metadata.recursion_available = true;
    answer
        .to_vec()
        .ok()
        .and_then(|a| build_response_packet(packet, &a))
        .map_or(Action::PassOriginal, Action::Respond)
}

fn asks_for_target(query: &Message, targets: &SuffixSet) -> bool {
    query.queries.iter().any(|q| {
        let name = q.name().to_ascii().to_ascii_lowercase();
        is_target(targets, name.trim_end_matches('.'))
    })
}

/// Handle one intercepted query packet: DoH-resolve it and build the inbound answer.
pub fn handle_query(
    resolver: &dyn Resolver,
    targets: &SuffixSet,
    suffixes: &[String],
    sink: &TargetIps,
    packet: &[u8],
) -> Action {
    let Some(q) = parse_udp(packet) else {
        return Action::PassOriginal;
    };
    if q.dport != 53 || q.payload.len() > MAX_QUERY_PAYLOAD {
        return Action::PassOriginal;
    }
    let Ok(query) = Message::from_vec(q.payload) else {
        return Action::PassOriginal;
    };
    if query.metadata.message_type != MessageType::Query || query.queries.is_empty() {
        return Action::PassOriginal;
    }
    if keep_local(&query, suffixes, targets) {
        return Action::PassOriginal;
    }
    let read = |answer: Result<Vec<u8>>| {
        let answer = answer.ok()?;
        Message::from_vec(&answer).ok().map(|parsed| (answer, parsed))
    };
    let mut found = read(resolver.resolve(q.payload));
    let refused = |(_, m): &(Vec<u8>, Message)| {
        use hickory_proto::op::ResponseCode::{Refused, ServFail};
        matches!(m.metadata.response_code, ServFail | Refused)
    };
    if found.as_ref().is_none_or(refused) && asks_for_target(&query, targets) && !resolver.status().breaker_open {
        found = read(resolver.resolve_elsewhere(q.payload)).or(found);
    }
    let Some((answer, parsed)) = found else {
        return refuse(resolver, targets, &query, packet);
    };
    // NXDOMAIN may be a split-DNS / corporate name: let the system resolver have a go.
    if parsed.metadata.response_code == hickory_proto::op::ResponseCode::NXDomain {
        return Action::PassOriginal;
    }
    learn_targets(&parsed, targets, sink);
    fit_response(&query, answer)
        .and_then(|a| build_response_packet(packet, &a))
        .map_or(Action::PassOriginal, Action::Respond)
}

struct Job {
    at: Instant,
    addr: WINDIVERT_ADDRESS,
    data: Vec<u8>,
}

/// Bounded job queue in front of the workers.
struct JobQueue {
    tx: SyncSender<Job>,
}

impl JobQueue {
    /// Queue `job`; hands it back when the queue is full or closed.
    fn submit(&self, job: Job) -> Option<Job> {
        match self.tx.try_send(job) {
            Ok(()) => None,
            Err(TrySendError::Full(j) | TrySendError::Disconnected(j)) => Some(j),
        }
    }
}

/// Counters of the interceptor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsStats {
    pub seen: u64,
    pub answered: u64,
    pub passed: u64,
    pub errors: u64,
    /// DoH is given up on (all providers failed): queries use the ISP resolver, which may poison
    /// target names. The UI shows "Secure DNS unavailable".
    pub breaker_open: bool,
    /// Active DoH provider name.
    pub provider: &'static str,
    pub readiness: ResolverReadiness,
}

#[derive(Default)]
struct Counters {
    seen: AtomicU64,
    answered: AtomicU64,
    passed: AtomicU64,
    errors: AtomicU64,
}

struct Shared {
    handle: RawHandle,
    closed: AtomicBool,
    stop: AtomicBool,
    resolver: Arc<dyn Resolver>,
    targets: RwLock<Arc<SuffixSet>>,
    suffixes: crate::net::suffixes::Suffixes,
    sink: TargetIps,
    counters: Counters,
    log: Mutex<LogLimiter>,
}

impl Shared {
    fn shutdown(&self, how: WinDivertShutdownMode) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Err(e) = self.handle.shutdown(how) {
            tracing::warn!("dns: WinDivertShutdown({how:?}) failed: {e}");
        }
    }

    fn close_handle(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.handle.close() {
            tracing::warn!("dns: WinDivertClose failed: {e}");
        }
    }

    fn send(&self, data: &[u8], addr: &WINDIVERT_ADDRESS) -> Result<(), Win32Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Win32Error(ERROR_NO_DATA));
        }
        self.handle.send(data, addr)
    }

    fn warn(&self, what: &str, e: &dyn std::fmt::Display) {
        self.counters.errors.fetch_add(1, Ordering::Relaxed);
        let allowed = self
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allow();
        if let Some(n) = allowed {
            tracing::warn!("dns: {what}: {e} ({n} similar suppressed)");
        }
    }

    /// Re-inject the original query, retrying once.
    fn pass_original(&self, job: &Job) {
        let mut r = self.send(&job.data, &job.addr);
        if r.is_err() {
            r = self.send(&job.data, &job.addr);
        }
        match r {
            Ok(()) => {
                self.counters.passed.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => self.warn("re-inject of the original query failed", &e),
        }
    }

    fn process(&self, job: &Job) {
        if self.stop.load(Ordering::Acquire) {
            return self.pass_original(job);
        }
        let targets = Arc::clone(&self.targets.read().unwrap_or_else(PoisonError::into_inner));
        let decision = catch_unwind(AssertUnwindSafe(|| {
            if job.at.elapsed() > MAX_AGE {
                return give_up(&*self.resolver, &targets, &self.suffixes.get(), &job.data);
            }
            handle_query(&*self.resolver, &targets, &self.suffixes.get(), &self.sink, &job.data)
        }))
        .unwrap_or_else(|_| {
            self.warn("panic while handling a query", &"panic");
            Action::PassOriginal
        });
        self.carry_out(decision, job);
    }

    /// The queue is full. This runs on the recv thread, so nothing is asked of the network.
    fn turn_away(&self, job: &Job) {
        let targets = Arc::clone(&self.targets.read().unwrap_or_else(PoisonError::into_inner));
        let decision = catch_unwind(AssertUnwindSafe(|| {
            give_up(&*self.resolver, &targets, &self.suffixes.get(), &job.data)
        }));
        self.carry_out(decision.unwrap_or(Action::PassOriginal), job);
    }

    fn carry_out(&self, decision: Action, job: &Job) {
        match decision {
            Action::PassOriginal => self.pass_original(job),
            Action::Respond(_) if self.stop.load(Ordering::Acquire) => self.pass_original(job),
            Action::Respond(pkt) => {
                let mut addr = job.addr;
                addr.set_outbound(false);
                addr.set_ipchecksum(true);
                addr.set_udpchecksum(true);
                match self.send(&pkt, &addr) {
                    Ok(()) => {
                        self.counters.answered.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        self.warn("injecting the answer failed", &e);
                        self.pass_original(job);
                    }
                }
            }
        }
    }
}

/// A running DNS interceptor.
pub struct DnsInterceptor {
    shared: Arc<Shared>,
    recv_thread: Option<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
}

impl DnsInterceptor {
    /// Open the handle and start the recv thread and the workers. `targets` are host suffixes
    /// (same rule as the engine); their A/AAAA answers go into `sink`. Needs administrator
    /// rights and the WinDivert driver (the engine extracts it).
    pub fn start(client: FailoverResolver, targets: Vec<String>, sink: TargetIps) -> Result<Self> {
        let me = Self::start_with(Arc::new(client), targets, sink)?;
        // A name already in the Windows DNS cache never reaches the handle just opened: flush it
        // once (best effort), so the first connection to a target teaches the engine its IP.
        let _ = super::flush_resolver_cache();
        Ok(me)
    }

    fn start_with(
        resolver: Arc<dyn Resolver>,
        targets: Vec<String>,
        sink: TargetIps,
    ) -> Result<Self> {
        let handle = RawHandle::open(FILTER, PRIORITY)
            .map_err(|e| anyhow::anyhow!("WinDivertOpen (DNS) failed: {e}"))?;
        let shared = Arc::new(Shared {
            handle,
            closed: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            resolver,
            targets: RwLock::new(Arc::new(SuffixSet::new(&targets))),
            suffixes: crate::net::suffixes::Suffixes::default(),
            sink,
            counters: Counters::default(),
            log: Mutex::new(LogLimiter::new()),
        });
        let (tx, rx) = sync_channel::<Job>(QUEUE_CAPACITY);
        let rx = Arc::new(Mutex::new(rx));
        let mut me = DnsInterceptor {
            shared: Arc::clone(&shared),
            recv_thread: None,
            workers: Vec::new(),
        };
        for i in 0..WORKERS {
            let (s, r) = (Arc::clone(&shared), Arc::clone(&rx));
            match std::thread::Builder::new()
                .name(format!("karasu-dns-{i}"))
                .spawn(move || worker_loop(&s, &r))
            {
                Ok(h) => me.workers.push(h),
                Err(e) => {
                    me.shutdown();
                    return Err(e).context("spawn DNS worker");
                }
            }
        }
        let loop_shared = Arc::clone(&shared);
        let queue = JobQueue { tx };
        match std::thread::Builder::new()
            .name("karasu-dns".into())
            .spawn(move || recv_loop(&loop_shared, &queue))
        {
            Ok(h) => me.recv_thread = Some(h),
            Err(e) => {
                me.shutdown();
                return Err(e).context("spawn DNS thread");
            }
        }
        tracing::info!("dns interception started (priority {PRIORITY})");
        Ok(me)
    }

    /// Replace the target host suffixes.
    ///
    /// A name that is new here may sit in the Windows DNS cache already and would never reach the
    /// handle, so a real change empties that cache (best effort), as at the start.
    pub fn set_targets(&self, targets: Vec<String>) {
        let new = Arc::new(SuffixSet::new(&targets));
        let old = std::mem::replace(
            &mut *self
                .shared
                .targets
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            Arc::clone(&new),
        );
        if old != new {
            let _ = super::flush_resolver_cache();
        }
    }

    pub fn stats(&self) -> DnsStats {
        let c = &self.shared.counters;
        let st = self.shared.resolver.status();
        DnsStats {
            seen: c.seen.load(Ordering::Relaxed),
            answered: c.answered.load(Ordering::Relaxed),
            passed: c.passed.load(Ordering::Relaxed),
            errors: c.errors.load(Ordering::Relaxed),
            breaker_open: st.breaker_open,
            provider: st.provider,
            readiness: st.readiness,
        }
    }

    pub fn prefer(&self, provider: &str, latency_ms: u64) -> bool {
        self.shared.resolver.prefer(provider, latency_ms)
    }

    pub fn poll_resolver(&self) {
        self.shared.resolver.poll();
    }

    /// False once the recv thread has exited.
    pub fn is_running(&self) -> bool {
        self.recv_thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Stop: queued queries are passed through unchanged, in-flight DoH calls get at most
    /// [`JOIN_TIMEOUT`], then the handle is closed.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let shared = Arc::clone(&self.shared);
        shared.stop.store(true, Ordering::SeqCst);
        shared.shutdown(WinDivertShutdownMode::Recv);
        let deadline = Instant::now() + JOIN_TIMEOUT;
        let mut threads: Vec<JoinHandle<()>> = self.recv_thread.take().into_iter().collect();
        threads.append(&mut self.workers);
        // Workers only exit after the recv thread dropped the queue sender.
        while threads.iter().any(|t| !t.is_finished()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut stuck = 0;
        for t in threads {
            if t.is_finished() {
                let _ = t.join();
            } else {
                stuck += 1;
            }
        }
        if stuck > 0 {
            tracing::error!(
                "{stuck} DNS thread(s) did not stop in {JOIN_TIMEOUT:?}; closing anyway"
            );
        }
        shared.close_handle();
        tracing::info!("dns interception stopped: {:?}", self.stats());
    }
}

impl Drop for DnsInterceptor {
    fn drop(&mut self) {
        if !self.shared.closed.load(Ordering::Acquire) {
            self.shutdown();
        }
    }
}

/// If the recv thread dies without being asked to, close the handle so DNS is not blackholed.
struct ExitGuard(Arc<Shared>);

impl Drop for ExitGuard {
    fn drop(&mut self) {
        if !self.0.stop.load(Ordering::Acquire) {
            tracing::error!("dns loop exited unexpectedly; closing the handle");
            self.0.shutdown(WinDivertShutdownMode::Both);
            self.0.close_handle();
        }
    }
}

fn recv_loop(shared: &Arc<Shared>, queue: &JobQueue) {
    let _guard = ExitGuard(Arc::clone(shared));
    let mut buf = vec![0u8; RECV_BUF];
    let mut addr = WINDIVERT_ADDRESS::default();
    let mut errors = 0u32;
    loop {
        let len = match shared.handle.recv(&mut buf, &mut addr) {
            Ok(n) => {
                errors = 0;
                n
            }
            Err(e) => {
                if shared.stop.load(Ordering::Acquire) || e.0 == ERROR_NO_DATA {
                    break;
                }
                shared.warn("WinDivertRecv failed", &e);
                errors += 1;
                if errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                    tracing::error!("dns: giving up after {errors} consecutive recv errors");
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
        };
        shared.counters.seen.fetch_add(1, Ordering::Relaxed);
        let job = Job {
            at: Instant::now(),
            addr,
            data: buf[..len].to_vec(),
        };
        // While stopping, or when the packet is not a plain DNS query: pass the original straight
        // through.
        let stopping = shared.stop.load(Ordering::Acquire);
        let plain = parse_udp(&job.data).is_some_and(|p| p.payload.len() <= MAX_QUERY_PAYLOAD);
        if stopping || !plain {
            shared.pass_original(&job);
        } else if let Some(job) = queue.submit(job) {
            shared.turn_away(&job);
        }
    }
    tracing::debug!("dns recv loop exited");
}

fn worker_loop(shared: &Arc<Shared>, rx: &Arc<Mutex<Receiver<Job>>>) {
    loop {
        let next = {
            let guard = rx.lock().unwrap_or_else(PoisonError::into_inner);
            guard.recv_timeout(WORKER_POLL)
        };
        match next {
            Ok(job) => shared.process(&job),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, Query};
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use hickory_proto::rr::{Name, Record, RecordType};
    use std::str::FromStr;

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn query_msg(host: &str, edns: Option<u16>) -> Message {
        let mut m = Message::query();
        m.metadata.id = 0x4242;
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(name(host), RecordType::A));
        if let Some(sz) = edns {
            let mut e = Edns::new();
            e.set_max_payload(sz);
            m.set_edns(e);
        }
        m
    }

    fn response_for(q: &Message, answers: Vec<Record>) -> Message {
        let mut r = q.clone();
        r.metadata.message_type = MessageType::Response;
        r.add_answers(answers);
        r
    }

    fn a_rec(n: &str, ip: [u8; 4], ttl: u32) -> Record {
        Record::from_rdata(name(n), ttl, RData::A(A(Ipv4Addr::from(ip))))
    }

    fn aaaa_rec(n: &str, ip: Ipv6Addr, ttl: u32) -> Record {
        Record::from_rdata(name(n), ttl, RData::AAAA(AAAA(ip)))
    }

    fn cname_rec(n: &str, to: &str) -> Record {
        Record::from_rdata(name(n), 300, RData::CNAME(CNAME(name(to))))
    }

    fn targets() -> SuffixSet {
        SuffixSet::new(&["discord.com"])
    }

    fn v4_query_packet(payload: &[u8]) -> Vec<u8> {
        let total = 28 + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            1,
            0,
            0,
            128,
            17,
            0,
            0,
        ];
        p.extend_from_slice(&[192, 168, 1, 50]);
        p.extend_from_slice(&[192, 168, 1, 1]);
        p.extend_from_slice(&40000u16.to_be_bytes());
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn v6_query_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[17, 128]);
        p.extend_from_slice(&"fd00::50".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&40001u16.to_be_bytes());
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    /// Independent ones-complement check: a segment with a correct checksum sums to 0xFFFF.
    fn ones_sum(chunks: &[&[u8]]) -> u16 {
        let bytes: Vec<u8> = chunks.concat();
        let mut sum = 0u64;
        for pair in bytes.chunks(2) {
            let hi = u64::from(pair[0]);
            let lo = pair.get(1).map_or(0, |b| u64::from(*b));
            sum += (hi << 8) | lo;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum as u16
    }

    #[test]
    fn build_response_packet_swaps_endpoints_v4() {
        let dns = [1u8, 2, 3, 4, 5, 6, 7, 8, 9]; // odd length on purpose
        let q = v4_query_packet(b"query");
        let r = build_response_packet(&q, &dns).unwrap();
        assert_eq!(r.len(), 20 + 8 + dns.len());
        assert_eq!(&r[12..16], &[192, 168, 1, 1], "src = old dst");
        assert_eq!(&r[16..20], &[192, 168, 1, 50], "dst = old src");
        assert_eq!(r[8], 64);
        assert_eq!(r[9], 17);
        assert_eq!(usize::from(u16::from_be_bytes([r[2], r[3]])), r.len());
        assert_eq!(&r[20..22], &53u16.to_be_bytes());
        assert_eq!(&r[22..24], &40000u16.to_be_bytes());
        assert_eq!(
            usize::from(u16::from_be_bytes([r[24], r[25]])),
            8 + dns.len()
        );
        assert_eq!(&r[28..], &dns);
        assert_eq!(ones_sum(&[&r[..20]]), 0xFFFF, "ip header checksum");
        let pseudo = [&r[12..20], &[0, 17], &r[24..26]].concat();
        assert_eq!(ones_sum(&[&pseudo, &r[20..]]), 0xFFFF, "udp checksum");
    }

    #[test]
    fn build_response_packet_swaps_endpoints_v6() {
        let dns = [9u8; 33];
        let q = v6_query_packet(b"query");
        let r = build_response_packet(&q, &dns).unwrap();
        assert_eq!(r.len(), 40 + 8 + dns.len());
        assert_eq!(r[0] >> 4, 6);
        assert_eq!(r[6], 17);
        assert_eq!(r[7], 64);
        assert_eq!(
            &r[8..24],
            &"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            &r[24..40],
            &"fd00::50".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&r[40..42], &53u16.to_be_bytes());
        assert_eq!(&r[42..44], &40001u16.to_be_bytes());
        assert_eq!(usize::from(u16::from_be_bytes([r[4], r[5]])), 8 + dns.len());
        let ulen = (8 + dns.len() as u32).to_be_bytes();
        let pseudo = [&r[8..40], &ulen[..], &[0, 0, 0, 17]].concat();
        assert_eq!(ones_sum(&[&pseudo, &r[40..]]), 0xFFFF, "udp checksum");
    }

    #[test]
    fn build_rejects_non_udp_and_oversize() {
        assert!(build_response_packet(&[], b"x").is_none());
        let mut tcp = v4_query_packet(b"q");
        tcp[9] = 6;
        assert!(build_response_packet(&tcp, b"x").is_none());
        let q = v4_query_packet(b"q");
        assert!(build_response_packet(&q, &vec![0u8; 70_000]).is_none());
        let mut frag = v4_query_packet(b"q");
        frag[6] = 0x20; // more fragments
        assert!(parse_udp(&frag).is_none());
    }

    struct Mock(Result<Vec<u8>, ()>);
    impl Resolver for Mock {
        fn resolve(&self, _q: &[u8]) -> Result<Vec<u8>> {
            self.0.clone().map_err(|()| anyhow::anyhow!("doh down"))
        }
    }

    use hickory_proto::op::ResponseCode;

    /// The provider in use fails; another one may answer.
    struct Failing {
        elsewhere: Option<Vec<u8>>,
        breaker_open: bool,
    }
    impl Resolver for Failing {
        fn resolve(&self, _q: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("doh down")
        }
        fn resolve_elsewhere(&self, _q: &[u8]) -> Result<Vec<u8>> {
            self.elsewhere.clone().context("nobody")
        }
        fn status(&self) -> ResolverStatus {
            ResolverStatus { breaker_open: self.breaker_open, ..ResolverStatus::default() }
        }
    }

    fn code_of(action: Action) -> Option<ResponseCode> {
        match action {
            Action::PassOriginal => None,
            Action::Respond(p) => Some(Message::from_vec(parse_udp(&p).unwrap().payload).unwrap().metadata.response_code),
        }
    }

    /// The system resolver may give a false address for a site on the list, and Windows keeps it.
    #[test]
    fn a_site_of_the_user_never_goes_to_the_system_resolver_for_one_failure() {
        let ask = |name: &str, r: &Failing| {
            let q = query_msg(name, Some(1232));
            handle_query(r, &targets(), &[], &TargetIps::new(), &v4_query_packet(&q.to_vec().unwrap()))
        };
        let q = query_msg("discord.com.", Some(1232));
        let good = response_for(&q, vec![a_rec("discord.com.", [1, 2, 3, 4], 300)]).to_vec().unwrap();
        let nobody = Failing { elsewhere: None, breaker_open: false };
        assert_eq!(code_of(ask("discord.com.", &nobody)), Some(ResponseCode::ServFail));
        assert_eq!(ask("other.example.org.", &nobody), Action::PassOriginal);
        let other = Failing { elsewhere: Some(good), breaker_open: false };
        assert_eq!(code_of(ask("discord.com.", &other)), Some(ResponseCode::NoError));
        assert_eq!(ask("other.example.org.", &other), Action::PassOriginal, "only for the user's sites");
        // Secure DNS has given up altogether: the PC must not be without DNS.
        let open = Failing { elsewhere: None, breaker_open: true };
        assert_eq!(ask("discord.com.", &open), Action::PassOriginal);
    }

    /// The provider answers, but only to say that it will not.
    #[test]
    fn another_provider_is_asked_when_one_refuses() {
        struct Refusing(Vec<u8>, Option<Vec<u8>>);
        impl Resolver for Refusing {
            fn resolve(&self, _q: &[u8]) -> Result<Vec<u8>> {
                Ok(self.0.clone())
            }
            fn resolve_elsewhere(&self, _q: &[u8]) -> Result<Vec<u8>> {
                self.1.clone().context("nobody")
            }
        }
        let q = query_msg("discord.com.", None);
        let mut no = response_for(&q, Vec::new());
        no.metadata.response_code = ResponseCode::Refused;
        let good = response_for(&q, vec![a_rec("discord.com.", [1, 2, 3, 4], 300)]).to_vec().unwrap();
        let ask = |other| {
            let r = Refusing(no.to_vec().unwrap(), other);
            code_of(handle_query(&r, &targets(), &[], &TargetIps::new(), &v4_query_packet(&q.to_vec().unwrap())))
        };
        assert_eq!(ask(Some(good)), Some(ResponseCode::NoError));
        assert_eq!(ask(None), Some(ResponseCode::Refused));
    }

    #[test]
    fn a_query_that_waited_too_long_is_given_up() {
        let late = |name: &str, r: &Failing| {
            let q = query_msg(name, None).to_vec().unwrap();
            give_up(r, &targets(), &["office.example".to_owned()], &v4_query_packet(&q))
        };
        let nobody = Failing { elsewhere: None, breaker_open: false };
        assert_eq!(code_of(late("discord.com.", &nobody)), Some(ResponseCode::ServFail));
        assert_eq!(late("other.example.org.", &nobody), Action::PassOriginal);
        assert_eq!(late("printer.lan.", &nobody), Action::PassOriginal);
        assert_eq!(late("discord.com.", &Failing { elsewhere: None, breaker_open: true }), Action::PassOriginal);
        assert_eq!(give_up(&nobody, &targets(), &[], &v4_query_packet(b"not dns")), Action::PassOriginal);
        assert_eq!(give_up(&nobody, &targets(), &[], &[]), Action::PassOriginal);
    }

    #[test]
    fn doh_failure_passes_original() {
        let q = query_msg("other.example.org.", None).to_vec().unwrap();
        let pkt = v4_query_packet(&q);
        let d = handle_query(&Mock(Err(())), &targets(), &[], &TargetIps::new(), &pkt);
        assert_eq!(d, Action::PassOriginal);
        // Garbage answer from the resolver is also a pass-through.
        let d = handle_query(
            &Mock(Ok(vec![1, 2, 3])),
            &targets(),
            &[],
            &TargetIps::new(),
            &pkt,
        );
        assert_eq!(d, Action::PassOriginal);
        // Non-DNS payload and wrong port.
        let bad = v4_query_packet(b"not dns");
        let d = handle_query(&Mock(Ok(vec![])), &targets(), &[], &TargetIps::new(), &bad);
        assert_eq!(d, Action::PassOriginal);
    }

    #[test]
    fn success_responds_and_fills_sink() {
        let q = query_msg("gateway.discord.com.", None);
        let resp = response_for(&q, vec![a_rec("gateway.discord.com.", [1, 2, 3, 4], 300)]);
        let pkt = v4_query_packet(&q.to_vec().unwrap());
        let sink = TargetIps::new();
        let d = handle_query(&Mock(Ok(resp.to_vec().unwrap())), &targets(), &[], &sink, &pkt);
        let Action::Respond(out) = d else {
            panic!("expected a response")
        };
        assert_eq!(&out[28..], &resp.to_vec().unwrap()[..]);
        assert!(sink.contains(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    }

    #[test]
    fn target_ips_filled_from_answer() {
        let sink = TargetIps::new();
        let v4 = |a: [u8; 4]| IpAddr::V4(Ipv4Addr::from(a));
        let v6: Ipv6Addr = "2606:4700::1".parse().unwrap();
        // Direct A and AAAA.
        let q = query_msg("discord.com.", None);
        let r = response_for(
            &q,
            vec![
                a_rec("discord.com.", [10, 0, 0, 1], 300),
                aaaa_rec("discord.com.", v6, 300),
            ],
        );
        assert_eq!(learn_targets(&r, &targets(), &sink), 2);
        assert!(sink.contains(v4([10, 0, 0, 1])));
        assert!(sink.contains(IpAddr::V6(v6)));
        // CNAME chain, listed out of order.
        let q = query_msg("www.discord.com.", None);
        let r = response_for(
            &q,
            vec![
                a_rec("edge2.cdn.net.", [20, 0, 0, 2], 300),
                cname_rec("edge1.cdn.net.", "edge2.cdn.net."),
                cname_rec("www.discord.com.", "edge1.cdn.net."),
                a_rec("unrelated.net.", [20, 0, 0, 9], 300),
            ],
        );
        assert_eq!(learn_targets(&r, &targets(), &sink), 1);
        assert!(sink.contains(v4([20, 0, 0, 2])));
        assert!(!sink.contains(v4([20, 0, 0, 9])));
        // Non-target questions do not count as targets, including notdiscord.com.
        for host in ["example.com.", "notdiscord.com."] {
            let q = query_msg(host, None);
            let r = response_for(&q, vec![a_rec(host, [30, 0, 0, 1], 300)]);
            assert_eq!(learn_targets(&r, &targets(), &sink), 0);
        }
        assert!(!sink.contains(v4([30, 0, 0, 1])));
        // A query (not a response) teaches nothing.
        assert_eq!(
            learn_targets(&query_msg("discord.com.", None), &targets(), &sink),
            0
        );
    }

    #[test]
    fn shared_ip_is_not_a_known_target_in_either_observation_order() {
        let ip = IpAddr::V4(Ipv4Addr::new(20, 0, 0, 2));
        let target = response_for(
            &query_msg("discord.com.", None),
            vec![a_rec("discord.com.", [20, 0, 0, 2], 300)],
        );
        let ordinary = response_for(
            &query_msg("example.org.", None),
            vec![
                cname_rec("example.org.", "edge.cdn.net."),
                a_rec("edge.cdn.net.", [20, 0, 0, 2], 300),
            ],
        );
        let sink = TargetIps::new();
        assert_eq!(learn_targets(&target, &targets(), &sink), 1);
        assert!(sink.contains(ip));
        let unsolicited = response_for(
            &query_msg("example.net.", None),
            vec![a_rec("unrelated.net.", [20, 0, 0, 2], 300)],
        );
        assert_eq!(learn_targets(&unsolicited, &targets(), &sink), 0);
        assert!(sink.contains(ip));
        assert_eq!(learn_targets(&ordinary, &targets(), &sink), 0);
        assert!(!sink.contains(ip));

        let other_first = TargetIps::new();
        assert_eq!(learn_targets(&ordinary, &targets(), &other_first), 0);
        assert_eq!(learn_targets(&target, &targets(), &other_first), 1);
        assert!(!other_first.contains(ip));
    }

    #[test]
    fn ttl_is_clamped() {
        assert_eq!(clamp_ttl(0), TTL_MIN);
        assert_eq!(clamp_ttl(30), TTL_MIN);
        assert_eq!(clamp_ttl(600), Duration::from_secs(600));
        assert_eq!(clamp_ttl(86_400), TTL_MAX);
        assert_eq!(clamp_ttl(u32::MAX), TTL_MAX);
        // End to end: a 1 s record lives at least 60 s.
        let sink = TargetIps::new();
        let q = query_msg("discord.com.", None);
        let r = response_for(&q, vec![a_rec("discord.com.", [5, 5, 5, 5], 1)]);
        learn_targets(&r, &targets(), &sink);
        let ip = IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5));
        assert!(sink.contains_at(Instant::now() + Duration::from_secs(50), ip));
        assert!(!sink.contains_at(Instant::now() + Duration::from_secs(70), ip));
    }

    #[test]
    fn queue_full_passes_original() {
        let (tx, rx) = sync_channel::<Job>(2);
        let q = JobQueue { tx };
        let mk = |n: u8| Job {
            at: Instant::now(),
            addr: WINDIVERT_ADDRESS::default(),
            data: vec![n],
        };
        assert!(q.submit(mk(1)).is_none());
        assert!(q.submit(mk(2)).is_none());
        let back = q.submit(mk(3)).expect("full queue hands the job back");
        assert_eq!(back.data, vec![3]);
        drop(rx);
        assert!(q.submit(mk(4)).is_some(), "closed queue hands the job back");
    }

    fn many_answers(n: u8) -> Vec<Record> {
        (0..n)
            .map(|i| a_rec("discord.com.", [1, 1, 1, i], 300))
            .collect()
    }

    /// The same answer, found the slow way: one record less at a time.
    fn fit_one_by_one(query: &Message, resp: Vec<u8>) -> Option<Vec<u8>> {
        let limit = size_limit(query);
        if resp.len() <= limit {
            return Some(resp);
        }
        let mut parsed = Message::from_vec(&resp).ok()?;
        parsed.authorities.clear();
        parsed.additionals.clear();
        let mut wire = parsed.to_vec().ok()?;
        if wire.len() <= limit {
            return Some(wire);
        }
        if query.edns.is_none() {
            let is_addr = |r: &Record| matches!(r.data, RData::A(_) | RData::AAAA(_));
            let mut trimmed = parsed.clone();
            while wire.len() > limit {
                let addresses = trimmed.answers.iter().filter(|r| is_addr(r)).count();
                let last = trimmed.answers.last().is_some_and(is_addr);
                if addresses == 0 || (last && addresses <= 1) {
                    break;
                }
                trimmed.answers.pop();
                wire = trimmed.to_vec().ok()?;
            }
            if wire.len() <= limit && trimmed.answers.iter().any(is_addr) {
                return Some(wire);
            }
        }
        parsed.truncate().to_vec().ok()
    }

    #[test]
    fn the_search_drops_the_same_records_as_one_at_a_time() {
        use hickory_proto::rr::rdata::TXT;
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for round in 0..600 {
            let q = query_msg("discord.com.", (round % 5 == 0).then_some(700));
            // Mixed answers: how many of them are addresses differs from round to round.
            let share = rng.next() % 4;
            let records: Vec<Record> = (0..rng.next() % 90)
                .map(|i| {
                    if rng.next() % 3 < share {
                        a_rec("discord.com.", [1, 1, 1, i as u8], 300)
                    } else if rng.next().is_multiple_of(2) {
                        cname_rec("discord.com.", &format!("edge-{i}.discord.com."))
                    } else {
                        let text = "x".repeat((rng.next() % 200) as usize);
                        let data = TXT::try_new([text.into_bytes()].into_iter()).unwrap();
                        Record::from_rdata(name("discord.com."), 60, RData::TXT(data))
                    }
                })
                .collect();
            let big = response_for(&q, records).to_vec().unwrap();
            assert_eq!(fit_response(&q, big.clone()), fit_one_by_one(&q, big), "round {round}");
        }
    }

    #[test]
    fn truncation_rule() {
        // No EDNS: limit 512.
        // No EDNS: limit 512; surplus A records are dropped, TC stays 0.
        let q = query_msg("discord.com.", None);
        let big = response_for(&q, many_answers(60)).to_vec().unwrap();
        assert!(big.len() > 512);
        let out = fit_response(&q, big).unwrap();
        let m = Message::from_vec(&out).unwrap();
        assert!(!m.metadata.truncation);
        assert!(!m.answers.is_empty());
        assert_eq!(m.queries.len(), 1);
        assert_eq!(m.metadata.id, 0x4242);
        assert!(out.len() <= 512);
        // Small answer is returned as is.
        let small = response_for(&q, many_answers(2)).to_vec().unwrap();
        assert_eq!(fit_response(&q, small.clone()).unwrap(), small);
        // EDNS 4096 is capped to 1232: a 1000-byte answer fits, a 2000-byte one is truncated,
        // and the OPT record survives truncation.
        let qe = query_msg("discord.com.", Some(4096));
        assert_eq!(size_limit(&qe), 1232);
        let mid = response_for(&qe, many_answers(60)).to_vec().unwrap();
        assert!(mid.len() > 512 && mid.len() < 1232, "{}", mid.len());
        assert_eq!(fit_response(&qe, mid.clone()).unwrap(), mid);
        let huge = response_for(&qe, many_answers(200)).to_vec().unwrap();
        assert!(huge.len() > 1232);
        let m = Message::from_vec(&fit_response(&qe, huge).unwrap()).unwrap();
        assert!(m.metadata.truncation && m.edns.is_some());
        // EDNS advertising 600 bytes keeps 600.
        assert_eq!(size_limit(&query_msg("a.com.", Some(600))), 600);
        assert_eq!(size_limit(&query_msg("a.com.", Some(100))), 512);
        // Unparsable oversized answer cannot be fitted.
        assert!(fit_response(&q, vec![7u8; 600]).is_none());
    }

    /// Deterministic xorshift for the no-panic checks.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn fuzz_no_panic() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let sink = TargetIps::new();
        let valid4 = v4_query_packet(&query_msg("discord.com.", None).to_vec().unwrap());
        let valid6 = v6_query_packet(&query_msg("discord.com.", None).to_vec().unwrap());
        for i in 0..4000 {
            let len = (rng.next() % 200) as usize;
            let mut data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if i % 2 == 0 {
                // Start from a valid packet and corrupt a few bytes / cut it short.
                data = if i % 4 == 0 {
                    valid4.clone()
                } else {
                    valid6.clone()
                };
                for _ in 0..3 {
                    let at = (rng.next() as usize) % data.len();
                    data[at] = rng.next() as u8;
                }
                let cut = (rng.next() as usize) % (data.len() + 1);
                data.truncate(cut);
            }
            let _ = parse_udp(&data);
            let _ = build_response_packet(&data, &data);
            let _ = handle_query(&Mock(Ok(data.clone())), &targets(), &[], &sink, &data);
            if let Ok(m) = Message::from_vec(&data) {
                let _ = learn_targets(&m, &targets(), &sink);
                let _ = fit_response(&m, data.clone());
            }
        }
    }

    fn typed_query(host: &str, t: RecordType) -> Message {
        let mut m = Message::query();
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(name(host), t));
        m
    }

    #[test]
    fn local_names_stay_on_system_dns() {
        let local = [
            ("printer.", RecordType::A),
            ("nas.lan.", RecordType::A),
            ("pc.local.", RecordType::AAAA),
            ("x.home.arpa.", RecordType::A),
            ("a.b.internal.", RecordType::A),
            ("h.localdomain.", RecordType::A),
            ("srv.corp.", RecordType::A),
            ("srv.home.", RecordType::A),
            ("wiki.intranet.", RecordType::A),
            ("1.0.0.10.in-addr.arpa.", RecordType::PTR),
            ("1.0.0.127.in-addr.arpa.", RecordType::PTR),
            ("5.1.168.192.in-addr.arpa.", RecordType::PTR),
            ("5.1.20.172.in-addr.arpa.", RecordType::PTR),
            ("5.1.254.169.in-addr.arpa.", RecordType::PTR),
            (
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
                RecordType::PTR,
            ),
            (
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
                RecordType::PTR,
            ),
            (
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
                RecordType::PTR,
            ),
            ("_ldap._tcp.dc._msdcs.example.com.", RecordType::SRV),
            ("_kerberos._udp.example.com.", RecordType::SRV),
        ];
        for (n, t) in local {
            assert!(keep_local(&typed_query(n, t), &[], &targets()), "{n} should stay local");
        }
        let remote = [
            ("discord.com.", RecordType::A),
            ("www.example.co.uk.", RecordType::AAAA),
            ("locally.example.com.", RecordType::A),
            ("1.1.1.1.in-addr.arpa.", RecordType::PTR),
            ("1.0.0.8.in-addr.arpa.", RecordType::PTR),
            ("5.1.32.172.in-addr.arpa.", RecordType::PTR),
            ("_sip._tcp.example.com.", RecordType::SRV),
            ("_ldap._tcp.example.com.", RecordType::A),
        ];
        for (n, t) in remote {
            assert!(!keep_local(&typed_query(n, t), &[], &targets()), "{n} should go to DoH");
        }
        let mut update = typed_query("discord.com.", RecordType::A);
        update.metadata.op_code = hickory_proto::op::OpCode::Update;
        assert!(keep_local(&update, &[], &targets()));
    }

    #[test]
    fn router_pages_and_the_networks_own_names_stay_local() {
        let suffixes = ["corp.example.com".to_owned(), "discord.com".to_owned()];
        let local = |n: &str| keep_local(&typed_query(n, RecordType::A), &suffixes, &targets());
        for n in ["tplinkwifi.net.", "www.routerlogin.net.", "fritz.box.", "Router.Asus.com.", "corp.example.com.", "wiki.corp.example.com."] {
            assert!(local(n), "{n}");
        }
        // The network must not decide about a site on the user's list, or about its neighbours.
        for n in ["discord.com.", "gateway.discord.com.", "example.com.", "mycorp.example.com.", "asus.com.", "nottplinkwifi.net."] {
            assert!(!local(n), "{n}");
        }
    }

    #[test]
    fn local_query_never_reaches_resolver() {
        struct Boom;
        impl Resolver for Boom {
            fn resolve(&self, _q: &[u8]) -> Result<Vec<u8>> {
                panic!("must not be called")
            }
        }
        let q = typed_query("nas.lan.", RecordType::A).to_vec().unwrap();
        let d = handle_query(&Boom, &targets(), &[], &TargetIps::new(), &v4_query_packet(&q));
        assert_eq!(d, Action::PassOriginal);
    }

    #[test]
    fn nxdomain_passes_original() {
        let q = query_msg("corp-only.example.com.", None);
        let mut r = response_for(&q, vec![]);
        r.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain;
        let pkt = v4_query_packet(&q.to_vec().unwrap());
        let d = handle_query(
            &Mock(Ok(r.to_vec().unwrap())),
            &targets(),
            &[],
            &TargetIps::new(),
            &pkt,
        );
        assert_eq!(d, Action::PassOriginal);
    }

    #[test]
    fn fit_drops_extras_then_answers_before_truncating() {
        use hickory_proto::rr::rdata::TXT;
        // Many authority records make it big; dropping them is enough, TC stays 0.
        let q = query_msg("discord.com.", None);
        let mut r = response_for(&q, many_answers(3));
        for i in 0..40 {
            r.add_authority(Record::from_rdata(
                name("discord.com."),
                60,
                RData::TXT(
                    TXT::try_new([format!("authority-filler-{i:040}").into_bytes()].into_iter())
                        .unwrap(),
                ),
            ));
        }
        let wire = r.to_vec().unwrap();
        assert!(wire.len() > 512);
        let out = Message::from_vec(&fit_response(&q, wire).unwrap()).unwrap();
        assert!(!out.metadata.truncation);
        assert_eq!(out.answers.len(), 3);
        assert!(out.authorities.is_empty());
        // Too many A records: trailing ones are dropped, an address remains, TC=0.
        let big = response_for(&q, many_answers(60)).to_vec().unwrap();
        let out_wire = fit_response(&q, big).unwrap();
        assert!(out_wire.len() <= 512);
        let out = Message::from_vec(&out_wire).unwrap();
        assert!(!out.metadata.truncation);
        assert!(!out.answers.is_empty() && out.answers.len() < 60);
        // Oversized with no address record to keep: TC=1.
        let txt: Vec<Record> = (0..30)
            .map(|i| {
                Record::from_rdata(
                    name("discord.com."),
                    60,
                    RData::TXT(
                        TXT::try_new([format!("answer-filler-{i:050}").into_bytes()].into_iter())
                            .unwrap(),
                    ),
                )
            })
            .collect();
        let big = response_for(&q, txt).to_vec().unwrap();
        let out = Message::from_vec(&fit_response(&q, big).unwrap()).unwrap();
        assert!(out.metadata.truncation && out.answers.is_empty());
        // EDNS client: extras dropped but answers never silently cut, TC=1 when still too big.
        let qe = query_msg("discord.com.", Some(4096));
        let big = response_for(&qe, many_answers(200)).to_vec().unwrap();
        let out = Message::from_vec(&fit_response(&qe, big).unwrap()).unwrap();
        assert!(out.metadata.truncation && out.edns.is_some());
    }
}
