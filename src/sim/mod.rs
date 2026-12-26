//! Local DPI simulator for testing strategies on a machine that is not behind a real DPI.
//! Built only with the cargo feature `sim`; never part of a normal build.
//!
//! # Model (the default mode `first-segment`; the other modes change one rule, see below)
//! A per-flow stateful DPI (flow = 5-tuple, LRU of 4096 flows, a SYN resets the flow) that
//! inspects ONLY the first payload segment of each flow. It does not validate checksums or TTL
//! (changed from the plan, which had it ignore bad-checksum and low-TTL segments): a decoy
//! hello as the first segment therefore "uses up" the inspection, and a first segment that does
//! not contain the complete SNI (split, disorder) is not recognised.
//! If the first segment holds a COMPLETE SNI whose host matches a blocked suffix, the segment is
//! dropped and an inbound TCP RST is injected towards the client. Everything else is
//! re-injected unchanged.
//!
//! # Modes ([`SimMode`], switchable while running)
//! * `first-segment`: the model above.
//! * `strict`: additionally blocks a flow whose first payload segment is a FRAGMENT of a
//!   ClientHello (it starts like one, but the SNI is not complete in it), whatever the host (a
//!   fragment has no readable host). This defeats the plain split strategies (`split1`,
//!   `split-sni`) but not a decoy sent first (`fake-*`), because the decoy is a complete hello
//!   for an allowed host and uses up the inspection. `disorder` puts the TAIL of the hello on
//!   the wire first: it has no hello start, so it is not recognisable as a fragment and strict
//!   lets it through (a real DPI would have to reassemble out of order data to catch it).
//! * `any-segment`: a per-packet DPI that inspects the first [`ANY_SEGMENT_LIMIT`] (8) outbound
//!   payload segments of a flow and blocks the flow (RST, like `first-segment`) as soon as ONE of
//!   them contains a complete blocked host name as bytes (any listed suffix, see
//!   [`any_segment_rule`]). It does not parse TLS: where the name sits (segment 1 or 2, a hello
//!   arriving as one large-send packet, a decoy before it) does not matter.
//!   Beaten by: splitting INSIDE the blocked name (`split-sni`, `disorder`, `fake-ttl-split`, which
//!   cut in the middle of the host), because no single packet then holds the complete name. The
//!   cut must fall inside the blocked suffix: for a very long host whose middle lies before the
//!   suffix (`a-very-long-label-1234567890.discord.com`) the second piece still holds
//!   `discord.com` and is blocked.
//!   NOT beaten by: a decoy alone (`fake-ttl`, `fake-bad-sum`: the decoy is one more segment and
//!   the real hello follows within the first 8, so the name is seen; the simulator checks neither
//!   TTL nor checksums); a cut that is not inside the name (`split1` cuts after byte 1); a
//!   reordering without a cut inside the name. It over-blocks where bytes are ambiguous (see
//!   [`any_segment_rule`]).
//! * `drop`: like `first-segment`, but a blocked flow is dropped silently (no RST) and every
//!   later segment of that flow is dropped too, so TCP retransmits die as well. It decides on
//!   the same first segment as `first-segment`, so it defeats exactly the same strategies:
//!   a strategy that works there works here (only the failure symptoms differ).
//! * `strict-drop`: `strict` rule with the `drop` action.
//!
//! The modes above are guesses made before anybody had reported. The ones below follow the reports
//! and what may come next. All of them put the stream together and believe the first complete hello
//! ([`field`]); a blocked connection gets an RST.
//! * `field-plain`: as Türk Telekom: any decoy is believed, cutting alone does not help.
//! * `field-superonline`: a broken checksum is noticed; a connection whose first piece is very
//!   short is given up.
//! * `field-no-ttl`: checksums, and packets with a low TTL are noticed: the known methods fail.
//! * `field-window`: checksums, and packets from before the start of the stream are noticed.
//! * `field-no-decoys`: all of that together.
//! * `field-first-record`: all of that, but it reads the first TLS record only.
//!
//! # Priority and the RST path
//! The inspecting handle is opened at priority -100. From the WinDivert documentation:
//! "Packets are diverted to higher priority handles before lower priority handles." and
//! "Injected packets can be captured and diverted again by other WinDivert handles with lower
//! priorities." The engine (priority 0) therefore sees a packet before the simulator, and the
//! simulator sees what the engine re-injects (split pieces, decoys, original).
//!
//! The inbound RST is the other way round: injected from the -100 handle it would only reach
//! handles BELOW -100, never the engine. So the RST is injected through a second handle that is
//! opened SEND-ONLY (`WINDIVERT_FLAG_SEND_ONLY`: "it is possible to inject packets or events, but
//! not block/capture them", filter `false`) at priority [`RST_PRIORITY`] (200), above the DNS
//! interceptor (50) and the engine (0). The injected RST then goes on to every lower handle, the
//! engine included, which counts an inbound impostor RST after a modified hello as
//! `rst_after_hello`. Both handles are closed on every exit path (stop, drop, loop death, a
//! failed start).
//!
//! The filter also lets SYNs through (the plan filter had only payload segments) because the
//! flow reset on SYN needs to see them.

pub mod field;
#[cfg(test)]
mod dpi_test;
#[cfg(test)]
mod field_test;
#[cfg(test)]
pub mod server;
#[cfg(test)]
mod trick_test;
#[cfg(test)]
mod record_trial;
#[cfg(test)]
mod recover_test;

use crate::engine::inject::{self, fold, sum_words};
use crate::engine::runtime::{
    RawHandle, Win32Error, ERROR_NO_DATA, MAX_CONSECUTIVE_RECV_ERRORS, RECV_BUF, STOP_TIMEOUT,
};
use crate::proto::tls::{find_sni_partial, SniLookup};
use anyhow::{Context, Result};
use lru::LruCache;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::WinDivertShutdownMode;

const SIM_PRIORITY: i16 = -100;
/// Priority of the send-only handle that injects the RST (see the module docs).
pub const RST_PRIORITY: i16 = 200;
const SIM_FILTER: &str =
    "outbound and tcp.DstPort == 443 and (tcp.PayloadLength > 0 or tcp.Syn) and !loopback";
const FLOW_CAPACITY: usize = 4096;
/// How many outbound payload segments of a flow the `any-segment` mode looks at.
pub const ANY_SEGMENT_LIMIT: u8 = 8;
/// At most this many any-segment diagnostic lines per simulator run.
const TRACE_LINE_LIMIT: u64 = 200;

/// What the simulated DPI does with a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SimMode {
    /// Inspects only the first payload segment; a complete blocked SNI gets an RST.
    #[default]
    FirstSegment,
    /// Looks at the first [`ANY_SEGMENT_LIMIT`] payload segments, per packet, for the complete
    /// blocked name as bytes (RST). Splitting inside the name beats it, a decoy alone does not.
    AnySegment,
    /// `FirstSegment`, and a ClientHello fragment as first segment is blocked too.
    Strict,
    /// `FirstSegment` rule, silent drop of the flow (no RST).
    Drop,
    /// `Strict` rule, silent drop of the flow.
    StrictDrop,
    /// See [`field::PLAIN`] and its neighbours.
    FieldPlain,
    FieldSuperonline,
    FieldNoTtl,
    FieldWindow,
    FieldNoDecoys,
    FieldFirstRecord,
}

impl SimMode {
    pub const ALL: [SimMode; 11] = [
        SimMode::FirstSegment,
        SimMode::AnySegment,
        SimMode::Strict,
        SimMode::Drop,
        SimMode::StrictDrop,
        SimMode::FieldPlain,
        SimMode::FieldSuperonline,
        SimMode::FieldNoTtl,
        SimMode::FieldWindow,
        SimMode::FieldNoDecoys,
        SimMode::FieldFirstRecord,
    ];

    pub fn name(self) -> &'static str {
        match self {
            SimMode::FirstSegment => "first-segment",
            SimMode::AnySegment => "any-segment",
            SimMode::Strict => "strict",
            SimMode::Drop => "drop",
            SimMode::StrictDrop => "strict-drop",
            SimMode::FieldPlain => "field-plain",
            SimMode::FieldSuperonline => "field-superonline",
            SimMode::FieldNoTtl => "field-no-ttl",
            SimMode::FieldWindow => "field-window",
            SimMode::FieldNoDecoys => "field-no-decoys",
            SimMode::FieldFirstRecord => "field-first-record",
        }
    }

    /// The rules of the modes that put the stream together.
    pub fn field(self) -> Option<field::Rules> {
        Some(match self {
            SimMode::FieldPlain => field::PLAIN,
            SimMode::FieldSuperonline => field::SUPERONLINE,
            SimMode::FieldNoTtl => field::NO_LOW_TTL,
            SimMode::FieldWindow => field::WINDOW,
            SimMode::FieldNoDecoys => field::NO_DECOYS,
            SimMode::FieldFirstRecord => field::FIRST_RECORD,
            _ => return None,
        })
    }

    fn strict(self) -> bool {
        matches!(self, SimMode::Strict | SimMode::StrictDrop)
    }

    fn silent(self) -> bool {
        matches!(self, SimMode::Drop | SimMode::StrictDrop)
    }

    fn to_u8(self) -> u8 {
        match self {
            SimMode::FirstSegment => 0,
            SimMode::Strict => 1,
            SimMode::Drop => 2,
            SimMode::StrictDrop => 3,
            SimMode::AnySegment => 4,
            SimMode::FieldPlain => 5,
            SimMode::FieldSuperonline => 6,
            SimMode::FieldNoTtl => 7,
            SimMode::FieldWindow => 8,
            SimMode::FieldNoDecoys => 9,
            SimMode::FieldFirstRecord => 10,
        }
    }

    fn from_u8(v: u8) -> SimMode {
        match v {
            1 => SimMode::Strict,
            2 => SimMode::Drop,
            3 => SimMode::StrictDrop,
            4 => SimMode::AnySegment,
            5 => SimMode::FieldPlain,
            6 => SimMode::FieldSuperonline,
            7 => SimMode::FieldNoTtl,
            8 => SimMode::FieldWindow,
            9 => SimMode::FieldNoDecoys,
            10 => SimMode::FieldFirstRecord,
            _ => SimMode::FirstSegment,
        }
    }
}

impl std::fmt::Display for SimMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SimMode {
    type Err = String;

    fn from_str(s: &str) -> Result<SimMode, String> {
        SimMode::ALL
            .into_iter()
            .find(|m| m.name() == s.trim().to_ascii_lowercase())
            .ok_or_else(|| {
                let known = SimMode::ALL.map(SimMode::name).join(", ");
                format!("unknown simulator mode `{s}` ({known})")
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Drop the segment and answer with an RST.
    Block,
    /// Drop the segment silently, and the rest of the flow too.
    Drop,
    Allow,
}

/// Lowercase, trim, drop empty entries and leading dots.
pub fn normalize_blocked(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn host_blocked(host: &str, blocked: &[String]) -> bool {
    let host = host.to_ascii_lowercase();
    blocked
        .iter()
        .any(|b| host == *b || host.ends_with(&format!(".{b}")))
}

/// The first-segment rule on the first payload segment of a flow. `blocked` holds lowercase host
/// suffixes. `Block` means "the DPI objects" (the mode decides how, see [`mode_rule`]).
pub fn sim_rule(first_segment_payload: &[u8], blocked: &[String]) -> Verdict {
    match find_sni_partial(first_segment_payload) {
        SniLookup::Found(info) if host_blocked(&info.host, blocked) => Verdict::Block,
        _ => Verdict::Allow,
    }
}

fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// `name` (lowercase) occurs in `payload` (ASCII case-insensitive) at `at` as a whole host name or
/// a label-aligned suffix of one.
///
/// Start: the byte before must be a `.` or not a host-name byte, or the two bytes before are the
/// big-endian length of the name (the TLS server_name entry of a host that is exactly the name:
/// its length byte can look like a letter). End: the byte after must not be `-`, a digit, or a `.`
/// that is followed by more host-name bytes (`discord.com.tr` is another host).
/// A LETTER after the name is accepted on purpose: in a ClientHello the two bytes after the host
/// are the type of the next extension, which Chrome randomises (GREASE `6a6a` is "j", `7a7a` is
/// "z", ALPS `44cd` is "D"), so rejecting letters would make the rule flaky. The price is a
/// harmless over-match (`discord.community` is blocked by `discord.com`).
fn name_at(payload: &[u8], at: usize, name: &[u8]) -> bool {
    let end = at + name.len();
    if end > payload.len() || !payload[at..end].eq_ignore_ascii_case(name) {
        return false;
    }
    let start_ok = at == 0
        || !is_host_byte(payload[at - 1])
        || (at >= 2
            && usize::from(u16::from_be_bytes([payload[at - 2], payload[at - 1]])) == name.len());
    let end_ok = match payload.get(end) {
        None => true,
        // `discord.com.tr` is another host, `discord.com.` (a final dot) is the same one.
        Some(b'.') => !payload.get(end + 1).is_some_and(|b| is_host_byte(*b)),
        Some(b) => !(*b == b'-' || b.is_ascii_digit()),
    };
    start_ok && end_ok
}

/// The `any-segment` rule for ONE packet payload: `Block` when it contains a complete blocked name
/// as bytes (`blocked` holds lowercase suffixes). No TLS parsing, any payload size (a large-send
/// packet of 1.8 KB or 64 KB is searched whole).
pub fn any_segment_rule(payload: &[u8], blocked: &[String]) -> Verdict {
    if any_segment_match(payload, blocked).is_some() {
        Verdict::Block
    } else {
        Verdict::Allow
    }
}

/// Offset in `payload` of the first complete blocked name (the one [`any_segment_rule`] blocks
/// on), or `None`.
pub fn any_segment_match(payload: &[u8], blocked: &[String]) -> Option<usize> {
    blocked
        .iter()
        .filter_map(|b| {
            let name = b.as_bytes();
            if name.is_empty() || payload.len() < name.len() {
                return None;
            }
            (0..=payload.len() - name.len()).find(|&at| name_at(payload, at, name))
        })
        .min()
}

/// Bytes seen so far are consistent with the start of a TLS ClientHello record
/// (`16 03 xx len len 01`).
fn is_hello_prefix(p: &[u8]) -> bool {
    !p.is_empty()
        && p[0] == 0x16
        && p.get(1).is_none_or(|b| *b == 0x03)
        && p.get(5).is_none_or(|b| *b == 0x01)
}

/// The strict rule: [`sim_rule`], and a first segment that is only a FRAGMENT of a ClientHello
/// (complete SNI not inside it) is blocked whatever the host.
pub fn strict_rule(first_segment_payload: &[u8], blocked: &[String]) -> Verdict {
    match find_sni_partial(first_segment_payload) {
        SniLookup::Found(info) => {
            if host_blocked(&info.host, blocked) {
                Verdict::Block
            } else {
                Verdict::Allow
            }
        }
        // The hello start is there, the SNI is not complete.
        SniLookup::NotInSegment => Verdict::Block,
        // Too short to parse (1 byte, 5 bytes ...) but still the start of a hello. A tail
        // (disorder) or other traffic is not.
        SniLookup::NotHello => {
            if first_segment_payload.len() < 9 && is_hello_prefix(first_segment_payload) {
                Verdict::Block
            } else {
                Verdict::Allow
            }
        }
    }
}

/// The verdict of `mode` on a payload segment: the first one of a flow for every mode but
/// `any-segment`, which is asked once per segment (see [`Flows::decide`]).
pub fn mode_rule(mode: SimMode, first_segment_payload: &[u8], blocked: &[String]) -> Verdict {
    let v = if mode == SimMode::AnySegment {
        any_segment_rule(first_segment_payload, blocked)
    } else if mode.strict() {
        strict_rule(first_segment_payload, blocked)
    } else {
        sim_rule(first_segment_payload, blocked)
    };
    match v {
        Verdict::Block if mode.silent() => Verdict::Drop,
        other => other,
    }
}

/// Build the inbound RST that answers `orig` (an outbound data segment): from the server to the
/// client, seq = the client's ack number (the next byte the client expects), ack = seq + payload.
/// Checksums are valid. `None` for anything that is not a plain TCP packet.
pub fn build_rst(orig: &[u8]) -> Option<Vec<u8>> {
    let v = inject::view(orig).ok()?;
    let ip_hlen = if v.src.is_ipv6() {
        40
    } else {
        usize::from(orig[0] & 0x0F) * 4
    };
    let ack_bytes: [u8; 4] = orig.get(ip_hlen + 8..ip_hlen + 12)?.try_into().ok()?;
    let rst_seq = u32::from_be_bytes(ack_bytes);
    let rst_ack = v.seq.wrapping_add(v.payload.len() as u32);

    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&v.dport.to_be_bytes());
    tcp[2..4].copy_from_slice(&v.sport.to_be_bytes());
    tcp[4..8].copy_from_slice(&rst_seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&rst_ack.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x14; // RST | ACK

    let mut pkt = Vec::with_capacity(60);
    let mut acc = 0u32;
    match (v.dst, v.src) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let mut ip = [0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes());
            ip[6] = 0x40; // DF
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&from.octets());
            ip[16..20].copy_from_slice(&to.octets());
            let c = !fold(sum_words(0, &ip));
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            acc = sum_words(acc, &ip[12..20]);
            pkt.extend_from_slice(&ip);
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut ip = [0u8; 40];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&20u16.to_be_bytes());
            ip[6] = 6;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&from.octets());
            ip[24..40].copy_from_slice(&to.octets());
            acc = sum_words(acc, &ip[8..40]);
            pkt.extend_from_slice(&ip);
        }
        _ => return None,
    }
    acc += 20 + 6; // TCP length + protocol
    let c = !fold(sum_words(acc, &tcp));
    tcp[16..18].copy_from_slice(&c.to_be_bytes());
    pkt.extend_from_slice(&tcp);
    Some(pkt)
}

type FlowKey = (IpAddr, u16, IpAddr, u16);

/// What the DPI knows about a flow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowState {
    /// The first payload segment was inspected and let through.
    Inspected,
    /// The flow was blocked silently: everything else of it is dropped.
    Dropping,
    /// `any-segment`: this many payload segments were inspected and let through so far.
    Counting(u8),
}

/// What the any-segment DPI saw of one flow, for the diagnostic line only: sequence offset and
/// payload length of each inspected segment. No payload bytes are kept.
#[derive(Default)]
struct FlowTrace {
    first_seq: Option<u32>,
    /// `(seq - first seq, payload length)` of the segments inspected so far.
    segs: Vec<(u32, usize)>,
}

/// Why and where an any-segment block happened (see [`Flows::take_block`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTrace {
    /// How many payload segments of the flow were inspected before this one.
    pub segment_index: u8,
    pub payload_len: usize,
    /// Offset of the matched name inside this segment's payload.
    pub name_offset: usize,
    /// Sequence offset of this segment from the first payload segment of the flow.
    pub rel_seq: u32,
    /// `(rel seq, payload length)` of the segments let through before it.
    pub earlier: Vec<(u32, usize)>,
}

impl BlockTrace {
    /// The diagnostic line: sizes and offsets only, never payload bytes or addresses.
    pub fn line(&self) -> String {
        let earlier: Vec<String> = self
            .earlier
            .iter()
            .map(|(s, l)| format!("{s}+{l}"))
            .collect();
        format!(
            "karasu-sim: any-segment block: segment_index={} payload_len={} name_offset={} rel_seq={} earlier=[{}]",
            self.segment_index,
            self.payload_len,
            self.name_offset,
            self.rel_seq,
            earlier.join(",")
        )
    }
}

/// Per-flow state: which flows already had their first payload segment inspected.
struct Flows {
    state: LruCache<FlowKey, FlowState>,
    trace: LruCache<FlowKey, FlowTrace>,
    /// Connections seen by a mode that puts the stream together.
    field: LruCache<FlowKey, field::Flow>,
    last_block: Option<BlockTrace>,
}

impl Flows {
    fn new() -> Self {
        let cap = NonZeroUsize::new(FLOW_CAPACITY).unwrap_or(NonZeroUsize::MIN);
        Flows {
            state: LruCache::new(cap),
            trace: LruCache::new(cap),
            field: LruCache::new(cap),
            last_block: None,
        }
    }

    /// The trace of the block the last [`Flows::decide`] call returned, if it was an any-segment
    /// block.
    fn take_block(&mut self) -> Option<BlockTrace> {
        self.last_block.take()
    }

    /// Note an inspected any-segment payload; returns the trace of the segments before it.
    fn note_segment(&mut self, key: FlowKey, seq: u32, len: usize) -> (u32, Vec<(u32, usize)>) {
        if !self.trace.contains(&key) {
            self.trace.put(key, FlowTrace::default());
        }
        let Some(t) = self.trace.get_mut(&key) else {
            return (0, Vec::new());
        };
        let first = *t.first_seq.get_or_insert(seq);
        let rel = seq.wrapping_sub(first);
        let earlier = t.segs.clone();
        if t.segs.len() < usize::from(ANY_SEGMENT_LIMIT) {
            t.segs.push((rel, len));
        }
        (rel, earlier)
    }

    /// [`Flows::decide_at`] for a packet whose checksum is where it belongs.
    #[cfg(test)]
    fn decide(&mut self, pkt: &[u8], blocked: &[String], mode: SimMode) -> Verdict {
        self.decide_at(pkt, blocked, mode, true)
    }

    /// Decide for one outbound packet. `sum_set`: the checksum is already in the packet (else the
    /// network card puts it there later, and it will be right).
    fn decide_at(&mut self, pkt: &[u8], blocked: &[String], mode: SimMode, sum_set: bool) -> Verdict {
        self.last_block = None;
        let Ok(v) = inject::view(pkt) else {
            return Verdict::Allow;
        };
        let key = (v.src, v.sport, v.dst, v.dport);
        if v.is_syn() {
            self.state.pop(&key);
            self.trace.pop(&key);
            self.field.pop(&key);
            if let Some(rules) = mode.field() {
                self.field.put(key, field::Flow::new(rules, v.seq.wrapping_add(1)));
            }
            return Verdict::Allow;
        }
        if v.payload.is_empty() {
            return Verdict::Allow;
        }
        if let Some(rules) = mode.field() {
            if !self.field.contains(&key) {
                self.field.put(key, field::Flow::new(rules, v.seq));
            }
            let Some(flow) = self.field.get_mut(&key) else {
                return Verdict::Allow;
            };
            let sum_ok = !sum_set || inject::checksum_ok(pkt);
            return match flow.packet(&v, sum_ok, &|host| host_blocked(host, blocked)) {
                field::Seen::Listed => Verdict::Block,
                field::Seen::Nothing => Verdict::Allow,
            };
        }
        let state = self.state.get(&key).copied();
        match state {
            Some(FlowState::Dropping) => return Verdict::Drop,
            Some(FlowState::Inspected) => return Verdict::Allow,
            // The mode was changed away from any-segment while the flow was being counted.
            Some(FlowState::Counting(_)) if mode != SimMode::AnySegment => return Verdict::Allow,
            _ => {}
        }
        let seen = match state {
            Some(FlowState::Counting(n)) => n,
            _ => 0,
        };
        let verdict = mode_rule(mode, v.payload, blocked);
        if mode == SimMode::AnySegment {
            let (rel_seq, earlier) = self.note_segment(key, v.seq, v.payload.len());
            if let Some(name_offset) = any_segment_match(v.payload, blocked) {
                self.last_block = Some(BlockTrace {
                    segment_index: seen,
                    payload_len: v.payload.len(),
                    name_offset,
                    rel_seq,
                    earlier,
                });
            }
        }
        let next = match verdict {
            Verdict::Drop => FlowState::Dropping,
            Verdict::Allow if mode == SimMode::AnySegment && seen + 1 < ANY_SEGMENT_LIMIT => {
                FlowState::Counting(seen + 1)
            }
            _ => FlowState::Inspected,
        };
        self.state.put(key, next);
        verdict
    }
}

/// Counters of the simulator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimStats {
    pub blocked: u64,
    pub allowed: u64,
}

struct Shared {
    /// Inspects outbound packets (priority -100).
    handle: RawHandle,
    /// Send-only handle that injects the RST (priority [`RST_PRIORITY`]).
    rst: RawHandle,
    closed: AtomicBool,
    stop: AtomicBool,
    mode: AtomicU8,
    blocked_n: AtomicU64,
    allowed_n: AtomicU64,
}

impl Shared {
    fn shutdown(&self, how: WinDivertShutdownMode) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Err(e) = self.handle.shutdown(how) {
            tracing::warn!("karasu-sim: shutdown failed: {e}");
        }
    }

    /// Close both handles, once.
    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.handle.close() {
            tracing::warn!("karasu-sim: close failed: {e}");
        }
        if let Err(e) = self.rst.close() {
            tracing::warn!("karasu-sim: close (rst handle) failed: {e}");
        }
    }
}

/// Closes the handles if the loop dies without being asked to stop, so traffic is not
/// blackholed.
struct ExitGuard(Arc<Shared>);

impl Drop for ExitGuard {
    fn drop(&mut self) {
        if !self.0.stop.load(Ordering::Acquire) {
            tracing::error!("karasu-sim: loop exited unexpectedly; closing the handles");
            self.0.shutdown(WinDivertShutdownMode::Both);
            self.0.close();
        }
    }
}

/// Changes the mode of a running simulator (cheap to clone, usable from another thread).
#[derive(Clone)]
pub struct ModeSwitch(Arc<Shared>);

impl ModeSwitch {
    pub fn set(&self, mode: SimMode) {
        self.0.mode.store(mode.to_u8(), Ordering::SeqCst);
        tracing::info!("karasu-sim: mode is now {mode}");
    }
}

/// A running DPI simulator.
pub struct Simulator {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Simulator {
    /// Open the handles and start the loop. Requires administrator rights and the WinDivert
    /// driver (the caller has run `driver::ensure_extracted`, as the engine does).
    pub fn start(blocked: Vec<String>, mode: SimMode) -> Result<Simulator> {
        crate::platform::driver::ensure_extracted().context("prepare WinDivert driver")?;
        let blocked = normalize_blocked(&blocked);
        let rst = RawHandle::open_send_only(RST_PRIORITY)
            .map_err(|e| anyhow::anyhow!("sim WinDivertOpen (send-only) failed: {e}"))?;
        let handle = match RawHandle::open(SIM_FILTER, SIM_PRIORITY) {
            Ok(h) => h,
            Err(e) => {
                if let Err(c) = rst.close() {
                    tracing::warn!("karasu-sim: close (rst handle) failed: {c}");
                }
                return Err(anyhow::anyhow!("sim WinDivertOpen failed: {e}"));
            }
        };
        let shared = Arc::new(Shared {
            handle,
            rst,
            closed: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            mode: AtomicU8::new(mode.to_u8()),
            blocked_n: AtomicU64::new(0),
            allowed_n: AtomicU64::new(0),
        });
        let loop_shared = Arc::clone(&shared);
        let log_list = blocked.join(",");
        let spawned = std::thread::Builder::new()
            .name("karasu-sim".into())
            .spawn(move || run_loop(loop_shared, blocked));
        match spawned {
            Ok(thread) => {
                tracing::info!(
                    "karasu-sim: DPI simulator started, blocking {log_list}, mode {mode}"
                );
                Ok(Simulator {
                    shared,
                    thread: Some(thread),
                })
            }
            Err(e) => {
                shared.close();
                Err(e).context("spawn simulator thread")
            }
        }
    }

    pub fn stats(&self) -> SimStats {
        SimStats {
            blocked: self.shared.blocked_n.load(Ordering::Relaxed),
            allowed: self.shared.allowed_n.load(Ordering::Relaxed),
        }
    }

    pub fn mode(&self) -> SimMode {
        SimMode::from_u8(self.shared.mode.load(Ordering::SeqCst))
    }

    /// A handle to change the mode later, from any thread.
    pub fn switch(&self) -> ModeSwitch {
        ModeSwitch(Arc::clone(&self.shared))
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.shutdown(WinDivertShutdownMode::Recv);
        let deadline = Instant::now() + STOP_TIMEOUT;
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if thread.is_finished() {
            let _ = thread.join();
        }
        self.shared.close();
        tracing::info!("karasu-sim: stopped, {:?}", self.stats());
    }
}

impl Drop for Simulator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_loop(shared: Arc<Shared>, blocked: Vec<String>) {
    let _guard = ExitGuard(Arc::clone(&shared));
    let mut buf = vec![0u8; RECV_BUF];
    let mut flows = Flows::new();
    let trace_lines = AtomicU64::new(0);
    let mut addr = WINDIVERT_ADDRESS::default();
    let mut consecutive = 0u32;
    loop {
        let len = match shared.handle.recv(&mut buf, &mut addr) {
            Ok(n) => {
                consecutive = 0;
                n
            }
            Err(Win32Error(e)) => {
                if shared.stop.load(Ordering::Acquire) || e == ERROR_NO_DATA {
                    break;
                }
                consecutive += 1;
                if consecutive >= MAX_CONSECUTIVE_RECV_ERRORS {
                    tracing::error!("karasu-sim: giving up after repeated recv errors ({e})");
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
        };
        let data = &buf[..len];
        let mode = SimMode::from_u8(shared.mode.load(Ordering::SeqCst));
        let verdict = if shared.stop.load(Ordering::Acquire) {
            Verdict::Allow
        } else {
            catch_unwind(AssertUnwindSafe(|| flows.decide_at(data, &blocked, mode, addr.tcpchecksum()))).unwrap_or_else(
                |_| {
                    flows = Flows::new();
                    Verdict::Allow
                },
            )
        };
        match verdict {
            Verdict::Drop => {
                shared.blocked_n.fetch_add(1, Ordering::Relaxed);
                continue; // dropped without a word
            }
            Verdict::Block => {
                if let Some(rst) = build_rst(data) {
                    shared.blocked_n.fetch_add(1, Ordering::Relaxed);
                    // Diagnostic for live runs (this module exists only in the `sim` build): which
                    // segment of which shape held the whole name. INFO, because the file log
                    // shows nothing below it; capped so a chatty app cannot flood the log. The
                    // strategy is not known here: read it from the `engine options updated`
                    // line just above in the same log.
                    if let Some(t) = flows.take_block() {
                        if trace_lines.fetch_add(1, Ordering::Relaxed) < TRACE_LINE_LIMIT {
                            tracing::info!("{}", t.line());
                        }
                    }
                    let mut a = addr;
                    a.set_outbound(false);
                    a.set_ipchecksum(true);
                    a.set_tcpchecksum(true);
                    // Through the send-only handle above the engine, so the engine sees it.
                    if let Err(e) = shared.rst.send(&rst, &a) {
                        tracing::warn!("karasu-sim: RST inject failed: {e}");
                    }
                    continue; // the segment is dropped
                }
            }
            Verdict::Allow => {}
        }
        if !data.is_empty() && inject::view(data).is_ok_and(|v| !v.payload.is_empty()) {
            shared.allowed_n.fetch_add(1, Ordering::Relaxed);
        }
        if let Err(e) = shared.handle.send(data, &addr) {
            // A decoy whose TTL runs out here fails like it would on the wire: fine.
            tracing::debug!("karasu-sim: re-inject failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::tls::fake_client_hello;

    fn blocked() -> Vec<String> {
        normalize_blocked(&["Discord.com".to_owned()])
    }

    #[test]
    fn sim_rule_matches_full_sni_only() {
        let b = blocked();
        let hello = fake_client_hello("gateway.discord.com");
        assert_eq!(sim_rule(&hello, &b), Verdict::Block);
        assert_eq!(
            sim_rule(&fake_client_hello("discord.com"), &b),
            Verdict::Block
        );
        // Only the first byte: nothing to read.
        assert_eq!(sim_rule(&hello[..1], &b), Verdict::Allow);
        // Decoy.
        assert_eq!(
            sim_rule(&fake_client_hello("www.w3.org"), &b),
            Verdict::Allow
        );
        // Cut before the SNI is complete.
        let info = crate::proto::tls::find_sni(&hello).expect("sni");
        assert_eq!(
            sim_rule(&hello[..info.offset + info.len / 2], &b),
            Verdict::Allow
        );
        // Not a hello at all (e.g. the tail of a disordered hello).
        assert_eq!(sim_rule(&hello[10..], &b), Verdict::Allow);
        // Suffix match must be on a label boundary.
        assert_eq!(
            sim_rule(&fake_client_hello("notdiscord.com"), &b),
            Verdict::Allow
        );
    }

    fn mk_v4(payload: &[u8], flags: u8, seq: u32, ack: u32) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[1, 2, 3, 4]);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = flags;
        p[40..].copy_from_slice(payload);
        p
    }

    /// Independent ones-complement check (no shared code with the builder).
    fn sum_ok(data: &[u8], extra: u64) -> bool {
        let mut s = extra;
        for c in data.chunks(2) {
            s += u64::from(c[0]) * 256 + u64::from(*c.get(1).unwrap_or(&0));
        }
        while s >> 16 != 0 {
            s = (s & 0xFFFF) + (s >> 16);
        }
        s == 0xFFFF
    }

    #[test]
    fn rst_builder_v4() {
        let orig = mk_v4(&[0u8; 100], 0x18, 1000, 777);
        let r = build_rst(&orig).expect("rst");
        assert_eq!(r.len(), 40);
        assert!(sum_ok(&r[..20], 0), "ip checksum");
        let mut pseudo = 0u64;
        for c in r[12..20].chunks(2) {
            pseudo += u64::from(c[0]) * 256 + u64::from(c[1]);
        }
        assert!(sum_ok(&r[20..], pseudo + 6 + 20), "tcp checksum");
        assert_eq!(&r[12..16], &[1, 2, 3, 4]); // from the server
        assert_eq!(&r[16..20], &[10, 0, 0, 2]); // to the client
        assert_eq!(u16::from_be_bytes([r[20], r[21]]), 443);
        assert_eq!(u16::from_be_bytes([r[22], r[23]]), 50000);
        assert_eq!(u32::from_be_bytes([r[24], r[25], r[26], r[27]]), 777);
        assert_eq!(u32::from_be_bytes([r[28], r[29], r[30], r[31]]), 1100);
        assert_eq!(r[33], 0x14);
    }

    #[test]
    fn rst_builder_v6_and_garbage() {
        let mut p = [0u8; 60 + 5];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&25u16.to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..42].copy_from_slice(&50001u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[44..48].copy_from_slice(&5u32.to_be_bytes());
        p[48..52].copy_from_slice(&9u32.to_be_bytes());
        p[52] = 5 << 4;
        let r = build_rst(&p[..65]).expect("rst");
        assert_eq!(r.len(), 60);
        let mut pseudo = 0u64;
        for c in r[8..40].chunks(2) {
            pseudo += u64::from(c[0]) * 256 + u64::from(c[1]);
        }
        assert!(sum_ok(&r[40..], pseudo + 6 + 20));
        assert_eq!(&r[8..24], &p[24..40]);
        assert_eq!(build_rst(&[1, 2, 3]), None);
        assert_eq!(build_rst(&[]), None);
    }

    #[test]
    fn flow_inspects_first_payload_only_and_syn_resets() {
        let b = blocked();
        let mut f = Flows::new();
        let hello = fake_client_hello("discord.com");
        let syn = mk_v4(&[], 0x02, 0, 0);
        // Decoy first: allowed, and the real hello after it is not inspected.
        assert_eq!(f.decide(&syn, &b, SimMode::FirstSegment), Verdict::Allow);
        let decoy = mk_v4(&fake_client_hello("www.w3.org"), 0x18, 1, 1);
        assert_eq!(f.decide(&decoy, &b, SimMode::FirstSegment), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, SimMode::FirstSegment),
            Verdict::Allow
        );
        // New connection on the same tuple: SYN resets the state.
        assert_eq!(f.decide(&syn, &b, SimMode::FirstSegment), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, SimMode::FirstSegment),
            Verdict::Block
        );
        // Split: first byte only.
        assert_eq!(f.decide(&syn, &b, SimMode::FirstSegment), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&hello[..1], 0x18, 1, 1), &b, SimMode::FirstSegment),
            Verdict::Allow
        );
        assert_eq!(
            f.decide(&mk_v4(&hello[1..], 0x18, 2, 1), &b, SimMode::FirstSegment),
            Verdict::Allow
        );
        assert_eq!(
            f.decide(&[0u8; 3], &b, SimMode::FirstSegment),
            Verdict::Allow
        );
    }

    fn cuts_of(hello: &[u8]) -> impl Iterator<Item = &[u8]> {
        (1..hello.len()).map(move |k| &hello[..k])
    }

    #[test]
    fn mode_names_roundtrip_and_reject_garbage() {
        for m in SimMode::ALL {
            assert_eq!(m.name().parse::<SimMode>(), Ok(m));
            assert_eq!(SimMode::from_u8(m.to_u8()), m);
        }
        assert_eq!(" Strict ".parse::<SimMode>(), Ok(SimMode::Strict));
        assert!("nope".parse::<SimMode>().is_err());
        assert_eq!(SimMode::default(), SimMode::FirstSegment);
        assert_eq!(SimMode::from_u8(200), SimMode::FirstSegment);
    }

    #[test]
    fn first_segment_mode_allows_every_fragment_before_the_sni_is_complete() {
        let b = blocked();
        let hello = fake_client_hello("discord.com");
        let info = crate::proto::tls::find_sni(&hello).expect("sni");
        for cut in cuts_of(&hello) {
            let sni_complete = cut.len() >= info.offset + info.len;
            let want = if sni_complete {
                Verdict::Block
            } else {
                Verdict::Allow
            };
            assert_eq!(
                mode_rule(SimMode::FirstSegment, cut, &b),
                want,
                "{}",
                cut.len()
            );
        }
        assert_eq!(mode_rule(SimMode::FirstSegment, &hello, &b), Verdict::Block);
    }

    #[test]
    fn strict_blocks_hello_fragments_but_not_decoys_or_tails() {
        let b = blocked();
        let hello = fake_client_hello("discord.com");
        // Every prefix of the hello is blocked: a fragment (SNI incomplete) or a full SNI.
        for cut in cuts_of(&hello) {
            assert_eq!(
                mode_rule(SimMode::Strict, cut, &b),
                Verdict::Block,
                "{}",
                cut.len()
            );
        }
        assert_eq!(mode_rule(SimMode::Strict, &hello, &b), Verdict::Block);
        // A fragment has no readable host: a split hello for an allowed host is blocked too.
        let other = fake_client_hello("example.com");
        assert_eq!(mode_rule(SimMode::Strict, &other[..1], &b), Verdict::Block);
        assert_eq!(mode_rule(SimMode::Strict, &other[..40], &b), Verdict::Block);
        // A complete decoy hello for an allowed host passes (this is what defeats strict).
        assert_eq!(mode_rule(SimMode::Strict, &other, &b), Verdict::Allow);
        assert_eq!(
            mode_rule(SimMode::Strict, &fake_client_hello("www.w3.org"), &b),
            Verdict::Allow
        );
        // Disorder: the tail of the hello goes first; it has no hello start, so strict cannot
        // tell it from other traffic and lets it through.
        for start in [1, 5, 10, 50] {
            assert_eq!(
                mode_rule(SimMode::Strict, &hello[start..], &b),
                Verdict::Allow,
                "tail from {start}"
            );
        }
        // Other traffic.
        assert_eq!(
            mode_rule(SimMode::Strict, b"GET / HTTP/1.1", &b),
            Verdict::Allow
        );
        assert_eq!(mode_rule(SimMode::Strict, &[], &b), Verdict::Allow);
        assert_eq!(
            mode_rule(SimMode::Strict, &[0x16, 0x03, 1, 0, 9, 2], &b),
            Verdict::Allow
        );
    }

    #[test]
    fn drop_modes_drop_silently_with_the_same_rules() {
        let b = blocked();
        let hello = fake_client_hello("discord.com");
        assert_eq!(mode_rule(SimMode::Drop, &hello, &b), Verdict::Drop);
        assert_eq!(mode_rule(SimMode::Drop, &hello[..1], &b), Verdict::Allow);
        assert_eq!(
            mode_rule(SimMode::StrictDrop, &hello[..1], &b),
            Verdict::Drop
        );
        assert_eq!(mode_rule(SimMode::StrictDrop, &hello, &b), Verdict::Drop);
        assert_eq!(
            mode_rule(SimMode::StrictDrop, &fake_client_hello("www.w3.org"), &b),
            Verdict::Allow
        );
        // `drop` defeats exactly what `first-segment` defeats.
        for cut in cuts_of(&hello) {
            assert_eq!(
                mode_rule(SimMode::Drop, cut, &b) == Verdict::Drop,
                mode_rule(SimMode::FirstSegment, cut, &b) == Verdict::Block
            );
        }
    }

    #[test]
    fn dropped_flow_stays_dropped_until_the_next_syn() {
        let b = blocked();
        let mut f = Flows::new();
        let hello = fake_client_hello("discord.com");
        let syn = mk_v4(&[], 0x02, 0, 0);
        let m = SimMode::Drop;
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, m), Verdict::Drop);
        // The retransmit and anything after it die too, even a harmless-looking segment.
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, m), Verdict::Drop);
        assert_eq!(
            f.decide(&mk_v4(&[1, 2, 3], 0x18, 600, 1), &b, m),
            Verdict::Drop
        );
        // A pure ACK carries no payload and is not touched.
        assert_eq!(f.decide(&mk_v4(&[], 0x10, 600, 1), &b, m), Verdict::Allow);
        // A new connection on the same tuple starts fresh.
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&fake_client_hello("www.w3.org"), 0x18, 1, 1), &b, m),
            Verdict::Allow
        );
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, m), Verdict::Allow);
    }

    #[test]
    fn mode_change_applies_to_new_flows_only() {
        let b = blocked();
        let mut f = Flows::new();
        let hello = fake_client_hello("discord.com");
        let syn = mk_v4(&[], 0x02, 0, 0);
        assert_eq!(f.decide(&syn, &b, SimMode::FirstSegment), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&hello[..1], 0x18, 1, 1), &b, SimMode::FirstSegment),
            Verdict::Allow
        );
        // The flow was inspected before the switch: it stays allowed.
        assert_eq!(
            f.decide(&mk_v4(&hello[1..], 0x18, 2, 1), &b, SimMode::Strict),
            Verdict::Allow
        );
        // A new connection after the switch meets the strict DPI.
        assert_eq!(f.decide(&syn, &b, SimMode::Strict), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&hello[..1], 0x18, 1, 1), &b, SimMode::Strict),
            Verdict::Block
        );
    }

    // ---- any-segment ----

    fn names(list: &[&str]) -> Vec<String> {
        normalize_blocked(&list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn any_segment_finds_the_complete_name_anywhere_and_in_any_size() {
        let b = blocked();
        let hello = fake_client_hello("gateway.discord.com");
        assert_eq!(any_segment_rule(&hello, &b), Verdict::Block);
        assert_eq!(
            any_segment_rule(&fake_client_hello("DISCORD.com"), &b),
            Verdict::Block,
            "case-insensitive"
        );
        // A 64 KB large-send packet with the name in the last bytes.
        let mut big = vec![0x41u8; 60_000];
        big.extend_from_slice(b"\x00\x0bdiscord.com\x00\x2d");
        assert_eq!(any_segment_rule(&big, &b), Verdict::Block);
        // A decoy alone is not what it looks for.
        assert_eq!(
            any_segment_rule(&fake_client_hello("www.w3.org"), &b),
            Verdict::Allow
        );
        assert_eq!(any_segment_rule(&[], &b), Verdict::Allow);
        assert_eq!(any_segment_rule(b"discord.com", &[]), Verdict::Allow);
        // Several listed suffixes: any of them.
        let two = names(&["roblox.com", "discord.com"]);
        assert_eq!(
            any_segment_rule(b"..www.roblox.com..", &two),
            Verdict::Block
        );
    }

    #[test]
    fn any_segment_is_beaten_by_a_cut_inside_the_name_only() {
        let b = blocked();
        let hello = fake_client_hello("discord.com");
        let info = crate::proto::tls::find_sni(&hello).expect("sni");
        // Every cut strictly inside the name: neither piece holds it.
        for k in 1..info.len {
            let cut = info.offset + k;
            assert_eq!(
                any_segment_rule(&hello[..cut], &b),
                Verdict::Allow,
                "head {k}"
            );
            assert_eq!(
                any_segment_rule(&hello[cut..], &b),
                Verdict::Allow,
                "tail {k}"
            );
        }
        // Cuts at the name's edges (or elsewhere) leave it whole in one piece.
        assert_eq!(
            any_segment_rule(&hello[1..], &b),
            Verdict::Block,
            "split1 does not help"
        );
        assert_eq!(
            any_segment_rule(&hello[..info.offset + info.len], &b),
            Verdict::Block
        );
        assert_eq!(any_segment_rule(&hello[info.offset..], &b), Verdict::Block);
        // A long label before the suffix: the middle cut leaves `discord.com` in the tail.
        let long = fake_client_hello("a-very-long-label-1234567890-abcdefghij.discord.com");
        let i = crate::proto::tls::find_sni(&long).expect("sni");
        let mid = i.offset + i.len / 2;
        assert_eq!(any_segment_rule(&long[..mid], &b), Verdict::Allow);
        assert_eq!(any_segment_rule(&long[mid..], &b), Verdict::Block);
    }

    #[test]
    fn any_segment_boundaries() {
        let b = blocked();
        // Start: a label boundary, not the middle of a label.
        assert_eq!(any_segment_rule(b"\x00x.discord.com", &b), Verdict::Block);
        assert_eq!(any_segment_rule(b"notdiscord.com", &b), Verdict::Allow);
        assert_eq!(any_segment_rule(b"my-discord.com", &b), Verdict::Allow);
        assert_eq!(any_segment_rule(b"my_discord.com", &b), Verdict::Allow);
        // A host that is exactly the name: the byte before is its length (11 = 0x0b), and also
        // when that byte looks like a letter (a 97 byte long name is only for the principle: use
        // a short suffix whose length is a letter code, 'a' = 97 is too long, so 'A'..: use a
        // suffix of 65 bytes).
        let long_name = format!("{}.example", "x".repeat(57)); // 65 bytes: the length byte is "A"
        let lb = names(&[&long_name]);
        let mut p = vec![0u8, 68, 0, 0, 65];
        p.extend_from_slice(long_name.as_bytes());
        assert_eq!(any_segment_rule(&p, &lb), Verdict::Block);
        // End: another host that merely starts with the name is not the name.
        assert_eq!(any_segment_rule(b"\x00discord.com.tr", &b), Verdict::Allow);
        assert_eq!(any_segment_rule(b"\x00discord.com-x", &b), Verdict::Allow);
        assert_eq!(any_segment_rule(b"\x00discord.com1", &b), Verdict::Allow);
        assert_eq!(any_segment_rule(b"\x00discord.com.", &b), Verdict::Block);
        assert_eq!(any_segment_rule(b"discord.com", &b), Verdict::Block);
        // Documented over-match: a letter after the name is accepted.
        assert_eq!(
            any_segment_rule(b"\x00discord.community", &b),
            Verdict::Block
        );
    }

    #[test]
    fn any_segment_ignores_what_follows_the_host_in_a_real_hello() {
        // The bytes right after the host are the type of the next extension, which Chrome
        // randomises: GREASE (0a0a, 6a6a, 7a7a ...), ALPS 44cd, ECH fe0d, key share 0033, ...
        let b = blocked();
        let hello = fake_client_hello("discord.com");
        let info = crate::proto::tls::find_sni(&hello).expect("sni");
        let end = info.offset + info.len;
        for ty in [
            [0x6a, 0x6a],
            [0x7a, 0x7a],
            [0x44, 0xcd],
            [0x0a, 0x0a],
            [0xfe, 0x0d],
            [0xff, 0x01],
            [0x00, 0x17],
            [0x00, 0x2d],
            [0x4a, 0x4a],
            [0xfa, 0xfa],
        ] {
            let mut h = hello.clone();
            h[end] = ty[0];
            h[end + 1] = ty[1];
            assert_eq!(any_segment_rule(&h, &b), Verdict::Block, "{ty:02x?}");
        }
        // And the same with the SNI extension cut right behind the host.
        assert_eq!(any_segment_rule(&hello[..end], &b), Verdict::Block);
    }

    #[test]
    fn any_segment_mode_name_and_rule() {
        assert_eq!("any-segment".parse::<SimMode>(), Ok(SimMode::AnySegment));
        assert_eq!(SimMode::AnySegment.to_string(), "any-segment");
        assert!(!SimMode::AnySegment.strict() && !SimMode::AnySegment.silent());
        let b = blocked();
        let hello = fake_client_hello("discord.com");
        assert_eq!(mode_rule(SimMode::AnySegment, &hello, &b), Verdict::Block);
        assert_eq!(
            mode_rule(SimMode::AnySegment, &hello[..1], &b),
            Verdict::Allow
        );
    }

    #[test]
    fn any_segment_flow_looks_at_eight_segments_and_a_decoy_does_not_help() {
        let b = blocked();
        let m = SimMode::AnySegment;
        let hello = fake_client_hello("discord.com");
        let decoy = fake_client_hello("www.w3.org");
        let syn = mk_v4(&[], 0x02, 0, 0);
        // A decoy first, the real hello second: blocked (first-segment would let it through).
        let mut f = Flows::new();
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        assert_eq!(f.decide(&mk_v4(&decoy, 0x18, 1, 1), &b, m), Verdict::Allow);
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, m), Verdict::Block);
        // 7 harmless segments, then the name as the 8th: still blocked.
        let mut f = Flows::new();
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        for i in 0..7u32 {
            assert_eq!(
                f.decide(&mk_v4(&decoy, 0x18, 1 + i, 1), &b, m),
                Verdict::Allow
            );
        }
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 9, 1), &b, m), Verdict::Block);
        // The name as the 9th segment: not looked at any more.
        let mut f = Flows::new();
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        for i in 0..8u32 {
            assert_eq!(
                f.decide(&mk_v4(&decoy, 0x18, 1 + i, 1), &b, m),
                Verdict::Allow
            );
        }
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 9, 1), &b, m), Verdict::Allow);
        // A pure ACK carries no payload and does not count as a segment.
        let mut f = Flows::new();
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        for _ in 0..20 {
            assert_eq!(f.decide(&mk_v4(&[], 0x10, 1, 1), &b, m), Verdict::Allow);
        }
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, m), Verdict::Block);
        // A SYN on the same tuple starts the count again.
        let mut f = Flows::new();
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        for i in 0..8u32 {
            assert_eq!(
                f.decide(&mk_v4(&decoy, 0x18, 1 + i, 1), &b, m),
                Verdict::Allow
            );
        }
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        assert_eq!(f.decide(&mk_v4(&hello, 0x18, 1, 1), &b, m), Verdict::Block);
        // A mode change away from any-segment stops the counting of a running flow.
        let mut f = Flows::new();
        assert_eq!(f.decide(&syn, &b, m), Verdict::Allow);
        assert_eq!(f.decide(&mk_v4(&decoy, 0x18, 1, 1), &b, m), Verdict::Allow);
        assert_eq!(
            f.decide(&mk_v4(&hello, 0x18, 2, 1), &b, SimMode::FirstSegment),
            Verdict::Allow
        );
    }

    // ---- the engine against the any-segment DPI, offline ----

    use crate::config::Mode;
    use crate::engine::plan::{Outcome, Prepared, Processor};
    use crate::engine::{EngineOptions, StrategyId};
    use crate::proto::tls::{big_hello, find_sni};

    /// One TCP segment of a hello, in the shape the engine and the simulator see it.
    fn seg(payload: &[u8], seq: u32) -> Vec<u8> {
        mk_v4(payload, 0x18, seq, 7)
    }

    /// The hello cut into MSS-sized segments, or as ONE large-send packet.
    fn wire(hello: &[u8], mss: Option<usize>) -> Vec<Vec<u8>> {
        match mss {
            None => vec![seg(hello, 1000)],
            Some(m) => hello
                .chunks(m)
                .enumerate()
                .map(|(i, c)| seg(c, 1000 + (i * m) as u32))
                .collect(),
        }
    }

    /// The packets that leave the engine for `input`, in order (`Pass`/`Failed` keep the original).
    fn through_engine(strategy: StrategyId, mode: Mode, input: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let p = Prepared::new(&EngineOptions {
            strategy,
            mode,
            targets: vec!["discord.com".to_owned()],
            ..EngineOptions::default()
        });
        let mut pr = Processor::new();
        let mut out = Vec::new();
        for pkt in input {
            match pr.process(&p, true, pkt) {
                Outcome::Modified(list) => out.extend(list),
                _ => out.push(pkt.clone()),
            }
        }
        out
    }

    /// Feed `packets` to a fresh any-segment flow; was any of them blocked?
    fn dpi_blocks(packets: &[Vec<u8>]) -> bool {
        let b = blocked();
        let mut f = Flows::new();
        let syn = mk_v4(&[], 0x02, 0, 0);
        assert_eq!(f.decide(&syn, &b, SimMode::AnySegment), Verdict::Allow);
        packets
            .iter()
            .any(|p| f.decide(p, &b, SimMode::AnySegment) == Verdict::Block)
    }

    /// Hellos for discord.com: the SNI in segment 1, deep in segment 2, and straddling the cut.
    fn hello_placements() -> Vec<(&'static str, Vec<u8>)> {
        let probe = find_sni(&big_hello("discord.com", false, 0)).expect("sni");
        let straddle = big_hello("discord.com", false, 1460 - (probe.offset + probe.len / 2));
        vec![
            ("sni in segment 1", big_hello("discord.com", true, 0)),
            ("sni in segment 2", big_hello("discord.com", false, 200)),
            ("sni straddles the cut", straddle),
        ]
    }

    #[test]
    fn engine_beats_any_segment_in_both_modes_wherever_the_sni_is() {
        let mut checked = 0;
        for (label, hello) in hello_placements() {
            let sni = find_sni(&hello).expect("sni");
            match label {
                "sni in segment 1" => assert!(sni.offset + sni.len <= 1460),
                "sni in segment 2" => assert!(sni.offset >= 1460),
                _ => assert!(sni.offset < 1460 && sni.offset + sni.len > 1460),
            }
            for mss in [Some(1460), None] {
                let raw = wire(&hello, mss);
                // Without the engine the DPI blocks, unless the MSS cut itself falls inside the
                // name (the straddle case with real segments).
                let straddling_segments = label == "sni straddles the cut" && mss.is_some();
                assert_eq!(
                    dpi_blocks(&raw),
                    !straddling_segments,
                    "{label} mss {mss:?} without the engine"
                );
                for strategy in [
                    StrategyId::SplitSni,
                    StrategyId::Disorder,
                    StrategyId::FakeTtlSplit,
                ] {
                    for mode in [Mode::Targeted, Mode::General] {
                        let out = through_engine(strategy, mode, &raw);
                        assert!(
                            !dpi_blocks(&out),
                            "{label} mss {mss:?} {strategy} {mode:?}: the DPI still blocked"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 36);
    }

    /// Like [`through_engine`], Targeted mode, but the destination (1.2.3.4) is a known target IP,
    /// as it is in the live run with `--dns cloudflare` (the engine saw the DoH answer).
    fn through_engine_known_ip(strategy: StrategyId, input: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let p = Prepared::new(&EngineOptions {
            strategy,
            mode: Mode::Targeted,
            targets: vec!["discord.com".to_owned()],
            ..EngineOptions::default()
        });
        let ips = crate::engine::targets::TargetIps::new();
        ips.insert(
            "1.2.3.4".parse().expect("ip"),
            std::time::Duration::from_secs(60),
        );
        let mut pr = Processor::with_target_ips(ips);
        let mut out = Vec::new();
        for pkt in input {
            match pr.process(&p, true, pkt) {
                Outcome::Modified(list) => out.extend(list),
                _ => out.push(pkt.clone()),
            }
        }
        out
    }

    /// Feed `packets` to a fresh flow in `mode`; was any of them blocked or dropped?
    fn mode_blocks(mode: SimMode, packets: &[Vec<u8>]) -> bool {
        let b = blocked();
        let mut f = Flows::new();
        let syn = mk_v4(&[], 0x02, 0, 0);
        assert_eq!(f.decide(&syn, &b, mode), Verdict::Allow);
        packets
            .iter()
            .any(|p| f.decide(p, &b, mode) != Verdict::Allow)
    }

    /// The default app setup (Targeted, secure DNS, so the target IP is known): the self-heal
    /// chain. `first-segment` lets split-sni through, `strict` blocks split-sni and lets disorder
    /// through, the same with the silent-drop variants; for the small hello of a plain TLS probe
    /// and for the 1.7 KB hello of the large probe (name in segment 2), as one packet or as
    /// MSS-sized segments.
    #[test]
    fn targeted_known_ip_chain_first_segment_then_strict() {
        use crate::proto::tls::{fake_client_hello, probe_client_hello};
        let small = fake_client_hello("discord.com");
        let large = probe_client_hello("discord.com", &[1; 32], &[2; 32], &[3; 32]);
        assert!(small.len() < 600 && large.len() > 1600);
        for (label, hello) in [("small", small), ("large", large)] {
            for mss in [Some(1460), None] {
                let raw = wire(&hello, mss);
                for (weak, strong) in [
                    (SimMode::FirstSegment, SimMode::Strict),
                    (SimMode::Drop, SimMode::StrictDrop),
                ] {
                    let split = through_engine_known_ip(StrategyId::SplitSni, &raw);
                    let disorder = through_engine_known_ip(StrategyId::Disorder, &raw);
                    assert!(
                        !mode_blocks(weak, &split),
                        "{label} {mss:?} {weak}: split-sni"
                    );
                    assert!(
                        mode_blocks(strong, &split),
                        "{label} {mss:?} {strong}: split-sni must be blocked"
                    );
                    assert!(
                        !mode_blocks(strong, &disorder),
                        "{label} {mss:?} {strong}: disorder must pass"
                    );
                }
            }
        }
    }
    #[test]
    fn engine_targeted_known_ip_beats_any_segment_wherever_the_sni_is() {
        for (label, hello) in hello_placements() {
            for mss in [Some(1460), None] {
                for strategy in [
                    StrategyId::SplitSni,
                    StrategyId::Disorder,
                    StrategyId::FakeTtlSplit,
                ] {
                    let out = through_engine_known_ip(strategy, &wire(&hello, mss));
                    assert!(
                        !dpi_blocks(&out),
                        "{label} mss {mss:?} {strategy}: the DPI still blocked"
                    );
                }
            }
        }
    }

    /// Regression test for the engine gap found by B9 and fixed in "A6 fix: treat the SNI segment
    /// for known target IPs": Targeted mode with a KNOWN target IP and a ClientHello whose SNI
    /// lies in segment 2 (about half of Chromium's hellos when the stack hands WinDivert MSS-sized
    /// segments) used to cut segment 1 after byte 1 and leave segment 2, with the whole host name,
    /// untouched, so a DPI that reads every segment still saw it.
    #[test]
    fn targeted_known_ip_sni_in_segment_two_is_cut_inside_the_name() {
        let hello = big_hello("discord.com", false, 200);
        for strategy in [
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeTtlSplit,
        ] {
            let raw = wire(&hello, Some(1460));
            assert!(dpi_blocks(&raw), "premise: the DPI blocks the raw hello");
            let out = through_engine_known_ip(strategy, &raw);
            assert!(!dpi_blocks(&out), "{strategy}: the DPI still blocked");
        }
    }

    #[test]
    fn engine_decoy_alone_and_split1_do_not_beat_any_segment() {
        let hello = big_hello("discord.com", true, 0);
        for mss in [Some(1460), None] {
            let raw = wire(&hello, mss);
            for strategy in [
                StrategyId::FakeTtl,
                StrategyId::FakeBadSum,
                StrategyId::Split1,
            ] {
                let out = through_engine(strategy, Mode::General, &raw);
                assert!(dpi_blocks(&out), "{strategy} mss {mss:?} must not beat it");
            }
        }
    }

    // ---- the two probe hellos of Auto against the any-segment DPI, offline ----
    //
    // The live run of 2026-12-19 16:54 showed Auto rejecting split-sni, disorder and
    // fake-ttl-split against this DPI although a real Edge passed with them. These tests send
    // the exact hellos of both probes through the engine into the DPI in every packet shape we
    // could think of; they all pass, so the live failure is NOT explained by the packet logic
    // alone (see the diagnostic line, `BlockTrace`, for what the next live run adds).

    /// The hello rustls sends for `host` (what `cli::probe` puts on the wire). rustls shuffles
    /// the extension order per connection, so the name sits at a different offset every time.
    fn rustls_hello(host: &str) -> Vec<u8> {
        use std::sync::Arc;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).expect("name");
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).expect("conn");
        let mut out = Vec::new();
        conn.write_tls(&mut out).expect("write");
        out
    }

    fn large_probe_hello(host: &str) -> Vec<u8> {
        crate::proto::tls::probe_client_hello(host, &[1; 32], &[2; 32], &[3; 32])
    }

    /// The hello cut at the given payload lengths (a write split or odd MSS), in order.
    fn wire_sizes(hello: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut at = 0usize;
        let mut i = 0usize;
        while at < hello.len() {
            let n = sizes.get(i).copied().unwrap_or(1460).min(hello.len() - at);
            out.push(seg(&hello[at..at + n], 1000 + at as u32));
            at += n;
            i += 1;
        }
        out
    }

    const NAME_CUTTING: [StrategyId; 3] = [
        StrategyId::SplitSni,
        StrategyId::Disorder,
        StrategyId::FakeTtlSplit,
    ];

    #[test]
    fn probe_hellos_beat_any_segment_in_every_wire_shape() {
        let probes = [
            ("rustls", rustls_hello("discord.com")),
            ("large", large_probe_hello("discord.com")),
        ];
        let mut checked = 0;
        for (label, hello) in &probes {
            let mut shapes: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
            for mss in [
                Some(1460),
                Some(1380),
                Some(1200),
                Some(536),
                Some(100),
                None,
            ] {
                shapes.push((format!("mss {mss:?}"), wire(hello, mss)));
            }
            for first in [1usize, 5, 9, 100, 300] {
                shapes.push((
                    format!("write split {first}+rest"),
                    wire_sizes(hello, &[first, 100_000]),
                ));
                shapes.push((
                    format!("write split {first}+mss"),
                    wire_sizes(hello, &[first]),
                ));
            }
            // A retransmit of the whole payload or of the segments (TLP / RTO).
            let whole = wire(hello, None);
            let segs = wire(hello, Some(1460));
            shapes.push((
                "whole + whole".into(),
                [whole.clone(), whole.clone()].concat(),
            ));
            shapes.push((
                "segments + segments".into(),
                [segs.clone(), segs.clone()].concat(),
            ));
            shapes.push((
                "segments + whole".into(),
                [segs.clone(), whole.clone()].concat(),
            ));
            for (shape, raw) in &shapes {
                for strategy in NAME_CUTTING {
                    for (case, out) in [
                        (
                            "targeted, unknown ip",
                            through_engine(strategy, Mode::Targeted, raw),
                        ),
                        ("targeted, known ip", through_engine_known_ip(strategy, raw)),
                        ("general", through_engine(strategy, Mode::General, raw)),
                    ] {
                        assert!(
                            !dpi_blocks(&out),
                            "{label} {shape} {strategy} {case}: the DPI still blocked"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 2 * 19 * 3 * 3);
    }

    #[test]
    fn rustls_hello_in_any_extension_order_beats_any_segment() {
        let mut offsets = std::collections::BTreeSet::new();
        for _ in 0..100 {
            let hello = rustls_hello("discord.com");
            offsets.insert(find_sni(&hello).expect("sni").offset);
            for mss in [Some(1460), None] {
                let raw = wire(&hello, mss);
                for strategy in NAME_CUTTING {
                    assert!(!dpi_blocks(&through_engine(strategy, Mode::Targeted, &raw)));
                    assert!(!dpi_blocks(&through_engine(strategy, Mode::General, &raw)));
                    assert!(!dpi_blocks(&through_engine_known_ip(strategy, &raw)));
                }
            }
        }
        assert!(
            offsets.len() > 5,
            "rustls did not vary the order: {offsets:?}"
        );
    }

    fn with_sport(mut p: Vec<u8>, sport: u16) -> Vec<u8> {
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p
    }

    /// Six probe flows at once (as Auto runs them: normal and large probe of both probe hosts and
    /// a retry of the first host), their packets interleaved through ONE engine and ONE DPI.
    #[test]
    fn concurrent_probe_flows_beat_any_segment() {
        let hellos = [
            rustls_hello("discord.com"),
            large_probe_hello("discord.com"),
            rustls_hello("gateway.discord.gg"),
            large_probe_hello("gateway.discord.gg"),
            rustls_hello("discord.com"),
            large_probe_hello("discord.com"),
        ];
        for strategy in NAME_CUTTING {
            for known in [false, true] {
                for mss in [Some(1460), None] {
                    let p = Prepared::new(&EngineOptions {
                        strategy,
                        mode: Mode::Targeted,
                        targets: vec!["discord.com".to_owned(), "discord.gg".to_owned()],
                        ..EngineOptions::default()
                    });
                    let ips = crate::engine::targets::TargetIps::new();
                    if known {
                        ips.insert(
                            "1.2.3.4".parse().expect("ip"),
                            std::time::Duration::from_secs(60),
                        );
                    }
                    let mut pr = Processor::with_target_ips(ips);
                    let flows: Vec<(u16, Vec<Vec<u8>>)> = hellos
                        .iter()
                        .enumerate()
                        .map(|(i, h)| {
                            let sport = 50000 + i as u16;
                            let mut pk = vec![with_sport(mk_v4(&[], 0x02, 999, 0), sport)];
                            pk.extend(wire(h, mss).into_iter().map(|p| with_sport(p, sport)));
                            (sport, pk)
                        })
                        .collect();
                    let b = blocked();
                    let mut dpi = Flows::new();
                    let mut blocked_ports = Vec::new();
                    let rounds = flows.iter().map(|f| f.1.len()).max().unwrap_or(0);
                    for r in 0..rounds {
                        for (sport, pk) in &flows {
                            let Some(pkt) = pk.get(r) else { continue };
                            let out = match pr.process(&p, true, pkt) {
                                Outcome::Modified(list) => list,
                                _ => vec![pkt.clone()],
                            };
                            for o in out {
                                if dpi.decide(&o, &b, SimMode::AnySegment) == Verdict::Block {
                                    blocked_ports.push(*sport);
                                }
                            }
                        }
                    }
                    assert!(
                        blocked_ports.is_empty(),
                        "{strategy} known={known} mss={mss:?}: blocked {blocked_ports:?}"
                    );
                }
            }
        }
    }

    /// Auto over the real packet code: each site sits behind its own filter, and no single
    /// strategy opens all of them. The one that opens the most is chosen.
    #[test]
    fn auto_picks_the_strategy_that_opens_the_most_filtered_sites() {
        use crate::auto::cache::Cache;
        use crate::auto::probe::Prober;
        use crate::auto::select::{run, Ask, EngineControl, SelectOutcome, SiteState};
        use crate::cli::ProbeResult;
        use std::cell::RefCell;
        use std::sync::Mutex as StdMutex;
        use std::time::Duration;

        #[derive(Clone, Copy)]
        struct Now(StrategyId, bool);
        struct Eng<'a>(&'a StdMutex<Now>);
        impl EngineControl for Eng<'_> {
            fn set_strategy(&mut self, s: StrategyId) {
                self.0.lock().expect("lock").0 = s;
            }
            fn set_paused(&mut self, p: bool) {
                self.0.lock().expect("lock").1 = p;
            }
        }
        struct Net<'a>(&'a StdMutex<Now>, &'a [(&'static str, Option<SimMode>)]);
        impl Net<'_> {
            fn send(&self, host: &str, hello: Vec<u8>) -> ProbeResult {
                let Now(strategy, paused) = *self.0.lock().expect("lock");
                let Some((name, mode)) = self.1.iter().find(|(h, _)| *h == host) else {
                    return ProbeResult::Ok;
                };
                // A site that nothing opens.
                let Some(mode) = mode else {
                    return ProbeResult::Reset;
                };
                let p = Prepared::new(&EngineOptions {
                    strategy,
                    paused,
                    targets: vec![(*name).to_owned()],
                    ..EngineOptions::default()
                });
                // Secure DNS is on, so the address of the site is known.
                let ips = crate::engine::targets::TargetIps::new();
                ips.insert("1.2.3.4".parse().expect("ip"), Duration::from_secs(60));
                let pr = RefCell::new(Processor::with_target_ips(ips));
                let (mut dpi, list) = (Flows::new(), vec![(*name).to_owned()]);
                let mut pk = vec![mk_v4(&[], 0x02, 999, 0)];
                pk.extend(wire(&hello, Some(1460)));
                for pkt in pk {
                    let out = match pr.borrow_mut().process(&p, true, &pkt) {
                        Outcome::Modified(list) => list,
                        _ => vec![pkt.clone()],
                    };
                    for o in out {
                        if dpi.decide(&o, &list, *mode) == Verdict::Block {
                            return ProbeResult::Reset;
                        }
                    }
                }
                ProbeResult::Ok
            }
        }
        impl Prober for Net<'_> {
            fn probe(&self, host: &str, _t: Duration) -> ProbeResult {
                self.send(host, rustls_hello(host))
            }
            fn probe_large(&self, host: &str, _t: Duration) -> ProbeResult {
                self.send(host, large_probe_hello(host))
            }
        }
        let opens = |strategy, host, mode| {
            let now = StdMutex::new(Now(strategy, false));
            let rules = [(host, mode)];
            let net = Net(&now, &rules);
            let t = Duration::ZERO;
            net.probe(host, t) == ProbeResult::Ok && net.probe_large(host, t) == ProbeResult::Ok
        };
        let rules = [
            ("a.example", Some(SimMode::AnySegment)),
            ("b.example", Some(SimMode::Strict)),
            ("c.example", None),
        ];
        let mut cfg = crate::config::Config {
            sites: Vec::new(),
            ..Default::default()
        };
        for (h, _) in &rules {
            crate::sites::add(&mut cfg.sites, h).expect("site");
        }
        let now = StdMutex::new(Now(StrategyId::SplitSni, false));
        let isp = crate::net::isp::IspInfo {
            asn: 0,
            org: String::new(),
            known: None,
            https_asn: false,
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let found = run(
            &mut Eng(&now),
            &Net(&now, &rules),
            &Ask {
                cfg: &cfg,
                isp: &isp,
                netid: "unknown",
                timeout: Duration::from_secs(1),
                cancel: &cancel,
                settle: Duration::ZERO,
                fresh: false,
                only: None,
                now: 0,
                same_network: &|| true,
            },
            &mut Cache::in_memory(),
        );
        let count = |s| rules.iter().filter(|(h, m)| opens(s, *h, *m)).count();
        let order = crate::auto::select::candidate_order(None, None);
        let most = order.iter().map(|s| count(*s)).max().expect("a strategy");
        let first = order.iter().find(|s| count(**s) == most).expect("a winner");
        // The first strategy in the order opens one site, a later one opens two, none opens all.
        assert_eq!((count(StrategyId::SplitSni), most), (1, 2));
        assert_eq!(found.outcome, SelectOutcome::Chosen(*first));
        for site in &found.sites {
            let (h, m) = rules
                .iter()
                .find(|(h, _)| site.hosts == [*h])
                .expect("site");
            assert_eq!(
                site.state == SiteState::Opened,
                opens(*first, *h, *m),
                "{h}"
            );
        }
    }

    /// How long the packet code takes per packet: `cargo test --release --features sim
    /// packet_path_speed -- --ignored --nocapture`, with nothing else running.
    #[test]
    #[ignore = "a measurement"]
    fn packet_path_speed() {
        let targets = crate::sites::targets(&crate::config::Config::default());
        let p = Prepared::new(&EngineOptions {
            strategy: StrategyId::Disorder,
            targets,
            ..EngineOptions::default()
        });
        let data = mk_v4(&[0x17; 1400], 0x18, 5000, 1);
        let hello = |host: &str| -> Vec<Vec<u8>> {
            let mut v = vec![mk_v4(&[], 0x02, 999, 0)];
            v.extend(wire(&large_probe_hello(host), Some(1460)));
            v
        };
        for (name, packets) in [
            ("data packet", vec![data]),
            ("hello of another site", hello("example.com")),
            ("hello of a target", hello("discord.com")),
        ] {
            let mut pr = Processor::new();
            let mut best = f64::MAX;
            for _ in 0..7 {
                let start = std::time::Instant::now();
                for _ in 0..20_000 {
                    for pkt in &packets {
                        std::hint::black_box(pr.process(&p, true, std::hint::black_box(pkt)));
                    }
                }
                best = best.min(start.elapsed().as_secs_f64() / 20_000.0);
            }
            println!("{name}: {:.2} microseconds", best * 1e6);
        }
    }

    #[test]
    fn the_rule_ignores_the_other_probe_hosts() {
        let b = blocked();
        for h in [
            rustls_hello("gateway.discord.gg"),
            large_probe_hello("gateway.discord.gg"),
            rustls_hello("example.com"),
            rustls_hello("www.microsoft.com"),
        ] {
            assert_eq!(any_segment_rule(&h, &b), Verdict::Allow);
        }
    }

    #[test]
    fn match_offset_points_at_the_name() {
        let b = blocked();
        for hello in [
            rustls_hello("discord.com"),
            large_probe_hello("discord.com"),
        ] {
            let sni = find_sni(&hello).expect("sni");
            assert_eq!(any_segment_match(&hello, &b), Some(sni.offset));
            assert_eq!(any_segment_rule(&hello, &b), Verdict::Block);
        }
        assert_eq!(any_segment_match(b"no name here", &b), None);
        // A cut inside the name leaves nothing to match.
        let hello = large_probe_hello("discord.com");
        let sni = find_sni(&hello).expect("sni");
        let cut = sni.offset + sni.len / 2;
        assert_eq!(any_segment_match(&hello[..cut], &b), None);
        assert_eq!(any_segment_match(&hello[cut..], &b), None);
    }

    /// The live diagnostic: the block reports the segment index, the payload length, the offset
    /// of the name, the sequence offset and the earlier segments of the flow; nothing else.
    #[test]
    fn block_trace_reports_where_the_name_was() {
        let b = blocked();
        let m = SimMode::AnySegment;
        let hello = large_probe_hello("discord.com");
        let sni = find_sni(&hello).expect("sni");
        let segs = wire(&hello, Some(1460));
        let mut f = Flows::new();
        assert_eq!(f.decide(&mk_v4(&[], 0x02, 0, 0), &b, m), Verdict::Allow);
        assert_eq!(f.decide(&segs[0], &b, m), Verdict::Allow);
        assert_eq!(f.take_block(), None);
        assert_eq!(f.decide(&segs[1], &b, m), Verdict::Block);
        let t = f.take_block().expect("trace");
        assert_eq!(t.segment_index, 1);
        assert_eq!(t.payload_len, hello.len() - 1460);
        assert_eq!(t.name_offset, sni.offset - 1460);
        assert_eq!(t.rel_seq, 1460);
        assert_eq!(t.earlier, vec![(0, 1460)]);
        let line = t.line();
        assert!(line.contains("segment_index=1") && line.contains("payload_len=241"));
        assert!(line.contains("name_offset=121") && line.contains("earlier=[0+1460]"));
        // One call, one trace: it is gone after take.
        assert_eq!(f.take_block(), None);
        // An unsplit hello: segment 0 holds the whole name.
        let mut f = Flows::new();
        assert_eq!(f.decide(&mk_v4(&[], 0x02, 0, 0), &b, m), Verdict::Allow);
        assert_eq!(f.decide(&seg(&hello, 1000), &b, m), Verdict::Block);
        let t = f.take_block().expect("trace");
        assert_eq!(
            (t.segment_index, t.payload_len, t.rel_seq),
            (0, hello.len(), 0)
        );
        assert!(t.earlier.is_empty());
        // The first-segment mode keeps no trace.
        let mut f = Flows::new();
        assert_eq!(
            f.decide(
                &seg(&fake_client_hello("discord.com"), 1),
                &b,
                SimMode::FirstSegment
            ),
            Verdict::Block
        );
        assert_eq!(f.take_block(), None);
    }
}
