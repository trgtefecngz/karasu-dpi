//! Pure packet logic of the engine: the Targeted/General decision, the per-strategy packet plan
//! and the per-flow bookkeeping. Nothing here touches WinDivert, so it is fully unit-testable.

use super::inject::{self, InjectError, Piece};
use super::strategy::StrategyId;
use super::targets::{TargetIps, DEFAULT_TTL};
use super::udp::HopTable;
use super::EngineOptions;
use crate::config::Mode;
use crate::proto::http::find_host;
use crate::proto::tls::{
    copy_with_other_name, fake_client_hello, find_sni_partial, is_client_hello, is_hello_prefix, name_cut, split_points, SniInfo,
    SniLookup, SplitAt,
};
use crate::targets::SuffixSet;
use lru::LruCache;
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// TTL of fake packets for `FakeTtl` / `FakeTtlSplit` while the hop count of the destination is
/// unknown (no SYN-ACK seen yet).
pub const DEFAULT_FAKE_TTL: u8 = 3;

/// Number of flows remembered as "already handled".
const FLOW_CACHE: usize = 4096;

/// Decoy copies kept, of up to [`MAX_PENDING_BYTES`] each.
const COPY_CACHE: usize = 128;

/// Remote addresses whose hop count is remembered.
const HOP_CACHE: usize = 4096;

/// An inbound RST counts as `rst_after_hello` when it arrives within this long after we modified
/// the flow.
pub const RST_WINDOW: Duration = Duration::from_secs(2);

/// What to do with a ClientHello whose SNI is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Leave the packet alone.
    Pass,
    /// Apply the strategy.
    Modify,
}

/// Targeted: act only when `sni` equals a target or is a sub-domain of one (case-insensitive,
/// label-boundary aware, so `notdiscord.com` does not match `discord.com`). General: always act.
pub fn decide<S: AsRef<str>>(mode: Mode, targets: &[S], sni: &str) -> Decision {
    match mode {
        Mode::General => Decision::Modify,
        Mode::Targeted => decide_set(mode, &SuffixSet::new(targets), sni),
    }
}

/// [`decide`] over a prepared set: one hash lookup per label of `sni`, however many suffixes.
pub fn decide_set(mode: Mode, targets: &SuffixSet, sni: &str) -> Decision {
    match mode {
        Mode::General => Decision::Modify,
        Mode::Targeted => {
            if targets.matches(sni) {
                Decision::Modify
            } else {
                Decision::Pass
            }
        }
    }
}

/// Hop count from an observed TTL / hop limit: the initial value is assumed to be the smallest of
/// 64 / 128 / 255 that is >= `observed`. Hosts with other initial values (e.g. 32) are
/// over-estimated. Over-estimating is the risky direction: a decoy with too large a TTL reaches
/// the server, so [`decoy_ttl`] keeps a margin.
pub fn hops_from_ttl(observed: u8) -> u8 {
    let initial = [64u8, 128, 255]
        .into_iter()
        .find(|&i| i >= observed)
        .unwrap_or(255);
    initial.saturating_sub(observed)
}

/// Smallest TTL a decoy is sent with.
pub const DECOY_TTL_MIN: u8 = 3;
/// Largest TTL a decoy is sent with, however far the destination is.
pub const DECOY_TTL_MAX: u8 = 10;

/// TTL of a TTL-limited decoy for a destination `hops` hops away (`None`: not known yet), or
/// `None` when no decoy may be sent.
///
/// The decoy must reach the DPI but die before the server. The DPI sits close to the user (the
/// ISP edge), so the TTL is kept low, and the estimate of `hops` is unreliable: it comes from the
/// TTL of the SYN-ACK, which travelled the RETURN path, and routes are often asymmetric (a
/// measured case: reply TTL 48 = 16 hops, but the forward path was shorter and a decoy with TTL
/// 14 reached the server and broke the connection). Like GoodbyeDPI's auto-ttl the margin below
/// the estimate grows with the distance: `ttl = hops - (2 + hops / 4)`, then at least
/// [`DECOY_TTL_MIN`] and at most [`DECOY_TTL_MAX`] (16 hops -> 10, 9 -> 5, 4 -> 3).
///
/// A host not farther than `DECOY_TTL_MIN` hops would be reached even by the smallest decoy: it
/// gets none, and the strategy falls back to its non-decoy part (a split) or to nothing.
/// Unknown distance: [`DEFAULT_FAKE_TTL`], the smallest TTL.
pub fn decoy_ttl(hops: Option<u8>) -> Option<u8> {
    let Some(hops) = hops else {
        return Some(DEFAULT_FAKE_TTL);
    };
    if hops <= DECOY_TTL_MIN {
        return None;
    }
    let margin = 2 + hops / 4;
    Some(
        hops.saturating_sub(margin)
            .clamp(DECOY_TTL_MIN, DECOY_TTL_MAX),
    )
}

/// [`decoy_ttl`] for a destination whose learned hop count may be missing: `default` (the
/// configured TTL for an unknown distance) is used as it is.
pub fn decoy_ttl_learned(learned: Option<u8>, default: u8) -> Option<u8> {
    match learned {
        Some(h) => decoy_ttl(Some(h)),
        None => Some(default),
    }
}

/// Host name of an HTTP `Host` header value: port stripped, IPv6 literal kept in brackets.
fn host_name(value: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(value).ok()?;
    if s.starts_with('[') {
        let end = s.find(']')?;
        return s.get(..=end);
    }
    match s.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => Some(h),
        _ => Some(s),
    }
}

/// Why no rewrite plan could be produced for a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// The payload is not a complete ClientHello with an SNI.
    NotClientHello,
    /// No valid cut offset exists inside the payload.
    NoSplitPoint,
    /// The payload is not an HTTP/1.x request with a Host header.
    NotHttpRequest,
    Inject(InjectError),
}

impl From<InjectError> for PlanError {
    fn from(e: InjectError) -> Self {
        PlanError::Inject(e)
    }
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotClientHello => f.write_str("not a complete ClientHello"),
            Self::NoSplitPoint => f.write_str("no split point"),
            Self::NotHttpRequest => f.write_str("not an HTTP request with a Host header"),
            Self::Inject(e) => write!(f, "{e}"),
        }
    }
}

/// Cut offsets for `at`. Without a known SNI position (it is in a later segment) every split
/// strategy falls back to a single cut after byte 1 of this segment.
fn split_cuts(payload: &[u8], sni: Option<&SniInfo>, at: SplitAt) -> Result<Vec<usize>, PlanError> {
    let mut cuts = match sni {
        Some(s) => split_points(payload, s, at),
        None => Vec::new(),
    };
    if cuts.is_empty() && payload.len() > 1 {
        cuts = vec![1];
    }
    if cuts.is_empty() {
        return Err(PlanError::NoSplitPoint);
    }
    Ok(cuts)
}

/// How far below the start of the hello the decoy of `FakeSeq` stands. It must lie before the first
/// byte of the connection, where nothing of the client can be missing.
const BELOW_WINDOW: i32 = 10_000;

/// `decoy` and the bytes up to `cut` in one packet, the decoy where the receiver has everything
/// already (`orig` must begin the connection); then the rest. When both do not fit the path, the first piece ends earlier.
fn overlap(orig: &[u8], decoy: &[u8], cut: usize) -> Result<Vec<Vec<u8>>, PlanError> {
    let payload = inject::view(orig)?.payload;
    let first = cut.min(inject::room(orig)?.saturating_sub(decoy.len()));
    if first == 0 || cut >= payload.len() || decoy.is_empty() {
        return Err(PlanError::NoSplitPoint);
    }
    let mut start = decoy.to_vec();
    start.extend_from_slice(&payload[..first]);
    let mut pieces = vec![(-(decoy.len() as i32), &start[..])];
    if first < cut {
        pieces.push((first as i32, &payload[first..cut]));
    }
    pieces.push((cut as i32, &payload[cut..]));
    let last = pieces.len() - 1;
    let built = pieces.iter().enumerate().map(|(i, &(offset, payload))| {
        inject::build_piece(orig, &Piece { offset, payload, id_add: i as u16, ends: i == last })
    });
    Ok(built.collect::<Result<_, _>>()?)
}

/// The part from `cut` on first, with one wrong byte in front of it; then the part before `cut`,
/// which brings the right byte. The wrong byte must not be the next one the server waits for, or it
/// would be read at once, so the cut is after byte 2 at the earliest.
fn overlap_reversed(orig: &[u8], cut: usize) -> Result<Vec<Vec<u8>>, PlanError> {
    let payload = inject::view(orig)?.payload;
    let cut = cut.max(2);
    if cut >= payload.len() {
        return Err(PlanError::NoSplitPoint);
    }
    let mut later = payload[cut - 1..].to_vec();
    later[0] = if later[0].eq_ignore_ascii_case(&b'x') { b'q' } else { b'x' };
    Ok(vec![
        inject::build_piece(
            orig,
            &Piece { offset: cut as i32 - 1, payload: &later, id_add: 1, ends: true },
        )?,
        inject::build_piece(orig, &Piece { offset: 0, payload: &payload[..cut], id_add: 0, ends: false })?,
    ])
}

/// The decoy `below` the start of `orig`, then the pieces.
fn fake_seq(orig: &[u8], decoy: &[u8], below: i32, cut: usize) -> Result<Vec<Vec<u8>>, PlanError> {
    let pieces = inject::build_segments(orig, &[cut], false)?;
    let decoy = Piece { offset: -below, payload: decoy, id_add: 0, ends: false };
    let mut out = vec![inject::build_piece(orig, &decoy)?];
    out.extend(pieces);
    Ok(out)
}

/// The decoy with a short life, unless there is none or the server is too near; then the pieces.
fn fake_then_split(orig: &[u8], decoy: &[u8], ttl: Option<u8>, cut: usize) -> Result<Vec<Vec<u8>>, PlanError> {
    let mut out = Vec::new();
    if let Some(ttl) = ttl.filter(|_| !decoy.is_empty()) {
        out.push(inject::build_fake(orig, decoy, Some(ttl), false)?);
    }
    out.extend(inject::build_segments(orig, &[cut], false)?);
    Ok(out)
}

/// The exact packets (full IP packets, in send order) to put on the wire for the outbound
/// ClientHello packet `orig`. A packet equal to `orig` stands for "the original, unchanged".
///
/// `fake_hello` is the decoy payload, `fake_ttl` the TTL/hop limit of TTL-limited decoys (`None`:
/// no decoy may be sent, see [`decoy_ttl`]: `FakeTtl` then leaves the packet as it is and
/// `FakeTtlSplit` only splits). Any `Err` means: re-inject `orig` untouched.
pub fn plan_actions(
    strategy: StrategyId,
    fake_hello: &[u8],
    fake_ttl: Option<u8>,
    orig: &[u8],
) -> Result<Vec<Vec<u8>>, PlanError> {
    let view = inject::view(orig)?;
    let sni = match find_sni_partial(view.payload) {
        SniLookup::Found(s) => Some(s),
        SniLookup::NotInSegment => None,
        SniLookup::NotHello => return Err(PlanError::NotClientHello),
    };
    let sni = sni.as_ref();
    let payload = view.payload;
    match strategy {
        StrategyId::Split1 => {
            let cuts = split_cuts(payload, sni, SplitAt::First(1))?;
            Ok(inject::build_segments(orig, &cuts, false)?)
        }
        StrategyId::SplitSni => {
            let cuts = split_cuts(payload, sni, SplitAt::MidSni)?;
            Ok(inject::build_segments(orig, &cuts, false)?)
        }
        StrategyId::Disorder => {
            let cuts = split_cuts(payload, sni, SplitAt::MidSni)?;
            Ok(inject::build_segments(orig, &cuts, true)?)
        }
        StrategyId::FakeBadSum => {
            let fake = inject::build_fake(orig, fake_hello, None, true)?;
            Ok(vec![fake, orig.to_vec()])
        }
        StrategyId::FakeTtl => match fake_ttl {
            Some(ttl) => {
                let fake = inject::build_fake(orig, fake_hello, Some(ttl), false)?;
                Ok(vec![fake, orig.to_vec()])
            }
            None => Ok(vec![orig.to_vec()]),
        },
        StrategyId::FakeTtlSplit => {
            let cuts = split_cuts(payload, sni, SplitAt::MidSni)?;
            fake_then_split(orig, fake_hello, fake_ttl, cuts[0])
        }
        StrategyId::Overlap => overlap(orig, fake_hello, split_cuts(payload, sni, SplitAt::MidSni)?[0]),
        StrategyId::FakeSeq => {
            fake_seq(orig, fake_hello, BELOW_WINDOW, split_cuts(payload, sni, SplitAt::MidSni)?[0])
        },
        StrategyId::OverlapReversed => {
            overlap_reversed(orig, split_cuts(payload, sni, SplitAt::MidSni)?[0])
        }
        StrategyId::FakeCopy => {
            let decoy = sni.and_then(|s| copy_with_other_name(payload, s)).unwrap_or_default();
            fake_then_split(orig, &decoy, fake_ttl, split_cuts(payload, sni, SplitAt::MidSni)?[0])
        }
    }
}

/// Packets for the first outbound HTTP request `orig` (port 80): cut in the middle
/// of the domain in the Host value (`Split1` at byte 1), or preceded by a decoy request `fake_http`.
pub fn plan_http(
    strategy: StrategyId,
    fake_http: &[u8],
    fake_ttl: Option<u8>,
    orig: &[u8],
) -> Result<Vec<Vec<u8>>, PlanError> {
    let view = inject::view(orig)?;
    let payload = view.payload;
    let (off, len) = find_host(payload).ok_or(PlanError::NotHttpRequest)?;
    let host = payload.get(off..off.saturating_add(len)).and_then(host_name);
    let mid = off.saturating_add(host.map_or(len / 2, name_cut));
    let max = payload.len().saturating_sub(1);
    if max == 0 {
        return Err(PlanError::NoSplitPoint);
    }
    let mid = mid.clamp(1, max);
    let split = |cut: usize, reverse: bool| -> Result<Vec<Vec<u8>>, PlanError> {
        Ok(inject::build_segments(orig, &[cut], reverse)?)
    };
    match strategy {
        StrategyId::Split1 => split(1, false),
        StrategyId::SplitSni => split(mid, false),
        StrategyId::Disorder => split(mid, true),
        StrategyId::FakeBadSum => Ok(vec![
            inject::build_fake(orig, fake_http, None, true)?,
            orig.to_vec(),
        ]),
        StrategyId::FakeTtl => match fake_ttl {
            Some(ttl) => Ok(vec![
                inject::build_fake(orig, fake_http, Some(ttl), false)?,
                orig.to_vec(),
            ]),
            None => Ok(vec![orig.to_vec()]),
        },
        // A copy of the request would carry its address line, Referer and cookies along.
        StrategyId::FakeTtlSplit | StrategyId::FakeCopy => {
            fake_then_split(orig, fake_http, fake_ttl, mid)
        }
        StrategyId::Overlap => overlap(orig, fake_http, mid),
        StrategyId::FakeSeq => fake_seq(orig, fake_http, BELOW_WINDOW, mid),
        StrategyId::OverlapReversed => overlap_reversed(orig, mid),
    }
}

/// [`EngineOptions`] plus data derived from them once (the decoy payload).
#[derive(Debug, Clone)]
pub struct Prepared {
    pub strategy: StrategyId,
    pub mode: Mode,
    pub targets: Arc<SuffixSet>,
    pub fake_hello: Vec<u8>,
    /// Decoy HTTP request for port 80.
    pub fake_http: Vec<u8>,
    /// TTL of fake packets while the destination's hop count is unknown.
    pub fake_ttl: u8,
    /// Pass-through: outbound packets are never rewritten.
    pub paused: bool,
    /// See [`EngineOptions::hold_resets_of`].
    pub hold_resets_of: Option<IpAddr>,
}

impl Prepared {
    pub fn new(opts: &EngineOptions) -> Prepared {
        Prepared {
            strategy: opts.strategy,
            mode: opts.mode,
            targets: Arc::new(SuffixSet::new(&opts.targets)),
            fake_hello: fake_client_hello(&opts.fake_host),
            fake_http: fake_http_request(&opts.fake_host),
            fake_ttl: DEFAULT_FAKE_TTL,
            paused: opts.paused,
            hold_resets_of: opts.hold_resets_of,
        }
    }

    /// Is this inbound packet a reset that must not reach Windows?
    pub fn holds_back(&self, pkt: &[u8]) -> bool {
        self.hold_resets_of.is_some_and(|server| {
            inject::view(pkt).is_ok_and(|v| v.is_rst() && v.src == server && v.sport == 443)
        })
    }

    /// Does this treat packets as `other` does? The decoys come from a constant. While paused the
    /// strategy does not count.
    pub fn acts_like(&self, other: &Prepared) -> bool {
        self.paused == other.paused
            && (self.paused || self.strategy == other.strategy)
            && self.mode == other.mode
            && self.targets == other.targets
    }
}

/// Decoy `GET /` request for `host` (falls back to `www.w3.org` for a host that is not a plain
/// printable name).
fn fake_http_request(host: &str) -> Vec<u8> {
    let ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_graphic());
    let host = if ok { host } else { "www.w3.org" };
    format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

/// Verdict for one captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Re-inject the original unchanged.
    Pass,
    /// Re-inject the original unchanged; it is an inbound RST that followed a modified hello
    /// within [`RST_WINDOW`] (the caller counts it).
    PassRst,
    /// Send these packets instead of the original (an entry equal to the original means "the
    /// original, unchanged").
    Modified(Vec<Vec<u8>>),
    /// A ClientHello we wanted to act on could not be rewritten: re-inject the original and
    /// count an error.
    Failed(PlanError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

/// Maximum flows waiting for the next segment of their ClientHello.
pub const MAX_PENDING_FLOWS: usize = 1024;
/// Maximum ClientHello bytes buffered per pending flow.
pub const MAX_PENDING_BYTES: usize = 16 * 1024;
/// A pending flow is dropped after this long without completing.
pub const PENDING_TTL: Duration = Duration::from_secs(5);

/// A flow whose ClientHello started but whose SNI is not (yet) visible.
struct Pending {
    /// Seq of the first segment (a retransmit of it must not reset the entry).
    seg1_seq: u32,
    /// Seq of the next in-order segment.
    next_seq: u32,
    /// Hello bytes seen so far.
    buf: Vec<u8>,
    created: Instant,
    /// Segment 1 was already acted on (General, or Targeted with a known target IP) although the
    /// SNI was not visible: a later segment without the SNI is cut at byte 1, and the one that
    /// holds the SNI is cut inside the name.
    acted: bool,
    /// The method is done with this hello; the name is only read, to know whose address it is.
    watch: bool,
}

/// Where the site name of a treated hello stands, as sequence numbers.
#[derive(Clone, Copy)]
struct NameAt {
    hello: u32,
    from: u32,
    to: u32,
    cut: u32,
}

impl NameAt {
    /// Place of `seq` in the segment.
    fn place(seq: u32, v: &inject::TcpView<'_>) -> i64 {
        i64::from(seq.wrapping_sub(v.seq) as i32)
    }

    /// The segment holds a part of the name.
    fn touches(&self, v: &inject::TcpView<'_>) -> bool {
        Self::place(self.to, v) > 0 && Self::place(self.from, v) < v.payload.len() as i64
    }

    /// Where the segment must be cut to divide the domain; `None` when the place is not inside.
    fn cut_in(&self, v: &inject::TcpView<'_>) -> Option<usize> {
        let cut = usize::try_from(Self::place(self.cut, v)).ok()?;
        (cut > 0 && cut < v.payload.len()).then_some(cut)
    }
}

/// Length of a TLS ChangeCipherSpec record at the start of `payload`, else 0. A client that answers
/// a HelloRetryRequest sends this record right before its second ClientHello.
fn ccs_prefix_len(payload: &[u8]) -> usize {
    match payload {
        [0x14, 3, _, 0, 1, 1, ..] => 6,
        _ => 0,
    }
}

/// Strategies that cut the stream at the SNI (and so benefit from the segment-2 path).
fn cuts_at_sni(s: StrategyId) -> bool {
    matches!(
        s,
        StrategyId::SplitSni
            | StrategyId::Disorder
            | StrategyId::FakeTtlSplit
            | StrategyId::Overlap
            | StrategyId::FakeSeq
            | StrategyId::OverlapReversed
            | StrategyId::FakeCopy
    )
}

/// Strategies that have nothing to do before the segment with the name.
fn waits_for_name(s: StrategyId) -> bool {
    matches!(s, StrategyId::OverlapReversed | StrategyId::FakeCopy)
}

/// Strategies that may go by addresses learned from names. They must reach the start of the hello,
/// and what they send there does no harm to a site that is not on the list: the client's own bytes
/// in pieces, or with `Overlap` bytes in front that every TCP drops as old.
fn goes_by_names(s: StrategyId) -> bool {
    matches!(
        s,
        StrategyId::Split1 | StrategyId::SplitSni | StrategyId::Disorder | StrategyId::Overlap
    )
}

/// Decoy payload of exactly `len` bytes: the fake hello truncated, or repeated when too short.
/// Choice: a ClientHello continuation is not recognisable on its own, so only the length has to
/// match the real segment for the decoy to occupy the same sequence range.
fn fit_fake(fake: &[u8], len: usize) -> Vec<u8> {
    if fake.is_empty() {
        return Vec::new();
    }
    fake.iter().copied().cycle().take(len).collect()
}

/// Plan for a later (in-order) hello segment `orig`. `cut` is the payload offset for the split
/// strategies (ignored by the pure fake ones). `copy`: the decoy of `FakeCopy` for this segment. Any `Err` means: re-inject `orig` untouched.
pub fn plan_segment(
    strategy: StrategyId,
    fake_hello: &[u8],
    fake_ttl: Option<u8>,
    copy: &[u8],
    orig: &[u8],
    cut: usize,
) -> Result<Vec<Vec<u8>>, PlanError> {
    let view = inject::view(orig)?;
    let len = view.payload.len();
    let split = |reverse: bool| -> Result<Vec<Vec<u8>>, PlanError> {
        if cut == 0 || cut >= len {
            return Err(PlanError::NoSplitPoint);
        }
        Ok(inject::build_segments(orig, &[cut], reverse)?)
    };
    let fake = &fit_fake(fake_hello, len);
    match strategy {
        StrategyId::Split1 | StrategyId::SplitSni => split(false),
        StrategyId::Disorder => split(true),
        StrategyId::FakeBadSum => Ok(vec![
            inject::build_fake(orig, fake, None, true)?,
            orig.to_vec(),
        ]),
        StrategyId::FakeTtl => match fake_ttl {
            Some(ttl) => Ok(vec![
                inject::build_fake(orig, fake, Some(ttl), false)?,
                orig.to_vec(),
            ]),
            None => Ok(vec![orig.to_vec()]),
        },
        StrategyId::FakeTtlSplit => {
            split(false)?; // a segment that cannot be cut gets no decoy either
            fake_then_split(orig, fake, fake_ttl, cut)
        }
        StrategyId::FakeCopy => {
            split(false)?;
            fake_then_split(orig, copy, fake_ttl, cut)
        }
        // No decoy here: in front of a later segment it would stand on bytes of the client. If those
        // got lost on the way, the server would take the decoy for them.
        StrategyId::Overlap => split(false),
        StrategyId::FakeSeq => {
            split(false)?;
            fake_seq(orig, fake_hello, BELOW_WINDOW + MAX_PENDING_BYTES as i32, cut)
        }
        StrategyId::OverlapReversed => overlap_reversed(orig, cut),
    }
}

/// Cut offset inside a later segment that starts `prev_len` bytes into the hello and holds
/// `seg_len` bytes. SNI cuts go inside the host name; when that lies in an earlier
/// segment (the SNI straddles the boundary) the cut is byte 1 of this segment.
fn segment_cut(
    strategy: StrategyId,
    sni: Option<&SniInfo>,
    prev_len: usize,
    seg_len: usize,
) -> usize {
    let max = seg_len.saturating_sub(1).max(1);
    match (strategy, sni) {
        (s, Some(sni)) if cuts_at_sni(s) => sni
            .offset
            .saturating_add(name_cut(&sni.host))
            .saturating_sub(prev_len)
            .clamp(1, max),
        _ => 1,
    }
}

/// The verdict for a plan: a plan that is only the original packet changes nothing (a decoy
/// strategy for a host too near for a decoy), so the packet passes and is not counted as
/// modified.
fn outcome_of(list: Vec<Vec<u8>>, orig: &[u8]) -> Outcome {
    if list.len() == 1 && list[0] == orig {
        Outcome::Pass
    } else {
        Outcome::Modified(list)
    }
}

/// Per-flow state of the packet loop.
pub struct Processor {
    /// Flows whose ClientHello we handled, with the TCP seq of that hello.
    flows: LruCache<FlowKey, u32>,
    /// Flows waiting for the segment that carries the SNI.
    pending: HashMap<FlowKey, Pending>,
    /// Later hello segments already handled (flow, seq) with the cut used, for retransmits.
    handled: LruCache<(FlowKey, u32), usize>,
    /// Where the name stands in the hellos treated so far, for repeats with other borders.
    names: LruCache<FlowKey, NameAt>,
    /// The method each treated connection got. It keeps it, whatever is chosen meanwhile.
    methods: LruCache<FlowKey, StrategyId>,
    /// Sequence number of the first byte of each connection whose SYN was seen.
    starts: LruCache<FlowKey, u32>,
    /// Where `OverlapReversed` put wrong bytes, and the right ones.
    wrong: LruCache<FlowKey, Vec<(u32, u8)>>,
    /// How far each connection under `OverlapReversed` has sent.
    sent_to: LruCache<FlowKey, u32>,
    /// The decoys of `FakeCopy`, from the start of the hello on, for repeats and later segments.
    copies: LruCache<FlowKey, Vec<u8>>,
    /// Hop count per remote address and port, learned from SYN-ACK TTLs. Per port, because a proxy
    /// close by may answer for the address on one of them.
    hops: LruCache<(IpAddr, u16), u8>,
    /// Also receives every learned hop count (shared with the UDP handle).
    hop_sink: Option<HopTable>,
    /// Flows (outbound orientation) we modified, with when.
    modified: LruCache<FlowKey, Instant>,
    /// Flows whose hello retransmit was already counted (each flow counts once).
    retx_counted: LruCache<FlowKey, ()>,
    /// Retransmits counted since the last [`Processor::take_hello_retransmits`].
    retransmits: u64,
    /// Connections treated for the first time since the last [`Processor::take_connections`].
    connections: u64,
    /// Hellos for a listed site that began unchanged, because the address was not known, since the
    /// last [`Processor::take_late_starts`].
    late_starts: u64,
    target_ips: TargetIps,
    /// Whose address it is according to the hellos themselves and our own lookups. Used only by
    /// the methods in [`goes_by_names`], never for QUIC or UDP: with no
    /// DNS answers to look at, little would tell that an address is shared.
    named: TargetIps,
}

impl Default for Processor {
    fn default() -> Self {
        Self::new()
    }
}

impl Processor {
    pub fn new() -> Processor {
        Self::with_target_ips(TargetIps::new())
    }

    /// A processor consulting `target_ips` for ClientHellos without a visible SNI.
    pub fn with_target_ips(target_ips: TargetIps) -> Processor {
        let cap = NonZeroUsize::new(FLOW_CACHE).unwrap_or(NonZeroUsize::MIN);
        Processor {
            flows: LruCache::new(cap),
            pending: HashMap::new(),
            handled: LruCache::new(cap),
            names: LruCache::new(cap),
            methods: LruCache::new(cap),
            starts: LruCache::new(cap),
            wrong: LruCache::new(cap),
            sent_to: LruCache::new(cap),
            copies: LruCache::new(NonZeroUsize::new(COPY_CACHE).unwrap_or(NonZeroUsize::MIN)),
            hops: LruCache::new(NonZeroUsize::new(HOP_CACHE).unwrap_or(NonZeroUsize::MIN)),
            hop_sink: None,
            modified: LruCache::new(cap),
            retx_counted: LruCache::new(cap),
            retransmits: 0,
            connections: 0,
            late_starts: 0,
            target_ips,
            named: TargetIps::new(),
        }
    }

    /// Mirror every learned hop count into `sink` (the UDP fake reads it).
    pub fn with_hop_sink(mut self, sink: HopTable) -> Processor {
        self.hop_sink = Some(sink);
        self
    }

    /// Share the addresses learned from names with `named`.
    pub fn with_named(mut self, named: TargetIps) -> Processor {
        self.named = named;
        self
    }

    /// Connections treated for the first time since the last call. Of these [`Self::take_hello_retransmits`]
    /// counts the ones whose hello came again.
    pub fn take_connections(&mut self) -> u64 {
        std::mem::take(&mut self.connections)
    }

    /// Hellos for listed sites that began unchanged, since the last call.
    pub fn take_late_starts(&mut self) -> u64 {
        std::mem::take(&mut self.late_starts)
    }

    /// Does `dst` belong to a listed site, as far as the method may rely on it?
    fn address_known(&self, now: Instant, p: &Prepared, dst: IpAddr) -> bool {
        self.target_ips.contains_at(now, dst)
            || (goes_by_names(p.strategy)
                && self.named.contains_at(now, dst)
                && !self.target_ips.is_shared_at(now, dst))
    }

    /// A hello to `dst` names `host`.
    fn note_host(&self, now: Instant, p: &Prepared, dst: IpAddr, host: &str) {
        if p.mode != Mode::Targeted {
            return;
        }
        if decide_set(p.mode, &p.targets, host) == Decision::Modify {
            self.named.insert_at(now, dst, DEFAULT_TTL);
        } else {
            self.named.observe_other_at(now, dst, DEFAULT_TTL);
        }
    }

    /// Remember where the name of a treated hello stands (`hello`: sequence number of its start,
    /// `bytes`: what is known of it).
    fn note_name(&mut self, p: &Prepared, key: FlowKey, hello: u32, sni: &SniInfo, bytes: &[u8]) {
        // A late repeat of the first hello does not take the place of the second one.
        if self.names.peek(&key).is_some_and(|n| (hello.wrapping_sub(n.hello) as i32) < 0) {
            return;
        }
        if p.strategy == StrategyId::FakeCopy {
            match copy_with_other_name(bytes, sni) {
                Some(copy) => drop(self.copies.put(key, copy)),
                None => drop(self.copies.pop(&key)),
            }
        }
        let at = |offset: usize| hello.wrapping_add(offset as u32);
        self.names.put(
            key,
            NameAt {
                hello,
                from: at(sni.offset),
                to: at(sni.offset + sni.len),
                cut: at(sni.offset + name_cut(&sni.host)),
            },
        );
    }

    /// A repeat of a treated hello that begins elsewhere than any segment did before, and holds a
    /// part of the name. `None`: it is not one.
    fn repeat_with_other_borders(
        &mut self,
        p: &Prepared,
        key: FlowKey,
        v: &inject::TcpView<'_>,
        pkt: &[u8],
    ) -> Option<Outcome> {
        let name = *self.names.get(&key)?;
        if v.seq == name.hello || !name.touches(v) {
            return None;
        }
        let out = if !cuts_at_sni(p.strategy) {
            // After byte 1 the name is whole in what follows, as it was the first time.
            if p.strategy == StrategyId::Split1 {
                Outcome::Pass
            } else {
                self.apply_segment(p, key, v.seq, pkt, 1)
            }
        } else if let Some(cut) = name.cut_in(v) {
            self.apply_segment(p, key, v.seq, pkt, cut)
        } else {
            // Its borders divide the name already.
            Outcome::Pass
        };
        if matches!(out, Outcome::Modified(_)) {
            self.note_retransmit(key);
        }
        Some(out)
    }

    /// Hello retransmits counted since the last call (each modified flow counts at most once).
    /// The packet loop adds this to the `hello_retransmits` stat after every packet.
    pub fn take_hello_retransmits(&mut self) -> u64 {
        std::mem::take(&mut self.retransmits)
    }

    /// Count a retransmit of an already handled hello segment on `key`, once per flow.
    fn note_retransmit(&mut self, key: FlowKey) {
        if self.retx_counted.put(key, ()).is_none() {
            self.retransmits = self.retransmits.saturating_add(1);
        }
    }

    /// An impostor packet (injected by us or another tool): never rewritten, never learned from.
    /// The one exception is an inbound RST that follows a modified hello. Our engine never injects
    /// inbound RSTs, so such an RST is a DPI's doing and counts as `rst_after_hello`; it is still
    /// re-injected unchanged.
    pub fn process_impostor(&mut self, outbound: bool, pkt: &[u8]) -> Outcome {
        self.process_impostor_at(Instant::now(), outbound, pkt)
    }

    fn process_impostor_at(&mut self, now: Instant, outbound: bool, pkt: &[u8]) -> Outcome {
        if outbound {
            return Outcome::Pass;
        }
        match inject::view(pkt) {
            Ok(v) => self.process_inbound(now, &v, false),
            Err(_) => Outcome::Pass,
        }
    }

    /// Decide what to do with one captured packet. Never panics on malformed input.
    pub fn process(&mut self, p: &Prepared, outbound: bool, pkt: &[u8]) -> Outcome {
        self.process_at(Instant::now(), p, outbound, pkt)
    }

    fn add_pending(&mut self, now: Instant, key: FlowKey, seq: u32, payload: &[u8], acted: bool, watch: bool) {
        if payload.len() > MAX_PENDING_BYTES {
            return;
        }
        if self.pending.get(&key).is_some_and(|e| e.seg1_seq == seq) {
            return; // retransmit of segment 1: keep what was gathered
        }
        if self.pending.len() >= MAX_PENDING_FLOWS && !self.pending.contains_key(&key) {
            self.pending
                .retain(|_, e| now.saturating_duration_since(e.created) < PENDING_TTL);
            if self.pending.len() >= MAX_PENDING_FLOWS {
                let oldest = self
                    .pending
                    .iter()
                    .min_by_key(|(_, e)| e.created)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.pending.remove(&k);
                }
            }
        }
        self.pending.insert(
            key,
            Pending {
                seg1_seq: seq,
                next_seq: seq.wrapping_add(payload.len() as u32),
                buf: payload.to_vec(),
                created: now,
                acted,
                watch,
            },
        );
    }

    /// Whether a later hello segment gets the strategy at all in this mode.
    /// `acted`: an earlier one already got it.
    fn segment_wanted(p: &Prepared, host: Option<&str>, acted: bool) -> bool {
        match p.mode {
            Mode::General => cuts_at_sni(p.strategy) || !acted,
            Mode::Targeted => {
                host.is_some_and(|h| decide_set(Mode::Targeted, &p.targets, h) == Decision::Modify)
            }
        }
    }

    /// A data segment of a flow with a pending hello. `None` = not the next in-order segment.
    fn continue_pending(
        &mut self,
        now: Instant,
        p: &Prepared,
        key: FlowKey,
        seq: u32,
        payload: &[u8],
        pkt: &[u8],
    ) -> Option<Outcome> {
        let e = self.pending.get_mut(&key)?;
        if now.saturating_duration_since(e.created) >= PENDING_TTL {
            self.pending.remove(&key);
            return None;
        }
        if seq != e.next_seq {
            return None;
        }
        let prev_len = e.buf.len();
        if prev_len + payload.len() > MAX_PENDING_BYTES {
            self.pending.remove(&key);
            return Some(Outcome::Pass);
        }
        e.buf.extend_from_slice(payload);
        e.next_seq = seq.wrapping_add(payload.len() as u32);
        let (acted, watch, hello) = (e.acted, e.watch, e.seg1_seq);
        let sni = match find_sni_partial(&e.buf) {
            SniLookup::Found(s) => s,
            SniLookup::NotInSegment => {
                // SNI still not visible. When segment 1 was acted on, this segment is cut at
                // byte 1 too and the entry stays, so the segment that finally holds the SNI
                // (a hello over 3+ segments) is cut inside the name. Otherwise Targeted waits.
                if acted && cuts_at_sni(p.strategy) {
                    return Some(self.apply_segment(p, key, seq, pkt, 1));
                }
                return Some(Outcome::Pass);
            }
            SniLookup::NotHello => {
                self.pending.remove(&key);
                return Some(Outcome::Pass);
            }
        };
        let bytes = self.pending.remove(&key).map_or_else(Vec::new, |e| e.buf);
        self.note_host(now, p, key.dst, &sni.host);
        if watch || !Self::segment_wanted(p, Some(&sni.host), acted) {
            return Some(Outcome::Pass);
        }
        self.note_name(p, key, hello, &sni, &bytes);
        // Not when only a few first bytes came alone.
        if !acted && prev_len >= 9 && !waits_for_name(p.strategy) {
            self.late_starts = self.late_starts.saturating_add(1);
        }
        let cut = segment_cut(p.strategy, Some(&sni), prev_len, payload.len());
        Some(self.apply_segment(p, key, seq, pkt, cut))
    }

    /// The second ClientHello of a connection, sent when the server answered the first one with a
    /// HelloRetryRequest. It names the host in clear text again, so it needs the same treatment.
    /// `None` = this segment does not start such a hello.
    fn process_retry_hello(
        &mut self,
        now: Instant,
        p: &Prepared,
        key: FlowKey,
        v: &inject::TcpView<'_>,
        pkt: &[u8],
    ) -> Option<Outcome> {
        let ccs = ccs_prefix_len(v.payload);
        let hello = v.payload.get(ccs..)?;
        let later = matches!(self.flows.peek(&key), Some(&seq) if seq != v.seq);
        if !(ccs > 0 || later) || !is_client_hello(hello) {
            return None;
        }
        let cut = match find_sni_partial(hello) {
            SniLookup::NotHello => return Some(Outcome::Pass),
            SniLookup::Found(sni) => {
                if decide_set(p.mode, &p.targets, &sni.host) == Decision::Pass {
                    return Some(Outcome::Pass);
                }
                self.note_name(p, key, v.seq.wrapping_add(ccs as u32), &sni, hello);
                ccs + segment_cut(p.strategy, Some(&sni), 0, hello.len())
            }
            // The name is in a later segment: same rules as for a first hello.
            SniLookup::NotInSegment => {
                let act = !waits_for_name(p.strategy)
                    && (p.mode == Mode::General || self.address_known(now, p, key.dst));
                let watch = act && !cuts_at_sni(p.strategy);
                self.add_pending(now, key, v.seq.wrapping_add(ccs as u32), hello, act, watch);
                if !act {
                    return Some(Outcome::Pass);
                }
                ccs + 1
            }
        };
        Some(self.apply_segment(p, key, v.seq, pkt, cut))
    }

    /// The decoy of `FakeCopy` for the segment `pkt`: the same place in the copied hello. What stands
    /// before the hello in the segment (a ChangeCipherSpec record) stays. Empty: no decoy.
    fn copy_for(&mut self, p: &Prepared, key: FlowKey, pkt: &[u8]) -> Vec<u8> {
        if p.strategy != StrategyId::FakeCopy {
            return Vec::new();
        }
        let (Some(name), Some(copy), Ok(v)) =
            (self.names.peek(&key), self.copies.get(&key), inject::view(pkt))
        else {
            return Vec::new();
        };
        let start = i64::from(v.seq.wrapping_sub(name.hello) as i32);
        if start < -6 {
            // A late repeat of an earlier hello: nothing of this copy belongs there.
            return Vec::new();
        }
        let mut out = v.payload.to_vec();
        for (i, b) in out.iter_mut().enumerate() {
            if let Some(c) = usize::try_from(start + i as i64).ok().and_then(|at| copy.get(at)) {
                *b = *c;
            }
        }
        out
    }

    fn apply_segment(
        &mut self,
        p: &Prepared,
        key: FlowKey,
        seq: u32,
        pkt: &[u8],
        cut: usize,
    ) -> Outcome {
        let ttl = self.ttl_for(p, key.dst, key.dport);
        let copy = self.copy_for(p, key, pkt);
        match plan_segment(p.strategy, &p.fake_hello, ttl, &copy, pkt, cut) {
            Ok(list) => {
                self.handled.put((key, seq), cut);
                outcome_of(list, pkt)
            }
            // A 1-byte segment cannot be cut: nothing to do, not an error.
            Err(PlanError::NoSplitPoint) => Outcome::Pass,
            Err(e) => Outcome::Failed(e),
        }
    }

    /// TTL for a decoy to `dst` (see [`decoy_ttl`]): from the learned hop count, else the
    /// default; `None` when the host is too near for any decoy.
    fn ttl_for(&mut self, p: &Prepared, dst: IpAddr, port: u16) -> Option<u8> {
        decoy_ttl_learned(self.hops.get(&(dst, port)).copied(), p.fake_ttl)
    }

    /// Inbound packets: learn hops from SYN-ACKs (when `learn_hops`), count RSTs that follow a
    /// modified hello. Everything is re-injected unchanged.
    fn process_inbound(
        &mut self,
        now: Instant,
        v: &inject::TcpView<'_>,
        learn_hops: bool,
    ) -> Outcome {
        if v.sport != 443 && v.sport != 80 {
            return Outcome::Pass;
        }
        if v.is_rst() {
            let key = FlowKey {
                src: v.dst,
                dst: v.src,
                sport: v.dport,
                dport: v.sport,
            };
            if let Some(t) = self.modified.pop(&key) {
                if now.saturating_duration_since(t) <= RST_WINDOW {
                    return Outcome::PassRst;
                }
            }
        } else if learn_hops && v.is_syn() && v.is_ack() && v.ttl != 0 {
            let hops = hops_from_ttl(v.ttl);
            self.hops.put((v.src, v.sport), hops);
            if let Some(s) = self.hop_sink.as_ref().filter(|_| v.sport == 443) {
                s.put(v.src, hops);
            }
        }
        Outcome::Pass
    }

    /// Does this packet belong to a hello (or first request) that is being or has been treated?
    fn is_part_of_hello(&self, key: &FlowKey, v: &inject::TcpView<'_>) -> bool {
        self.flows.peek(key) == Some(&v.seq)
            || self.handled.contains(&(*key, v.seq))
            || self.pending.contains_key(key)
            || self.names.peek(key).is_some_and(|n| n.touches(v))
    }

    /// The wrong byte of `OverlapReversed` may stand only where nothing has been sent before: a
    /// server that has read everything up to it would read it at once, and one that holds the right
    /// byte already could take the wrong one instead. So a repeat is only cut.
    fn guard_wrong_byte(
        &mut self,
        key: &FlowKey,
        v: &inject::TcpView<'_>,
        pkt: &[u8],
        out: &mut Outcome,
    ) {
        let end = v.seq.wrapping_add(v.payload.len() as u32);
        let sent_to = *self.sent_to.get_or_insert(*key, || v.seq);
        if (end.wrapping_sub(sent_to) as i32) > 0 {
            self.sent_to.put(*key, end);
        }
        let Outcome::Modified(list) = &*out else { return };
        let [later, first] = &list[..] else { return };
        let (Ok(l), Ok(f)) = (inject::view(later), inject::view(first)) else { return };
        let Some(&right) = f.payload.last() else { return };
        let known = self.wrong.get_or_insert_mut(*key, Vec::new);
        if (l.seq.wrapping_sub(sent_to) as i32) > 0 {
            known.push((l.seq, right));
            return;
        }
        // Not where a wrong byte waits behind the cut: the server would go on with that.
        let mut cut = f.payload.len();
        while known.iter().any(|(place, _)| *place == v.seq.wrapping_add(cut as u32)) {
            cut += 1;
        }
        *out = match inject::build_segments(pkt, &[cut], false) {
            Ok(pieces) => Outcome::Modified(pieces),
            Err(_) => Outcome::Pass,
        };
    }

    /// The first part of `OverlapReversed` got lost, and the client sends again only what the server
    /// lacks: everything up to the wrong byte, which the server holds and would then read. So the
    /// right byte goes along. `None`: `pkt` does not end there.
    fn with_the_right_byte(
        &self,
        key: &FlowKey,
        v: &inject::TcpView<'_>,
        pkt: &[u8],
    ) -> Option<Vec<Vec<u8>>> {
        let end = v.seq.wrapping_add(v.payload.len() as u32);
        let known = self.wrong.peek(key)?;
        let &(_, right) = known.iter().find(|(place, _)| *place == end && !v.payload.is_empty())?;
        // One byte more could be one too many for the path, so the end goes in its own packet.
        let (start, last) = v.payload.split_at(v.payload.len() - 1);
        let end = [last[0], right];
        let mut pieces = Vec::new();
        if !start.is_empty() {
            pieces.push(Piece { offset: 0, payload: start, id_add: 0, ends: false });
        }
        pieces.push(Piece { offset: start.len() as i32, payload: &end, id_add: 1, ends: true });
        pieces.iter().map(|p| inject::build_piece(pkt, p).ok()).collect()
    }

    /// `Overlap` may put its decoy in front of `v` only when that is the very start of the
    /// connection. Otherwise it only cuts.
    fn strategy_at(&self, p: &Prepared, key: &FlowKey, v: &inject::TcpView<'_>) -> StrategyId {
        if p.strategy == StrategyId::Overlap && self.starts.peek(key) != Some(&v.seq) {
            StrategyId::SplitSni
        } else {
            p.strategy
        }
    }

    fn process_at(&mut self, now: Instant, p: &Prepared, outbound: bool, pkt: &[u8]) -> Outcome {
        let Ok(v) = inject::view(pkt) else {
            return Outcome::Pass;
        };
        if !outbound {
            return self.process_inbound(now, &v, true);
        }
        let key = FlowKey { src: v.src, dst: v.dst, sport: v.sport, dport: v.dport };
        let kept = self.methods.peek(&key).copied().filter(|s| {
            *s != p.strategy && !v.payload.is_empty() && self.is_part_of_hello(&key, &v)
        });
        let own = kept.map(|strategy| Prepared { strategy, ..p.clone() });
        let p = own.as_ref().unwrap_or(p);
        // Before anything else: it ends inside the name, so it hides it already.
        if let Some(list) = self.with_the_right_byte(&key, &v, pkt) {
            return Outcome::Modified(list);
        }
        let mut out = self.process_outbound(now, p, &v, pkt);
        if p.strategy == StrategyId::OverlapReversed && !v.payload.is_empty() {
            self.guard_wrong_byte(&key, &v, pkt, &mut out);
        }
        if matches!(out, Outcome::Modified(_)) {
            self.modified.put(key, now);
            if self.methods.put(key, p.strategy).is_none() {
                self.connections = self.connections.saturating_add(1);
            }
        }
        out
    }

    /// First data segment of an HTTP flow on port 80.
    fn process_http(
        &mut self,
        p: &Prepared,
        key: FlowKey,
        v: &inject::TcpView<'_>,
        pkt: &[u8],
    ) -> Outcome {
        if matches!(self.flows.get(&key), Some(&seq) if seq != v.seq) {
            return Outcome::Pass; // not the first data segment of this flow
        }
        let Some((off, len)) = find_host(v.payload) else {
            return Outcome::Pass;
        };
        let wanted = match p.mode {
            Mode::General => true,
            Mode::Targeted => v
                .payload
                .get(off..off.saturating_add(len))
                .and_then(host_name)
                .is_some_and(|h| decide_set(Mode::Targeted, &p.targets, h) == Decision::Modify),
        };
        if !wanted {
            return Outcome::Pass;
        }
        let ttl = self.ttl_for(p, v.dst, v.dport);
        match plan_http(self.strategy_at(p, &key, v), &p.fake_http, ttl, pkt) {
            Ok(list) => {
                self.flows.put(key, v.seq);
                outcome_of(list, pkt)
            }
            Err(e) => Outcome::Failed(e),
        }
    }

    fn process_outbound(
        &mut self,
        now: Instant,
        p: &Prepared,
        v: &inject::TcpView<'_>,
        pkt: &[u8],
    ) -> Outcome {
        if v.dport != 443 && v.dport != 80 {
            return Outcome::Pass;
        }
        let key = FlowKey {
            src: v.src,
            dst: v.dst,
            sport: v.sport,
            dport: v.dport,
        };
        if v.is_syn() {
            // A new connection on this 5-tuple (port reuse): forget the old hello.
            self.flows.pop(&key);
            self.pending.remove(&key);
            self.names.pop(&key);
            self.methods.pop(&key);
            self.wrong.pop(&key);
            self.sent_to.pop(&key);
            self.starts.put(key, v.seq.wrapping_add(1));
            self.copies.pop(&key);
            self.modified.pop(&key);
            self.retx_counted.pop(&key);
            return Outcome::Pass;
        }
        if v.is_rst() {
            self.pending.remove(&key);
            return Outcome::Pass;
        }
        if v.payload.is_empty() {
            return Outcome::Pass;
        }
        // Paused (auto-select baseline): nothing is rewritten. State cleanup above and hop learning
        // for inbound packets still run.
        if p.paused {
            if v.dport == 443 && is_client_hello(v.payload) {
                if let SniLookup::Found(sni) = find_sni_partial(v.payload) {
                    self.note_host(now, p, v.dst, &sni.host);
                }
            }
            return Outcome::Pass;
        }
        if v.dport == 80 {
            return self.process_http(p, key, v, pkt);
        }
        // Retransmit of a later hello segment we already treated: same treatment.
        if let Some(&cut) = self.handled.get(&(key, v.seq)) {
            // It may be longer than before and hold the name now.
            let name = self.names.peek(&key).filter(|_| cuts_at_sni(p.strategy));
            let cut = name.and_then(|n| n.cut_in(v)).unwrap_or(cut);
            let out = self.apply_segment(p, key, v.seq, pkt, cut);
            if matches!(out, Outcome::Modified(_)) {
                self.note_retransmit(key);
            }
            return out;
        }
        if let Some(out) = self.repeat_with_other_borders(p, key, v, pkt) {
            return out;
        }
        if let Some(out) = self.continue_pending(now, p, key, v.seq, v.payload, pkt) {
            return out;
        }
        if let Some(out) = self.process_retry_hello(now, p, key, v, pkt) {
            return out;
        }
        // A first segment too short to parse (a stack that sends the record header apart): note the
        // flow, so the next segment is joined to it and its host name is found and cut. This
        // segment itself passes; there is nothing to cut in a few bytes. Only a flow that has not
        // been handled yet gets an entry.
        if is_hello_prefix(v.payload) {
            if !self.flows.contains(&key) {
                self.add_pending(now, key, v.seq, v.payload, false, false);
            }
            return Outcome::Pass;
        }
        if !is_client_hello(v.payload) {
            return Outcome::Pass;
        }
        // Only the first few bytes had come before, and now they come again with the rest.
        if self.pending.get(&key).is_some_and(|e| e.seg1_seq == v.seq && e.buf.len() < 9) {
            self.pending.remove(&key);
        }
        let lookup = find_sni_partial(v.payload);
        if lookup == SniLookup::NotHello {
            return Outcome::Pass;
        }
        let first_again = match self.flows.get(&key) {
            Some(&seq) if seq != v.seq => return Outcome::Pass, // not the first data segment
            Some(_) => true,
            None => false,
        };
        // A hello whose start left unchanged stays that way when the start is sent again, even if its
        // address has become known since.
        let began_unchanged = self.pending.get(&key).is_some_and(|e| e.seg1_seq == v.seq && !e.acted)
            || (!first_again && self.names.peek(&key).is_some_and(|n| n.hello == v.seq));
        let decision = match &lookup {
            SniLookup::Found(sni) => {
                self.note_host(now, p, v.dst, &sni.host);
                let decision = decide_set(p.mode, &p.targets, &sni.host);
                if decision == Decision::Modify {
                    self.note_name(p, key, v.seq, sni, v.payload);
                }
                decision
            }
            _ if began_unchanged => Decision::Pass,
            _ if waits_for_name(p.strategy) => {
                self.add_pending(now, key, v.seq, v.payload, false, false);
                Decision::Pass
            }
            // The host is in a later segment. General acts anyway (position-independent cuts,
            // see `split_cuts`), and so does Targeted when the destination is a known target IP;
            // both also treat the later segment that holds the SNI (the entry is registered, so
            // a shared-CDN host that turns out not to be a target lets the rest pass). Targeted
            // with an unknown IP passes this segment and waits for the next one to see the SNI.
            _ if p.mode == Mode::General || self.address_known(now, p, v.dst) => {
                let watch = !cuts_at_sni(p.strategy);
                self.add_pending(now, key, v.seq, v.payload, true, watch);
                Decision::Modify
            }
            _ => {
                self.add_pending(now, key, v.seq, v.payload, false, false);
                Decision::Pass
            }
        };
        if decision == Decision::Pass {
            return Outcome::Pass;
        }
        let ttl = self.ttl_for(p, v.dst, v.dport);
        match plan_actions(self.strategy_at(p, &key, v), &p.fake_hello, ttl, pkt) {
            Ok(list) => {
                self.flows.put(key, v.seq);
                let out = outcome_of(list, pkt);
                if first_again && matches!(out, Outcome::Modified(_)) {
                    self.note_retransmit(key);
                }
                out
            }
            Err(e) => Outcome::Failed(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::tls::find_sni;
    use std::time::Duration;

    // ---- independent packet helpers (share no code with inject.rs) ----

    fn sum16(data: &[u8], mut acc: u64) -> u64 {
        for c in data.chunks(2) {
            acc += u64::from(c[0]) * 256 + u64::from(*c.get(1).unwrap_or(&0));
        }
        acc
    }

    fn folded_ok(mut s: u64) -> bool {
        while s >> 16 != 0 {
            s = (s & 0xFFFF) + (s >> 16);
        }
        s == 0xFFFF
    }

    fn tcp_ok(p: &[u8]) -> bool {
        let v6 = p[0] >> 4 == 6;
        let ihl = if v6 { 40 } else { usize::from(p[0] & 15) * 4 };
        let seg = &p[ihl..];
        let addrs = if v6 { &p[8..40] } else { &p[12..20] };
        folded_ok(sum16(seg, sum16(addrs, 6 + seg.len() as u64)))
    }

    fn ip_ok(p: &[u8]) -> bool {
        p[0] >> 4 == 6 || folded_ok(sum16(&p[..usize::from(p[0] & 15) * 4], 0))
    }

    fn seg_info(p: &[u8]) -> (u32, &[u8], u8, u8) {
        // (seq, payload, ttl, tcp flags)
        let v6 = p[0] >> 4 == 6;
        let ihl = if v6 { 40 } else { usize::from(p[0] & 15) * 4 };
        let thl = usize::from(p[ihl + 12] >> 4) * 4;
        let seq = u32::from_be_bytes(p[ihl + 4..ihl + 8].try_into().unwrap());
        let ttl = if v6 { p[7] } else { p[8] };
        (seq, &p[ihl + thl..], ttl, p[ihl + 13])
    }

    /// IPv4/TCP packet with valid checksums.
    fn mk_v4(payload: &[u8], dport: u16, flags: u8, seq: u32) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0x12,
            0x34,
            0x40,
            0,
            64,
            6,
            0,
            0,
        ];
        p.extend_from_slice(&[192, 168, 1, 10, 93, 184, 216, 34]);
        p.extend_from_slice(&50000u16.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 7, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        fix_v4(&mut p);
        p
    }

    fn fix_v4(p: &mut [u8]) {
        p[10] = 0;
        p[11] = 0;
        p[36] = 0;
        p[37] = 0;
        let c = !fold(sum16(&p[..20], 0));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let seg_len = p.len() - 20;
        let c = !fold(sum16(&p[20..], sum16(&p[12..20], 6 + seg_len as u64)));
        p[36..38].copy_from_slice(&c.to_be_bytes());
    }

    fn fold(mut s: u64) -> u16 {
        while s >> 16 != 0 {
            s = (s & 0xFFFF) + (s >> 16);
        }
        s as u16
    }

    fn mk_v6(payload: &[u8], flags: u8, seq: u32) -> Vec<u8> {
        let plen = 20 + payload.len();
        let mut p = vec![0x60, 0, 0, 0, (plen >> 8) as u8, plen as u8, 6, 64];
        p.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&50000u16.to_be_bytes());
        p.extend_from_slice(&443u16.to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 7, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        let c = !fold(sum16(&p[40..], sum16(&p[8..40], 6 + (p.len() - 40) as u64)));
        p[56..58].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn hello(host: &str) -> Vec<u8> {
        fake_client_hello(host)
    }

    const FAKE: &[u8] = b"\x16\x03\x01\x00\x05\x01FAKE!";

    fn plan(strategy: StrategyId, pkt: &[u8]) -> Vec<Vec<u8>> {
        plan_actions(strategy, FAKE, Some(3), pkt).unwrap()
    }

    fn assert_valid(p: &[u8]) {
        assert!(tcp_ok(p) && ip_ok(p));
    }

    // ---- decide ----

    #[test]
    fn targeted_skips_non_target() {
        let t = ["discord.com".to_string()];
        assert_eq!(decide(Mode::Targeted, &t, "example.com"), Decision::Pass);
        assert_eq!(
            decide(Mode::Targeted, &t, "cdn.discord.com"),
            Decision::Modify
        );
        assert_eq!(decide(Mode::Targeted, &t, "discord.com"), Decision::Modify);
    }

    #[test]
    fn general_mode_modifies_any_sni() {
        let set = SuffixSet::new(&["discord.com"]);
        for host in ["example.org", "discord.com", "", "x.y.z"] {
            assert_eq!(decide_set(Mode::General, &set, host), Decision::Modify);
            assert_eq!(
                decide(Mode::General, &[] as &[&str], host),
                Decision::Modify
            );
        }
        assert_eq!(
            decide_set(Mode::Targeted, &set, "example.org"),
            Decision::Pass
        );
    }

    #[test]
    fn decide_edge_cases() {
        let t = ["Discord.COM", ".discord.gg.", ""];
        assert_eq!(
            decide(Mode::Targeted, &t, "CDN.DISCORD.com"),
            Decision::Modify
        );
        assert_eq!(decide(Mode::Targeted, &t, "discord.com."), Decision::Modify);
        assert_eq!(
            decide(Mode::Targeted, &t, "a.b.discord.gg"),
            Decision::Modify
        );
        // Label boundary: a mere string suffix is not a sub-domain.
        assert_eq!(decide(Mode::Targeted, &t, "notdiscord.com"), Decision::Pass);
        assert_eq!(
            decide(Mode::Targeted, &t, "discord.com.evil.org"),
            Decision::Pass
        );
        assert_eq!(decide(Mode::Targeted, &t, ""), Decision::Pass);
        assert_eq!(decide(Mode::Targeted, &t, "."), Decision::Pass);
        let none: [&str; 0] = [];
        assert_eq!(decide(Mode::Targeted, &none, "discord.com"), Decision::Pass);
        // General acts on everything.
        assert_eq!(
            decide(Mode::General, &none, "example.com"),
            Decision::Modify
        );
        assert_eq!(decide(Mode::General, &t, "whatever.org"), Decision::Modify);
    }

    // ---- plan_actions per strategy ----

    #[test]
    fn split1_two_segments() {
        let h = hello("discord.com");
        let o = mk_v4(&h, 443, 0x18, 1000);
        let out = plan(StrategyId::Split1, &o);
        assert_eq!(out.len(), 2);
        let (s0, p0, ttl0, f0) = seg_info(&out[0]);
        let (s1, p1, ttl1, f1) = seg_info(&out[1]);
        assert_eq!((s0, p0.len()), (1000, 1));
        assert_eq!((s1, p1.len()), (1001, h.len() - 1));
        assert_eq!((ttl0, ttl1), (64, 64));
        assert_eq!(f0 & 0x08, 0, "PSH only on the last segment");
        assert_eq!(f1 & 0x08, 0x08);
        assert_eq!([p0, p1].concat(), h);
        out.iter().for_each(|p| assert_valid(p));
    }

    #[test]
    fn split_sni_cuts_inside_the_host() {
        let h = hello("discord.com");
        let sni = find_sni(&h).unwrap();
        let o = mk_v4(&h, 443, 0x18, 7);
        let out = plan(StrategyId::SplitSni, &o);
        assert_eq!(out.len(), 2);
        let (s0, p0, _, _) = seg_info(&out[0]);
        let (s1, p1, _, _) = seg_info(&out[1]);
        assert!(
            p0.len() > sni.offset && p0.len() < sni.offset + sni.len,
            "cut inside SNI"
        );
        assert_eq!((s0, s1), (7, 7 + p0.len() as u32));
        assert_eq!([p0, p1].concat(), h);
        out.iter().for_each(|p| assert_valid(p));
    }

    #[test]
    fn disorder_sends_later_part_first() {
        let h = hello("discord.com");
        let o = mk_v4(&h, 443, 0x18, 0xFFFF_FF00);
        let out = plan(StrategyId::Disorder, &o);
        assert_eq!(out.len(), 2);
        let (s0, p0, _, _) = seg_info(&out[0]);
        let (s1, p1, _, _) = seg_info(&out[1]);
        assert_eq!(s1, 0xFFFF_FF00);
        assert_eq!(s0, s1.wrapping_add(p1.len() as u32));
        assert_eq!([p1, p0].concat(), h);
        out.iter().for_each(|p| assert_valid(p));
    }

    #[test]
    fn fake_bad_sum_sends_broken_decoy_then_original() {
        let h = hello("discord.com");
        let o = mk_v4(&h, 443, 0x19, 500);
        let out = plan(StrategyId::FakeBadSum, &o);
        assert_eq!(out.len(), 2);
        let (seq, payload, ttl, flags) = seg_info(&out[0]);
        assert_eq!((seq, payload, ttl), (500, FAKE, 64));
        assert_eq!(flags & 0x09, 0, "decoy has no FIN/PSH");
        assert!(!tcp_ok(&out[0]), "TCP checksum must be broken");
        assert!(ip_ok(&out[0]), "IP checksum stays valid");
        assert_eq!(out[1], o, "original goes out unchanged, last");
    }

    #[test]
    fn fake_ttl_sends_short_lived_decoy_then_original() {
        let h = hello("discord.com");
        let o = mk_v4(&h, 443, 0x18, 500);
        let out = plan(StrategyId::FakeTtl, &o);
        assert_eq!(out.len(), 2);
        let (seq, payload, ttl, flags) = seg_info(&out[0]);
        assert_eq!((seq, payload, ttl), (500, FAKE, 3));
        assert_eq!(flags & 0x09, 0);
        assert_valid(&out[0]);
        assert_eq!(out[1], o);
    }

    #[test]
    fn fake_ttl_split_sends_decoy_then_two_segments() {
        let h = hello("discord.com");
        let o = mk_v4(&h, 443, 0x18, 500);
        let out = plan(StrategyId::FakeTtlSplit, &o);
        assert_eq!(out.len(), 3);
        assert_eq!(seg_info(&out[0]).2, 3);
        assert_valid(&out[0]);
        let (s1, p1, ttl1, _) = seg_info(&out[1]);
        let (s2, p2, ttl2, _) = seg_info(&out[2]);
        assert_eq!((s1, ttl1, ttl2), (500, 64, 64));
        assert_eq!(s2, 500 + p1.len() as u32);
        assert_eq!([p1, p2].concat(), h);
        assert_valid(&out[1]);
        assert_valid(&out[2]);
    }

    #[test]
    fn strategies_work_on_ipv6() {
        let h = hello("discord.com");
        let o = mk_v6(&h, 0x18, 42);
        assert!(tcp_ok(&o));
        for s in [
            StrategyId::Split1,
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeTtl,
            StrategyId::FakeBadSum,
            StrategyId::FakeTtlSplit,
        ] {
            let out = plan(s, &o);
            assert!(out.len() >= 2, "{s}");
            for p in &out {
                assert_eq!(
                    usize::from(u16::from_be_bytes([p[4], p[5]])),
                    p.len() - 40,
                    "{s}"
                );
                let broken_decoy = s == StrategyId::FakeBadSum && p != &o;
                assert_eq!(tcp_ok(p), !broken_decoy, "{s}");
            }
        }
        assert_eq!(
            seg_info(&plan(StrategyId::FakeTtl, &o)[0]).2,
            3,
            "hop limit"
        );
    }

    #[test]
    fn plan_rejects_non_hello_and_garbage() {
        let o = mk_v4(b"GET / HTTP/1.1\r\n\r\n", 443, 0x18, 1);
        assert_eq!(
            plan_actions(StrategyId::Split1, FAKE, Some(3), &o),
            Err(PlanError::NotClientHello)
        );
        assert!(plan_actions(StrategyId::Split1, FAKE, Some(3), &[]).is_err());
        assert!(plan_actions(StrategyId::Split1, FAKE, Some(3), &[0x45; 7]).is_err());
    }

    // ---- Processor ----

    fn prepared(strategy: StrategyId, mode: Mode, targets: &[&str]) -> Prepared {
        Prepared::new(&EngineOptions {
            strategy,
            mode,
            targets: targets.iter().map(|s| s.to_string()).collect(),
            ..EngineOptions::default()
        })
    }

    #[test]
    fn processor_modifies_first_hello_and_retransmit_only() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = hello("cdn.discord.com");
        let first = mk_v4(&h, 443, 0x18, 100);
        let a = pr.process(&p, true, &first);
        assert!(matches!(&a, Outcome::Modified(v) if v.len() == 2));
        // Retransmit: same flow and seq, same treatment.
        assert_eq!(pr.process(&p, true, &first), a);
        // Same flow, different seq: the answer to a HelloRetryRequest names the host in clear text
        // again, so it gets the same treatment.
        let later = mk_v4(&h, 443, 0x18, 100 + h.len() as u32);
        let b = pr.process(&p, true, &later);
        assert!(matches!(&b, Outcome::Modified(v) if v.len() == 2));
        assert_eq!(pr.process(&p, true, &later), b);
        // The original hello is still treated identically afterwards.
        assert_eq!(pr.process(&p, true, &first), a);
    }

    #[test]
    fn processor_passes_everything_else() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let h = hello("example.com");
        let ok = mk_v4(&h, 443, 0x18, 1);
        assert!(matches!(pr.process(&p, true, &ok), Outcome::Modified(_)));
        // Inbound, port 80, other ports.
        assert_eq!(pr.process(&p, false, &ok), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &mk_v4(&h, 80, 0x18, 2)), Outcome::Pass);
        assert_eq!(
            pr.process(&p, true, &mk_v4(&h, 8443, 0x18, 2)),
            Outcome::Pass
        );
        // SYN / RST even when they (oddly) carry a hello-looking payload.
        assert_eq!(
            pr.process(&p, true, &mk_v4(&h, 443, 0x02, 3)),
            Outcome::Pass
        );
        assert_eq!(
            pr.process(&p, true, &mk_v4(&h, 443, 0x04, 4)),
            Outcome::Pass
        );
        // Pure ACK, non-TLS data, truncated hello, garbage.
        assert_eq!(
            pr.process(&p, true, &mk_v4(&[], 443, 0x10, 5)),
            Outcome::Pass
        );
        assert_eq!(
            pr.process(&p, true, &mk_v4(b"hello world", 443, 0x18, 6)),
            Outcome::Pass
        );
        assert_eq!(
            pr.process(&p, true, &mk_v4(&h[..8], 443, 0x18, 7)),
            Outcome::Pass
        );
        assert_eq!(pr.process(&p, true, &[]), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &[0xff; 64]), Outcome::Pass);
        let mut chopped = ok.clone();
        chopped.truncate(30);
        assert_eq!(pr.process(&p, true, &chopped), Outcome::Pass);
    }

    #[test]
    fn processor_port_reuse_after_syn_is_handled_again() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let h = hello("example.com");
        let first = mk_v4(&h, 443, 0x18, 1000);
        assert!(matches!(pr.process(&p, true, &first), Outcome::Modified(_)));
        // Same 5-tuple, new connection: SYN, then a hello with a different ISN.
        let syn = mk_v4(&[], 443, 0x02, 5000);
        assert_eq!(pr.process(&p, true, &syn), Outcome::Pass);
        let reused = mk_v4(&h, 443, 0x18, 5001);
        assert!(matches!(
            pr.process(&p, true, &reused),
            Outcome::Modified(_)
        ));
    }

    #[test]
    fn processor_targeted_leaves_other_hosts_alone() {
        let p = prepared(StrategyId::Disorder, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let other = mk_v4(&hello("example.com"), 443, 0x18, 1);
        assert_eq!(pr.process(&p, true, &other), Outcome::Pass);
        let target = mk_v4(&hello("discord.com"), 443, 0x18, 1);
        assert!(matches!(
            pr.process(&p, true, &target),
            Outcome::Modified(_)
        ));
    }

    #[test]
    fn paused_passes_everything_and_resumes() {
        let mut opts = EngineOptions {
            strategy: StrategyId::SplitSni,
            mode: Mode::General,
            ..EngineOptions::default()
        };
        let mut pr = Processor::new();
        let h = mk_v4(&hello("discord.com"), 443, 0x18, 1);
        assert!(matches!(
            pr.process(&Prepared::new(&opts), true, &h),
            Outcome::Modified(_)
        ));
        opts.paused = true;
        let paused = Prepared::new(&opts);
        let h2 = mk_v4(&hello("discord.com"), 443, 0x18, 5000);
        assert_eq!(pr.process(&paused, true, &h2), Outcome::Pass);
        // Retransmit of the hello handled before the pause is not touched either.
        assert_eq!(pr.process(&paused, true, &h), Outcome::Pass);
        let http = mk_v4(b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n", 80, 0x18, 9);
        assert_eq!(pr.process(&paused, true, &http), Outcome::Pass);
        // Hot swap back: the next new flow is modified again.
        opts.paused = false;
        // A new connection on the same 5-tuple (SYN), then its hello.
        assert_eq!(
            pr.process(&Prepared::new(&opts), true, &mk_v4(&[], 443, 0x02, 8999)),
            Outcome::Pass
        );
        let h3 = mk_v4(&hello("discord.com"), 443, 0x18, 9000);
        assert!(matches!(
            pr.process(&Prepared::new(&opts), true, &h3),
            Outcome::Modified(_)
        ));
        assert!(!EngineOptions::default().paused);
    }

    #[test]
    fn processor_flow_cache_is_bounded() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let h = hello("example.com");
        for i in 0..(FLOW_CACHE as u32 + 500) {
            let mut o = mk_v4(&h, 443, 0x18, i);
            o[20..22].copy_from_slice(&(1024 + (i % 60000) as u16).to_be_bytes());
            o[16..18].copy_from_slice(&((i >> 16) as u16).to_be_bytes());
            fix_v4(&mut o);
            assert!(matches!(pr.process(&p, true, &o), Outcome::Modified(_)));
        }
        assert!(pr.flows.len() <= FLOW_CACHE);
    }

    // ---- multi-segment ClientHello ----

    use crate::proto::tls::big_hello;

    /// (first segment, second segment) of a big hello split at 1460 payload bytes.
    fn two_segments(h: &[u8], seq: u32) -> (Vec<u8>, Vec<u8>) {
        (
            mk_v4(&h[..1460], 443, 0x10, seq),
            mk_v4(&h[1460..], 443, 0x18, seq + 1460),
        )
    }

    fn straddling_hello() -> Vec<u8> {
        let o = find_sni(&big_hello("discord.com", false, 0)).unwrap();
        big_hello("discord.com", false, 1460 - (o.offset + o.len / 2))
    }

    #[test]
    fn multi_segment_targeted_sni_found_modifies_inside_segment() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", true, 0);
        let (s1, s2) = two_segments(&h, 1000);
        let Outcome::Modified(out) = pr.process(&p, true, &s1) else {
            panic!("expected Modified");
        };
        assert_eq!(out.len(), 2);
        let sni = find_sni(&h).unwrap();
        let (_, p0, _, _) = seg_info(&out[0]);
        let (_, p1, _, _) = seg_info(&out[1]);
        assert!(p0.len() > sni.offset && p0.len() < sni.offset + sni.len);
        assert_eq!([p0, p1].concat(), &h[..1460]);
        out.iter().for_each(|p| assert_valid(p));
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
    }

    #[test]
    fn multi_segment_targeted_sni_not_in_segment_passes_segment_one() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        for h in [big_hello("discord.com", false, 200), straddling_hello()] {
            let mut pr = Processor::new();
            let (s1, s2) = two_segments(&h, 1000);
            assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
            assert!(
                matches!(pr.process(&p, true, &s2), Outcome::Modified(_)),
                "segment 2 is where the SNI becomes visible"
            );
        }
    }

    #[test]
    fn multi_segment_general_not_in_segment_falls_back_inside_segment() {
        for strategy in [
            StrategyId::Split1,
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeBadSum,
            StrategyId::FakeTtl,
            StrategyId::FakeTtlSplit,
        ] {
            let p = prepared(strategy, Mode::General, &[]);
            for h in [big_hello("discord.com", false, 200), straddling_hello()] {
                let mut pr = Processor::new();
                let (s1, s2) = two_segments(&h, 1000);
                let Outcome::Modified(out) = pr.process(&p, true, &s1) else {
                    panic!("{strategy}: expected Modified");
                };
                out.iter()
                    .filter(|p| strategy != StrategyId::FakeBadSum || *p == &s1)
                    .for_each(|p| assert_valid(p));
                // Every emitted payload byte lies inside segment 1's sequence range.
                let mut data: Vec<(u32, Vec<u8>)> = out
                    .iter()
                    .filter(|p| *p != &s1 && seg_info(p).2 == 64)
                    .map(|p| (seg_info(p).0, seg_info(p).1.to_vec()))
                    .collect();
                if matches!(strategy, StrategyId::FakeBadSum | StrategyId::FakeTtl) {
                    assert_eq!(out.len(), 2);
                    assert_eq!(out[1], s1);
                } else {
                    assert!(data.len() >= 2, "{strategy}");
                    data.sort_by_key(|(s, _)| *s);
                    assert_eq!(data[0].1.len(), 1, "{strategy}: cut at byte 1");
                    let joined: Vec<u8> = data.iter().flat_map(|(_, d)| d.clone()).collect();
                    assert_eq!(joined, &h[..1460], "{strategy}");
                }
                let expect_modified = cuts_at_sni(strategy);
                assert_eq!(
                    matches!(pr.process(&p, true, &s2), Outcome::Modified(_)),
                    expect_modified,
                    "{strategy}: segment 2 is cut only by the SNI strategies"
                );
            }
        }
    }

    #[test]
    fn multi_segment_retransmit_of_first_segment_is_treated_the_same() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        let a = pr.process(&p, true, &s1);
        assert!(matches!(a, Outcome::Modified(_)));
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &s1), a);
    }

    // ---- targeted multi-segment hello: segment-2 path ----

    fn dst_ip() -> IpAddr {
        "93.184.216.34".parse().unwrap()
    }

    fn with_sport(mut p: Vec<u8>, sport: u16) -> Vec<u8> {
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        fix_v4(&mut p);
        p
    }

    /// Cut position inside segment 2 produced for `strategy` (the later-in-stream half).
    fn seg2_parts(out: &[Vec<u8>], seg2: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let mut d: Vec<(u32, Vec<u8>)> = out
            .iter()
            .filter(|p| seg_info(p).2 == 64 && *p != seg2 || *p == seg2)
            .map(|p| (seg_info(p).0, seg_info(p).1.to_vec()))
            .collect();
        d.sort_by_key(|(s, _)| *s);
        d
    }

    #[test]
    fn targeted_sni_in_segment_two_cuts_inside_sni() {
        let h = big_hello("discord.com", false, 200);
        let sni = find_sni(&h).unwrap();
        assert!(sni.offset >= 1460, "test premise: SNI wholly in segment 2");
        for strategy in [
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeTtlSplit,
        ] {
            let p = prepared(strategy, Mode::Targeted, &["discord.com"]);
            let mut pr = Processor::new();
            let (s1, s2) = two_segments(&h, 1000);
            assert_eq!(pr.process(&p, true, &s1), Outcome::Pass, "{strategy}");
            let Outcome::Modified(out) = pr.process(&p, true, &s2) else {
                panic!("{strategy}: expected Modified");
            };
            out.iter().for_each(|p| assert_valid(p));
            let parts: Vec<_> = out
                .iter()
                .filter(|p| seg_info(p).2 == 64)
                .map(|p| (seg_info(p).0, seg_info(p).1.to_vec()))
                .collect();
            let mut sorted = parts.clone();
            sorted.sort_by_key(|(s, _)| *s);
            assert_eq!(sorted.len(), 2, "{strategy}");
            assert_eq!(sorted[0].0, 1000 + 1460, "{strategy}");
            let cut = sorted[0].1.len();
            assert!(
                cut > sni.offset - 1460 && cut < sni.offset - 1460 + sni.len,
                "{strategy}: cut {cut} inside SNI"
            );
            let joined: Vec<u8> = sorted.iter().flat_map(|(_, d)| d.clone()).collect();
            assert_eq!(joined, &h[1460..], "{strategy}");
            if strategy == StrategyId::Disorder {
                assert!(parts[0].0 > parts[1].0, "later part sent first");
            }
            if strategy == StrategyId::FakeTtlSplit {
                assert_eq!(seg_info(&out[0]).2, 3, "decoy first");
                assert_eq!(seg_info(&out[0]).1.len(), h.len() - 1460);
                assert_eq!(seg_info(&out[0]).0, 1000 + 1460);
            }
        }
    }

    #[test]
    fn targeted_straddling_sni_cuts_segment_two_at_byte_one() {
        let h = straddling_hello();
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let (s1, s2) = two_segments(&h, 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        let Outcome::Modified(out) = pr.process(&p, true, &s2) else {
            panic!("expected Modified");
        };
        assert_eq!(out.len(), 2);
        assert_eq!(seg_info(&out[0]).1.len(), 1);
        assert_eq!(seg_info(&out[0]).0, 2460);
        assert_eq!(
            [seg_info(&out[0]).1, seg_info(&out[1]).1].concat(),
            &h[1460..]
        );
    }

    #[test]
    fn targeted_split1_and_fakes_on_segment_two() {
        let h = big_hello("discord.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        let seg2_len = h.len() - 1460;
        for strategy in [
            StrategyId::Split1,
            StrategyId::FakeBadSum,
            StrategyId::FakeTtl,
        ] {
            let p = prepared(strategy, Mode::Targeted, &["discord.com"]);
            let mut pr = Processor::new();
            assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
            let Outcome::Modified(out) = pr.process(&p, true, &s2) else {
                panic!("{strategy}: expected Modified");
            };
            if strategy == StrategyId::Split1 {
                assert_eq!(out.len(), 2);
                assert_eq!(seg_info(&out[0]).1.len(), 1);
            } else {
                assert_eq!(out.len(), 2);
                assert_eq!(out[1], s2, "original last");
                let (seq, payload, ttl, _) = seg_info(&out[0]);
                assert_eq!((seq, payload.len()), (2460, seg2_len));
                assert_eq!(tcp_ok(&out[0]), strategy == StrategyId::FakeTtl);
                assert_eq!(
                    ttl,
                    if strategy == StrategyId::FakeTtl {
                        3
                    } else {
                        64
                    }
                );
            }
        }
    }

    #[test]
    fn targeted_target_ip_in_set_modifies_segment_one() {
        let ips = TargetIps::new();
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::with_target_ips(ips.clone());
        let h = big_hello("discord.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        ips.insert(dst_ip(), Duration::from_secs(60));
        let Outcome::Modified(out) = pr.process(&p, true, &s1) else {
            panic!("expected Modified");
        };
        assert_eq!(out.len(), 2);
        assert_eq!(seg_info(&out[0]).1.len(), 1, "SNI-less cut at byte 1");
        // This used to be `Pass`, which left the whole host name in segment 2 for any DPI
        // that reads every segment. The entry registered with segment 1 now makes segment 2, which
        // holds the SNI, get the same cut inside the name as in General mode.
        let Outcome::Modified(second) = pr.process(&p, true, &s2) else {
            panic!("segment 2 holds the SNI and must be cut");
        };
        let sni = find_sni(&h).unwrap();
        let cut = seg2_parts(&second, &s2)
            .iter()
            .map(|(_, d)| d.len())
            .min()
            .unwrap();
        assert!(cut > sni.offset - 1460 && cut < sni.offset - 1460 + sni.len);
        assert!(pr.pending.is_empty());
    }

    #[test]
    fn expired_target_ip_is_not_used() {
        let ips = TargetIps::new();
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::with_target_ips(ips.clone());
        let now = Instant::now();
        ips.insert_at(now, dst_ip(), Duration::from_secs(1));
        let (s1, _) = two_segments(&big_hello("discord.com", false, 200), 1000);
        let later = now + Duration::from_secs(2);
        assert_eq!(pr.process_at(later, &p, true, &s1), Outcome::Pass);
    }

    #[test]
    fn shared_target_ip_waits_for_the_actual_sni() {
        let ips = TargetIps::new();
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        ips.insert(dst_ip(), Duration::from_secs(60));
        ips.observe_other(dst_ip(), Duration::from_secs(60));
        let mut pr = Processor::with_target_ips(ips.clone());
        let (s1, s2) = two_segments(&big_hello("example.com", false, 200), 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
        let mut pr = Processor::with_target_ips(ips);
        let (s1, s2) = two_segments(&big_hello("discord.com", false, 200), 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert!(matches!(pr.process(&p, true, &s2), Outcome::Modified(_)));
    }

    #[test]
    fn targeted_non_target_host_in_segment_two_passes_both() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("example.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
        assert!(pr.pending.is_empty(), "entry cleared");
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass, "retransmit too");
    }

    #[test]
    fn retransmit_of_segment_two_gets_the_same_treatment() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        let a = pr.process(&p, true, &s2);
        assert!(matches!(a, Outcome::Modified(_)));
        assert_eq!(pr.process(&p, true, &s2), a);
        assert_eq!(
            pr.process(&p, true, &s1),
            Outcome::Pass,
            "seg 1 stays passed"
        );
        assert_eq!(pr.process(&p, true, &s2), a);
    }

    #[test]
    fn segment_one_retransmit_keeps_pending_entry() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let (s1, s2) = two_segments(&big_hello("discord.com", false, 200), 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert_eq!(pr.pending.len(), 1);
        assert!(matches!(pr.process(&p, true, &s2), Outcome::Modified(_)));
    }

    #[test]
    fn out_of_order_segment_two_is_not_treated() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", false, 200);
        let (s1, _) = two_segments(&h, 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        let gap = mk_v4(&h[1460..], 443, 0x18, 1000 + 1460 + 5);
        assert_eq!(pr.process(&p, true, &gap), Outcome::Pass);
    }

    #[test]
    fn pending_expires_after_ttl() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let (s1, s2) = two_segments(&big_hello("discord.com", false, 200), 1000);
        let t0 = Instant::now();
        assert_eq!(pr.process_at(t0, &p, true, &s1), Outcome::Pass);
        let late = t0 + PENDING_TTL + Duration::from_millis(1);
        assert_eq!(pr.process_at(late, &p, true, &s2), Outcome::Pass);
        assert!(pr.pending.is_empty());
        // Just inside the window it still works.
        let mut pr = Processor::new();
        pr.process_at(t0, &p, true, &s1);
        let ok = t0 + PENDING_TTL - Duration::from_millis(1);
        assert!(matches!(
            pr.process_at(ok, &p, true, &s2),
            Outcome::Modified(_)
        ));
    }

    #[test]
    fn pending_is_bounded_and_evicts_oldest() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", false, 200);
        let t0 = Instant::now();
        let total = MAX_PENDING_FLOWS + 50;
        for i in 0..total {
            let (s1, _) = two_segments(&h, 1000);
            let s1 = with_sport(s1, 2000 + i as u16);
            let t = t0 + Duration::from_micros(i as u64);
            assert_eq!(pr.process_at(t, &p, true, &s1), Outcome::Pass);
            assert!(pr.pending.len() <= MAX_PENDING_FLOWS);
        }
        assert_eq!(pr.pending.len(), MAX_PENDING_FLOWS);
        let t = t0 + Duration::from_secs(1);
        let (_, s2) = two_segments(&h, 1000);
        let oldest = with_sport(s2.clone(), 2000);
        let newest = with_sport(s2, 2000 + total as u16 - 1);
        assert_eq!(
            pr.process_at(t, &p, true, &oldest),
            Outcome::Pass,
            "evicted"
        );
        assert!(matches!(
            pr.process_at(t, &p, true, &newest),
            Outcome::Modified(_)
        ));
    }

    #[test]
    fn full_pending_purges_expired_before_evicting() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", false, 200);
        let t0 = Instant::now();
        let (s1, s2) = two_segments(&h, 1000);
        for i in 0..MAX_PENDING_FLOWS {
            let t = t0 + Duration::from_micros(i as u64);
            pr.process_at(t, &p, true, &with_sport(s1.clone(), 2000 + i as u16));
        }
        // Everything is now older than the TTL except the new entry.
        let late = t0 + PENDING_TTL + Duration::from_secs(1);
        pr.process_at(late, &p, true, &with_sport(s1.clone(), 60000));
        assert_eq!(pr.pending.len(), 1);
        assert!(matches!(
            pr.process_at(late, &p, true, &with_sport(s2, 60000)),
            Outcome::Modified(_)
        ));
    }

    #[test]
    fn oversized_pending_is_dropped() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let (s1, _) = two_segments(&big_hello("discord.com", false, 200), 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        let huge = mk_v4(&vec![0u8; MAX_PENDING_BYTES], 443, 0x18, 1000 + 1460);
        assert_eq!(pr.process(&p, true, &huge), Outcome::Pass);
        assert!(pr.pending.is_empty());
    }

    #[test]
    fn three_segment_hello_is_found_in_segment_three() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let h = big_hello("discord.com", false, 1700);
        let sni = find_sni(&h).unwrap();
        assert!(sni.offset >= 2920, "premise: SNI in segment 3");
        let s1 = mk_v4(&h[..1460], 443, 0x10, 1000);
        let s2 = mk_v4(&h[1460..2920], 443, 0x10, 2460);
        let s3 = mk_v4(&h[2920..], 443, 0x18, 3920);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
        let Outcome::Modified(out) = pr.process(&p, true, &s3) else {
            panic!("expected Modified");
        };
        let cut = seg_info(&out[0]).1.len();
        assert!(cut > sni.offset - 2920 && cut < sni.offset - 2920 + sni.len);
    }

    #[test]
    fn general_also_cuts_segment_two_at_the_sni() {
        let h = big_hello("discord.com", false, 200);
        let sni = find_sni(&h).unwrap();
        for strategy in [
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeTtlSplit,
        ] {
            let p = prepared(strategy, Mode::General, &[]);
            let mut pr = Processor::new();
            let (s1, s2) = two_segments(&h, 1000);
            let Outcome::Modified(first) = pr.process(&p, true, &s1) else {
                panic!("{strategy}: segment 1 stays modified");
            };
            assert!(first.len() >= 2);
            let Outcome::Modified(out) = pr.process(&p, true, &s2) else {
                panic!("{strategy}: segment 2 modified");
            };
            let parts = seg2_parts(&out, &s2);
            let data: Vec<_> = parts
                .iter()
                .filter(|(_, d)| d.len() < h.len() - 1460)
                .collect();
            assert!(!data.is_empty());
            let cut = data.iter().map(|(_, d)| d.len()).min().unwrap();
            assert!(
                cut > sni.offset - 1460 && cut < sni.offset - 1460 + sni.len,
                "{strategy}: cut {cut}"
            );
        }
        // Split1 and fakes keep part 1's behaviour: segment 2 is untouched.
        for strategy in [
            StrategyId::Split1,
            StrategyId::FakeTtl,
            StrategyId::FakeBadSum,
        ] {
            let p = prepared(strategy, Mode::General, &[]);
            let mut pr = Processor::new();
            let (s1, s2) = two_segments(&h, 1000);
            assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
            assert_eq!(pr.process(&p, true, &s2), Outcome::Pass, "{strategy}");
        }
    }

    #[test]
    fn general_segment_two_retransmit_same_treatment() {
        let p = prepared(StrategyId::SplitSni, Mode::General, &[]);
        let mut pr = Processor::new();
        let (s1, s2) = two_segments(&big_hello("discord.com", false, 200), 1000);
        pr.process(&p, true, &s1);
        let a = pr.process(&p, true, &s2);
        assert!(matches!(a, Outcome::Modified(_)));
        assert_eq!(pr.process(&p, true, &s2), a);
    }

    #[test]
    fn syn_clears_pending() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let (s1, s2) = two_segments(&big_hello("discord.com", false, 200), 1000);
        pr.process(&p, true, &s1);
        assert_eq!(pr.pending.len(), 1);
        pr.process(&p, true, &mk_v4(&[], 443, 0x02, 9));
        assert!(pr.pending.is_empty());
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
    }

    #[test]
    fn fuzz_segment_two_never_panics() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let h = big_hello("discord.com", false, 200);
        let strategies = [
            StrategyId::Split1,
            StrategyId::SplitSni,
            StrategyId::Disorder,
            StrategyId::FakeBadSum,
            StrategyId::FakeTtl,
            StrategyId::FakeTtlSplit,
        ];
        for i in 0..3000u64 {
            let strategy = strategies[(rnd() % 6) as usize];
            let mode = if rnd() % 2 == 0 {
                Mode::Targeted
            } else {
                Mode::General
            };
            let p = prepared(strategy, mode, &["discord.com"]);
            let mut pr = Processor::new();
            let n1 = 1 + (rnd() % 1500) as usize;
            let s1 = mk_v4(&h[..n1.min(h.len())], 443, 0x10, 1000);
            pr.process(&p, true, &s1);
            let len = (rnd() % 1500) as usize;
            let mut data: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
            // Half the runs use real hello bytes with a few corruptions.
            if i % 2 == 0 {
                let end = (n1 + len).min(h.len());
                data = h[n1.min(end)..end].to_vec();
                for _ in 0..(rnd() % 4) {
                    if !data.is_empty() {
                        let k = (rnd() as usize) % data.len();
                        data[k] = rnd() as u8;
                    }
                }
            }
            let seq = if i % 3 == 0 {
                1000 + n1 as u32
            } else {
                rnd() as u32
            };
            let s2 = mk_v4(&data, 443, 0x18, seq);
            let _ = pr.process(&p, true, &s2);
            let _ = pr.process(&p, true, &s2);
            assert!(pr.pending.len() <= MAX_PENDING_FLOWS);
        }
    }

    // ---- hop learning, HTTP, RST-after-hello ----

    const REQ: &[u8] = b"GET /x HTTP/1.1\r\nHost: cdn.discord.com\r\nAccept: */*\r\n\r\n";

    /// Server-to-client packet: the reverse of `mk_v4` / `mk_v6` (addresses and ports swapped).
    fn reverse(mut p: Vec<u8>, flags: u8, ttl: u8, sport: u16) -> Vec<u8> {
        let (ip, ttl_at) = if p[0] >> 4 == 6 {
            let (a, b) = (p[8..24].to_vec(), p[24..40].to_vec());
            p[8..24].copy_from_slice(&b);
            p[24..40].copy_from_slice(&a);
            (40, 7)
        } else {
            let (a, b) = (p[12..16].to_vec(), p[16..20].to_vec());
            p[12..16].copy_from_slice(&b);
            p[16..20].copy_from_slice(&a);
            (20, 8)
        };
        p[ip..ip + 2].copy_from_slice(&sport.to_be_bytes());
        p[ip + 2..ip + 4].copy_from_slice(&50000u16.to_be_bytes());
        p[ip + 13] = flags;
        p[ttl_at] = ttl;
        p
    }

    /// The same answer from port 80.
    fn from_80(mut p: Vec<u8>) -> Vec<u8> {
        p[20..22].copy_from_slice(&80u16.to_be_bytes());
        p
    }

    fn synack(ttl: u8) -> Vec<u8> {
        reverse(mk_v4(&[], 443, 0x12, 0), 0x12, ttl, 443)
    }

    fn rst_in() -> Vec<u8> {
        reverse(mk_v4(&[], 443, 0x04, 0), 0x04, 60, 443)
    }

    #[test]
    fn hops_from_synack_ttl() {
        assert_eq!(hops_from_ttl(116), 12);
        assert_eq!(hops_from_ttl(52), 12);
        assert_eq!(hops_from_ttl(250), 5);
        assert_eq!(hops_from_ttl(64), 0);
        assert_eq!(hops_from_ttl(128), 0);
        assert_eq!(hops_from_ttl(255), 0);
        assert_eq!(hops_from_ttl(65), 63);
        assert_eq!(hops_from_ttl(0), 64);
    }

    #[test]
    fn decoy_ttl_table() {
        // (hops, ttl): the margin grows with the distance (2 + hops / 4), the TTL is at least 3,
        // at most 10, and always below the hop count so the decoy dies before the server.
        for (hops, ttl) in [
            (16, Some(10)), // the 2026-12-19 case: 16 hops from a reply TTL of 48, forward path shorter
            (9, Some(5)),
            (5, Some(3)),
            (4, Some(3)),
            (3, None), // TTL 3 would arrive: no decoy
            (2, None),
            (1, None),
            (0, None),
            (12, Some(7)),
            (30, Some(10)),
            (64, Some(10)),
            (255, Some(10)),
        ] {
            assert_eq!(decoy_ttl(Some(hops)), ttl, "{hops} hops");
        }
        // Unknown hop count: the conservative default (the censor sits close to the user).
        assert_eq!(decoy_ttl(None), Some(DEFAULT_FAKE_TTL));
        assert_eq!(DEFAULT_FAKE_TTL, 3);
    }

    #[test]
    fn decoy_ttl_properties() {
        let mut last = 0u8;
        for hops in 0..=u8::MAX {
            match decoy_ttl(Some(hops)) {
                None => assert!(hops <= 3, "{hops} hops: no decoy although the host is far"),
                Some(t) => {
                    assert!((3..=10).contains(&t), "{hops} hops: ttl {t}");
                    assert!(t < hops, "{hops} hops: ttl {t} would reach the host");
                    assert!(t >= last, "{hops} hops: not monotonic");
                    last = t;
                }
            }
        }
    }

    #[test]
    fn a_near_host_gets_no_decoy_only_the_rest_of_the_strategy() {
        let h = hello("example.com");
        let orig = mk_v4(&h, 443, 0x18, 1);
        let reach = |pr: &mut Processor, p: &Prepared| {
            pr.process(p, false, &synack(62)); // 2 hops
            pr.process(p, true, &orig)
        };
        // fake-ttl alone has nothing left to do: the packet passes untouched, nothing counted.
        let p = prepared(StrategyId::FakeTtl, Mode::General, &[]);
        assert_eq!(reach(&mut Processor::new(), &p), Outcome::Pass);
        // fake-ttl-split keeps its split, without the decoy.
        let p = prepared(StrategyId::FakeTtlSplit, Mode::General, &[]);
        let Outcome::Modified(v) = reach(&mut Processor::new(), &p) else {
            panic!("not modified")
        };
        assert_eq!(v.len(), 2);
        assert_eq!([seg_info(&v[0]).1, seg_info(&v[1]).1].concat(), h);
        assert!(
            v.iter().all(|x| seg_info(x).2 == 64),
            "every piece is a real segment"
        );
        // fake-bad-sum has no TTL: unchanged.
        let p = prepared(StrategyId::FakeBadSum, Mode::General, &[]);
        let Outcome::Modified(v) = reach(&mut Processor::new(), &p) else {
            panic!("not modified")
        };
        assert_eq!(v.len(), 2);
        // A far host (12 hops) gets the conservative decoy.
        let p = prepared(StrategyId::FakeTtl, Mode::General, &[]);
        let mut pr = Processor::new();
        pr.process(&p, false, &synack(116));
        let Outcome::Modified(v) = pr.process(&p, true, &orig) else {
            panic!("not modified")
        };
        assert_eq!(seg_info(&v[0]).2, 7);
    }

    #[test]
    fn a_near_host_gets_no_http_decoy_either() {
        let h = |s| prepared(s, Mode::General, &[]);
        let mut pr = Processor::new();
        pr.process(&h(StrategyId::FakeTtl), false, &from_80(synack(62)));
        assert_eq!(
            http(&mut pr, &h(StrategyId::FakeTtl), REQ, 5),
            Outcome::Pass
        );
        let mut pr = Processor::new();
        pr.process(&h(StrategyId::FakeTtlSplit), false, &from_80(synack(62)));
        let Outcome::Modified(v) = http(&mut pr, &h(StrategyId::FakeTtlSplit), REQ, 5) else {
            panic!("not modified")
        };
        assert_eq!(v.len(), 2, "the split only");
        assert_eq!([seg_info(&v[0]).1, seg_info(&v[1]).1].concat(), REQ);
    }

    #[test]
    fn a_near_host_gets_no_decoy_for_later_segments_either() {
        // Targeted, SNI in segment 2 of a hello: the decoy of fake-ttl-split is left out too.
        let hello = crate::proto::tls::big_hello("discord.com", false, 200);
        let p = prepared(StrategyId::FakeTtlSplit, Mode::General, &[]);
        let mut pr = Processor::new();
        pr.process(&p, false, &synack(62));
        let segs = segments_of(&hello, Some(1460), 1000);
        let mut out = Vec::new();
        for s in &segs {
            match pr.process(&p, true, s) {
                Outcome::Modified(l) => out.extend(l),
                _ => out.push(s.clone()),
            }
        }
        assert!(
            out.iter().all(|x| seg_info(x).2 == 64),
            "no packet with a short TTL"
        );
        assert_eq!(
            out.iter().map(|x| seg_info(x).1.len()).sum::<usize>(),
            hello.len(),
            "the stream is complete and has no extra bytes"
        );
    }

    #[test]
    fn host_name_strips_port() {
        assert_eq!(host_name(b"a.com"), Some("a.com"));
        assert_eq!(host_name(b"a.com:8080"), Some("a.com"));
        assert_eq!(host_name(b"a.com:"), Some("a.com:"));
        assert_eq!(host_name(b"[::1]:80"), Some("[::1]"));
        assert_eq!(host_name(b"\xff\xfe"), None);
    }

    #[test]
    fn learned_hops_set_fake_ttl_v4() {
        let p = prepared(StrategyId::FakeTtl, Mode::General, &[]);
        let h = hello("example.com");
        // Unknown destination: the default.
        let mut pr = Processor::new();
        let Outcome::Modified(v) = pr.process(&p, true, &mk_v4(&h, 443, 0x18, 1)) else {
            panic!("not modified")
        };
        assert_eq!(seg_info(&v[0]).2, DEFAULT_FAKE_TTL);
        // SYN-ACK TTL 116 = 12 hops: conservative decoy TTL 7, original untouched.
        assert_eq!(pr.process(&p, false, &synack(116)), Outcome::Pass);
        let mut pr2 = Processor::new();
        pr2.process(&p, false, &synack(116));
        let Outcome::Modified(v) = pr2.process(&p, true, &mk_v4(&h, 443, 0x18, 1)) else {
            panic!("not modified")
        };
        assert_eq!(seg_info(&v[0]).2, 7);
        assert_eq!(v[1], mk_v4(&h, 443, 0x18, 1));
    }

    #[test]
    fn learned_hops_apply_to_ipv6_and_split_variant() {
        let p = prepared(StrategyId::FakeTtlSplit, Mode::General, &[]);
        let mut pr = Processor::new();
        pr.process(&p, false, &reverse(mk_v6(&[], 0x12, 0), 0x12, 52, 443));
        let Outcome::Modified(v) = pr.process(&p, true, &mk_v6(&hello("example.com"), 0x18, 1))
        else {
            panic!("not modified")
        };
        assert_eq!(seg_info(&v[0]).2, 7);
    }

    #[test]
    fn hops_are_per_remote_ip_and_bounded() {
        let p = prepared(StrategyId::FakeTtl, Mode::General, &[]);
        let mut pr = Processor::new();
        for i in 0..(HOP_CACHE + 10) {
            let mut s = synack(116);
            s[12..14].copy_from_slice(&(i as u16).to_be_bytes()); // distinct source address
            s[14] = 1;
            pr.process(&p, false, &s);
        }
        assert_eq!(pr.hops.len(), HOP_CACHE);
        // The learned address is not the flow's destination: default TTL.
        let Outcome::Modified(v) = pr.process(&p, true, &mk_v4(&hello("e.com"), 443, 0x18, 1))
        else {
            panic!("not modified")
        };
        assert_eq!(seg_info(&v[0]).2, DEFAULT_FAKE_TTL);
    }

    #[test]
    fn inbound_other_packets_do_not_teach_hops() {
        let p = prepared(StrategyId::FakeTtl, Mode::General, &[]);
        let mut pr = Processor::new();
        // SYN without ACK, data, wrong source port, TTL 0.
        for pkt in [
            reverse(mk_v4(&[], 443, 0x02, 0), 0x02, 116, 443),
            reverse(mk_v4(b"x", 443, 0x18, 0), 0x18, 116, 443),
            reverse(mk_v4(&[], 443, 0x12, 0), 0x12, 116, 8443),
            synack(0),
        ] {
            assert_eq!(pr.process(&p, false, &pkt), Outcome::Pass);
        }
        assert_eq!(pr.hops.len(), 0);
    }

    fn http(pr: &mut Processor, p: &Prepared, payload: &[u8], seq: u32) -> Outcome {
        pr.process(p, true, &mk_v4(payload, 80, 0x18, seq))
    }

    #[test]
    fn http_targeted_splits_inside_host() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let Outcome::Modified(v) = http(&mut pr, &p, REQ, 10) else {
            panic!("not modified")
        };
        assert_eq!(v.len(), 2);
        let (off, _) = find_host(REQ).unwrap();
        let cut = off + name_cut("cdn.discord.com");
        let (s0, p0, _, _) = seg_info(&v[0]);
        let (s1, p1, _, _) = seg_info(&v[1]);
        assert_eq!((s0, p0.len()), (10, cut));
        assert_eq!(s1, 10 + cut as u32);
        assert_eq!([p0, p1].concat(), REQ);
        for x in &v {
            assert_valid(x);
        }
        // Retransmit gets the same treatment.
        assert_eq!(http(&mut pr, &p, REQ, 10), Outcome::Modified(v));
    }

    #[test]
    fn http_targeted_passes_other_hosts_and_non_requests() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let other = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        assert_eq!(http(&mut pr, &p, other, 1), Outcome::Pass);
        assert_eq!(
            http(&mut pr, &p, b"\x16\x03\x01\x00\x05hello", 5),
            Outcome::Pass
        );
        assert_eq!(
            http(&mut pr, &p, b"GET / HTTP/1.1\r\n\r\n", 9),
            Outcome::Pass
        );
        // notdiscord.com is not a sub-domain.
        let nd = b"GET / HTTP/1.1\r\nHost: notdiscord.com\r\n\r\n";
        assert_eq!(http(&mut pr, &p, nd, 20), Outcome::Pass);
    }

    #[test]
    fn http_host_port_is_stripped_for_the_decision() {
        let p = prepared(StrategyId::Split1, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let r = b"GET / HTTP/1.1\r\nHost: discord.com:8080\r\n\r\n";
        let Outcome::Modified(v) = http(&mut pr, &p, r, 1) else {
            panic!("not modified")
        };
        assert_eq!(seg_info(&v[0]).1.len(), 1);
    }

    #[test]
    fn http_fake_strategies_send_decoy_request() {
        let h = |s| prepared(s, Mode::General, &[]);
        let mut pr = Processor::new();
        pr.process(&h(StrategyId::FakeTtl), false, &from_80(synack(116)));
        let Outcome::Modified(v) = http(&mut pr, &h(StrategyId::FakeTtl), REQ, 5) else {
            panic!("not modified")
        };
        let fake = b"GET / HTTP/1.1\r\nHost: www.w3.org\r\n\r\n";
        assert_eq!(v.len(), 2);
        let (s, pl, ttl, _) = seg_info(&v[0]);
        assert_eq!((s, pl, ttl), (5, &fake[..], 7));
        assert_eq!(v[1], mk_v4(REQ, 80, 0x18, 5));
        // Bad checksum variant.
        let mut pr = Processor::new();
        let Outcome::Modified(v) = http(&mut pr, &h(StrategyId::FakeBadSum), REQ, 5) else {
            panic!("not modified")
        };
        assert!(!tcp_ok(&v[0]));
        assert_eq!(v[1], mk_v4(REQ, 80, 0x18, 5));
        // Fake + split: decoy, then the request in two pieces.
        let mut pr = Processor::new();
        let Outcome::Modified(v) = http(&mut pr, &h(StrategyId::FakeTtlSplit), REQ, 5) else {
            panic!("not modified")
        };
        assert_eq!(v.len(), 3);
        assert_eq!(seg_info(&v[0]).2, DEFAULT_FAKE_TTL);
        assert_eq!([seg_info(&v[1]).1, seg_info(&v[2]).1].concat(), REQ);
        // Disorder: later part first.
        let mut pr = Processor::new();
        let Outcome::Modified(v) = http(&mut pr, &h(StrategyId::Disorder), REQ, 5) else {
            panic!("not modified")
        };
        assert!(seg_info(&v[0]).0 > seg_info(&v[1]).0);
    }

    #[test]
    fn http_only_first_data_segment_is_treated() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        assert!(matches!(http(&mut pr, &p, REQ, 1), Outcome::Modified(_)));
        assert_eq!(http(&mut pr, &p, REQ, 1 + REQ.len() as u32), Outcome::Pass);
    }

    fn mark(pr: &mut Processor, p: &Prepared, now: Instant) {
        let o = pr.process_at(now, p, true, &mk_v4(&hello("example.com"), 443, 0x18, 1));
        assert!(matches!(o, Outcome::Modified(_)));
    }

    #[test]
    fn rst_within_window_is_counted_once() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let t0 = Instant::now();
        mark(&mut pr, &p, t0);
        let rst = rst_in();
        let at = |s| t0 + Duration::from_millis(s);
        assert_eq!(pr.process_at(at(2000), &p, false, &rst), Outcome::PassRst);
        // Already counted for this flow.
        assert_eq!(pr.process_at(at(2100), &p, false, &rst), Outcome::Pass);
    }

    #[test]
    fn rst_after_window_or_on_untouched_flow_is_not_counted() {
        let p = prepared(StrategyId::Split1, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let t0 = Instant::now();
        // Untouched flow (target not matched).
        let o = pr.process_at(t0, &p, true, &mk_v4(&hello("example.com"), 443, 0x18, 1));
        assert_eq!(o, Outcome::Pass);
        assert_eq!(pr.process_at(t0, &p, false, &rst_in()), Outcome::Pass);
        // Modified flow, RST too late.
        let g = prepared(StrategyId::Split1, Mode::General, &[]);
        mark(&mut pr, &g, t0);
        let late = t0 + RST_WINDOW + Duration::from_millis(1);
        assert_eq!(pr.process_at(late, &g, false, &rst_in()), Outcome::Pass);
        // RST from a different remote port is another flow.
        mark(&mut pr, &g, t0);
        let other = reverse(mk_v4(&[], 443, 0x04, 0), 0x04, 60, 8443);
        assert_eq!(pr.process_at(t0, &g, false, &other), Outcome::Pass);
    }

    #[test]
    fn syn_forgets_modified_flow_and_table_is_bounded() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let t0 = Instant::now();
        mark(&mut pr, &p, t0);
        pr.process_at(t0, &p, true, &mk_v4(&[], 443, 0x02, 0));
        assert_eq!(pr.process_at(t0, &p, false, &rst_in()), Outcome::Pass);
        for i in 0..(FLOW_CACHE as u32 + 50) {
            let mut pkt = mk_v4(&hello("example.com"), 443, 0x18, 1);
            pkt[20..22].copy_from_slice(&(1000 + i as u16).to_be_bytes());
            pr.process_at(t0, &p, true, &pkt);
        }
        assert_eq!(pr.modified.len(), FLOW_CACHE);
    }

    #[test]
    fn one_byte_segment_two_passes_without_error() {
        let h = big_hello("discord.com", false, 200);
        let p = prepared(StrategyId::SplitSni, Mode::General, &[]);
        let mut pr = Processor::new();
        let s1 = mk_v4(&h[..1460], 443, 0x10, 1000);
        assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
        let s2 = mk_v4(&h[1460..1461], 443, 0x18, 2460);
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
    }

    // ---- counters for the supervisor ----

    #[test]
    fn hello_retransmit_counted_once_per_flow() {
        let p = prepared(StrategyId::SplitSni, Mode::General, &[]);
        let mut pr = Processor::new();
        let first = mk_v4(&hello("example.com"), 443, 0x18, 100);
        assert!(matches!(pr.process(&p, true, &first), Outcome::Modified(_)));
        assert_eq!(
            pr.take_hello_retransmits(),
            0,
            "the first send is no retransmit"
        );
        for _ in 0..3 {
            assert!(matches!(pr.process(&p, true, &first), Outcome::Modified(_)));
        }
        assert_eq!(
            pr.take_hello_retransmits(),
            1,
            "three retransmits, one flow"
        );
        assert_eq!(pr.take_hello_retransmits(), 0, "drained");
        // Another flow counts on its own.
        let other = with_sport(first.clone(), 50001);
        pr.process(&p, true, &other);
        pr.process(&p, true, &other);
        pr.process(&p, true, &other);
        assert_eq!(pr.take_hello_retransmits(), 1);
        // The same 5-tuple after a new SYN is a new connection and counts again.
        pr.process(&p, true, &mk_v4(&[], 443, 0x02, 0));
        pr.process(&p, true, &first);
        pr.process(&p, true, &first);
        assert_eq!(pr.take_hello_retransmits(), 1);
    }

    #[test]
    fn hello_retransmit_of_later_segment_counts_once_with_the_first() {
        let h = big_hello("discord.com", false, 200);
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let (s1, s2) = two_segments(&h, 1000);
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert!(matches!(pr.process(&p, true, &s2), Outcome::Modified(_)));
        assert_eq!(pr.take_hello_retransmits(), 0);
        // Segment 1 was only passed (SNI unknown): retransmitting it does not count.
        assert_eq!(pr.process(&p, true, &s1), Outcome::Pass);
        assert_eq!(pr.take_hello_retransmits(), 0);
        // Retransmitting the modified segment 2 does, once, however often it repeats.
        for _ in 0..3 {
            assert!(matches!(pr.process(&p, true, &s2), Outcome::Modified(_)));
        }
        assert_eq!(pr.take_hello_retransmits(), 1);
    }

    #[test]
    fn untouched_and_paused_retransmits_are_not_counted() {
        let t = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = Processor::new();
        let other = mk_v4(&hello("example.com"), 443, 0x18, 100);
        for _ in 0..4 {
            assert_eq!(pr.process(&t, true, &other), Outcome::Pass);
        }
        let mut g = prepared(StrategyId::SplitSni, Mode::General, &[]);
        g.paused = true;
        let b = mk_v4(&hello("example.com"), 443, 0x18, 200);
        for _ in 0..4 {
            assert_eq!(pr.process(&g, true, &b), Outcome::Pass);
        }
        assert_eq!(pr.take_hello_retransmits(), 0);
    }

    #[test]
    fn impostor_inbound_rst_counted() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        let t0 = Instant::now();
        mark(&mut pr, &p, t0);
        // A DPI's RST arrives flagged impostor: still counted, once.
        let at = |s| t0 + Duration::from_millis(s);
        assert_eq!(
            pr.process_impostor_at(at(500), false, &rst_in()),
            Outcome::PassRst
        );
        assert_eq!(
            pr.process_impostor_at(at(600), false, &rst_in()),
            Outcome::Pass
        );
        // Too late, or no modified flow: not counted.
        mark(&mut pr, &p, t0);
        let late = t0 + RST_WINDOW + Duration::from_millis(1);
        assert_eq!(
            pr.process_impostor_at(late, false, &rst_in()),
            Outcome::Pass
        );
        let mut fresh = Processor::new();
        assert_eq!(
            fresh.process_impostor_at(t0, false, &rst_in()),
            Outcome::Pass
        );
    }

    #[test]
    fn impostor_handling_otherwise_unchanged() {
        let p = prepared(StrategyId::Split1, Mode::General, &[]);
        let mut pr = Processor::new();
        // An impostor outbound hello is never rewritten and starts no flow.
        let hello_pkt = mk_v4(&hello("example.com"), 443, 0x18, 1);
        assert_eq!(pr.process_impostor(true, &hello_pkt), Outcome::Pass);
        assert_eq!(pr.flows.len(), 0);
        // An impostor SYN-ACK teaches no hop count.
        assert_eq!(pr.process_impostor(false, &synack(116)), Outcome::Pass);
        assert_eq!(pr.hops.len(), 0);
        // A real SYN-ACK still does.
        assert_eq!(pr.process(&p, false, &synack(116)), Outcome::Pass);
        assert_eq!(pr.hops.len(), 1);
    }

    // ---- a known target IP also cuts the segment that holds the SNI ----

    const SNI_STRATEGIES: [StrategyId; 3] = [
        StrategyId::SplitSni,
        StrategyId::Disorder,
        StrategyId::FakeTtlSplit,
    ];

    fn known_ip_processor() -> Processor {
        let ips = TargetIps::new();
        ips.insert(dst_ip(), Duration::from_secs(60));
        Processor::with_target_ips(ips)
    }

    /// Feed `segments` in order; the packets that leave the engine (`Pass` keeps the original).
    fn emitted(pr: &mut Processor, p: &Prepared, segments: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for s in segments {
            match pr.process(p, true, s) {
                Outcome::Modified(list) => out.extend(list),
                _ => out.push(s.clone()),
            }
        }
        out
    }

    /// The hello cut into `mss`-sized segments from `seq` on (`None`: one large-send packet).
    fn segments_of(h: &[u8], mss: Option<usize>, seq: u32) -> Vec<Vec<u8>> {
        let m = mss.unwrap_or(h.len());
        let n = h.len().div_ceil(m);
        h.chunks(m)
            .enumerate()
            .map(|(i, c)| {
                mk_v4(
                    c,
                    443,
                    if i + 1 == n { 0x18 } else { 0x10 },
                    seq + (i * m) as u32,
                )
            })
            .collect()
    }

    fn has_name(payload: &[u8], name: &str) -> bool {
        let n = name.as_bytes();
        payload.len() >= n.len() && payload.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
    }

    /// No real (non-decoy, TTL 64) packet holds the complete `name`, and the real payloads
    /// reassemble byte-exactly to `hello` (which starts at `seq`).
    fn assert_stream_safe(out: &[Vec<u8>], hello: &[u8], seq: u32, name: &str, what: &str) {
        let mut real: Vec<(u32, &[u8])> = out
            .iter()
            .filter(|p| seg_info(p).2 == 64)
            .map(|p| (seg_info(p).0, seg_info(p).1))
            .collect();
        for (s, d) in &real {
            assert!(
                !has_name(d, name),
                "{what}: packet at seq {s} holds the whole name"
            );
        }
        real.sort_by_key(|(s, _)| *s);
        let mut joined = Vec::new();
        let mut next = seq;
        for (s, d) in real {
            assert_eq!(s, next, "{what}: gap or overlap in the stream");
            joined.extend_from_slice(d);
            next = next.wrapping_add(d.len() as u32);
        }
        assert_eq!(joined, hello, "{what}: stream not byte-exact");
    }

    /// The bytes a client sends after a HelloRetryRequest: ChangeCipherSpec, then a new hello.
    fn retry_flight(h: &[u8]) -> Vec<u8> {
        let mut v = vec![0x14, 3, 3, 0, 1, 1];
        v.extend_from_slice(h);
        v
    }

    #[test]
    fn second_hello_after_retry_request_never_shows_the_name() {
        let name = "discord.com";
        let hellos = [
            ("small", hello(name)),
            ("large, name in segment 1", big_hello(name, true, 0)),
            ("large, name in segment 2", big_hello(name, false, 200)),
        ];
        for strategy in SNI_STRATEGIES {
            for mode in [Mode::Targeted, Mode::General] {
                for known_ip in [true, false] {
                    for (label, h) in &hellos {
                        for mss in [Some(1460), Some(1400), None] {
                            for with_ccs in [true, false] {
                                let what = format!(
                                    "{strategy} {mode:?} known={known_ip} {label} {mss:?} ccs={with_ccs}"
                                );
                                let p = prepared(strategy, mode, &[name]);
                                let mut pr = if known_ip {
                                    known_ip_processor()
                                } else {
                                    Processor::new()
                                };
                                let mut segs = segments_of(h, mss, 1000);
                                let second = if with_ccs { retry_flight(h) } else { h.clone() };
                                segs.extend(segments_of(&second, mss, 1000 + h.len() as u32));
                                let out = emitted(&mut pr, &p, &segs);
                                let stream: Vec<u8> =
                                    h.iter().chain(second.iter()).copied().collect();
                                assert_stream_safe(&out, &stream, 1000, name, &what);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn second_hello_retransmit_is_treated_alike_and_other_hosts_pass() {
        let h = hello("discord.com");
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = known_ip_processor();
        pr.process(&p, true, &mk_v4(&h, 443, 0x18, 1000));
        let second = mk_v4(&retry_flight(&h), 443, 0x18, 1000 + h.len() as u32);
        let a = pr.process(&p, true, &second);
        assert!(matches!(a, Outcome::Modified(_)));
        assert_eq!(pr.process(&p, true, &second), a);
        // Another site on the same shared address, and data that only starts like a CCS record.
        let o = hello("example.com");
        let mut pr = known_ip_processor();
        pr.process(&p, true, &mk_v4(&o, 443, 0x18, 1000));
        let second = mk_v4(&retry_flight(&o), 443, 0x18, 1000 + o.len() as u32);
        assert_eq!(pr.process(&p, true, &second), Outcome::Pass);
        for junk in [
            &[0x14u8, 3, 3, 0, 1, 1][..],
            &[0x14, 3, 3, 0, 1, 1, 0x17, 3, 3, 0, 9, 1, 2],
        ] {
            assert_eq!(
                pr.process(&p, true, &mk_v4(junk, 443, 0x18, 9000)),
                Outcome::Pass
            );
        }
    }

    #[test]
    fn known_ip_cuts_the_segment_that_holds_the_sni() {
        let h = big_hello("discord.com", false, 200);
        let sni = find_sni(&h).unwrap();
        assert!(sni.offset >= 1460, "premise: SNI wholly in segment 2");
        for strategy in SNI_STRATEGIES {
            let p = prepared(strategy, Mode::Targeted, &["discord.com"]);
            let mut pr = known_ip_processor();
            let (s1, s2) = two_segments(&h, 1000);
            let Outcome::Modified(first) = pr.process(&p, true, &s1) else {
                panic!("{strategy}: segment 1 is acted on at once");
            };
            let Outcome::Modified(second) = pr.process(&p, true, &s2) else {
                panic!("{strategy}: segment 2 holds the SNI and must be cut");
            };
            let parts = seg2_parts(&second, &s2);
            let cut = parts.iter().map(|(_, d)| d.len()).min().unwrap();
            assert!(
                cut > sni.offset - 1460 && cut < sni.offset - 1460 + sni.len,
                "{strategy}: cut {cut} inside the name"
            );
            let all: Vec<Vec<u8>> = first.into_iter().chain(second).collect();
            assert_stream_safe(&all, &h, 1000, "discord.com", &strategy.to_string());
            assert!(pr.pending.is_empty());
        }
    }

    #[test]
    fn known_ip_shared_cdn_host_passes_the_later_segments() {
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut pr = known_ip_processor();
        let h = big_hello("example.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        // Segment 1 was acted on (the host was not known yet), segment 2 shows it is no target.
        assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
        assert!(pr.pending.is_empty(), "entry dropped");
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass, "retransmit too");
    }

    #[test]
    fn name_straddling_the_segment_boundary_is_never_whole_in_a_packet() {
        let probe = find_sni(&big_hello("discord.com", false, 0)).unwrap();
        // Every position of the cut inside (and next to) the 11 byte name.
        for k in 0..=probe.len + 1 {
            let h = big_hello("discord.com", false, 1460 - probe.offset - k + 1);
            for mss in [Some(1460), None] {
                for strategy in SNI_STRATEGIES {
                    for (label, mode, known) in [
                        ("known", Mode::Targeted, true),
                        ("unknown", Mode::Targeted, false),
                        ("general", Mode::General, false),
                    ] {
                        let p = prepared(strategy, mode, &["discord.com"]);
                        let mut pr = if known {
                            known_ip_processor()
                        } else {
                            Processor::new()
                        };
                        let out = emitted(&mut pr, &p, &segments_of(&h, mss, 1000));
                        assert_stream_safe(
                            &out,
                            &h,
                            1000,
                            "discord.com",
                            &format!("{strategy} {label} k={k} mss={mss:?}"),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn hello_over_three_or_more_segments_is_never_whole_in_a_packet() {
        // MSS 600: the 1.8 KB hello needs 3-4 segments, the SNI lands in each of them in turn.
        for pad in (0..1800).step_by(53) {
            let h = big_hello("discord.com", false, if pad < 4 { 0 } else { pad });
            for strategy in SNI_STRATEGIES {
                for (label, mode, known) in [
                    ("known", Mode::Targeted, true),
                    ("unknown", Mode::Targeted, false),
                    ("general", Mode::General, false),
                ] {
                    let p = prepared(strategy, mode, &["discord.com"]);
                    let mut pr = if known {
                        known_ip_processor()
                    } else {
                        Processor::new()
                    };
                    let out = emitted(&mut pr, &p, &segments_of(&h, Some(600), 1000));
                    assert_stream_safe(
                        &out,
                        &h,
                        1000,
                        "discord.com",
                        &format!("{strategy} {label} pad={pad}"),
                    );
                    assert!(
                        pr.pending.is_empty(),
                        "{strategy} {label} pad={pad}: entry left"
                    );
                }
            }
        }
    }

    #[test]
    fn retransmits_get_the_same_treatment() {
        let h = big_hello("discord.com", false, 200);
        for strategy in SNI_STRATEGIES {
            let p = prepared(strategy, Mode::Targeted, &["discord.com"]);
            let (s1, s2) = two_segments(&h, 1000);
            // Retransmit of segment 1 BEFORE segment 2 arrived: the entry survives.
            let mut pr = known_ip_processor();
            let a1 = pr.process(&p, true, &s1);
            assert!(matches!(a1, Outcome::Modified(_)));
            assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
            let a2 = pr.process(&p, true, &s2);
            assert!(matches!(a2, Outcome::Modified(_)), "{strategy}");
            // Retransmits AFTER both were handled: same packets as the first time.
            assert_eq!(pr.process(&p, true, &s2), a2, "{strategy}: segment 2");
            assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
            assert_eq!(pr.process(&p, true, &s2), a2, "{strategy}: segment 2 again");
            // One retransmitted packet covering both segments.
            let both = mk_v4(&h, 443, 0x18, 1000);
            let Outcome::Modified(out) = pr.process(&p, true, &both) else {
                panic!("{strategy}: covering retransmit");
            };
            assert_stream_safe(
                &out,
                &h,
                1000,
                "discord.com",
                &format!("{strategy} covering"),
            );
        }
    }

    #[test]
    fn large_send_packet_is_cut_without_growing_any_piece() {
        let h = big_hello("discord.com", false, 200);
        let orig = mk_v4(&h, 443, 0x18, 1000);
        for strategy in SNI_STRATEGIES {
            for (label, mode, known) in [
                ("known", Mode::Targeted, true),
                ("unknown", Mode::Targeted, false),
                ("general", Mode::General, false),
            ] {
                let p = prepared(strategy, mode, &["discord.com"]);
                let mut pr = if known {
                    known_ip_processor()
                } else {
                    Processor::new()
                };
                let Outcome::Modified(out) = pr.process(&p, true, &orig) else {
                    panic!("{strategy} {label}");
                };
                // No piece is larger than the packet WinDivert gave us (so none exceeds what the
                // stack/NIC was already going to segment), and every packet is valid.
                for q in &out {
                    assert!(q.len() <= orig.len(), "{strategy} {label}");
                    assert_valid(q);
                }
                assert_stream_safe(
                    &out,
                    &h,
                    1000,
                    "discord.com",
                    &format!("{strategy} {label}"),
                );
            }
        }
    }

    #[test]
    fn segments_do_not_wait_for_an_ack_and_reordering_is_not_made_worse() {
        let h = big_hello("discord.com", false, 200);
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let (s1, s2) = two_segments(&h, 1000);
        // Back to back, with an unrelated inbound ACK between them (no ACK of segment 1 needed).
        let mut pr = known_ip_processor();
        assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
        assert_eq!(pr.process(&p, false, &synack(64)), Outcome::Pass);
        assert!(matches!(pr.process(&p, true, &s2), Outcome::Modified(_)));
        // Segment 2 captured BEFORE segment 1 (the stack does not do this to its own first
        // transmission): it passes (nothing is known yet), and its retransmit is still treated.
        let mut pr = known_ip_processor();
        assert_eq!(pr.process(&p, true, &s2), Outcome::Pass);
        assert!(matches!(pr.process(&p, true, &s1), Outcome::Modified(_)));
        assert!(matches!(pr.process(&p, true, &s2), Outcome::Modified(_)));
    }

    #[test]
    fn pause_flipping_mid_hello_never_breaks_the_stream() {
        let h = big_hello("discord.com", false, 200);
        let (s1, s2) = two_segments(&h, 1000);
        let on = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        let mut off = on.clone();
        off.paused = true;
        // Paused after segment 1: segment 2 passes (pass-through means pass-through), the entry
        // stays, and the retransmit after resuming is cut at the SNI.
        let mut pr = known_ip_processor();
        assert!(matches!(pr.process(&on, true, &s1), Outcome::Modified(_)));
        assert_eq!(pr.process(&off, true, &s2), Outcome::Pass);
        let Outcome::Modified(out) = pr.process(&on, true, &s2) else {
            panic!("segment 2 after resuming");
        };
        let all: Vec<Vec<u8>> = vec![s1.clone()].into_iter().chain(out).collect();
        let real: Vec<_> = all.iter().filter(|p| seg_info(p).2 == 64).collect();
        assert!(real.iter().any(|p| seg_info(p).0 == 1000 + 1460));
        // Paused at segment 1, resumed for segment 2: nothing was started, nothing is left.
        let mut pr = known_ip_processor();
        assert_eq!(pr.process(&off, true, &s1), Outcome::Pass);
        assert_eq!(pr.process(&on, true, &s2), Outcome::Pass);
        assert!(pr.pending.is_empty() && pr.flows.is_empty());
    }

    // ---- property: random hellos ----

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn range(&mut self, lo: usize, hi: usize) -> usize {
            lo + (self.next() % (hi - lo + 1) as u64) as usize
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| (self.next() >> 24) as u8).collect()
        }
    }

    fn ext_bytes(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut e = ty.to_be_bytes().to_vec();
        e.extend_from_slice(&(body.len() as u16).to_be_bytes());
        e.extend_from_slice(body);
        e
    }

    /// A ClientHello for `host` of 1.5-2.5 KB with the extensions in random order.
    fn random_hello(rng: &mut Rng, host: &str) -> Vec<u8> {
        let mut sn = Vec::new();
        sn.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sn.push(0);
        sn.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sn.extend_from_slice(host.as_bytes());
        let mut exts = vec![ext_bytes(0x0000, &sn)];
        let ks = rng.range(0, 1300);
        exts.push(ext_bytes(0x0033, &rng.bytes(ks)));
        let types = [
            0x0a0a, 0x002b, 0x000d, 0x0010, 0x0017, 0x44cd, 0xfe0d, 0x0023, 0x7a7a,
        ];
        for _ in 0..rng.range(3, 8) {
            let ty = types[rng.range(0, types.len() - 1)];
            let n = rng.range(2, 60);
            exts.push(ext_bytes(ty, &rng.bytes(n)));
        }
        let fixed = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 4 + 2 + 2;
        let sum: usize = exts.iter().map(Vec::len).sum();
        let target = rng.range(1500, 2500);
        if fixed + sum + 4 <= target {
            exts.push(ext_bytes(0x0015, &vec![0u8; target - fixed - sum - 4]));
        }
        for i in (1..exts.len()).rev() {
            exts.swap(i, rng.range(0, i));
        }
        let x: Vec<u8> = exts.concat();
        let mut b = vec![0x03, 0x03];
        b.extend(rng.bytes(32));
        b.push(32);
        b.extend(rng.bytes(32));
        b.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0]);
        b.extend_from_slice(&(x.len() as u16).to_be_bytes());
        b.extend_from_slice(&x);
        let mut hs = vec![1, 0];
        hs.extend_from_slice(&(b.len() as u16).to_be_bytes());
        hs.extend_from_slice(&b);
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        r.extend_from_slice(&hs);
        r
    }

    #[test]
    fn property_random_hellos_never_leave_the_name_whole() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut sni_after_segment_one = 0;
        let mut cases = 0;
        for i in 0..250 {
            let h = random_hello(&mut rng, "discord.com");
            assert!((1500..=2600).contains(&h.len()), "hello length {}", h.len());
            let mss = if i % 7 == 0 {
                None
            } else {
                Some(rng.range(1200, 1460))
            };
            let sni = find_sni(&h).expect("generated hello parses");
            if sni.offset >= mss.unwrap_or(h.len()) {
                sni_after_segment_one += 1;
            }
            let segs = segments_of(&h, mss, 1000);
            for strategy in SNI_STRATEGIES {
                for (label, mode, known) in [
                    ("known", Mode::Targeted, true),
                    ("unknown", Mode::Targeted, false),
                    ("general", Mode::General, false),
                ] {
                    let p = prepared(strategy, mode, &["discord.com"]);
                    let mut pr = if known {
                        known_ip_processor()
                    } else {
                        Processor::new()
                    };
                    let out = emitted(&mut pr, &p, &segs);
                    assert_stream_safe(
                        &out,
                        &h,
                        1000,
                        "discord.com",
                        &format!("case {i} {strategy} {label} mss={mss:?} sni@{}", sni.offset),
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 250 * 9);
        assert!(
            sni_after_segment_one >= 40,
            "premise: {sni_after_segment_one}"
        );
    }

    /// A first data segment shorter than a ClientHello header (1-20 bytes, as a stack that
    /// sends the record header apart would produce) must not hide the host name from the cut:
    /// the second segment holds the whole rest, name included.
    #[test]
    fn property_tiny_first_segments_never_leave_the_name_whole() {
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let mut cases = 0;
        for i in 0..40 {
            let h = random_hello(&mut rng, "discord.com");
            for first_len in 1..=20usize {
                let segs: Vec<Vec<u8>> = vec![
                    mk_v4(&h[..first_len], 443, 0x10, 1000),
                    mk_v4(&h[first_len..], 443, 0x18, 1000 + first_len as u32),
                ];
                for strategy in SNI_STRATEGIES {
                    for (label, mode, known) in [
                        ("known", Mode::Targeted, true),
                        ("unknown", Mode::Targeted, false),
                        ("general", Mode::General, false),
                    ] {
                        let p = prepared(strategy, mode, &["discord.com"]);
                        let mut pr = if known {
                            known_ip_processor()
                        } else {
                            Processor::new()
                        };
                        let out = emitted(&mut pr, &p, &segs);
                        assert_stream_safe(
                            &out,
                            &h,
                            1000,
                            "discord.com",
                            &format!("case {i} {strategy} {label} first={first_len}"),
                        );
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 40 * 20 * 9);
    }

    #[test]
    fn a_tiny_first_segment_registers_a_pending_entry() {
        let h = big_hello("discord.com", false, 200);
        let p = prepared(StrategyId::SplitSni, Mode::Targeted, &["discord.com"]);
        for n in 1..=8 {
            let mut pr = Processor::new();
            assert_eq!(
                pr.process(&p, true, &mk_v4(&h[..n], 443, 0x10, 1000)),
                Outcome::Pass
            );
            assert_eq!(pr.pending.len(), 1, "{n} bytes");
        }
        // Not a hello start: nothing is remembered.
        let mut pr = Processor::new();
        let junk = [0x17u8, 3, 3, 0];
        assert_eq!(
            pr.process(&p, true, &mk_v4(&junk, 443, 0x10, 1000)),
            Outcome::Pass
        );
        assert!(pr.pending.is_empty());
        let mut pr = Processor::new();
        let bad_type = [0x16u8, 3, 1, 0, 9, 2]; // handshake type 2 is a ServerHello
        assert_eq!(
            pr.process(&p, true, &mk_v4(&bad_type, 443, 0x10, 1000)),
            Outcome::Pass
        );
        assert!(pr.pending.is_empty());
    }
}
