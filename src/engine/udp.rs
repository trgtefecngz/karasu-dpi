//! UDP handling: QUIC fallback and experimental Discord voice help.
//!
//! UDP is shared with every other program on the PC, so the rule here is: when in doubt, pass.
//! Two features, each off unless asked for, and each only diverts what it needs:
//!
//! - `quic_block`: drop outbound packets that really are QUIC Initials (long header, fixed bit,
//!   known version, datagram of at least 1200 bytes), so the browser falls back from HTTP/3 to
//!   TCP, where the TCP strategies apply. Targeted mode only for destinations in the target IP
//!   set, General mode for any destination. Everything else on UDP/443 (short headers, other
//!   protocols, unknown versions) passes unchanged, and so do established QUIC connections.
//! - `udp_fake` (experimental): before the first packet of each new UDP flow to a target IP on
//!   the Discord voice port ranges, send one 64-byte zero datagram with a short TTL, then the
//!   original unchanged.
//!
//! The WinDivert filter depends on which features are on (see [`super::filter::udp_filter`]),
//! so the UDP packets live on their own handle ([`UdpEngine`]): when the options change the
//! filter, `Engine::set_options` stops this handle (close-once, like the main one) and opens a
//! new one, instead of reopening the TCP handle. With no feature on there is no UDP handle.

use super::filter::udp_filter;
use super::inject;
use super::plan::decoy_ttl_learned;
use super::plan::DEFAULT_FAKE_TTL;
use super::runtime::{
    LogLimiter, RawHandle, Win32Error, ERROR_NO_DATA, MAX_CONSECUTIVE_RECV_ERRORS, RECV_BUF,
    STOP_TIMEOUT,
};
use super::stats::Stats;
use super::targets::TargetIps;
use super::EngineOptions;
use crate::config::Mode;
use anyhow::{Context, Result};
use lru::LruCache;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::WinDivertShutdownMode;

/// WinDivert priority of the UDP handle. Its filter never overlaps with the TCP engine (0) or
/// the DNS handle (50, UDP/53 only), so the number only fixes the order against other tools.
pub const PRIORITY: i16 = 0;
/// UDP flows remembered by `udp_fake`.
pub const FLOW_CACHE: usize = 4096;
/// A flow idle for this long is "new" again and gets another fake.
pub const FLOW_IDLE: Duration = Duration::from_secs(60);
/// Length of the zero-filled fake datagram.
pub const FAKE_LEN: usize = 64;
/// Smallest datagram a client may send as a QUIC Initial (RFC 9000 section 14.1).
pub const MIN_INITIAL: usize = 1200;
/// Hop counts remembered for the fake TTL (same size as the TCP side).
const HOP_CACHE: usize = 4096;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

/// Hop counts per remote address, learned by the TCP side from SYN-ACK TTLs and read by the UDP
/// fake. Cheap to clone; clones share the table.
#[derive(Clone)]
pub struct HopTable(Arc<Mutex<LruCache<IpAddr, u8>>>);

impl Default for HopTable {
    fn default() -> Self {
        HopTable(Arc::new(Mutex::new(LruCache::new(
            NonZeroUsize::new(HOP_CACHE).unwrap_or(NonZeroUsize::MIN),
        ))))
    }
}

impl HopTable {
    pub fn new() -> HopTable {
        HopTable::default()
    }

    pub fn put(&self, ip: IpAddr, hops: u8) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(ip, hops);
    }

    pub fn get(&self, ip: IpAddr) -> Option<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .copied()
    }
}

/// True when `payload` (a UDP payload sent to port 443) is a QUIC Initial of a known version:
/// at least 1200 bytes, long header and fixed bit set, an Initial packet type for that version
/// (v1 type bits `00`, v2 type bits `01`) and a plausible connection id length. 0-RTT,
/// Handshake, Retry, version negotiation, short headers, unknown versions and any other
/// protocol are not matched.
pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < MIN_INITIAL {
        return false;
    }
    let first = payload[0];
    if first & 0xC0 != 0xC0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let packet_type = (first >> 4) & 0x03;
    let type_ok = match version {
        QUIC_V1 => packet_type == 0,
        QUIC_V2 => packet_type == 1,
        _ => false,
    };
    // Destination connection id: at most 20 bytes in v1/v2, and it must fit.
    let dcid_len = usize::from(payload[5]);
    type_ok && dcid_len <= 20 && 6 + dcid_len < payload.len()
}

/// Discord voice ports: 19294-19344 and 50000-65535.
pub fn is_voice_port(port: u16) -> bool {
    (super::filter::VOICE_LOW.0..=super::filter::VOICE_LOW.1).contains(&port)
        || port >= super::filter::VOICE_HIGH_FROM
}

/// The part of [`EngineOptions`] the UDP handle needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPrepared {
    pub mode: Mode,
    pub quic_block: bool,
    pub udp_fake: bool,
    pub paused: bool,
    /// TTL of the fake while the hop count of the destination is unknown.
    pub fake_ttl: u8,
}

impl UdpPrepared {
    pub fn new(opts: &EngineOptions) -> UdpPrepared {
        UdpPrepared {
            mode: opts.mode,
            quic_block: opts.quic_block,
            udp_fake: opts.udp_fake,
            paused: opts.paused,
            fake_ttl: DEFAULT_FAKE_TTL,
        }
    }
}

/// What to do with one captured UDP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpOutcome {
    /// Re-inject the original unchanged.
    Pass,
    /// A QUIC Initial: do not re-inject it.
    Drop,
    /// Send this fake packet first, then re-inject the original unchanged.
    Fake(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlow {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

/// Per-flow state of the UDP loop.
pub struct UdpProcessor {
    /// Flows that already got their fake, with the last time a packet was seen.
    flows: LruCache<UdpFlow, Instant>,
    target_ips: TargetIps,
    hops: HopTable,
}

impl UdpProcessor {
    pub fn new(target_ips: TargetIps, hops: HopTable) -> UdpProcessor {
        UdpProcessor {
            flows: LruCache::new(NonZeroUsize::new(FLOW_CACHE).unwrap_or(NonZeroUsize::MIN)),
            target_ips,
            hops,
        }
    }

    /// Decide what to do with one outbound packet. Never panics on malformed input; anything
    /// that does not parse, is fragmented or is not clearly ours passes.
    pub fn process(&mut self, p: &UdpPrepared, pkt: &[u8]) -> UdpOutcome {
        self.process_at(Instant::now(), p, pkt)
    }

    pub fn process_at(&mut self, now: Instant, p: &UdpPrepared, pkt: &[u8]) -> UdpOutcome {
        if p.paused || !(p.quic_block || p.udp_fake) {
            return UdpOutcome::Pass;
        }
        let Ok(v) = inject::view_udp(pkt) else {
            return UdpOutcome::Pass;
        };
        if v.dport == 443 {
            if p.quic_block && is_quic_initial(v.payload) {
                let wanted = p.mode == Mode::General || self.target_ips.contains_at(now, v.dst);
                return if wanted {
                    UdpOutcome::Drop
                } else {
                    UdpOutcome::Pass
                };
            }
            return UdpOutcome::Pass;
        }
        if p.udp_fake && is_voice_port(v.dport) && self.target_ips.contains_at(now, v.dst) {
            let key = UdpFlow {
                src: v.src,
                dst: v.dst,
                sport: v.sport,
                dport: v.dport,
            };
            let fresh = match self.flows.get(&key) {
                Some(last) => now.saturating_duration_since(*last) >= FLOW_IDLE,
                None => true,
            };
            self.flows.put(key, now);
            if fresh {
                // The same conservative TTL as the TCP decoys; a host too near gets no fake.
                if let Some(ttl) = decoy_ttl_learned(self.hops.get(v.dst), p.fake_ttl) {
                    if let Ok(fake) = inject::build_udp(pkt, &[0u8; FAKE_LEN], Some(ttl)) {
                        return UdpOutcome::Fake(fake);
                    }
                }
            }
        }
        UdpOutcome::Pass
    }
}

struct UdpShared {
    handle: RawHandle,
    /// Flipped by the first close; guarantees `WinDivertClose` runs exactly once.
    closed: AtomicBool,
    stop: AtomicBool,
    stats: Arc<Stats>,
    opts: RwLock<Arc<UdpPrepared>>,
    target_ips: TargetIps,
    hops: HopTable,
}

impl UdpShared {
    fn shutdown(&self, how: WinDivertShutdownMode) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Err(e) = self.handle.shutdown(how) {
            tracing::warn!("WinDivertShutdown({how:?}) failed on the UDP handle: {e}");
        }
    }

    fn close_handle(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.handle.close() {
            tracing::warn!("WinDivertClose failed on the UDP handle: {e}");
        }
    }
}

/// Closes the handle when the loop ends without being asked to stop, so diverted UDP is not
/// blackholed behind a handle nobody reads.
struct ExitGuard(Arc<UdpShared>);

impl Drop for ExitGuard {
    fn drop(&mut self) {
        let s = &self.0;
        if !s.stop.load(Ordering::Acquire) {
            tracing::error!("UDP loop exited unexpectedly; shutting the UDP handle down");
            s.shutdown(WinDivertShutdownMode::Both);
            s.close_handle();
        }
    }
}

/// A running UDP handle with its packet loop.
pub struct UdpEngine {
    shared: Arc<UdpShared>,
    thread: Option<JoinHandle<()>>,
    filter: String,
}

impl UdpEngine {
    /// Open the UDP handle for `opts` and start its loop. `None` when no UDP feature is on.
    pub fn open(
        opts: &EngineOptions,
        stats: Arc<Stats>,
        target_ips: TargetIps,
        hops: HopTable,
    ) -> Result<Option<UdpEngine>> {
        let Some(filter) = udp_filter(opts.quic_block, opts.udp_fake) else {
            return Ok(None);
        };
        tracing::debug!("udp filter: {filter}");
        let handle = RawHandle::open(&filter, PRIORITY)
            .map_err(|e| anyhow::anyhow!("WinDivertOpen (UDP) failed: {e}"))?;
        let shared = Arc::new(UdpShared {
            handle,
            closed: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            stats,
            opts: RwLock::new(Arc::new(UdpPrepared::new(opts))),
            target_ips,
            hops,
        });
        let loop_shared = Arc::clone(&shared);
        match std::thread::Builder::new()
            .name("karasu-udp".into())
            .spawn(move || run_loop(loop_shared))
        {
            Ok(thread) => {
                tracing::info!(
                    "udp handling started: quic_block={} udp_fake={}",
                    opts.quic_block,
                    opts.udp_fake
                );
                Ok(Some(UdpEngine {
                    shared,
                    thread: Some(thread),
                    filter,
                }))
            }
            Err(e) => {
                shared.close_handle();
                Err(e).context("spawn UDP thread")
            }
        }
    }

    /// The WinDivert filter this handle was opened with.
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// False once the loop has exited.
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Change what the loop does with the packets it gets (the filter stays).
    pub fn set_options(&self, opts: &EngineOptions) {
        *self
            .shared
            .opts
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(UdpPrepared::new(opts));
    }

    /// Stop the loop and close the handle. Never hangs: the loop is woken by a handle shutdown
    /// and joined for at most [`STOP_TIMEOUT`].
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
        } else {
            tracing::error!("UDP thread did not stop within {STOP_TIMEOUT:?}; closing the handle");
        }
        self.shared.close_handle();
        tracing::info!("udp handling stopped");
    }
}

impl Drop for UdpEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Re-inject the original unchanged, retrying once.
fn send_original(shared: &UdpShared, addr: &WINDIVERT_ADDRESS, data: &[u8], log: &mut LogLimiter) {
    let mut result = shared.handle.send(data, addr);
    if result.is_err() {
        result = shared.handle.send(data, addr);
    }
    if let Err(e) = result {
        shared.stats.inc_errors();
        if let Some(n) = log.allow() {
            tracing::warn!("UDP re-inject failed: {e} ({n} similar suppressed)");
        }
    }
}

fn run_loop(shared: Arc<UdpShared>) {
    let _guard = ExitGuard(Arc::clone(&shared));
    let mut buf = vec![0u8; RECV_BUF];
    let mut processor = UdpProcessor::new(shared.target_ips.clone(), shared.hops.clone());
    let mut recv_log = LogLimiter::new();
    let mut proc_log = LogLimiter::new();
    let mut send_log = LogLimiter::new();
    let mut consecutive_errors = 0u32;
    let mut addr = WINDIVERT_ADDRESS::default();

    // After `stop` the loop keeps draining the queue (passing packets through unchanged) until
    // recv reports NoData, so no queued packet is lost when the handle closes.
    loop {
        let len = match shared.handle.recv(&mut buf, &mut addr) {
            Ok(n) => {
                consecutive_errors = 0;
                n
            }
            Err(Win32Error(code)) => {
                if shared.stop.load(Ordering::Acquire) || code == ERROR_NO_DATA {
                    break;
                }
                shared.stats.inc_errors();
                consecutive_errors += 1;
                if let Some(n) = recv_log.allow() {
                    tracing::warn!(
                        "UDP WinDivertRecv failed: win32 error {code} ({n} similar suppressed)"
                    );
                }
                if consecutive_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                    tracing::error!("UDP loop giving up after {consecutive_errors} recv errors");
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
        };
        let data = &buf[..len];
        let opts = Arc::clone(&shared.opts.read().unwrap_or_else(PoisonError::into_inner));
        // Impostor packets were injected by someone (maybe us): never touched.
        let outcome = if shared.stop.load(Ordering::Acquire) || addr.impostor() {
            Ok(UdpOutcome::Pass)
        } else {
            catch_unwind(AssertUnwindSafe(|| processor.process(&opts, data)))
        };
        match outcome {
            Ok(UdpOutcome::Drop) => shared.stats.inc_quic_dropped(),
            Ok(UdpOutcome::Fake(fake)) => {
                // A failed fake never blocks the original.
                let mut fake_addr = addr;
                fake_addr.set_ipchecksum(true);
                fake_addr.set_udpchecksum(true);
                match shared.handle.send(&fake, &fake_addr) {
                    Ok(()) => shared.stats.inc_udp_fakes(),
                    Err(e) => {
                        shared.stats.inc_errors();
                        if let Some(n) = send_log.allow() {
                            tracing::warn!("UDP fake send failed: {e} ({n} similar suppressed)");
                        }
                    }
                }
                send_original(&shared, &addr, data, &mut send_log);
            }
            Ok(UdpOutcome::Pass) => send_original(&shared, &addr, data, &mut send_log),
            Err(_) => {
                shared.stats.inc_errors();
                if let Some(n) = proc_log.allow() {
                    tracing::error!("panic while processing a UDP packet ({n} similar suppressed)");
                }
                processor = UdpProcessor::new(shared.target_ips.clone(), shared.hops.clone());
                send_original(&shared, &addr, data, &mut send_log);
            }
        }
    }
    tracing::debug!("udp loop exited");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::inject;
    use std::net::Ipv4Addr;

    const TARGET: [u8; 4] = [162, 159, 130, 234];
    const OTHER: [u8; 4] = [93, 184, 216, 34];

    fn initial(first: u8, version: u32, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        v[0] = first;
        v[1..5].copy_from_slice(&version.to_be_bytes());
        v[5] = 8; // dcid length
        v
    }

    /// An IPv4 UDP packet from 192.168.1.10:`sport`.
    fn pkt4(dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let ulen = 8 + payload.len();
        let total = 20 + ulen;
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
            17,
            0,
            0,
        ];
        p.extend_from_slice(&[192, 168, 1, 10]);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&(ulen as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn pkt6(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let ulen = 8 + payload.len();
        let mut p = vec![0x60, 0, 0, 0, (ulen >> 8) as u8, ulen as u8, 17, 64];
        p.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&(ulen as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn ip(a: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(a))
    }

    fn opts(mode: Mode, quic_block: bool, udp_fake: bool) -> EngineOptions {
        EngineOptions {
            mode,
            quic_block,
            udp_fake,
            ..EngineOptions::default()
        }
    }

    fn setup(
        mode: Mode,
        quic_block: bool,
        udp_fake: bool,
    ) -> (UdpProcessor, UdpPrepared, TargetIps, HopTable) {
        let targets = TargetIps::new();
        targets.insert_default(ip(TARGET));
        let hops = HopTable::new();
        (
            UdpProcessor::new(targets.clone(), hops.clone()),
            UdpPrepared::new(&opts(mode, quic_block, udp_fake)),
            targets,
            hops,
        )
    }

    // ---- independent checksum verifier (shares no code with the builder) ----

    fn ones_ok(data: &[u8], pseudo: u64) -> bool {
        let mut s = pseudo;
        for c in data.chunks(2) {
            let hi = u64::from(c[0]);
            let lo = c.get(1).map_or(0, |&b| u64::from(b));
            s += hi * 256 + lo;
        }
        while s >> 16 != 0 {
            s = (s & 0xFFFF) + (s >> 16);
        }
        s == 0xFFFF
    }

    fn udp_valid(p: &[u8]) -> bool {
        let v6 = p[0] >> 4 == 6;
        let ihl = if v6 { 40 } else { usize::from(p[0] & 15) * 4 };
        let seg = &p[ihl..];
        let addrs = if v6 { &p[8..40] } else { &p[12..20] };
        let mut pseudo = 0u64;
        for c in addrs.chunks(2) {
            pseudo += u64::from(c[0]) * 256 + u64::from(c[1]);
        }
        pseudo += 17 + seg.len() as u64;
        ones_ok(seg, pseudo)
    }

    fn ip_header_valid(p: &[u8]) -> bool {
        p[0] >> 4 != 4 || ones_ok(&p[..usize::from(p[0] & 15) * 4], 0)
    }

    #[test]
    fn quic_initial_detection() {
        // v1 Initial: 0xC0..=0xCF.
        for first in [0xC0, 0xC3, 0xCF] {
            assert!(
                is_quic_initial(&initial(first, QUIC_V1, 1200)),
                "{first:#x}"
            );
            assert!(is_quic_initial(&initial(first, QUIC_V1, 1452)));
        }
        // v2 Initial: type bits 01 = 0xD0..=0xDF.
        for first in [0xD0, 0xD5, 0xDF] {
            assert!(
                is_quic_initial(&initial(first, QUIC_V2, 1250)),
                "{first:#x}"
            );
        }
        // 0-RTT (v1 0xD0), Handshake (v1 0xE0), Retry (v1 0xF0) are not Initials.
        for first in [0xD0, 0xE0, 0xEF, 0xF0, 0xFF] {
            assert!(
                !is_quic_initial(&initial(first, QUIC_V1, 1300)),
                "{first:#x}"
            );
        }
        // v2: Initial is 01; Retry 00 (0xC0), 0-RTT 10 (0xE0), Handshake 11 (0xF0).
        for first in [0xC0, 0xE0, 0xF0] {
            assert!(
                !is_quic_initial(&initial(first, QUIC_V2, 1300)),
                "{first:#x}"
            );
        }
        // v1 type bits with the v2 version and the other way round do not match.
        assert!(!is_quic_initial(&initial(0xC0, QUIC_V2, 1300)));
        assert!(!is_quic_initial(&initial(0xD0, QUIC_V1, 1300)));
        // Short header, fixed bit clear, long header bit clear.
        for first in [0x00, 0x40, 0x7F, 0x80, 0xBF] {
            assert!(
                !is_quic_initial(&initial(first, QUIC_V1, 1300)),
                "{first:#x}"
            );
        }
        // Too small, empty.
        assert!(!is_quic_initial(&initial(0xC0, QUIC_V1, 1199)));
        assert!(!is_quic_initial(&[]));
        assert!(!is_quic_initial(&[0xC0, 0, 0, 0, 1]));
        // Unknown versions: negotiation (0), a draft, a GREASE value.
        for v in [0u32, 0xff00_001d, 0x0a0a_0a0a, 0x5151_5151] {
            assert!(!is_quic_initial(&initial(0xC0, v, 1300)), "{v:#x}");
        }
        // Impossible connection id length.
        let mut bad = initial(0xC0, QUIC_V1, 1300);
        bad[5] = 21;
        assert!(!is_quic_initial(&bad));
        // Random bytes: a long run of them never matches by accident.
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut hits = 0;
        for _ in 0..2000 {
            let mut v = vec![0u8; 1300];
            for b in v.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x >> 24) as u8;
            }
            if is_quic_initial(&v) {
                hits += 1;
            }
        }
        assert_eq!(hits, 0, "random data matches only with probability 2^-32");
    }

    #[test]
    fn quic_dropped_only_for_targets_in_targeted() {
        let (mut pr, p, _t, _h) = setup(Mode::Targeted, true, false);
        let q = initial(0xC0, QUIC_V1, 1252);
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 443, &q)),
            UdpOutcome::Drop
        );
        assert_eq!(
            pr.process(&p, &pkt4(OTHER, 5000, 443, &q)),
            UdpOutcome::Pass,
            "not a target IP"
        );
        // IPv6 target as well.
        let t6: IpAddr = "2606:4700::2".parse().unwrap();
        let (mut pr6, p6, t, _) = setup(Mode::Targeted, true, false);
        assert_eq!(
            pr6.process(&p6, &pkt6(5000, 443, &q)),
            UdpOutcome::Pass,
            "v6 not yet a target"
        );
        t.insert_default(t6);
        assert_eq!(pr6.process(&p6, &pkt6(5000, 443, &q)), UdpOutcome::Drop);
    }

    #[test]
    fn targeted_leaves_quic_and_voice_to_shared_ips_alone() {
        let (mut pr, p, t, _) = setup(Mode::Targeted, true, true);
        t.observe_other(ip(TARGET), Duration::from_secs(60));
        let q = initial(0xC0, QUIC_V1, 1252);
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 443, &q)),
            UdpOutcome::Pass
        );
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 50001, &[1, 2, 3])),
            UdpOutcome::Pass
        );
    }

    #[test]
    fn general_drops_any_initial() {
        let (mut pr, p, _t, _h) = setup(Mode::General, true, false);
        let q = initial(0xC1, QUIC_V1, 1252);
        assert_eq!(
            pr.process(&p, &pkt4(OTHER, 5000, 443, &q)),
            UdpOutcome::Drop
        );
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 443, &q)),
            UdpOutcome::Drop
        );
        assert_eq!(pr.process(&p, &pkt6(5000, 443, &q)), UdpOutcome::Drop);
        let v2 = initial(0xD2, QUIC_V2, 1300);
        assert_eq!(
            pr.process(&p, &pkt4(OTHER, 5001, 443, &v2)),
            UdpOutcome::Drop
        );
    }

    #[test]
    fn non_quic_udp_443_passes() {
        for mode in [Mode::Targeted, Mode::General] {
            let (mut pr, p, _t, _h) = setup(mode, true, true);
            let cases: Vec<Vec<u8>> = vec![
                initial(0x40, QUIC_V1, 1300),     // short header
                initial(0xE0, QUIC_V1, 1300),     // Handshake
                initial(0xC0, 0xdead_beef, 1300), // unknown version
                initial(0xC0, QUIC_V1, 1100),     // too small
                [0x01u8, 0, 0, 0].repeat(400),    // WireGuard-like type 1
                vec![],
                vec![0u8; 1300],
                (0..1300).map(|i| (i * 7 % 251) as u8).collect(),
            ];
            for payload in cases {
                for dst in [TARGET, OTHER] {
                    assert_eq!(
                        pr.process(&p, &pkt4(dst, 5000, 443, &payload)),
                        UdpOutcome::Pass,
                        "{mode:?} {dst:?} len {}",
                        payload.len()
                    );
                }
            }
        }
    }

    #[test]
    fn quic_block_off_passes_initials() {
        let (mut pr, p, _t, _h) = setup(Mode::General, false, false);
        let q = initial(0xC0, QUIC_V1, 1252);
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 443, &q)),
            UdpOutcome::Pass
        );
    }

    #[test]
    fn udp_fake_only_first_packet_per_flow() {
        let (mut pr, p, _t, _h) = setup(Mode::Targeted, false, true);
        let now = Instant::now();
        let a = pkt4(TARGET, 40000, 50010, b"voice-1");
        let first = pr.process_at(now, &p, &a);
        let UdpOutcome::Fake(fake) = first else {
            panic!("first packet gets a fake: {first:?}");
        };
        assert_eq!(fake.len(), 20 + 8 + FAKE_LEN);
        assert!(inject::view_udp(&fake).unwrap().payload == [0u8; FAKE_LEN]);
        // Same flow: no more fakes, including right at the idle boundary minus one.
        for i in 1..20u64 {
            assert_eq!(
                pr.process_at(now + Duration::from_secs(i), &p, &a),
                UdpOutcome::Pass
            );
        }
        // A different source port is a new flow.
        let b = pkt4(TARGET, 40001, 50010, b"voice-1");
        assert!(matches!(
            pr.process_at(now + Duration::from_secs(20), &p, &b),
            UdpOutcome::Fake(_)
        ));
        // Idle for 60 s: new again; activity keeps a flow alive.
        let later = now + Duration::from_secs(19 + 59);
        assert_eq!(pr.process_at(later, &p, &a), UdpOutcome::Pass);
        let much_later = later + Duration::from_secs(59);
        assert_eq!(pr.process_at(much_later, &p, &a), UdpOutcome::Pass);
        let idle = much_later + FLOW_IDLE;
        assert!(matches!(pr.process_at(idle, &p, &a), UdpOutcome::Fake(_)));
    }

    #[test]
    fn udp_fake_ranges_and_ttl() {
        let (mut pr, p, _t, hops) = setup(Mode::Targeted, false, true);
        // Ports 19294..=19344 and 50000..=65535 only.
        for (port, fake) in [
            (19293, false),
            (19294, true),
            (19344, true),
            (19345, false),
            (49999, false),
            (50000, true),
            (65535, true),
            (53, false),
            (443, false),
            (3478, false),
        ] {
            let got = matches!(
                pr.process(&p, &pkt4(TARGET, 41000, port, b"x")),
                UdpOutcome::Fake(_)
            );
            assert_eq!(got, fake, "port {port}");
        }
        // Unknown hops: TTL 3.
        let UdpOutcome::Fake(f) = pr.process(&p, &pkt4(TARGET, 1, 50000, b"x")) else {
            panic!()
        };
        assert_eq!(inject::view_udp(&f).unwrap().ttl, 3);
        // Learned hops 12: the conservative decoy TTL (7).
        hops.put(ip(TARGET), 12);
        let UdpOutcome::Fake(f) = pr.process(&p, &pkt4(TARGET, 2, 50000, b"x")) else {
            panic!()
        };
        assert_eq!(inject::view_udp(&f).unwrap().ttl, 7);
        // IPv6 fake keeps valid checksums and uses the hop limit.
        let t6: IpAddr = "2606:4700::2".parse().unwrap();
        let (mut pr6, p6, t, h) = setup(Mode::General, false, true);
        t.insert_default(t6);
        h.put(t6, 5);
        let UdpOutcome::Fake(f) = pr6.process(&p6, &pkt6(3, 50000, b"hello")) else {
            panic!()
        };
        assert_eq!(f[7], 3);
        assert!(udp_valid(&f));
    }

    #[test]
    fn udp_fake_is_skipped_for_a_near_host() {
        let (mut pr, p, _t, hops) = setup(Mode::Targeted, false, true);
        // 3 hops or fewer: even the smallest decoy TTL would reach the host.
        hops.put(ip(TARGET), 3);
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 7, 50000, b"x")),
            UdpOutcome::Pass
        );
        // 16 hops (the asymmetric-route case): capped at 10.
        hops.put(ip(TARGET), 16);
        let UdpOutcome::Fake(f) = pr.process(&p, &pkt4(TARGET, 8, 50000, b"x")) else {
            panic!("no fake")
        };
        assert_eq!(inject::view_udp(&f).unwrap().ttl, 10);
    }

    #[test]
    fn udp_fake_only_for_target_ips() {
        for mode in [Mode::Targeted, Mode::General] {
            let (mut pr, p, _t, _h) = setup(mode, false, true);
            assert_eq!(
                pr.process(&p, &pkt4(OTHER, 4000, 50000, b"x")),
                UdpOutcome::Pass,
                "{mode:?}: other IPs are never touched"
            );
            assert!(matches!(
                pr.process(&p, &pkt4(TARGET, 4000, 50000, b"x")),
                UdpOutcome::Fake(_)
            ));
        }
    }

    #[test]
    fn udp_fake_off_by_default() {
        let d = EngineOptions::default();
        assert!(!d.udp_fake);
        assert!(d.quic_block);
        let targets = TargetIps::new();
        targets.insert_default(ip(TARGET));
        let mut pr = UdpProcessor::new(targets, HopTable::new());
        let p = UdpPrepared::new(&d);
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 4000, 50000, b"x")),
            UdpOutcome::Pass
        );
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 4000, 19300, b"x")),
            UdpOutcome::Pass
        );
    }

    #[test]
    fn paused_passes_udp() {
        let (mut pr, mut p, _t, _h) = setup(Mode::General, true, true);
        let q = initial(0xC0, QUIC_V1, 1252);
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 443, &q)),
            UdpOutcome::Drop
        );
        p.paused = true;
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 443, &q)),
            UdpOutcome::Pass
        );
        assert_eq!(
            pr.process(&p, &pkt4(TARGET, 5000, 50000, b"x")),
            UdpOutcome::Pass
        );
        p.paused = false;
        assert!(matches!(
            pr.process(&p, &pkt4(TARGET, 5000, 50000, b"x")),
            UdpOutcome::Fake(_)
        ));
    }

    #[test]
    fn malformed_and_fragmented_pass() {
        let (mut pr, p, _t, _h) = setup(Mode::General, true, true);
        let q = initial(0xC0, QUIC_V1, 1252);
        let good = pkt4(TARGET, 5000, 443, &q);
        // Fragment: MF set, and a non-zero offset.
        let mut mf = good.clone();
        mf[6] = 0x20;
        assert_eq!(pr.process(&p, &mf), UdpOutcome::Pass);
        let mut off = good.clone();
        off[7] = 0x10;
        assert_eq!(pr.process(&p, &off), UdpOutcome::Pass);
        // UDP length larger than the packet, smaller than 8.
        let mut long = good.clone();
        long[24] = 0xFF;
        assert_eq!(pr.process(&p, &long), UdpOutcome::Pass);
        let mut short = good.clone();
        short[25] = 4;
        short[24] = 0;
        assert_eq!(pr.process(&p, &short), UdpOutcome::Pass);
        // Truncated packet, TCP packet, empty.
        assert_eq!(pr.process(&p, &good[..30]), UdpOutcome::Pass);
        let mut tcp = good.clone();
        tcp[9] = 6;
        assert_eq!(pr.process(&p, &tcp), UdpOutcome::Pass);
        assert_eq!(pr.process(&p, &[]), UdpOutcome::Pass);
        // IPv6 with an extension header before UDP.
        let mut v6 = pkt6(5000, 443, &q);
        v6[6] = 44;
        assert_eq!(pr.process(&p, &v6), UdpOutcome::Pass);
    }

    #[test]
    fn udp_builder_checksums_v4_v6() {
        let orig4 = pkt4(TARGET, 40000, 50000, b"original");
        let orig6 = pkt6(40000, 50000, b"original");
        for orig in [&orig4, &orig6] {
            for payload in [
                vec![0u8; 64],
                vec![],
                vec![0xFF; 1],
                b"abc".to_vec(),
                vec![7; 1001],
            ] {
                let out = inject::build_udp(orig, &payload, Some(9)).unwrap();
                assert!(
                    udp_valid(&out),
                    "udp checksum, payload len {}",
                    payload.len()
                );
                assert!(ip_header_valid(&out), "ip checksum");
                let v = inject::view_udp(&out).unwrap();
                assert_eq!(v.payload, &payload[..]);
                assert_eq!(v.ttl, 9);
                assert_eq!((v.sport, v.dport), (40000, 50000));
                let (a, b) = (inject::view_udp(orig).unwrap(), v);
                assert_eq!((a.src, a.dst), (b.src, b.dst));
            }
            // No TTL override keeps the original.
            let out = inject::build_udp(orig, b"x", None).unwrap();
            assert_eq!(inject::view_udp(&out).unwrap().ttl, 64);
        }
        // IPv4 header length and total length are rewritten.
        let out = inject::build_udp(&orig4, &[0u8; 64], Some(3)).unwrap();
        assert_eq!(u16::from_be_bytes([out[2], out[3]]) as usize, out.len());
        assert_eq!(u16::from_be_bytes([out[24], out[25]]), 8 + 64);
        // IPv4 options are kept and counted.
        let mut opt = orig4.clone();
        opt[0] = 0x46;
        opt.splice(20..20, [1u8, 1, 1, 0]);
        let total = opt.len() as u16;
        opt[2..4].copy_from_slice(&total.to_be_bytes());
        let out = inject::build_udp(&opt, b"zz", Some(5)).unwrap();
        assert!(udp_valid(&out) && ip_header_valid(&out));
        assert_eq!(inject::view_udp(&out).unwrap().payload, b"zz");
        // The zero-checksum rule: a computed 0 goes out as 0xFFFF, still valid.
        for orig in [&orig4, &orig6] {
            let mut found = false;
            for w in 0..=u16::MAX {
                let out = inject::build_udp(orig, &w.to_be_bytes(), None).unwrap();
                let ihl = if out[0] >> 4 == 6 { 40 } else { 20 };
                let c = u16::from_be_bytes([out[ihl + 6], out[ihl + 7]]);
                assert_ne!(c, 0, "a UDP checksum is never sent as zero");
                if c == 0xFFFF {
                    assert!(udp_valid(&out));
                    found = true;
                    break;
                }
            }
            assert!(found, "some payload produces the 0xFFFF case");
        }
        // Oversized payload and non-UDP input are errors, not panics.
        assert!(inject::build_udp(&orig4, &vec![0u8; 70_000], None).is_err());
        assert!(inject::build_udp(&[1, 2, 3], b"x", None).is_err());
    }

    #[test]
    fn fuzz_no_panic() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let (mut pr, p, t, _h) = setup(Mode::General, true, true);
        t.insert_default(ip(OTHER));
        let q = initial(0xC0, QUIC_V1, 1252);
        let seeds = [
            pkt4(TARGET, 5000, 443, &q),
            pkt4(TARGET, 5000, 50000, b"voice"),
            pkt6(5000, 443, &q),
            pkt6(5000, 50000, b"voice"),
        ];
        for round in 0..20_000u32 {
            let mut pkt = if round % 4 == 0 {
                (0..(next() % 1600) as usize)
                    .map(|_| next() as u8)
                    .collect::<Vec<u8>>()
            } else {
                seeds[(next() % 4) as usize].clone()
            };
            if round % 4 != 0 && !pkt.is_empty() {
                for _ in 0..(1 + next() % 4) {
                    let i = (next() as usize) % pkt.len();
                    pkt[i] = next() as u8;
                }
                if next() % 3 == 0 {
                    let cut = (next() as usize) % (pkt.len() + 1);
                    pkt.truncate(cut);
                }
            }
            let _ = pr.process(&p, &pkt);
            let _ = inject::view_udp(&pkt);
            let _ = inject::build_udp(&pkt, &[0u8; FAKE_LEN], Some(1));
            let _ = is_quic_initial(&pkt);
        }
    }

    #[test]
    fn hop_table_is_shared_between_clones() {
        let a = HopTable::new();
        let b = a.clone();
        a.put(ip(OTHER), 7);
        assert_eq!(b.get(ip(OTHER)), Some(7));
        assert_eq!(b.get(ip(TARGET)), None);
    }

    #[test]
    fn prepared_follows_the_options() {
        let o = EngineOptions {
            paused: true,
            mode: Mode::General,
            udp_fake: true,
            quic_block: false,
            ..EngineOptions::default()
        };
        let p = UdpPrepared::new(&o);
        assert!(p.paused && p.udp_fake && !p.quic_block);
        assert_eq!(p.mode, Mode::General);
        assert_eq!(p.fake_ttl, DEFAULT_FAKE_TTL);
    }
}
