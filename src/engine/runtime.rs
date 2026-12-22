//! The WinDivert packet loop: one recv thread, re-injection of the original or rewritten
//! packets, hot-swappable options and a stop that always closes the handle.

use super::filter::{divert_filter, udp_filter};
use super::plan::{Outcome, Prepared, Processor};
use super::stats::{Stats, StatsSnapshot};
use super::targets::TargetIps;
use super::udp::{HopTable, UdpEngine};
use super::{EngineOptions, StrategyId};
use crate::config::DnsChoice;
use crate::dns::breaker::FailoverResolver;
use crate::dns::intercept::{DnsInterceptor, DnsStats};
use crate::platform::driver;
use anyhow::{Context, Result};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::{
    WinDivertClose, WinDivertFlags, WinDivertLayer, WinDivertOpen, WinDivertRecv, WinDivertSend,
    WinDivertShutdown, WinDivertShutdownMode,
};
use windows::Win32::Foundation::HANDLE;

/// `WINDIVERT_MTU_MAX`: 40 + 0xFFFF, the largest IPv6 packet WinDivert can hand us.
pub(crate) const RECV_BUF: usize = 65_575;
/// How long `stop` waits for the loop thread before giving up on joining it.
pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// Consecutive unexpected recv errors after which the loop gives up.
pub(crate) const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 200;
/// At most one warning per this interval per kind of failure.
const LOG_INTERVAL: Duration = Duration::from_secs(5);
/// `ERROR_NO_DATA`: recv after `WinDivertShutdown(RECV)` once the queue is drained.
pub(crate) const ERROR_NO_DATA: u32 = 232;
/// `ERROR_INVALID_PARAMETER`.
const ERROR_INVALID_PARAMETER: u32 = 87;
/// `INVALID_HANDLE_VALUE`.
const INVALID_HANDLE: isize = -1;
/// After the UDP handle failed to open, the next attempt (and its warning) waits this long.
const UDP_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// May the UDP handle be opened again? Always when it has not failed; after a failure only once
/// [`UDP_RETRY_INTERVAL`] has passed. Without this every `set_options` call (auto-select makes
/// dozens) would retry the open and log the same warning each time.
pub(crate) fn udp_retry_due(last_failure: Option<Instant>, now: Instant) -> bool {
    match last_failure {
        None => true,
        Some(t) => now.saturating_duration_since(t) >= UDP_RETRY_INTERVAL,
    }
}

/// A Win32 error code (`GetLastError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Win32Error(pub(crate) u32);

impl Win32Error {
    pub(crate) fn last() -> Self {
        Win32Error(std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32)
    }
}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "win32 error {}", self.0)
    }
}

/// The raw WinDivert handle value. It is a plain integer, so it is `Copy + Send + Sync`; every
/// WinDivert call takes it by value and the driver handles concurrent use (a blocked recv on
/// one thread plus a shutdown from another is the documented way to stop a loop).
#[derive(Clone, Copy)]
pub(crate) struct RawHandle(isize);

impl RawHandle {
    pub(crate) fn open(filter: &str, priority: i16) -> Result<RawHandle, Win32Error> {
        let f = std::ffi::CString::new(filter).map_err(|_| Win32Error(ERROR_INVALID_PARAMETER))?;
        // SAFETY: `f` is a valid NUL-terminated string for the duration of the call.
        let h = unsafe {
            WinDivertOpen(
                f.as_ptr(),
                WinDivertLayer::Network,
                priority,
                WinDivertFlags::new(),
            )
        };
        if h.0 == INVALID_HANDLE || h.0 == 0 {
            Err(Win32Error::last())
        } else {
            Ok(RawHandle(h.0))
        }
    }

    /// A send-only handle (filter `false`, `WINDIVERT_FLAG_SEND_ONLY`): it can inject packets
    /// but never captures any. Used by the test simulator.
    #[cfg(feature = "sim")]
    pub(crate) fn open_send_only(priority: i16) -> Result<RawHandle, Win32Error> {
        let f = std::ffi::CString::new("false").map_err(|_| Win32Error(ERROR_INVALID_PARAMETER))?;
        // SAFETY: `f` is a valid NUL-terminated string for the duration of the call.
        let h = unsafe {
            WinDivertOpen(
                f.as_ptr(),
                WinDivertLayer::Network,
                priority,
                WinDivertFlags::new().set_send_only(),
            )
        };
        if h.0 == INVALID_HANDLE || h.0 == 0 {
            Err(Win32Error::last())
        } else {
            Ok(RawHandle(h.0))
        }
    }

    fn raw(self) -> HANDLE {
        HANDLE(self.0)
    }

    /// Blocking receive into `buf`; returns the packet length.
    pub(crate) fn recv(
        self,
        buf: &mut [u8],
        addr: &mut WINDIVERT_ADDRESS,
    ) -> Result<usize, Win32Error> {
        let mut len = 0u32;
        // SAFETY: `buf`, `len` and `addr` are valid and exclusively borrowed for the call; the
        // handle stays open until `Shared::close_handle`, which only runs after this thread
        // has exited (or as the last resort of `Engine::shutdown`).
        let ok = unsafe {
            WinDivertRecv(
                self.raw(),
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut len,
                addr,
            )
        };
        if ok.as_bool() {
            Ok(len as usize)
        } else {
            Err(Win32Error::last())
        }
    }

    pub(crate) fn send(self, data: &[u8], addr: &WINDIVERT_ADDRESS) -> Result<(), Win32Error> {
        // SAFETY: valid pointers and length for the duration of the call.
        let ok = unsafe {
            WinDivertSend(
                self.raw(),
                data.as_ptr().cast(),
                data.len() as u32,
                std::ptr::null_mut(),
                addr,
            )
        };
        if ok.as_bool() {
            Ok(())
        } else {
            Err(Win32Error::last())
        }
    }

    pub(crate) fn shutdown(self, how: WinDivertShutdownMode) -> Result<(), Win32Error> {
        // SAFETY: plain call on a handle value; safe against a concurrent recv.
        if unsafe { WinDivertShutdown(self.raw(), how) }.as_bool() {
            Ok(())
        } else {
            Err(Win32Error::last())
        }
    }

    pub(crate) fn close(self) -> Result<(), Win32Error> {
        // SAFETY: only reached through `Shared::close_handle`, at most once per handle.
        if unsafe { WinDivertClose(self.raw()) }.as_bool() {
            Ok(())
        } else {
            Err(Win32Error::last())
        }
    }
}

struct Shared {
    handle: RawHandle,
    /// Flipped by the first close; guarantees `WinDivertClose` runs exactly once.
    closed: AtomicBool,
    stop: AtomicBool,
    stats: Arc<Stats>,
    opts: RwLock<Arc<Prepared>>,
    target_ips: TargetIps,
    /// Hop counts learned from SYN-ACKs, shared with the UDP handle.
    hops: HopTable,
}

impl Shared {
    fn shutdown(&self, how: WinDivertShutdownMode) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Err(e) = self.handle.shutdown(how) {
            tracing::warn!("WinDivertShutdown({how:?}) failed: {e}");
        }
    }

    fn close_handle(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.handle.close() {
            tracing::warn!("WinDivertClose failed: {e}");
        }
    }
}

/// Rate limiter for warnings so a broken flow cannot flood the log.
pub(crate) struct LogLimiter {
    last: Option<Instant>,
    suppressed: u64,
}

impl LogLimiter {
    pub(crate) fn new() -> Self {
        LogLimiter {
            last: None,
            suppressed: 0,
        }
    }

    /// `Some(n)` when a message may be logged now (`n` = messages suppressed since the last one).
    pub(crate) fn allow(&mut self) -> Option<u64> {
        let now = Instant::now();
        match self.last {
            Some(t) if now.duration_since(t) < LOG_INTERVAL => {
                self.suppressed += 1;
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.suppressed))
            }
        }
    }
}

/// A running packet engine.
pub struct Engine {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    dns: Option<DnsInterceptor>,
    /// Set on shutdown: the DNS warm-up thread resolves no further name after it.
    warm_stop: Arc<AtomicBool>,
    /// The UDP handle: present only while a UDP feature is on and it could be opened.
    udp: Mutex<Option<UdpEngine>>,
    /// When the last UDP open failed (cleared by a success or when UDP is no longer wanted).
    udp_failed_at: Mutex<Option<Instant>>,
}

impl Engine {
    /// Extract/load the driver, open the WinDivert handle and start the packet loop.
    /// Requires administrator rights.
    pub fn start(opts: EngineOptions) -> Result<Engine> {
        Self::start_inner(opts, None)
    }

    pub fn start_cancellable(opts: EngineOptions, cancel: &AtomicBool) -> Result<Engine> {
        Self::start_inner(opts, Some(cancel))
    }

    fn start_inner(opts: EngineOptions, cancel: Option<&AtomicBool>) -> Result<Engine> {
        driver::ensure_extracted().context("prepare WinDivert driver")?;
        // Check the resolver before opening interception handles. Ordinary traffic is
        // unaffected while the startup probe runs, even if all resolvers time out.
        let resolver = prepare_dns(&opts, cancel);
        if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
            anyhow::bail!("engine startup cancelled");
        }
        let filter = divert_filter(opts.mode);
        tracing::debug!("divert filter: {filter}");
        let handle = RawHandle::open(&filter, 0)
            .map_err(|e| anyhow::anyhow!("WinDivertOpen failed: {e}"))?;
        let shared = Arc::new(Shared {
            handle,
            closed: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            stats: Arc::new(Stats::default()),
            opts: RwLock::new(Arc::new(Prepared::new(&opts))),
            target_ips: TargetIps::new(),
            hops: HopTable::new(),
        });
        let loop_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("karasu-engine".into())
            .spawn(move || run_loop(loop_shared));
        match spawned {
            Ok(thread) => {
                tracing::info!(
                    "engine started: strategy={} mode={:?}",
                    opts.strategy,
                    opts.mode
                );
                let warm_stop = Arc::new(AtomicBool::new(false));
                let dns = start_dns(resolver, &opts, &shared.target_ips, &warm_stop);
                let (udp, udp_failed_at) = open_udp(&opts, &shared);
                Ok(Engine {
                    shared,
                    thread: Some(thread),
                    dns,
                    warm_stop,
                    udp: Mutex::new(udp),
                    udp_failed_at: Mutex::new(udp_failed_at),
                })
            }
            Err(e) => {
                shared.close_handle();
                Err(e).context("spawn engine thread")
            }
        }
    }

    /// Stop the loop and close the WinDivert handle. Never hangs: the loop is woken by a
    /// handle shutdown and joined for at most a few seconds.
    pub fn stop(mut self) {
        self.shutdown();
    }

    /// Shared set of IPs of target hosts: Targeted mode acts on a ClientHello without a visible
    /// SNI when its destination is in this set (filled by the DNS interceptor).
    pub fn target_ips(&self) -> TargetIps {
        self.shared.target_ips.clone()
    }

    /// Snapshot of the counters.
    pub fn stats(&self) -> StatsSnapshot {
        self.shared.stats.snapshot()
    }

    /// Replace the options without restarting. Takes effect from the next packet.
    ///
    /// The TCP filter is fixed at start (it is the same for both modes), so only the strategy,
    /// mode, targets and decoy host change. The UDP handle follows the options: when
    /// `quic_block` / `udp_fake` change the UDP filter, the old UDP handle is stopped (close-once,
    /// joined) and a new one is opened; with no UDP feature there is none. A UDP handle that
    /// cannot be opened is logged and UDP then simply passes.
    pub fn set_options(&self, opts: EngineOptions) {
        if let Some(dns) = &self.dns {
            dns.set_targets(opts.targets.clone());
        }
        let prepared = Arc::new(Prepared::new(&opts));
        *self
            .shared
            .opts
            .write()
            .unwrap_or_else(PoisonError::into_inner) = prepared;
        self.update_udp(&opts);
        tracing::info!(
            "engine options updated: strategy={} mode={:?}",
            opts.strategy,
            opts.mode
        );
    }

    /// Bring the UDP handle in line with `opts`. A failed open is not retried (nor warned about)
    /// more than once per [`UDP_RETRY_INTERVAL`].
    fn update_udp(&self, opts: &EngineOptions) {
        let mut slot = self.udp.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failed_at = self
            .udp_failed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let wanted = udp_filter(opts.quic_block, opts.udp_fake);
        match slot.as_ref() {
            Some(u) if u.is_running() && wanted.as_deref() == Some(u.filter()) => {
                u.set_options(opts);
                return;
            }
            None if wanted.is_none() => {
                *failed_at = None;
                return;
            }
            _ => {}
        }
        if let Some(old) = slot.take() {
            old.stop();
        }
        if wanted.is_none() {
            *failed_at = None;
            return;
        }
        if !udp_retry_due(*failed_at, Instant::now()) {
            return;
        }
        let (udp, failed) = open_udp(opts, &self.shared);
        *slot = udp;
        *failed_at = failed;
    }

    /// Counters of the DNS interceptor, if it is running.
    pub fn dns_stats(&self) -> Option<DnsStats> {
        self.dns.as_ref().map(DnsInterceptor::stats)
    }

    /// The currently installed packet strategy; `None` means packet pass-through.
    pub fn packet_strategy(&self) -> Option<StrategyId> {
        let opts = self.shared.opts.read().unwrap_or_else(PoisonError::into_inner);
        (!opts.paused).then_some(opts.strategy)
    }

    pub fn packet_loop_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub fn dns_loop_running(&self) -> bool {
        self.dns.as_ref().is_some_and(DnsInterceptor::is_running)
    }

    pub fn poll_dns(&self) {
        if let Some(dns) = &self.dns {
            dns.poll_resolver();
        }
    }

    /// The resolver changed or recovered; remove stale Windows DNS answers before rechecking.
    pub fn refresh_dns_targets(&self, targets: &[String]) {
        if self.dns.is_some() {
            let _ = crate::dns::flush_resolver_cache();
            warm_targets(targets, &self.warm_stop);
        }
    }

    /// False once the loop thread has exited (stopped, or gave up after repeated errors), or
    /// when the DNS interceptor was started and its thread has died: that is engine death too
    /// (the supervisor restarts the whole engine, which restarts DNS).
    pub fn is_running(&self) -> bool {
        let loop_alive = self.packet_loop_running();
        engine_alive(
            loop_alive,
            self.dns.as_ref().map(DnsInterceptor::is_running),
        )
    }

    fn shutdown(&mut self) {
        self.warm_stop.store(true, Ordering::SeqCst);
        if let Some(dns) = self.dns.take() {
            dns.stop();
        }
        if let Some(udp) = self
            .udp
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            udp.stop();
        }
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
            tracing::error!(
                "engine thread did not stop within {STOP_TIMEOUT:?}; closing the handle anyway"
            );
        }
        self.shared.close_handle();
        tracing::info!("engine stopped: {:?}", self.shared.stats.snapshot());
    }
}

/// Whole-engine health: the packet loop must run, and so must the DNS interceptor when there is
/// one (`None` = DNS is off or never started, which is not a failure).
fn engine_alive(loop_alive: bool, dns_alive: Option<bool>) -> bool {
    loop_alive && dns_alive.unwrap_or(true)
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Runs when the loop thread ends for any reason (including a panic). If it was not asked to
/// stop, the engine is dead: shut the handle down for both directions and close it so the
/// diverted traffic is not blackholed behind a handle nobody reads.
struct ExitGuard(Arc<Shared>);

impl Drop for ExitGuard {
    fn drop(&mut self) {
        let s = &self.0;
        if !s.stop.load(Ordering::Acquire) {
            tracing::error!("engine loop exited unexpectedly; shutting the handle down");
            s.shutdown(WinDivertShutdownMode::Both);
            s.close_handle();
        }
    }
}

/// Send `data` with a copy of `orig`'s address. Packets we built (not the original bytes) get
/// their checksum flags set to "valid" so neither WinDivert nor the NIC recomputes them: this
/// keeps the deliberately broken checksum of `FakeBadSum` intact.
fn send_one(
    shared: &Shared,
    orig_addr: &WINDIVERT_ADDRESS,
    orig_data: &[u8],
    data: &[u8],
) -> Result<(), Win32Error> {
    if data == orig_data {
        return shared.handle.send(orig_data, orig_addr);
    }
    let mut addr = *orig_addr;
    addr.set_ipchecksum(true);
    addr.set_tcpchecksum(true);
    shared.handle.send(data, &addr)
}

/// Re-inject the original unchanged, retrying once on failure.
fn send_original(
    shared: &Shared,
    addr: &WINDIVERT_ADDRESS,
    data: &[u8],
    send_log: &mut LogLimiter,
) -> bool {
    let mut result = shared.handle.send(data, addr);
    if result.is_err() {
        result = shared.handle.send(data, addr);
    }
    match result {
        Ok(()) => true,
        Err(e) => {
            shared.stats.inc_errors();
            if let Some(n) = send_log.allow() {
                tracing::warn!("re-inject failed: {e} ({n} similar suppressed)");
            }
            false
        }
    }
}

fn run_loop(shared: Arc<Shared>) {
    let _guard = ExitGuard(Arc::clone(&shared));
    let mut buf = vec![0u8; RECV_BUF];
    let mut processor = new_processor(&shared);
    let mut recv_log = LogLimiter::new();
    let mut proc_log = LogLimiter::new();
    let mut send_log = LogLimiter::new();
    let mut consecutive_errors = 0u32;
    // Reused for every recv; overwritten each time.
    let mut addr = WINDIVERT_ADDRESS::default();

    // After `stop` the loop keeps draining the queue (passing packets through unchanged) until
    // recv reports NoData, so no queued packet is lost when the handle closes.
    loop {
        let len = match shared.handle.recv(&mut buf, &mut addr) {
            Ok(n) => {
                consecutive_errors = 0;
                n
            }
            Err(e) => {
                if shared.stop.load(Ordering::Acquire) || e.0 == ERROR_NO_DATA {
                    break;
                }
                shared.stats.inc_errors();
                consecutive_errors += 1;
                if let Some(n) = recv_log.allow() {
                    tracing::warn!("WinDivertRecv failed: {e} ({n} similar suppressed)");
                }
                if consecutive_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                    tracing::error!(
                        "giving up after {consecutive_errors} consecutive recv errors (last: {e})"
                    );
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
        };
        let data = &buf[..len];
        shared.stats.inc_seen();
        let opts = Arc::clone(&shared.opts.read().unwrap_or_else(PoisonError::into_inner));
        let outbound = addr.outbound();
        // Impostor packets were injected (by us or another tool): never rewrite those, so a
        // decoy can never be picked up and rewritten again. The one thing taken from them is an
        // inbound RST after a modified hello: our engine never injects inbound RSTs, so it is a
        // DPI's doing and counts as `rst_after_hello` (it is still re-injected unchanged).
        let outcome = if shared.stop.load(Ordering::Acquire) {
            Ok(Outcome::Pass)
        } else if addr.impostor() {
            catch_unwind(AssertUnwindSafe(|| {
                processor.process_impostor(outbound, data)
            }))
        } else {
            catch_unwind(AssertUnwindSafe(|| {
                processor.process(&opts, outbound, data)
            }))
        };
        let retx = processor.take_hello_retransmits();
        if retx > 0 {
            shared.stats.add_hello_retransmits(retx);
        }
        let list = match outcome {
            Ok(Outcome::Modified(list)) => Some(list),
            Ok(Outcome::Pass) => None,
            Ok(Outcome::PassRst) => {
                shared.stats.inc_rst_after_hello();
                None
            }
            Ok(Outcome::Failed(e)) => {
                shared.stats.inc_errors();
                if let Some(n) = proc_log.allow() {
                    tracing::warn!("cannot rewrite ClientHello: {e} ({n} similar suppressed)");
                }
                None
            }
            Err(_) => {
                shared.stats.inc_errors();
                if let Some(n) = proc_log.allow() {
                    tracing::error!("panic while processing a packet ({n} similar suppressed)");
                }
                // The processor state may be inconsistent after a panic: start fresh.
                processor = new_processor(&shared);
                None
            }
        };

        match list {
            None => {
                if send_original(&shared, &addr, data, &mut send_log) {
                    shared.stats.inc_passed();
                }
            }
            Some(list) => {
                shared.stats.inc_modified();
                // Keep going after a failed piece: TCP retransmits cover a lost segment, and
                // skipping the remaining pieces would only make it worse.
                let mut sent = 0usize;
                for piece in &list {
                    match send_one(&shared, &addr, data, piece) {
                        Ok(()) => sent += 1,
                        Err(e) => {
                            shared.stats.inc_errors();
                            if let Some(n) = send_log.allow() {
                                tracing::warn!("inject failed: {e} ({n} similar suppressed)");
                            }
                        }
                    }
                }
                if sent == 0 {
                    // Nothing got out: fall back to the original so the flow is not stalled.
                    if let Err(e) = shared.handle.send(data, &addr) {
                        shared.stats.inc_errors();
                        if let Some(n) = send_log.allow() {
                            tracing::warn!(
                                "fallback re-inject failed: {e} ({n} similar suppressed)"
                            );
                        }
                    }
                }
            }
        }
    }
    tracing::debug!("engine loop exited");
}

/// The packet processor of the TCP loop: shares the target IPs and mirrors learned hops into the
/// table the UDP handle reads.
fn new_processor(shared: &Shared) -> Processor {
    Processor::with_target_ips(shared.target_ips.clone()).with_hop_sink(shared.hops.clone())
}

/// Open the UDP handle when a UDP feature is on. A failure is logged and UDP is left alone: QUIC
/// fallback and voice help are extras, never a reason to break the engine. Returns the handle
/// (none when no UDP feature is on or the open failed) and, after a failure, the time of it.
fn open_udp(opts: &EngineOptions, shared: &Shared) -> (Option<UdpEngine>, Option<Instant>) {
    match UdpEngine::open(
        opts,
        Arc::clone(&shared.stats),
        shared.target_ips.clone(),
        shared.hops.clone(),
    ) {
        Ok(u) => (u, None),
        Err(e) => {
            tracing::warn!("UDP handling disabled: {e:#}");
            (None, Some(Instant::now()))
        }
    }
}

/// Resolve the target names once through the system resolver, on a detached thread, so the DNS
/// interceptor sees the queries and the engine knows the target IPs before the first
/// connection. Best effort: failures and slow answers only mean the IPs are learned later.
/// `stop` is set by the engine on shutdown: no further name is resolved after that (a lookup
/// already in flight is not waited for). Only one such thread runs at a time.
fn warm_targets(targets: &[String], stop: &Arc<AtomicBool>) {
    let names = crate::dns::warm_names(targets);
    if names.is_empty() || stop.load(Ordering::SeqCst) {
        return;
    }
    if !claim_warm_slot(&WARM_RUNNING) {
        tracing::debug!("a DNS warm-up is still running, skipping this one");
        return;
    }
    let stop = Arc::clone(stop);
    let spawned = std::thread::Builder::new()
        .name("karasu-dns-warm".into())
        .spawn(move || {
            use std::net::ToSocketAddrs;
            warm_loop(&names, &stop, |n| {
                let _ = (n, 443u16).to_socket_addrs();
            });
            WARM_RUNNING.store(false, Ordering::SeqCst);
        });
    if let Err(e) = spawned {
        WARM_RUNNING.store(false, Ordering::SeqCst);
        tracing::warn!("cannot start the DNS warm-up thread: {e}");
    }
}

/// At most one warm-up thread alive at a time, across engine restarts.
static WARM_RUNNING: AtomicBool = AtomicBool::new(false);

/// Take the single warm-up slot; false when a warm-up thread already holds it.
fn claim_warm_slot(slot: &AtomicBool) -> bool {
    slot.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// Resolve `names` one by one with `resolve`, checking `stop` before every name. Returns how many
/// names were resolved.
fn warm_loop(names: &[String], stop: &AtomicBool, mut resolve: impl FnMut(&str)) -> usize {
    let mut done = 0;
    for n in names {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        resolve(n);
        done += 1;
    }
    done
}

/// Prepare and check the resolver before opening interception handles. If construction fails,
/// the engine can still run with DNS untouched.
fn prepare_dns(opts: &EngineOptions, cancel: Option<&AtomicBool>) -> Option<FailoverResolver> {
    if opts.dns == DnsChoice::Off || cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
        return None;
    }
    let client = match FailoverResolver::from_choice(&opts.dns) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("DoH disabled, cannot create the client: {e:#}");
            return None;
        }
    };
    if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) { return None; }
    client.prepare(opts.dns == DnsChoice::Auto, opts.dns_preferred, cancel);
    Some(client)
}

fn start_dns(
    client: Option<FailoverResolver>,
    opts: &EngineOptions,
    target_ips: &TargetIps,
    warm_stop: &Arc<AtomicBool>,
) -> Option<DnsInterceptor> {
    let client = client?;
    match DnsInterceptor::start(client, opts.targets.clone(), target_ips.clone()) {
        Ok(d) => {
            warm_targets(&opts.targets, warm_stop);
            Some(d)
        }
        Err(e) => {
            tracing::warn!("DNS interception disabled: {e:#}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{claim_warm_slot, engine_alive, udp_retry_due, warm_loop, UDP_RETRY_INTERVAL};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn udp_retry_is_rate_limited() {
        let t0 = Instant::now();
        assert!(udp_retry_due(None, t0), "no failure yet: open at once");
        let fail = Some(t0);
        assert!(!udp_retry_due(fail, t0), "same instant");
        assert!(!udp_retry_due(
            fail,
            t0 + UDP_RETRY_INTERVAL - Duration::from_millis(1)
        ));
        assert!(udp_retry_due(fail, t0 + UDP_RETRY_INTERVAL));
        assert!(udp_retry_due(fail, t0 + UDP_RETRY_INTERVAL * 3));
        // A failure time in the future (clock oddity) never panics and waits.
        assert!(!udp_retry_due(Some(t0 + Duration::from_secs(5)), t0));
    }

    #[test]
    fn warm_loop_stops_before_every_name() {
        let names: Vec<String> = ["a.com", "b.com", "c.com"].map(String::from).to_vec();
        let stop = AtomicBool::new(false);
        let mut seen = Vec::new();
        let n = warm_loop(&names, &stop, |x| seen.push(x.to_string()));
        assert_eq!((n, seen.len()), (3, 3));
        // Stop raised during the first name: nothing after it is resolved.
        let mut seen = Vec::new();
        let n = warm_loop(&names, &stop, |x| {
            seen.push(x.to_string());
            stop.store(true, Ordering::SeqCst);
        });
        assert_eq!((n, seen), (1, vec!["a.com".to_string()]));
        // Already stopped: no name at all.
        assert_eq!(warm_loop(&names, &stop, |_| panic!("resolved")), 0);
    }

    #[test]
    fn warm_slot_is_single() {
        let slot = AtomicBool::new(false);
        assert!(claim_warm_slot(&slot));
        assert!(!claim_warm_slot(&slot));
        slot.store(false, Ordering::SeqCst);
        assert!(claim_warm_slot(&slot));
    }

    #[test]
    fn dead_dns_interceptor_is_engine_death() {
        assert!(engine_alive(true, None), "no DNS interception is fine");
        assert!(engine_alive(true, Some(true)));
        assert!(!engine_alive(true, Some(false)), "DNS thread died");
        assert!(!engine_alive(false, Some(true)), "packet loop died");
        assert!(!engine_alive(false, None));
    }
}
