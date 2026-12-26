//! The WinDivert packet loop: one recv thread, re-injection of the original or rewritten
//! packets, hot-swappable options and a stop that always closes the handle.

use super::filter::{divert_filter, udp_filter};
use super::plan::{Outcome, Prepared, Processor};
use super::stats::{Stats, StatsSnapshot};
use super::targets::TargetIps;
use super::udp::{HopTable, UdpEngine};
use super::{EngineOptions, StrategyId};
use crate::config::{DnsChoice, DnsProvider};
use crate::dns::breaker::FailoverResolver;
use crate::dns::intercept::{DnsInterceptor, DnsStats};
use crate::platform::driver;
use anyhow::{Context, Result};
use std::fmt;
use lru::LruCache;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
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
/// Least time between two attempts to start Secure DNS after the engine came up without it.
const DNS_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// See [`Engine::learn_targets`].
const LEARNED_FOR: Duration = Duration::from_secs(60);
/// Connections remembered as rewritten.
const REWRITTEN_KEPT: NonZeroUsize = NonZeroUsize::new(512).unwrap();

/// May the UDP handle be opened again? Always when it has not failed; after a failure only once
/// [`UDP_RETRY_INTERVAL`] has passed. Without this every `set_options` call (auto-select makes
/// dozens) would retry the open and log the same warning each time.
pub(crate) fn udp_retry_due(last_failure: Option<Instant>, now: Instant) -> bool {
    match last_failure {
        None => true,
        Some(t) => now.saturating_duration_since(t) >= UDP_RETRY_INTERVAL,
    }
}

/// The UDP thread ended by itself. The first time it is opened again at once (`None`); when it did
/// not last, that counts as a failure, or it would be opened anew on every look.
fn wait_after_death(last: Option<Instant>, now: Instant) -> Option<Instant> {
    (!udp_retry_due(last, now)).then_some(now)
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
    /// Addresses learned from hellos and our own lookups, see `Processor`.
    named: TargetIps,
    /// Hop counts learned from SYN-ACKs, shared with the UDP handle.
    hops: HopTable,
    /// The last connections whose first message was rewritten, by local port and remote address:
    /// with which strategy, and when. Only a record; it changes no packet.
    rewritten: Rewritten,
}

struct Rewritten(Mutex<LruCache<(u16, SocketAddr), (StrategyId, Instant)>>);

impl Rewritten {
    fn new() -> Rewritten {
        Rewritten(Mutex::new(LruCache::new(REWRITTEN_KEPT)))
    }

    /// `packet` is the outbound one that was rewritten.
    fn note(&self, strategy: StrategyId, packet: &[u8]) {
        if let Ok(v) = super::inject::view(packet) {
            let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            known.put((v.sport, SocketAddr::new(v.dst, v.dport)), (strategy, Instant::now()));
        }
    }

    fn since(&self, local_port: u16, to: SocketAddr, since: Instant) -> Option<StrategyId> {
        let known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.peek(&(local_port, to)).filter(|(_, at)| *at >= since).map(|(s, _)| *s)
    }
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
    dns: Arc<Late<DnsInterceptor>>,
    /// What the engine runs with, for a DNS part that starts later.
    dns_opts: Arc<Mutex<EngineOptions>>,
    /// Set on shutdown: the DNS warm-up thread resolves no further name after it.
    warm_stop: Arc<AtomicBool>,
    /// The UDP handle: present only while a UDP feature is on and it could be opened.
    udp: Mutex<Option<UdpEngine>>,
    /// When the last UDP open failed (cleared by a success or when UDP is no longer wanted).
    udp_failed_at: Mutex<Option<Instant>>,
    /// When the UDP thread last ended by itself.
    udp_died_at: Mutex<Option<Instant>>,
}

/// A part of the engine that may not be there at the start and is tried again in the background.
/// Asking the providers happens outside its lock; opening the handles happens under it, so that
/// nothing gets in after `close`.
struct Late<T>(Mutex<LateState<T>>);

struct LateState<T> {
    part: Option<T>,
    /// When the last attempt ended without it.
    failed_at: Instant,
    trying: bool,
    closed: bool,
}

impl<T> Late<T> {
    fn new(part: Option<T>, now: Instant) -> Late<T> {
        Late(Mutex::new(LateState { part, failed_at: now, trying: false, closed: false }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LateState<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        self.lock().part.as_ref().map(f)
    }

    /// May the caller try to start it now? If so, `finish` must follow.
    fn claim(&self, now: Instant) -> bool {
        let mut s = self.lock();
        let due = s.part.is_none()
            && !s.trying
            && !s.closed
            && now.saturating_duration_since(s.failed_at) >= DNS_RETRY_INTERVAL;
        s.trying |= due;
        due
    }

    /// The end of an attempt. `start` runs only while the engine is still wanted, and `close`
    /// waits for it, so nothing it opens is left behind.
    fn finish(&self, now: Instant, start: impl FnOnce() -> Option<T>) {
        let mut s = self.lock();
        s.trying = false;
        s.failed_at = now;
        if !s.closed && s.part.is_none() {
            s.part = start();
        }
    }

    fn close(&self) -> Option<T> {
        let mut s = self.lock();
        s.closed = true;
        s.part.take()
    }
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
            named: TargetIps::new(),
            hops: HopTable::new(),
            rewritten: Rewritten::new(),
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
                let dns = start_dns(resolver, &opts, &shared.target_ips, &shared.named, &warm_stop);
                let (udp, udp_failed_at) = open_udp(&opts, &shared);
                Ok(Engine {
                    shared,
                    thread: Some(thread),
                    dns: Arc::new(Late::new(dns, Instant::now())),
                    dns_opts: Arc::new(Mutex::new(opts.clone())),
                    warm_stop,
                    udp: Mutex::new(udp),
                    udp_failed_at: Mutex::new(udp_failed_at),
                    udp_died_at: Mutex::new(None),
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
        // First, so an attempt that starts now does not come up with the old sites.
        self.dns_opts.lock().unwrap_or_else(PoisonError::into_inner).clone_from(&opts);
        self.dns.get(|dns| dns.set_targets(opts.targets.clone()));
        let prepared = Arc::new(Prepared::new(&opts));
        let old = std::mem::replace(
            &mut *self
                .shared
                .opts
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            Arc::clone(&prepared),
        );
        if prepared.targets != old.targets {
            // It was learned against the old list.
            self.shared.named.clear();
        }
        // Also without a change: this reopens a UDP handle that failed.
        self.update_udp(&opts);
        if !prepared.acts_like(&old) {
            let strategy = if opts.paused { "none (pass-through)" } else { opts.strategy.as_str() };
            tracing::info!("engine options updated: strategy={strategy} mode={:?}", opts.mode);
        }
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

    /// Notice a UDP handle whose thread has ended, and open it anew: at once, and
    /// when that one does not last either, after [`UDP_RETRY_INTERVAL`]. Until then QUIC passes and browsers go around the TCP methods.
    pub fn poll_udp(&self) {
        let died = {
            let mut slot = self.udp.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.as_ref().is_some_and(UdpEngine::is_running) {
                return;
            }
            slot.take()
        };
        if let Some(old) = died {
            tracing::error!("UDP handling ended by itself; starting it again");
            old.stop();
            let now = Instant::now();
            let mut last = self.udp_died_at.lock().unwrap_or_else(PoisonError::into_inner);
            *self.udp_failed_at.lock().unwrap_or_else(PoisonError::into_inner) =
                wait_after_death(*last, now);
            *last = Some(now);
        }
        let opts = self.dns_opts.lock().unwrap_or_else(PoisonError::into_inner).clone();
        self.update_udp(&opts);
    }

    /// Counters of the DNS interceptor, if it is running.
    pub fn dns_stats(&self) -> Option<DnsStats> {
        self.dns.get(DnsInterceptor::stats)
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
        self.dns.get(DnsInterceptor::is_running) == Some(true)
    }

    /// The strategy with which the first message of this connection was rewritten, if it was
    /// since `since` (a local port can be used again).
    pub fn rewrote(&self, local_port: u16, to: SocketAddr, since: Instant) -> Option<StrategyId> {
        self.shared.rewritten.since(local_port, to, since)
    }

    /// These addresses belong to sites on the list, for a short while. The interceptor learns
    /// that from the lookups it answers; a comparison of providers looks names up past it.
    pub fn learn_targets(&self, addresses: &[std::net::IpAddr]) {
        for ip in addresses {
            self.shared.target_ips.insert(*ip, LEARNED_FOR);
        }
    }

    /// How many hops a decoy to this server gets on port 443; `None` when it gets none, or nothing is
    /// known about the server yet.
    pub fn decoy_reach(&self, to: std::net::IpAddr) -> Option<u8> {
        super::plan::decoy_ttl(Some(self.shared.hops.get(to)?))
    }

    /// Use this Secure DNS provider from now on; false when that is not possible.
    pub fn prefer_dns(&self, provider: DnsProvider, latency_ms: u64) -> bool {
        self.dns.get(|d| d.prefer(provider.name(), latency_ms)) == Some(true)
    }

    /// Let Secure DNS look after itself. When it could not start (a server name that did not
    /// resolve yet, a handle that could not be opened), try again; that happens in a thread of its
    /// own, because it takes seconds.
    pub fn poll_dns(&self) {
        if self.dns.get(DnsInterceptor::poll_resolver).is_some() {
            return;
        }
        let now_wanted = Arc::clone(&self.dns_opts);
        let opts = move || now_wanted.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if opts().dns == DnsChoice::Off || !self.dns.claim(Instant::now()) {
            return;
        }
        let (dns, stop) = (Arc::clone(&self.dns), Arc::clone(&self.warm_stop));
        let (ips, named) = (self.shared.target_ips.clone(), self.shared.named.clone());
        let spawned = std::thread::Builder::new().name("karasu-dns-start".into()).spawn(move || {
            let resolver = catch_unwind(AssertUnwindSafe(|| prepare_dns(&opts(), Some(&stop)))).unwrap_or(None);
            // The sites may have changed while the providers were asked.
            dns.finish(Instant::now(), || start_dns(resolver, &opts(), &ips, &named, &stop));
        });
        if spawned.is_err() {
            self.dns.finish(Instant::now(), || None);
        }
    }

    /// The resolver changed or recovered; remove stale Windows DNS answers before rechecking.
    pub fn refresh_dns_targets(&self, targets: &[String]) {
        if self.dns.get(|_| ()).is_some() {
            let _ = crate::dns::flush_resolver_cache();
            warm_targets(targets, &self.shared.named, &self.warm_stop);
        }
    }

    /// False once the loop thread has exited (stopped, or gave up after repeated errors), or
    /// when the DNS interceptor was started and its thread has died: that is engine death too
    /// (the supervisor restarts the whole engine, which restarts DNS).
    pub fn is_running(&self) -> bool {
        let loop_alive = self.packet_loop_running();
        engine_alive(
            loop_alive,
            self.dns.get(DnsInterceptor::is_running),
        )
    }

    fn shutdown(&mut self) {
        self.warm_stop.store(true, Ordering::SeqCst);
        if let Some(dns) = self.dns.close() {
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
        // Not while stopping: then every packet passes.
        if !outbound && opts.holds_back(data) && !shared.stop.load(Ordering::Acquire) {
            continue;
        }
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
        let new = processor.take_connections();
        if new > 0 {
            shared.stats.add_connections(new);
        }
        let late = processor.take_late_starts();
        if late > 0 {
            shared.stats.add_late_starts(late);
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
                if sent > 0 {
                    shared.rewritten.note(opts.strategy, data);
                } else {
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
    Processor::with_target_ips(shared.target_ips.clone())
        .with_named(shared.named.clone())
        .with_hop_sink(shared.hops.clone())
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
/// already in flight is not waited for). The answers also go to `named`, for the case that Windows
/// asks past the interceptor. Only one such thread runs at a time.
fn warm_targets(targets: &[String], named: &TargetIps, stop: &Arc<AtomicBool>) {
    let names = crate::dns::warm_names(targets);
    if names.is_empty() || stop.load(Ordering::SeqCst) {
        return;
    }
    if !claim_warm_slot(&WARM_RUNNING) {
        tracing::debug!("a DNS warm-up is still running, skipping this one");
        return;
    }
    let (named, stop) = (named.clone(), Arc::clone(stop));
    let spawned = std::thread::Builder::new()
        .name("karasu-dns-warm".into())
        .spawn(move || {
            use std::net::ToSocketAddrs;
            warm_loop(&names, &stop, |n| {
                for a in (n, 443u16).to_socket_addrs().into_iter().flatten() {
                    named.insert_default(a.ip());
                }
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
    named: &TargetIps,
    warm_stop: &Arc<AtomicBool>,
) -> Option<DnsInterceptor> {
    let client = client?;
    match DnsInterceptor::start(client, opts.targets.clone(), target_ips.clone()) {
        Ok(d) => {
            warm_targets(&opts.targets, named, warm_stop);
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
    use super::{Late, DNS_RETRY_INTERVAL};
    use super::{claim_warm_slot, engine_alive, udp_retry_due, wait_after_death, warm_loop, Rewritten, UDP_RETRY_INTERVAL};
    use crate::engine::StrategyId;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn a_udp_thread_that_ended_comes_back_but_not_in_a_loop() {
        let t = Instant::now();
        assert!(udp_retry_due(wait_after_death(None, t), t), "at once");
        let again = t + Duration::from_secs(1);
        let wait = wait_after_death(Some(t), again);
        assert!(!udp_retry_due(wait, again), "it did not last");
        assert!(udp_retry_due(wait, again + UDP_RETRY_INTERVAL));
        assert_eq!(wait_after_death(Some(t), t + UDP_RETRY_INTERVAL), None, "it did last");
    }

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
    fn a_missing_part_is_tried_again_and_never_after_the_end() {
        let t = Instant::now();
        let late: Late<u8> = Late::new(None, t);
        assert!(!late.claim(t), "it has just failed");
        let t = t + DNS_RETRY_INTERVAL;
        assert!(late.claim(t));
        assert!(!late.claim(t), "one attempt at a time");
        late.finish(t, || None);
        assert!(!late.claim(t + DNS_RETRY_INTERVAL / 2));
        let t = t + DNS_RETRY_INTERVAL;
        assert!(late.claim(t));
        late.finish(t, || Some(7));
        assert_eq!(late.get(|n| *n), Some(7));
        assert!(!late.claim(t + DNS_RETRY_INTERVAL * 9), "it is there");
        assert_eq!(late.close(), Some(7));
        // An attempt that is under way when the engine stops opens nothing.
        let late: Late<u8> = Late::new(None, t);
        assert!(late.claim(t + DNS_RETRY_INTERVAL));
        assert_eq!(late.close(), None);
        late.finish(t, || panic!("started after the end"));
        assert!(!late.claim(t + DNS_RETRY_INTERVAL * 9));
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
    fn a_rewritten_connection_is_known_by_its_port_and_address() {
        // IPv4 and TCP headers: 192.0.2.7:50000 to 203.0.114.9:443, one byte of data.
        let mut p = vec![0x45, 0, 0, 41, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 7, 203, 0, 114, 9];
        p.extend([0xC3, 0x50, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0, 0x16]);
        let before = Instant::now();
        let r = Rewritten::new();
        r.note(StrategyId::FakeTtl, &p);
        let to = "203.0.114.9:443".parse().unwrap();
        assert_eq!(r.since(50000, to, before), Some(StrategyId::FakeTtl));
        assert_eq!(r.since(50001, to, before), None);
        assert_eq!(r.since(50000, "203.0.114.8:443".parse().unwrap(), before), None);
        assert_eq!(r.since(50000, to, Instant::now() + Duration::from_secs(1)), None, "an older one");
        r.note(StrategyId::FakeTtl, &p[..10]);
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
