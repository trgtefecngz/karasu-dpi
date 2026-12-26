//! Lock-free engine counters.

use std::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time copy of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// Packets received from WinDivert.
    pub seen: u64,
    /// ClientHellos that were rewritten (split / disordered / preceded by a decoy).
    pub modified: u64,
    /// Connections of which at least one packet was rewritten.
    pub connections: u64,
    /// Packets re-injected unchanged.
    pub passed: u64,
    /// Parse / rewrite / send failures (the original is re-injected where possible).
    pub errors: u64,
    /// Inbound RSTs shortly after a modified hello (also counted when flagged impostor: our
    /// engine never injects inbound RSTs, so one is a DPI's doing).
    pub rst_after_hello: u64,
    /// Modified flows on which the client retransmitted an already handled hello segment (each
    /// flow counted at most once). A DPI that drops packets silently sends no RST.
    pub hello_retransmits: u64,
    /// Hellos for listed sites that began unchanged: the name stood in a later segment, and nothing
    /// told whose address it was.
    pub late_starts: u64,
    /// Outbound QUIC Initial packets dropped so the browser falls back to TCP.
    pub quic_dropped: u64,
    /// Fake datagrams sent before the first packet of a UDP voice flow (experimental).
    pub udp_fakes: u64,
}

/// Shared counters; cheap to bump from the packet loop.
#[derive(Debug, Default)]
pub struct Stats {
    seen: AtomicU64,
    modified: AtomicU64,
    connections: AtomicU64,
    passed: AtomicU64,
    errors: AtomicU64,
    rst_after_hello: AtomicU64,
    hello_retransmits: AtomicU64,
    late_starts: AtomicU64,
    quic_dropped: AtomicU64,
    udp_fakes: AtomicU64,
}

impl Stats {
    pub fn inc_seen(&self) {
        self.seen.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_modified(&self) {
        self.modified.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add_connections(&self, n: u64) {
        self.connections.fetch_add(n, Ordering::Relaxed);
    }
    pub fn inc_passed(&self) {
        self.passed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_rst_after_hello(&self) {
        self.rst_after_hello.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add_hello_retransmits(&self, n: u64) {
        self.hello_retransmits.fetch_add(n, Ordering::Relaxed);
    }
    pub fn add_late_starts(&self, n: u64) {
        self.late_starts.fetch_add(n, Ordering::Relaxed);
    }
    pub fn inc_quic_dropped(&self) {
        self.quic_dropped.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_udp_fakes(&self) {
        self.udp_fakes.fetch_add(1, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            seen: self.seen.load(Ordering::Relaxed),
            modified: self.modified.load(Ordering::Relaxed),
            connections: self.connections.load(Ordering::Relaxed),
            passed: self.passed.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            rst_after_hello: self.rst_after_hello.load(Ordering::Relaxed),
            hello_retransmits: self.hello_retransmits.load(Ordering::Relaxed),
            late_starts: self.late_starts.load(Ordering::Relaxed),
            quic_dropped: self.quic_dropped.load(Ordering::Relaxed),
            udp_fakes: self.udp_fakes.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_snapshot() {
        let s = Stats::default();
        assert_eq!(s.snapshot(), StatsSnapshot::default());
        s.inc_seen();
        s.inc_seen();
        s.inc_modified();
        s.add_connections(5);
        s.inc_passed();
        s.inc_errors();
        s.inc_rst_after_hello();
        s.add_hello_retransmits(3);
        s.add_late_starts(4);
        s.inc_quic_dropped();
        s.inc_udp_fakes();
        s.inc_udp_fakes();
        assert_eq!(
            s.snapshot(),
            StatsSnapshot {
                seen: 2,
                modified: 1,
                connections: 5,
                passed: 1,
                errors: 1,
                rst_after_hello: 1,
                hello_retransmits: 3,
                late_starts: 4,
                quic_dropped: 1,
                udp_fakes: 2
            }
        );
    }
}
