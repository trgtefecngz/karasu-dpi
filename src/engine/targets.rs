//! Shared set of destination IPs known to belong to target hosts (filled from DNS answers by
//! the DNS interceptor). Targeted mode uses it for ClientHellos whose SNI is not in the
//! first TCP segment and for QUIC. Addresses also observed for ordinary hosts are
//! ambiguous and must not be used for IP-only decisions. Entries expire; the set is bounded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Default lifetime of an entry.
pub const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// Maximum number of remembered IPs; the entry closest to expiry is evicted first.
pub const MAX_ENTRIES: usize = 16384;

/// Cheap-to-clone handle to the shared set.
#[derive(Debug, Clone, Default)]
pub struct TargetIps {
    inner: Arc<RwLock<HashMap<IpAddr, Evidence>>>,
}

#[derive(Debug, Default)]
struct Evidence {
    target: Option<Instant>,
    other: Option<Instant>,
}

impl Evidence {
    fn expiry(&self) -> Option<Instant> {
        self.target.max(self.other)
    }
}

impl TargetIps {
    pub fn new() -> TargetIps {
        TargetIps::default()
    }

    /// Forget everything.
    pub fn clear(&self) {
        self.inner.write().unwrap_or_else(PoisonError::into_inner).clear();
    }

    /// Remember `ip` for `ttl` from now.
    pub fn insert(&self, ip: IpAddr, ttl: Duration) {
        self.insert_at(Instant::now(), ip, ttl);
    }

    /// Remember `ip` for [`DEFAULT_TTL`].
    pub fn insert_default(&self, ip: IpAddr) {
        self.insert(ip, DEFAULT_TTL);
    }

    /// DNS also returned this IP for a host outside the target list. Keep the evidence even
    /// when we have not seen it for a target yet, since either DNS answer may arrive first.
    pub fn observe_other(&self, ip: IpAddr, ttl: Duration) {
        self.remember(Instant::now(), ip, ttl, false);
    }

    /// [`observe_other`](Self::observe_other) with an explicit clock.
    pub fn observe_other_at(&self, now: Instant, ip: IpAddr, ttl: Duration) {
        self.remember(now, ip, ttl, false);
    }

    /// True while there is live evidence that a host outside the list uses this IP.
    pub fn is_shared_at(&self, now: Instant, ip: IpAddr) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .is_some_and(|e| e.other.is_some_and(|end| end > now))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.contains_at(Instant::now(), ip)
    }

    /// Number of stored entries (expired ones included until they are purged).
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// [`insert`](Self::insert) with an explicit clock (tests).
    pub fn insert_at(&self, now: Instant, ip: IpAddr, ttl: Duration) {
        self.remember(now, ip, ttl, true);
    }

    fn remember(&self, now: Instant, ip: IpAddr, ttl: Duration, target: bool) {
        let Some(expiry) = now.checked_add(ttl) else {
            return;
        };
        let mut map = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_ENTRIES && !map.contains_key(&ip) {
            map.retain(|_, e| e.expiry().is_some_and(|end| end > now));
            if map.len() >= MAX_ENTRIES {
                let oldest = map.iter().min_by_key(|(_, e)| e.expiry()).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    map.remove(&k);
                }
            }
        }
        let evidence = map.entry(ip).or_default();
        let slot = if target {
            &mut evidence.target
        } else {
            &mut evidence.other
        };
        *slot = (*slot).max(Some(expiry));
    }

    /// True while the IP has live target evidence and no live contrary evidence.
    /// [`contains`](Self::contains) with an explicit clock (tests).
    pub fn contains_at(&self, now: Instant, ip: IpAddr) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .is_some_and(|e| {
                e.target.is_some_and(|end| end > now) && e.other.is_none_or(|end| end <= now)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(n))
    }

    #[test]
    fn insert_contains_and_expire() {
        let t = TargetIps::new();
        let now = Instant::now();
        t.insert_at(now, ip(1), Duration::from_secs(10));
        assert!(t.contains_at(now, ip(1)));
        assert!(t.contains_at(now + Duration::from_secs(9), ip(1)));
        assert!(!t.contains_at(now + Duration::from_secs(10), ip(1)));
        assert!(!t.contains_at(now, ip(2)));
    }

    #[test]
    fn clones_share_state_and_reinsert_extends() {
        let a = TargetIps::new();
        let b = a.clone();
        let now = Instant::now();
        a.insert_at(now, ip(1), Duration::from_secs(10));
        b.insert_at(now, ip(1), Duration::from_secs(100));
        a.insert_at(now, ip(1), Duration::from_secs(5));
        assert!(b.contains_at(now + Duration::from_secs(50), ip(1)));
    }

    #[test]
    fn shared_addresses_are_ambiguous_in_both_answer_orders() {
        let t = TargetIps::new();
        let now = Instant::now();
        for (id, first_is_target) in [(1, true), (2, false)] {
            t.remember(now, ip(id), Duration::from_secs(10), first_is_target);
            t.remember(now, ip(id), Duration::from_secs(10), !first_is_target);
            assert!(!t.contains_at(now, ip(id)));
            t.insert_at(now, ip(id), Duration::from_secs(30));
            assert!(!t.contains_at(now + Duration::from_secs(9), ip(id)));
            assert!(t.contains_at(now + Duration::from_secs(10), ip(id)));
        }
    }

    #[test]
    fn bounded_evicts_oldest() {
        let t = TargetIps::new();
        let now = Instant::now();
        for i in 0..MAX_ENTRIES as u32 {
            t.insert_at(
                now + Duration::from_millis(u64::from(i)),
                ip(i),
                Duration::from_secs(60),
            );
        }
        assert_eq!(t.len(), MAX_ENTRIES);
        let later = now + Duration::from_secs(1);
        t.insert_at(later, ip(999_999), Duration::from_secs(60));
        assert_eq!(t.len(), MAX_ENTRIES);
        assert!(!t.contains_at(later, ip(0)), "oldest evicted");
        assert!(t.contains_at(later, ip(1)));
        assert!(t.contains_at(later, ip(999_999)));
    }

    #[test]
    fn full_set_purges_expired_first() {
        let t = TargetIps::new();
        let now = Instant::now();
        for i in 0..MAX_ENTRIES as u32 {
            t.insert_at(now, ip(i), Duration::from_secs(1 + u64::from(i % 2) * 100));
        }
        let later = now + Duration::from_secs(5);
        t.insert_at(later, ip(777_777), Duration::from_secs(60));
        assert!(t.len() <= MAX_ENTRIES / 2 + 1, "expired entries purged");
        assert!(t.contains_at(later, ip(1)), "live entry kept");
    }
}
