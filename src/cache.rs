//! Per-target failure cache used to skip the direct probe on repeated
//! failures for the same original destination.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Reset,
    GatewayReset,
    Timeout,
}

impl FailureKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "reset" => Some(Self::Reset),
            "gateway_reset" => Some(Self::GatewayReset),
            "timeout" => Some(Self::Timeout),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::GatewayReset => "gateway_reset",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    kind: FailureKind,
    recorded_at: Instant,
    ttl: Duration,
    last_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSnapshotEntry {
    pub target: SocketAddr,
    pub kind: FailureKind,
    pub remaining_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSnapshot {
    pub entries: Vec<CacheSnapshotEntry>,
    pub hits: u64,
    pub inserts: u64,
    pub evictions: u64,
    pub expirations: u64,
}

pub struct FailureCache {
    max_entries: usize,
    reset_ttl: Duration,
    timeout_ttl: Duration,
    entries: std::collections::HashMap<(SocketAddr, bool), Entry>,
    clock: u64,
    hits: u64,
    inserts: u64,
    evictions: u64,
    expirations: u64,
}

impl FailureCache {
    pub fn new(max_entries: usize, reset_ttl: Duration, timeout_ttl: Duration) -> Self {
        Self {
            max_entries,
            reset_ttl,
            timeout_ttl,
            entries: std::collections::HashMap::new(),
            clock: 0,
            hits: 0,
            inserts: 0,
            evictions: 0,
            expirations: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    fn ttl_for(&self, kind: FailureKind) -> Duration {
        match kind {
            FailureKind::Reset | FailureKind::GatewayReset => self.reset_ttl,
            FailureKind::Timeout => self.timeout_ttl,
        }
    }

    /// Returns true when the target is cached and still fresh.
    pub fn lookup(&mut self, target: SocketAddr, now: Instant) -> Option<FailureKind> {
        self.lookup_scoped(target, false, now)
    }

    pub fn lookup_scoped(
        &mut self,
        target: SocketAddr,
        gateway_probe: bool,
        now: Instant,
    ) -> Option<FailureKind> {
        let key = (target, gateway_probe);
        if let Some(entry) = self.entries.get(&key) {
            let expired = now >= entry.recorded_at + entry.ttl;
            if expired {
                self.entries.remove(&key);
                self.expirations += 1;
                return None;
            }
            let kind = entry.kind;
            self.hits += 1;
            self.clock += 1;
            if let Some(e) = self.entries.get_mut(&key) {
                e.last_used = self.clock;
            }
            return Some(kind);
        }
        None
    }

    pub fn record(&mut self, target: SocketAddr, kind: FailureKind, now: Instant) {
        let ttl = self.ttl_for(kind);
        self.clock += 1;
        let entry = Entry {
            kind,
            recorded_at: now,
            ttl,
            last_used: self.clock,
        };
        let key = (target, kind == FailureKind::GatewayReset);
        if self.entries.insert(key, entry).is_none() {
            self.inserts += 1;
        }
        self.purge_expired(now);
        while self.entries.len() > self.max_entries {
            // Evict expired first, then LRU.
            self.purge_expired(now);
            if self.entries.len() <= self.max_entries {
                break;
            }
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.entries.remove(&oldest);
            self.evictions += 1;
        }
    }

    pub fn success(&mut self, target: SocketAddr) {
        self.remove(target);
    }

    pub fn purge_expired(&mut self, now: Instant) {
        let before = self.entries.len();
        self.entries.retain(|_, e| now < e.recorded_at + e.ttl);
        let removed = before - self.entries.len();
        if removed > 0 {
            self.expirations += removed as u64;
        }
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    pub fn remove(&mut self, target: SocketAddr) -> bool {
        self.remove_scoped(target, false)
    }

    pub fn remove_scoped(&mut self, target: SocketAddr, gateway_probe: bool) -> bool {
        self.entries.remove(&(target, gateway_probe)).is_some()
    }

    pub fn snapshot(&mut self, now: Instant) -> CacheSnapshot {
        self.purge_expired(now);
        let mut entries: Vec<_> = self
            .entries
            .iter()
            .map(|((target, _), e)| CacheSnapshotEntry {
                target: *target,
                kind: e.kind,
                remaining_ms: (e.recorded_at + e.ttl)
                    .saturating_duration_since(now)
                    .as_millis() as u64,
            })
            .collect();
        entries.sort_by_key(|e| e.target);
        CacheSnapshot {
            entries,
            hits: self.hits,
            inserts: self.inserts,
            evictions: self.evictions,
            expirations: self.expirations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), port))
    }

    fn cache(max: usize) -> FailureCache {
        FailureCache::new(max, Duration::from_secs(300), Duration::from_secs(30))
    }

    #[test]
    fn lookup_miss_then_hit() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(443);
        assert_eq!(c.lookup(a, now), None);
        c.record(a, FailureKind::Reset, now);
        assert_eq!(c.lookup(a, now), Some(FailureKind::Reset));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn reset_and_timeout_ttls_are_distinct() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(443);
        let b = addr(8443);
        c.record(a, FailureKind::Reset, now);
        c.record(b, FailureKind::Timeout, now);

        // timeout (30s) expires, reset (300s) still fresh
        let t = now + Duration::from_secs(30);
        assert_eq!(c.lookup(b, t), None);
        assert_eq!(c.lookup(a, t), Some(FailureKind::Reset));

        let t2 = now + Duration::from_secs(300);
        assert_eq!(c.lookup(a, t2), None);
    }

    #[test]
    fn expired_lookup_removes_and_counts() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(443);
        c.record(a, FailureKind::Timeout, now);
        let t = now + Duration::from_secs(31);
        assert_eq!(c.lookup(a, t), None);
        assert_eq!(c.len(), 0);
        let snap = c.snapshot(t);
        assert_eq!(snap.expirations, 1);
    }

    #[test]
    fn success_clears_entry() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(443);
        c.record(a, FailureKind::Reset, now);
        c.success(a);
        assert_eq!(c.lookup(a, now), None);
        assert!(c.is_empty());
    }

    #[test]
    fn evicts_lru_when_full() {
        let now = Instant::now();
        let mut c = cache(2);
        let a = addr(1);
        let b = addr(2);
        let d = addr(3);
        c.record(a, FailureKind::Reset, now);
        c.record(b, FailureKind::Reset, now);
        // touch a so b becomes LRU
        assert_eq!(c.lookup(a, now), Some(FailureKind::Reset));
        c.record(d, FailureKind::Reset, now);
        assert_eq!(c.len(), 2);
        assert_eq!(c.lookup(b, now), None);
        assert_eq!(c.lookup(a, now), Some(FailureKind::Reset));
        assert_eq!(c.lookup(d, now), Some(FailureKind::Reset));
        let snap = c.snapshot(now);
        assert_eq!(snap.evictions, 1);
    }

    #[test]
    fn re_record_updates_kind_and_ttl() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(443);
        c.record(a, FailureKind::Reset, now);
        let later = now + Duration::from_secs(200);
        c.record(a, FailureKind::Timeout, later);
        let t = later + Duration::from_secs(10);
        assert_eq!(c.lookup(a, t), Some(FailureKind::Timeout));
        let t2 = later + Duration::from_secs(300);
        assert_eq!(c.lookup(a, t2), None);
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn clear_and_remove() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(1);
        let b = addr(2);
        c.record(a, FailureKind::Reset, now);
        c.record(b, FailureKind::Timeout, now);
        assert!(c.remove(a));
        assert!(!c.remove(a));
        assert_eq!(c.len(), 1);
        assert_eq!(c.clear(), 1);
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn snapshot_sorted_and_remaining_ms() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(2);
        let b = addr(1);
        c.record(a, FailureKind::Reset, now);
        c.record(b, FailureKind::Timeout, now);
        let snap = c.snapshot(now + Duration::from_secs(5));
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.entries[0].target.port(), 1);
        assert_eq!(snap.entries[0].kind, FailureKind::Timeout);
        assert_eq!(snap.entries[0].remaining_ms, 25_000);
        assert_eq!(snap.entries[1].target.port(), 2);
        assert_eq!(snap.entries[1].remaining_ms, 295_000);
        assert_eq!(FailureKind::parse("reset"), Some(FailureKind::Reset));
        assert_eq!(FailureKind::parse("timeout"), Some(FailureKind::Timeout));
        assert_eq!(FailureKind::parse("other"), None);
        assert_eq!(FailureKind::Reset.as_str(), "reset");
    }

    #[test]
    fn ipv6_and_ipv4_targets_are_distinct_keys() {
        let now = Instant::now();
        let mut c = cache(10);
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
        let v6 = SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 443);
        c.record(v4, FailureKind::Reset, now);
        c.record(v6, FailureKind::Timeout, now);
        assert_eq!(c.lookup(v4, now), Some(FailureKind::Reset));
        assert_eq!(c.lookup(v6, now), Some(FailureKind::Timeout));
    }

    #[test]
    fn white_box_purge_on_record() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr(1);
        let b = addr(2);
        c.record(a, FailureKind::Timeout, now);
        c.record(b, FailureKind::Timeout, now + Duration::from_secs(40));
        // advancing time expires a when b is recorded
        assert_eq!(c.len(), 1);
    }
}
