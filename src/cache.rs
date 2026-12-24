//! Per-target failure cache used to skip the direct probe on repeated
//! failures for the same original destination. Entries may carry the TLS SNI
//! observed on failure so later connections to the same domain (even on a
//! different CDN address) can hit the cache. A bounded, append-only history of
//! failure events is kept for `cache export` and persisted as JSON Lines.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const MAX_PERSIST_LINE_BYTES: usize = 8192;
const DEFAULT_HISTORY_MAX_ENTRIES: usize = 1024;

pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Reset,
    Timeout,
}

impl FailureKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "reset" => Some(Self::Reset),
            "timeout" => Some(Self::Timeout),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Timeout => "timeout",
        }
    }

    fn default_reason(&self) -> FailureReason {
        match self {
            Self::Reset => FailureReason::Reset,
            Self::Timeout => FailureReason::Timeout,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    ConnectFailed,
    Timeout,
    Reset,
    Eof,
    ProbeFirstByteTimeout,
}

impl FailureReason {
    pub fn kind(&self) -> FailureKind {
        match self {
            Self::ConnectFailed | Self::Reset | Self::Eof => FailureKind::Reset,
            Self::Timeout | Self::ProbeFirstByteTimeout => FailureKind::Timeout,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ConnectFailed => "connect_failed",
            Self::Timeout => "timeout",
            Self::Reset => "reset",
            Self::Eof => "eof",
            Self::ProbeFirstByteTimeout => "probe_first_byte_timeout",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureSource {
    DirectProbeFailed,
    CacheHit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureProto {
    Tls,
    Http,
}

impl FailureProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Http => "http",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailureEvent {
    pub timestamp_unix_ms: u64,
    pub target: String,
    pub domain: Option<String>,
    pub failure: FailureReason,
    pub source: FailureSource,
    pub fallback_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<FailureProto>,
}

#[derive(Debug, Clone)]
struct Entry {
    kind: FailureKind,
    reason: FailureReason,
    sni: Option<String>,
    recorded_at: Instant,
    ttl: Duration,
    last_used: u64,
}

#[derive(Debug, Clone)]
pub struct CachedFailure {
    pub kind: FailureKind,
    pub reason: FailureReason,
    pub sni: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DomainCacheHit {
    pub cached: CachedFailure,
    pub target: SocketAddr,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSnapshotEntry {
    pub target: SocketAddr,
    pub kind: FailureKind,
    pub remaining_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSnapshot {
    pub entries: Vec<CacheSnapshotEntry>,
    pub hits: u64,
    pub inserts: u64,
    pub evictions: u64,
    pub expirations: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailureSummary {
    pub domain: Option<String>,
    pub target: String,
    pub failure: FailureReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<FailureProto>,
    pub last_source: Option<FailureSource>,
    pub first_seen_unix_ms: u64,
    pub last_seen_unix_ms: u64,
    pub events: u64,
    pub cache_hits: u64,
    pub cached: bool,
    pub remaining_ms: u64,
    pub last_fallback_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainSummary {
    pub domain: String,
    pub targets: u64,
    pub events: u64,
    pub failures: u64,
    pub cache_hits: u64,
    pub last_seen_unix_ms: u64,
    pub last_fallback_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureExport {
    pub generated_unix_ms: u64,
    pub active_entries: usize,
    pub history_entries: usize,
    pub history_max_entries: usize,
    pub persist_configured: bool,
    pub persist_degraded: bool,
    pub cache_hits: u64,
    pub cache_inserts: u64,
    pub cache_evictions: u64,
    pub cache_expirations: u64,
    pub failures: Vec<FailureSummary>,
    pub domains: Vec<DomainSummary>,
}

pub struct FailureCache {
    max_entries: usize,
    reset_ttl: Duration,
    timeout_ttl: Duration,
    entries: HashMap<SocketAddr, Entry>,
    clock: u64,
    hits: u64,
    inserts: u64,
    evictions: u64,
    expirations: u64,
    history: VecDeque<FailureEvent>,
    history_max_entries: usize,
    persist_path: Option<PathBuf>,
    persist_lines: usize,
    persist_degraded: bool,
}

impl FailureCache {
    pub fn new(max_entries: usize, reset_ttl: Duration, timeout_ttl: Duration) -> Self {
        Self {
            max_entries,
            reset_ttl,
            timeout_ttl,
            entries: HashMap::new(),
            clock: 0,
            hits: 0,
            inserts: 0,
            evictions: 0,
            expirations: 0,
            history: VecDeque::new(),
            history_max_entries: DEFAULT_HISTORY_MAX_ENTRIES,
            persist_path: None,
            persist_lines: 0,
            persist_degraded: false,
        }
    }

    pub fn configure_history(&mut self, history_max_entries: usize, persist_path: Option<&Path>) {
        self.history_max_entries = history_max_entries.max(1);
        self.persist_path = persist_path
            .filter(|path| !path.as_os_str().is_empty())
            .map(Path::to_path_buf);
        self.history.clear();
        self.persist_lines = 0;
        self.persist_degraded = false;
        if let Some(path) = self.persist_path.clone() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(error) = std::fs::create_dir_all(parent) {
                        self.mark_degraded("create_dir", &error);
                    }
                }
            }
            self.load_persisted(&path);
        }
    }

    fn load_persisted(&mut self, path: &Path) {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                self.mark_degraded("read", &error);
                return;
            }
        };
        for raw_line in bytes.split(|byte| *byte == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            self.persist_lines += 1;
            if raw_line.len() > MAX_PERSIST_LINE_BYTES {
                continue;
            }
            let Ok(line) = std::str::from_utf8(raw_line) else {
                continue;
            };
            let Ok(event) = serde_json::from_str::<FailureEvent>(line.trim()) else {
                continue;
            };
            self.history.push_back(event);
        }
        while self.history.len() > self.history_max_entries {
            self.history.pop_front();
        }
        let threshold = self.compaction_threshold();
        if self.persist_lines > threshold {
            self.compact_persisted();
        }
    }

    fn compaction_threshold(&self) -> usize {
        self.history_max_entries.saturating_mul(2).max(8)
    }

    fn mark_degraded(&mut self, action: &str, error: &io::Error) {
        if !self.persist_degraded {
            self.persist_degraded = true;
            tracing::warn!(
                action = action,
                error = %crate::observability::sanitize_token(&error.to_string()),
                "failure history persistence degraded; continuing in memory"
            );
        }
    }

    fn append_persisted(&mut self, event: &FailureEvent) {
        let Some(path) = self.persist_path.clone() else {
            return;
        };
        let Ok(mut line) = serde_json::to_string(event) else {
            return;
        };
        line.push('\n');
        let write_result = (|| -> io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            file.write_all(line.as_bytes())
        })();
        match write_result {
            Ok(()) => {
                self.persist_lines += 1;
                if self.persist_lines > self.compaction_threshold() {
                    self.compact_persisted();
                }
            }
            Err(error) => self.mark_degraded("append", &error),
        }
    }

    fn compact_persisted(&mut self) {
        let Some(path) = self.persist_path.clone() else {
            return;
        };
        let mut body = String::new();
        for event in &self.history {
            if let Ok(line) = serde_json::to_string(event) {
                body.push_str(&line);
                body.push('\n');
            }
        }
        let tmp_path = path.with_extension("jsonl.tmp");
        let write_result = (|| -> io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp_path)?;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
            file.write_all(body.as_bytes())?;
            file.sync_all().ok();
            std::fs::rename(&tmp_path, &path)
        })();
        match write_result {
            Ok(()) => self.persist_lines = self.history.len(),
            Err(error) => {
                let _ = std::fs::remove_file(&tmp_path);
                self.mark_degraded("compact", &error);
            }
        }
    }

    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    pub fn record_event(&mut self, event: FailureEvent) {
        self.append_persisted(&event);
        self.history.push_back(event);
        while self.history.len() > self.history_max_entries {
            self.history.pop_front();
        }
    }

    pub fn clear_history(&mut self) -> usize {
        let removed = self.history.len();
        self.history.clear();
        self.persist_lines = 0;
        if let Some(path) = self.persist_path.clone() {
            match std::fs::write(&path, b"") {
                Ok(()) => {
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => self.mark_degraded("truncate", &error),
            }
        }
        removed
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
            FailureKind::Reset => self.reset_ttl,
            FailureKind::Timeout => self.timeout_ttl,
        }
    }

    /// Returns true when the target is cached and still fresh.
    pub fn lookup(&mut self, target: SocketAddr, now: Instant) -> Option<FailureKind> {
        self.lookup_detail(target, now).map(|cached| cached.kind)
    }

    pub fn lookup_detail(&mut self, target: SocketAddr, now: Instant) -> Option<CachedFailure> {
        let entry = self.entries.get(&target)?;
        if now >= entry.recorded_at + entry.ttl {
            self.entries.remove(&target);
            self.expirations += 1;
            return None;
        }
        let cached = CachedFailure {
            kind: entry.kind,
            reason: entry.reason,
            sni: entry.sni.clone(),
        };
        self.hits += 1;
        self.clock += 1;
        if let Some(e) = self.entries.get_mut(&target) {
            e.last_used = self.clock;
        }
        Some(cached)
    }

    /// Finds a fresh cache entry recorded for the same TLS SNI, regardless of
    /// which address the failure was first observed on.
    pub fn lookup_domain(&mut self, domain: &str, now: Instant) -> Option<DomainCacheHit> {
        let normalized = normalize_domain(domain)?;
        self.purge_expired(now);
        let (matched, expires_at) = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.sni.as_deref() == Some(normalized.as_str()))
            .max_by_key(|(_, entry)| entry.recorded_at + entry.ttl)
            .map(|(addr, entry)| (*addr, entry.recorded_at + entry.ttl))?;
        let entry = self.entries.get(&matched)?;
        let cached = CachedFailure {
            kind: entry.kind,
            reason: entry.reason,
            sni: entry.sni.clone(),
        };
        self.hits += 1;
        self.clock += 1;
        if let Some(e) = self.entries.get_mut(&matched) {
            e.last_used = self.clock;
        }
        Some(DomainCacheHit {
            cached,
            target: matched,
            expires_at,
        })
    }

    pub fn record(&mut self, target: SocketAddr, kind: FailureKind, now: Instant) {
        self.record_with(target, kind, kind.default_reason(), None, now);
    }

    pub fn record_with(
        &mut self,
        target: SocketAddr,
        kind: FailureKind,
        reason: FailureReason,
        sni: Option<&str>,
        now: Instant,
    ) {
        let ttl = self.ttl_for(kind);
        self.insert_entry(target, kind, reason, sni, ttl, now);
    }

    /// Records a failure for a target on the deadline of an existing entry, so
    /// a domain hit on another address never extends the fixed window.
    /// Returns false when the deadline has already passed.
    pub fn record_inherited(
        &mut self,
        target: SocketAddr,
        reason: FailureReason,
        sni: Option<&str>,
        expires_at: Instant,
        now: Instant,
    ) -> bool {
        let Some(ttl) = expires_at.checked_duration_since(now) else {
            return false;
        };
        if ttl.is_zero() {
            return false;
        }
        self.insert_entry(target, reason.kind(), reason, sni, ttl, now);
        true
    }

    fn insert_entry(
        &mut self,
        target: SocketAddr,
        kind: FailureKind,
        reason: FailureReason,
        sni: Option<&str>,
        ttl: Duration,
        now: Instant,
    ) {
        self.clock += 1;
        let entry = Entry {
            kind,
            reason,
            sni: sni.and_then(normalize_domain),
            recorded_at: now,
            ttl,
            last_used: self.clock,
        };
        if self.entries.insert(target, entry).is_none() {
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
        self.entries.remove(&target);
    }

    /// Clears entries that were recorded for a domain once direct succeeds.
    pub fn success_domain(&mut self, domain: &str) -> usize {
        let Some(normalized) = normalize_domain(domain) else {
            return 0;
        };
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| entry.sni.as_deref() != Some(normalized.as_str()));
        before - self.entries.len()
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
        self.entries.remove(&target).is_some()
    }

    pub fn snapshot(&mut self, now: Instant) -> CacheSnapshot {
        self.purge_expired(now);
        let mut entries: Vec<_> = self
            .entries
            .iter()
            .map(|(target, e)| CacheSnapshotEntry {
                target: *target,
                kind: e.kind,
                remaining_ms: (e.recorded_at + e.ttl)
                    .saturating_duration_since(now)
                    .as_millis() as u64,
                sni: e.sni.clone(),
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

    pub fn export(
        &mut self,
        now: Instant,
        now_unix_ms: u64,
        since_seconds: Option<u64>,
    ) -> FailureExport {
        self.purge_expired(now);
        let cutoff =
            since_seconds.map(|secs| now_unix_ms.saturating_sub(secs.saturating_mul(1000)));

        let mut active: HashMap<(Option<String>, String), (bool, u64)> = HashMap::new();
        for (addr, entry) in &self.entries {
            let remaining_ms = (entry.recorded_at + entry.ttl)
                .saturating_duration_since(now)
                .as_millis() as u64;
            active.insert(
                (entry.sni.clone(), addr.to_string()),
                (remaining_ms > 0, remaining_ms),
            );
        }

        struct Agg {
            domain: Option<String>,
            target: String,
            failure: FailureReason,
            proto: Option<FailureProto>,
            last_source: Option<FailureSource>,
            first_seen: u64,
            last_seen: u64,
            last_ts: u64,
            events: u64,
            direct_failures: u64,
            cache_hits: u64,
            last_fallback_ok: Option<bool>,
        }

        let mut groups: BTreeMap<(Option<String>, String), Agg> = BTreeMap::new();
        let mut included_history = 0_usize;
        for event in &self.history {
            if let Some(cutoff) = cutoff {
                if event.timestamp_unix_ms < cutoff {
                    continue;
                }
            }
            included_history += 1;
            let domain = event.domain.clone().and_then(|d| normalize_domain(&d));
            let key = (domain.clone(), event.target.clone());
            let agg = groups.entry(key).or_insert_with(|| Agg {
                domain,
                target: event.target.clone(),
                failure: event.failure,
                proto: event.proto,
                first_seen: event.timestamp_unix_ms,
                last_seen: event.timestamp_unix_ms,
                last_ts: event.timestamp_unix_ms,
                events: 0,
                direct_failures: 0,
                cache_hits: 0,
                last_source: None,
                last_fallback_ok: None,
            });
            agg.first_seen = agg.first_seen.min(event.timestamp_unix_ms);
            if event.timestamp_unix_ms >= agg.last_ts {
                agg.last_ts = event.timestamp_unix_ms;
                agg.last_seen = event.timestamp_unix_ms;
                agg.failure = event.failure;
                agg.proto = event.proto;
                agg.last_source = Some(event.source);
                agg.last_fallback_ok = Some(event.fallback_ok);
            }
            agg.events += 1;
            match event.source {
                FailureSource::CacheHit => agg.cache_hits += 1,
                FailureSource::DirectProbeFailed => agg.direct_failures += 1,
            }
        }

        for (addr, entry) in &self.entries {
            let key = (entry.sni.clone(), addr.to_string());
            if groups.contains_key(&key) {
                continue;
            }
            let age_ms = now.saturating_duration_since(entry.recorded_at).as_millis() as u64;
            groups.insert(
                key,
                Agg {
                    domain: entry.sni.clone(),
                    target: addr.to_string(),
                    failure: entry.reason,
                    proto: None,
                    last_source: None,
                    first_seen: now_unix_ms.saturating_sub(age_ms),
                    last_seen: now_unix_ms.saturating_sub(age_ms),
                    last_ts: now_unix_ms.saturating_sub(age_ms),
                    events: 0,
                    direct_failures: 0,
                    cache_hits: 0,
                    last_fallback_ok: None,
                },
            );
        }

        let mut failures: Vec<FailureSummary> = groups
            .into_values()
            .map(|agg| {
                let (cached, remaining_ms) = active
                    .get(&(agg.domain.clone(), agg.target.clone()))
                    .copied()
                    .unwrap_or((false, 0));
                FailureSummary {
                    domain: agg.domain,
                    target: agg.target,
                    failure: agg.failure,
                    proto: agg.proto,
                    last_source: agg.last_source,
                    first_seen_unix_ms: agg.first_seen,
                    last_seen_unix_ms: agg.last_seen,
                    events: agg.events,
                    cache_hits: agg.cache_hits,
                    cached,
                    remaining_ms,
                    last_fallback_ok: agg.last_fallback_ok,
                }
            })
            .collect();
        failures.sort_by(|a, b| {
            b.last_seen_unix_ms
                .cmp(&a.last_seen_unix_ms)
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.domain.cmp(&b.domain))
        });

        #[derive(Default)]
        struct DomainAgg {
            events: u64,
            failures: u64,
            cache_hits: u64,
            last_seen: u64,
            last_fallback_ok: Option<bool>,
            targets: std::collections::BTreeSet<String>,
        }
        let mut domains_map: BTreeMap<String, DomainAgg> = BTreeMap::new();
        for row in &failures {
            let Some(domain) = row.domain.clone() else {
                continue;
            };
            let agg = domains_map.entry(domain).or_default();
            agg.events += row.events;
            agg.cache_hits += row.cache_hits;
            agg.targets.insert(row.target.clone());
            if row.last_seen_unix_ms > agg.last_seen
                || (row.last_seen_unix_ms == agg.last_seen && agg.last_fallback_ok.is_none())
            {
                agg.last_seen = row.last_seen_unix_ms;
                agg.last_fallback_ok = row.last_fallback_ok;
            }
        }
        for row in &failures {
            if let Some(domain) = row.domain.clone() {
                if let Some(agg) = domains_map.get_mut(&domain) {
                    agg.failures += row.events - row.cache_hits;
                }
            }
        }
        let mut domains: Vec<DomainSummary> = domains_map
            .into_iter()
            .map(|(domain, agg)| DomainSummary {
                domain,
                targets: agg.targets.len() as u64,
                events: agg.events,
                failures: agg.failures,
                cache_hits: agg.cache_hits,
                last_seen_unix_ms: agg.last_seen,
                last_fallback_ok: agg.last_fallback_ok,
            })
            .collect();
        domains.sort_by(|a, b| {
            b.failures
                .cmp(&a.failures)
                .then_with(|| b.cache_hits.cmp(&a.cache_hits))
                .then_with(|| a.domain.cmp(&b.domain))
        });

        FailureExport {
            generated_unix_ms: now_unix_ms,
            active_entries: self.entries.len(),
            history_entries: included_history,
            history_max_entries: self.history_max_entries,
            persist_configured: self.persist_path.is_some(),
            persist_degraded: self.persist_degraded,
            cache_hits: self.hits,
            cache_inserts: self.inserts,
            cache_evictions: self.evictions,
            cache_expirations: self.expirations,
            failures,
            domains,
        }
    }
}

fn normalize_domain(domain: &str) -> Option<String> {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), port))
    }

    fn addr_at(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            port,
        ))
    }

    fn cache(max: usize) -> FailureCache {
        FailureCache::new(max, Duration::from_secs(300), Duration::from_secs(30))
    }

    fn event(
        ts: u64,
        target: &str,
        domain: Option<&str>,
        failure: FailureReason,
        source: FailureSource,
        fallback_ok: bool,
    ) -> FailureEvent {
        FailureEvent {
            timestamp_unix_ms: ts,
            target: target.to_string(),
            domain: domain.map(str::to_string),
            failure,
            source,
            fallback_ok,
            proto: Some(FailureProto::Tls),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "shadowpass-cache-test-{}-{tag}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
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

    #[test]
    fn domain_lookup_matches_across_targets() {
        let now = Instant::now();
        let mut c = cache(10);
        let first = addr_at([192, 0, 2, 10], 443);
        let second = addr_at([192, 0, 2, 11], 443);
        c.record_with(
            first,
            FailureKind::Reset,
            FailureReason::Reset,
            Some("Example.Test"),
            now,
        );
        assert_eq!(c.lookup(second, now), None);
        let hit = c.lookup_domain("example.test", now).expect("domain hit");
        assert_eq!(hit.expires_at, now + Duration::from_secs(300));
        assert_eq!(hit.cached.kind, FailureKind::Reset);
        assert_eq!(hit.target, first);
        assert_eq!(hit.cached.sni.as_deref(), Some("example.test"));
        // target lookup still carries the domain and reason
        let detail = c.lookup_detail(first, now).expect("target hit");
        assert_eq!(detail.sni.as_deref(), Some("example.test"));
        assert_eq!(detail.reason, FailureReason::Reset);
        let snap = c.snapshot(now);
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].sni.as_deref(), Some("example.test"));
    }

    #[test]
    fn domain_lookup_respects_ttl_and_unknown_domains() {
        let now = Instant::now();
        let mut c = cache(10);
        let first = addr_at([192, 0, 2, 10], 443);
        c.record_with(
            first,
            FailureKind::Timeout,
            FailureReason::ProbeFirstByteTimeout,
            Some("cdn.example.test"),
            now,
        );
        assert!(c
            .lookup_domain("cdn.example.test", now + Duration::from_secs(31))
            .is_none());
        assert!(c.lookup_domain("other.example.test", now).is_none());
        assert!(c.lookup_domain("   ", now).is_none());
    }

    #[test]
    fn domain_hits_inherit_deadline_and_expire_on_the_original_window() {
        let t0 = Instant::now();
        let mut c = FailureCache::new(10, Duration::from_secs(5), Duration::from_secs(30));
        let a = addr_at([192, 0, 2, 10], 443);
        let b = addr_at([192, 0, 2, 11], 443);
        let sni = "fixed.example.test";
        c.record_with(a, FailureKind::Reset, FailureReason::Reset, Some(sni), t0);
        let deadline = t0 + Duration::from_secs(5);
        for step in 1..=4_u64 {
            let at = t0 + Duration::from_secs(step);
            let hit = c.lookup_domain(sni, at).expect("domain hit inside window");
            assert_eq!(hit.expires_at, deadline);
            assert!(c.record_inherited(b, hit.cached.reason, Some(sni), hit.expires_at, at));
            let snapshot = c.snapshot(at);
            assert_eq!(snapshot.entries.len(), 2);
            for entry in &snapshot.entries {
                assert!(entry.remaining_ms <= (5 - step) * 1000);
            }
        }
        assert!(c
            .lookup_domain(sni, deadline + Duration::from_secs(1))
            .is_none());
        let export = c.export(deadline + Duration::from_secs(1), 1_000, None);
        assert_eq!(export.active_entries, 0);
    }

    #[test]
    fn record_inherited_rejects_expired_deadlines() {
        let now = Instant::now();
        let mut c = cache(10);
        let target = addr(1);
        assert!(!c.record_inherited(
            target,
            FailureReason::Reset,
            Some("x.example.test"),
            now,
            now
        ));
        assert!(!c.record_inherited(
            target,
            FailureReason::Reset,
            Some("x.example.test"),
            now,
            now + Duration::from_millis(1)
        ));
        assert!(c.is_empty());
        assert!(c.record_inherited(
            target,
            FailureReason::Reset,
            Some("x.example.test"),
            now + Duration::from_millis(5),
            now
        ));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn success_domain_clears_matching_sni_entries() {
        let now = Instant::now();
        let mut c = cache(10);
        let first = addr_at([192, 0, 2, 10], 443);
        let second = addr_at([192, 0, 2, 11], 443);
        let other = addr_at([192, 0, 2, 12], 443);
        c.record_with(
            first,
            FailureKind::Reset,
            FailureReason::Reset,
            Some("a.example.test"),
            now,
        );
        c.record_with(
            second,
            FailureKind::Reset,
            FailureReason::Reset,
            Some("a.example.test"),
            now,
        );
        c.record_with(
            other,
            FailureKind::Reset,
            FailureReason::Reset,
            Some("b.example.test"),
            now,
        );
        assert_eq!(c.success_domain("A.Example.Test"), 2);
        assert_eq!(c.len(), 1);
        assert!(c.lookup_domain("a.example.test", now).is_none());
        assert!(c.lookup_domain("b.example.test", now).is_some());
    }

    #[test]
    fn export_aggregates_failures_and_domains() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr_at([192, 0, 2, 10], 443);
        let b = addr_at([192, 0, 2, 11], 443);
        c.record_with(
            a,
            FailureKind::Reset,
            FailureReason::Reset,
            Some("cdn.example.test"),
            now,
        );
        c.record_event(event(
            1000,
            "192.0.2.10:443",
            Some("cdn.example.test"),
            FailureReason::Reset,
            FailureSource::DirectProbeFailed,
            true,
        ));
        c.record_event(event(
            2000,
            "192.0.2.11:443",
            Some("cdn.example.test"),
            FailureReason::ConnectFailed,
            FailureSource::CacheHit,
            false,
        ));
        c.record_event(event(
            3000,
            "192.0.2.12:18080",
            None,
            FailureReason::ConnectFailed,
            FailureSource::DirectProbeFailed,
            true,
        ));

        let export = c.export(now + Duration::from_secs(5), 5_000, None);
        assert_eq!(export.active_entries, 1);
        assert_eq!(export.history_entries, 3);
        assert_eq!(export.failures.len(), 3);
        // newest first
        assert_eq!(export.failures[0].last_seen_unix_ms, 3000);
        let cdn_row = export
            .failures
            .iter()
            .find(|row| row.target == "192.0.2.10:443")
            .expect("cdn row");
        assert_eq!(cdn_row.domain.as_deref(), Some("cdn.example.test"));
        assert_eq!(cdn_row.events, 1);
        assert_eq!(cdn_row.cache_hits, 0);
        assert!(cdn_row.cached);
        assert!(cdn_row.remaining_ms > 0);
        assert_eq!(cdn_row.last_fallback_ok, Some(true));
        let hit_row = export
            .failures
            .iter()
            .find(|row| row.target == "192.0.2.11:443")
            .expect("hit row");
        assert_eq!(hit_row.cache_hits, 1);
        assert!(!hit_row.cached);
        assert_eq!(hit_row.remaining_ms, 0);
        assert_eq!(hit_row.last_fallback_ok, Some(false));

        assert_eq!(export.domains.len(), 1);
        let domain = &export.domains[0];
        assert_eq!(domain.domain, "cdn.example.test");
        assert_eq!(domain.targets, 2);
        assert_eq!(domain.events, 2);
        assert_eq!(domain.failures, 1);
        assert_eq!(domain.cache_hits, 1);
        assert_eq!(domain.last_seen_unix_ms, 2000);
        assert_eq!(domain.last_fallback_ok, Some(false));
        let _ = b;
    }

    #[test]
    fn export_keeps_history_after_ttl_expiry() {
        let now = Instant::now();
        let mut c = cache(10);
        let a = addr_at([192, 0, 2, 10], 443);
        c.record_with(
            a,
            FailureKind::Timeout,
            FailureReason::Timeout,
            Some("ttl.example.test"),
            now,
        );
        c.record_event(event(
            1000,
            "192.0.2.10:443",
            Some("ttl.example.test"),
            FailureReason::Timeout,
            FailureSource::DirectProbeFailed,
            true,
        ));
        let later = now + Duration::from_secs(31);
        let export = c.export(later, 60_000, None);
        assert_eq!(export.active_entries, 0);
        assert_eq!(export.history_entries, 1);
        assert_eq!(export.failures.len(), 1);
        assert!(!export.failures[0].cached);
        assert_eq!(export.failures[0].remaining_ms, 0);
        assert_eq!(export.failures[0].last_seen_unix_ms, 1000);
    }

    #[test]
    fn export_since_filter_and_history_bound() {
        let now = Instant::now();
        let mut c = cache(10);
        c.configure_history(3, None);
        for index in 0..5_u64 {
            c.record_event(event(
                1000 + index * 1000,
                "192.0.2.10:443",
                Some("bounded.example.test"),
                FailureReason::Timeout,
                FailureSource::DirectProbeFailed,
                true,
            ));
        }
        assert_eq!(c.history_len(), 3);
        let export = c.export(now, 5_000, Some(2));
        // 5s cutoff keeps ts >= 3000: retained events are 3000, 4000, 5000
        assert_eq!(export.history_entries, 3);
        assert_eq!(export.failures.len(), 1);
        assert_eq!(export.failures[0].events, 3);
        assert_eq!(export.failures[0].first_seen_unix_ms, 3000);
        assert_eq!(export.failures[0].last_seen_unix_ms, 5000);
    }

    #[test]
    fn persistence_round_trip_ignores_corrupt_and_partial_lines() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("failures.jsonl");
        let valid = serde_json::to_string(&event(
            1000,
            "192.0.2.10:443",
            Some("persist.example.test"),
            FailureReason::Reset,
            FailureSource::DirectProbeFailed,
            true,
        ))
        .unwrap();
        let partial = &valid[..valid.len() / 2];
        let oversized = "x".repeat(MAX_PERSIST_LINE_BYTES + 64);
        let contents =
            format!("{valid}\n{partial}\n{{not json}}\n{oversized}\n\u{fffd}invalid-utf8\n");
        std::fs::write(&path, contents).expect("seed file");

        let mut c = cache(10);
        c.configure_history(16, Some(&path));
        assert_eq!(c.history_len(), 1);
        assert!(!c.persist_degraded);

        let now = Instant::now();
        let export = c.export(now, 2000, None);
        assert_eq!(export.failures.len(), 1);
        assert_eq!(
            export.failures[0].domain.as_deref(),
            Some("persist.example.test")
        );
        assert_eq!(export.failures[0].last_fallback_ok, Some(true));
        assert!(export.persist_configured);

        // new events are appended and reload cleanly
        c.record_event(event(
            2000,
            "192.0.2.11:443",
            Some("persist.example.test"),
            FailureReason::Timeout,
            FailureSource::CacheHit,
            false,
        ));
        let mut reloaded = cache(10);
        reloaded.configure_history(16, Some(&path));
        assert_eq!(reloaded.history_len(), 2);
        let export = reloaded.export(Instant::now(), 3000, None);
        let hit = export
            .failures
            .iter()
            .find(|row| row.target == "192.0.2.11:443")
            .expect("hit row");
        assert_eq!(hit.cache_hits, 1);
        assert_eq!(hit.last_source, Some(FailureSource::CacheHit));
        assert_eq!(hit.last_fallback_ok, Some(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_compacts_when_file_exceeds_bound() {
        let dir = temp_dir("compact");
        let path = dir.join("failures.jsonl");
        let mut c = cache(10);
        c.configure_history(4, Some(&path));
        for index in 0..40_u64 {
            c.record_event(event(
                1000 + index,
                "192.0.2.10:443",
                Some("compact.example.test"),
                FailureReason::Timeout,
                FailureSource::DirectProbeFailed,
                true,
            ));
        }
        assert_eq!(c.history_len(), 4);
        let raw = std::fs::read_to_string(&path).expect("persisted file");
        let lines = raw.lines().filter(|line| !line.is_empty()).count();
        assert!(lines <= 8, "compacted file has {lines} lines");
        let mut reloaded = cache(10);
        reloaded.configure_history(4, Some(&path));
        assert_eq!(reloaded.history_len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_unwritable_path_is_fail_safe() {
        let dir = temp_dir("unwritable");
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, b"block").expect("blocker file");
        let path = blocker.join("failures.jsonl");
        let mut c = cache(10);
        c.configure_history(8, Some(&path));
        assert!(c.persist_degraded);
        c.record_event(event(
            1000,
            "192.0.2.10:443",
            Some("memory.example.test"),
            FailureReason::Reset,
            FailureSource::DirectProbeFailed,
            true,
        ));
        let export = c.export(Instant::now(), 2000, None);
        assert_eq!(export.history_entries, 1);
        assert_eq!(
            export.failures[0].domain.as_deref(),
            Some("memory.example.test")
        );
        assert!(export.persist_degraded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_history_truncates_persisted_file() {
        let dir = temp_dir("flush");
        let path = dir.join("failures.jsonl");
        let mut c = cache(10);
        c.configure_history(8, Some(&path));
        c.record_event(event(
            1000,
            "192.0.2.10:443",
            None,
            FailureReason::ConnectFailed,
            FailureSource::DirectProbeFailed,
            true,
        ));
        assert_eq!(c.clear_history(), 1);
        assert_eq!(c.history_len(), 0);
        let raw = std::fs::read_to_string(&path).expect("persisted file");
        assert!(raw.is_empty());
        let mut reloaded = cache(10);
        reloaded.configure_history(8, Some(&path));
        assert_eq!(reloaded.history_len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
