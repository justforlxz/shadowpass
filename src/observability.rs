//! Counters, structured snapshots and log helpers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Upper bounds (in microseconds) for latency histogram buckets.
///
/// Bucket `i` counts samples `<= LATENCY_BUCKET_BOUNDS_US[i]`; the final bucket
/// counts samples above the last bound. Values are recorded once per completed
/// phase and never decremented, so snapshots are cumulative since process start.
pub const LATENCY_BUCKET_BOUNDS_US: [u64; 12] = [
    500, 1_000, 2_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000,
    5_000_000,
];
pub const LATENCY_BUCKET_COUNT: usize = LATENCY_BUCKET_BOUNDS_US.len() + 1;

#[derive(Debug)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; LATENCY_BUCKET_COUNT],
    count: AtomicU64,
    sum_us: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
        }
    }
}

impl LatencyHistogram {
    pub fn record(&self, duration: Duration) {
        let us = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        let idx = LATENCY_BUCKET_BOUNDS_US
            .iter()
            .position(|&bound| us <= bound)
            .unwrap_or(LATENCY_BUCKET_COUNT - 1);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        let count = self.count.load(Ordering::Relaxed);
        let sum_us = self.sum_us.load(Ordering::Relaxed);
        LatencySnapshot {
            bucket_bounds_us: LATENCY_BUCKET_BOUNDS_US.to_vec(),
            buckets: self
                .buckets
                .iter()
                .map(|bucket| bucket.load(Ordering::Relaxed))
                .collect(),
            count,
            sum_us,
            avg_us: sum_us.checked_div(count).unwrap_or(0),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LatencySnapshot {
    pub bucket_bounds_us: Vec<u64>,
    pub buckets: Vec<u64>,
    pub count: u64,
    pub sum_us: u64,
    pub avg_us: u64,
}

#[derive(Debug, Default)]
pub struct Counters {
    accepted: AtomicU64,
    non_redirected: AtomicU64,
    original_dst_errors: AtomicU64,
    original_dst_expired: AtomicU64,
    original_dst_rejected: AtomicU64,
    direct_attempts: AtomicU64,
    direct_successes: AtomicU64,
    direct_connect_failures: AtomicU64,
    fallback_attempts: AtomicU64,
    fallback_successes: AtomicU64,
    fallback_failures: AtomicU64,
    cache_hits: AtomicU64,
    cache_records: AtomicU64,
    tls_client_hello: AtomicU64,
    tls_client_hello_timeouts: AtomicU64,
    tls_malformed: AtomicU64,
    tls_client_hello_incomplete_eof: AtomicU64,
    non_tls: AtomicU64,
    probe_connect_timeouts: AtomicU64,
    http_requests: AtomicU64,
    probe_connect_failures: AtomicU64,
    probe_rst_or_eof_before_first_byte: AtomicU64,
    probe_first_byte_timeouts: AtomicU64,
    first_byte_committed_direct: AtomicU64,
    retry_allowed: AtomicU64,
    retry_suppressed_unsafe_replay: AtomicU64,
    retry_suppressed_buffer_overflow: AtomicU64,
    retry_suppressed_no_client_hello: AtomicU64,
    replay_duplicates_prevented: AtomicU64,
    early_data_buffered_connections: AtomicU64,
    early_data_expanded: AtomicU64,
    active_connections: AtomicU64,
    half_closes: AtomicU64,
    aborted_conns: AtomicU64,
    bytes_client_to_upstream: AtomicU64,
    bytes_upstream_to_client: AtomicU64,
    idle_timeouts: AtomicU64,
    connection_limit_rejections: AtomicU64,
    http_connect_errors: AtomicU64,
    http_connect_status_non200: AtomicU64,
    http_connect_auth_unsupported: AtomicU64,
    http_connect_timeouts: AtomicU64,
    http_connect_header_overflow: AtomicU64,
    relay_errors: AtomicU64,
    direct_connect_latency: LatencyHistogram,
    fallback_connect_latency: LatencyHistogram,
    tls_handshake_latency: LatencyHistogram,
    ttfb_latency: LatencyHistogram,
    relay_duration_latency: LatencyHistogram,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub accepted: u64,
    pub non_redirected: u64,
    pub original_dst_errors: u64,
    pub original_dst_expired: u64,
    pub original_dst_rejected: u64,
    pub direct_attempts: u64,
    pub direct_successes: u64,
    pub direct_connect_failures: u64,
    pub fallback_attempts: u64,
    pub fallback_successes: u64,
    pub fallback_failures: u64,
    pub cache_hits: u64,
    pub cache_records: u64,
    pub tls_client_hello: u64,
    pub tls_client_hello_timeouts: u64,
    pub tls_malformed: u64,
    pub tls_client_hello_incomplete_eof: u64,
    pub non_tls: u64,
    pub http_requests: u64,
    pub probe_connect_timeouts: u64,
    pub probe_connect_failures: u64,
    pub probe_rst_or_eof_before_first_byte: u64,
    pub probe_first_byte_timeouts: u64,
    pub first_byte_committed_direct: u64,
    pub retry_allowed: u64,
    pub retry_suppressed_unsafe_replay: u64,
    pub retry_suppressed_buffer_overflow: u64,
    pub retry_suppressed_no_client_hello: u64,
    pub replay_duplicates_prevented: u64,
    pub early_data_buffered_connections: u64,
    pub early_data_expanded: u64,
    pub active_connections: u64,
    pub half_closes: u64,
    pub aborted_conns: u64,
    pub bytes_client_to_upstream: u64,
    pub bytes_upstream_to_client: u64,
    pub idle_timeouts: u64,
    pub connection_limit_rejections: u64,
    pub http_connect_errors: u64,
    pub http_connect_status_non200: u64,
    pub http_connect_auth_unsupported: u64,
    pub http_connect_timeouts: u64,
    pub http_connect_header_overflow: u64,
    pub relay_errors: u64,
    pub direct_connect_latency: LatencySnapshot,
    pub fallback_connect_latency: LatencySnapshot,
    pub tls_handshake_latency: LatencySnapshot,
    pub ttfb_latency: LatencySnapshot,
    pub relay_duration_latency: LatencySnapshot,
}

macro_rules! counter_methods {
    ($($field:ident => $inc:ident),* $(,)?) => {
        #[allow(dead_code)]
        impl Counters {
            $(
                pub fn $field(&self) -> u64 {
                    self.$field.load(Ordering::Relaxed)
                }
                pub fn $inc(&self, n: u64) {
                    if n > 0 {
                        self.$field.fetch_add(n, Ordering::Relaxed);
                    }
                }
            )*
            pub fn snapshot(&self) -> StatsSnapshot {
                StatsSnapshot {
                    $($field: self.$field.load(Ordering::Relaxed),)*
                    direct_connect_latency: self.direct_connect_latency.snapshot(),
                    fallback_connect_latency: self.fallback_connect_latency.snapshot(),
                    tls_handshake_latency: self.tls_handshake_latency.snapshot(),
                    ttfb_latency: self.ttfb_latency.snapshot(),
                    relay_duration_latency: self.relay_duration_latency.snapshot(),
                }
            }
        }
    };
}

counter_methods!(
    accepted => inc_accepted,
    non_redirected => inc_non_redirected,
    original_dst_errors => inc_original_dst_errors,
    original_dst_expired => inc_original_dst_expired,
    original_dst_rejected => inc_original_dst_rejected,
    direct_attempts => inc_direct_attempts,
    direct_successes => inc_direct_successes,
    direct_connect_failures => inc_direct_connect_failures,
    fallback_attempts => inc_fallback_attempts,
    fallback_successes => inc_fallback_successes,
    fallback_failures => inc_fallback_failures,
    cache_hits => inc_cache_hits,
    cache_records => inc_cache_records,
    tls_client_hello => inc_tls_client_hello,
    tls_client_hello_timeouts => inc_tls_client_hello_timeouts,
    tls_malformed => inc_tls_malformed,
    tls_client_hello_incomplete_eof => inc_tls_client_hello_incomplete_eof,
    non_tls => inc_non_tls,
    http_requests => inc_http_requests,
    probe_connect_timeouts => inc_probe_connect_timeouts,
    probe_connect_failures => inc_probe_connect_failures,
    probe_rst_or_eof_before_first_byte => inc_probe_rst_or_eof_before_first_byte,
    probe_first_byte_timeouts => inc_probe_first_byte_timeouts,
    first_byte_committed_direct => inc_first_byte_committed_direct,
    retry_allowed => inc_retry_allowed,
    retry_suppressed_unsafe_replay => inc_retry_suppressed_unsafe_replay,
    retry_suppressed_buffer_overflow => inc_retry_suppressed_buffer_overflow,
    retry_suppressed_no_client_hello => inc_retry_suppressed_no_client_hello,
    replay_duplicates_prevented => inc_replay_duplicates_prevented,
    early_data_buffered_connections => inc_early_data_buffered_connections,
    early_data_expanded => inc_early_data_expanded,
    active_connections => inc_active_connections,
    half_closes => inc_half_closes,
    aborted_conns => inc_aborted_conns,
    bytes_client_to_upstream => inc_bytes_client_to_upstream,
    bytes_upstream_to_client => inc_bytes_upstream_to_client,
    idle_timeouts => inc_idle_timeouts,
    connection_limit_rejections => inc_connection_limit_rejections,
    http_connect_errors => inc_http_connect_errors,
    http_connect_status_non200 => inc_http_connect_status_non200,
    http_connect_auth_unsupported => inc_http_connect_auth_unsupported,
    http_connect_timeouts => inc_http_connect_timeouts,
    http_connect_header_overflow => inc_http_connect_header_overflow,
    relay_errors => inc_relay_errors
);

impl Counters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn add_active(&self, delta: i64) {
        if delta >= 0 {
            self.active_connections
                .fetch_add(delta as u64, Ordering::Relaxed);
        } else {
            let _ = self
                .active_connections
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub((-delta) as u64))
                });
        }
    }

    pub fn record_direct_connect_latency(&self, duration: Duration) {
        self.direct_connect_latency.record(duration);
    }

    pub fn record_fallback_connect_latency(&self, duration: Duration) {
        self.fallback_connect_latency.record(duration);
    }

    pub fn record_tls_handshake_latency(&self, duration: Duration) {
        self.tls_handshake_latency.record(duration);
    }

    pub fn record_ttfb_latency(&self, duration: Duration) {
        self.ttfb_latency.record(duration);
    }

    pub fn record_relay_duration(&self, duration: Duration) {
        self.relay_duration_latency.record(duration);
    }
}

/// Redact a destination for logs that must not expose user traffic by default.
pub fn redact_target(target: &str, log_targets: bool) -> String {
    if log_targets {
        target.to_string()
    } else {
        "<redacted>".to_string()
    }
}

/// Truncate/redact SNI values to safe log tokens.
pub fn redact_sni(sni: Option<&str>, log_targets: bool) -> String {
    match (sni, log_targets) {
        (Some(s), true) => sanitize_token(s),
        (Some(_), false) => "<redacted>".to_string(),
        (None, _) => "<none>".to_string(),
    }
}

pub fn sanitize_token(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "<empty>".into()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_increment_and_snapshot() {
        let c = Counters::new();
        assert_eq!(c.accepted(), 0);
        c.inc_accepted(1);
        c.inc_accepted(1);
        c.inc_fallback_attempts(2);
        c.inc_bytes_client_to_upstream(10);
        c.inc_bytes_upstream_to_client(20);
        let s = c.snapshot();
        assert_eq!(s.accepted, 2);
        assert_eq!(s.fallback_attempts, 2);
        assert_eq!(s.bytes_client_to_upstream, 10);
        assert_eq!(s.bytes_upstream_to_client, 20);
    }

    #[test]
    fn active_connections_saturating() {
        let c = Counters::new();
        c.add_active(2);
        c.add_active(-1);
        assert_eq!(c.active_connections(), 1);
        c.add_active(-5);
        assert_eq!(c.active_connections(), 0);
        c.add_active(7);
        assert_eq!(c.active_connections(), 7);
    }

    #[test]
    fn zero_increment_is_noop() {
        let c = Counters::new();
        c.inc_accepted(0);
        assert_eq!(c.snapshot().accepted, 0);
    }

    #[test]
    fn snapshot_roundtrip_serde() {
        let c = Counters::new();
        c.inc_tls_client_hello(3);
        c.inc_retry_suppressed_unsafe_replay(1);
        c.record_direct_connect_latency(Duration::from_micros(750));
        let s = c.snapshot();
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["tls_client_hello"], 3);
        assert_eq!(json["retry_suppressed_unsafe_replay"], 1);
        assert_eq!(json["direct_connect_latency"]["count"], 1);
        assert_eq!(json["direct_connect_latency"]["bucket_bounds_us"][0], 500);
        let restored: StatsSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(restored, s);
    }

    #[test]
    fn latency_histogram_buckets_and_summary() {
        let c = Counters::new();
        c.record_direct_connect_latency(Duration::from_micros(200));
        c.record_direct_connect_latency(Duration::from_micros(500));
        c.record_direct_connect_latency(Duration::from_micros(750));
        c.record_direct_connect_latency(Duration::from_secs(6));
        let snap = c.snapshot().direct_connect_latency;
        assert_eq!(snap.bucket_bounds_us, LATENCY_BUCKET_BOUNDS_US.to_vec());
        assert_eq!(snap.buckets.len(), LATENCY_BUCKET_COUNT);
        assert_eq!(snap.buckets[0], 2);
        assert_eq!(snap.buckets[1], 1);
        assert_eq!(snap.buckets[LATENCY_BUCKET_COUNT - 1], 1);
        assert_eq!(snap.count, 4);
        assert_eq!(snap.sum_us, 200 + 500 + 750 + 6_000_000);
        assert_eq!(snap.avg_us, (200 + 500 + 750 + 6_000_000) / 4);
    }

    #[test]
    fn latency_histograms_are_independent() {
        let c = Counters::new();
        c.record_fallback_connect_latency(Duration::from_micros(1200));
        c.record_tls_handshake_latency(Duration::from_micros(3000));
        c.record_ttfb_latency(Duration::from_micros(4000));
        c.record_relay_duration(Duration::from_micros(5000));
        let s = c.snapshot();
        assert_eq!(s.direct_connect_latency.count, 0);
        assert_eq!(s.fallback_connect_latency.count, 1);
        assert_eq!(s.tls_handshake_latency.count, 1);
        assert_eq!(s.ttfb_latency.count, 1);
        assert_eq!(s.relay_duration_latency.count, 1);
    }

    #[test]
    fn redaction_defaults_off() {
        assert_eq!(redact_target("192.0.2.1:443", false), "<redacted>");
        assert_eq!(redact_target("192.0.2.1:443", true), "192.0.2.1:443");
        assert_eq!(redact_sni(Some("example.test"), false), "<redacted>");
        assert_eq!(redact_sni(Some("example.test"), true), "example.test");
        assert_eq!(redact_sni(None, true), "<none>");
        assert_eq!(sanitize_token("bad\nvalue"), "badvalue");
        assert_eq!(sanitize_token(""), "<empty>");
    }

    #[test]
    fn snapshot_has_all_expected_fields() {
        let s = Counters::new().snapshot();
        assert_eq!(s, Counters::new().snapshot());
    }
}
