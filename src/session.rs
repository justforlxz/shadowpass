use crate::platform::linux::is_default_excluded;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::cache::{
    CachedFailure, DomainCacheHit, FailureEvent, FailureKind, FailureProto, FailureReason,
    FailureSource,
};
use crate::config::Config;
use crate::http::{
    parse_http_request_header, replay_gate, HttpHeaderOutcome, HttpRequestInfo, ReplayGate,
};
use crate::observability::{redact_sni, redact_target, sanitize_token};
use crate::relay::{relay_bidirectional_with_metrics, RelayDirection, RelayError};
use crate::runtime::{ActiveConnectionGuard, SharedState};
use crate::tls::{parse_client_hello, ClientHelloInfo, ParseOutcome};
use crate::upstream::{connect_direct, connect_via_http_proxy, ConnectError, UpstreamError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Accepted,
    ResolveOriginalDestination,
    BypassCheck,
    DirectConnecting,
    ProtocolProbe,
    TlsClientHelloBuffered,
    HttpRequestBuffered,
    DirectProbeWaiting,
    DirectCommitted,
    FallbackConnecting,
    FallbackCommitted,
    Relay,
    Closed,
    Failed,
}

impl SessionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::ResolveOriginalDestination => "resolve_original_destination",
            Self::BypassCheck => "bypass_check",
            Self::DirectConnecting => "direct_connecting",
            Self::ProtocolProbe => "protocol_probe",
            Self::TlsClientHelloBuffered => "tls_client_hello_buffered",
            Self::HttpRequestBuffered => "http_request_buffered",
            Self::DirectProbeWaiting => "direct_probe_waiting",
            Self::DirectCommitted => "direct_committed",
            Self::FallbackConnecting => "fallback_connecting",
            Self::FallbackCommitted => "fallback_committed",
            Self::Relay => "relay",
            Self::Closed => "closed",
            Self::Failed => "failed",
        }
    }
}

pub const ALL_STATES: [SessionState; 14] = [
    SessionState::Accepted,
    SessionState::ResolveOriginalDestination,
    SessionState::BypassCheck,
    SessionState::DirectConnecting,
    SessionState::ProtocolProbe,
    SessionState::TlsClientHelloBuffered,
    SessionState::HttpRequestBuffered,
    SessionState::DirectProbeWaiting,
    SessionState::DirectCommitted,
    SessionState::FallbackConnecting,
    SessionState::FallbackCommitted,
    SessionState::Relay,
    SessionState::Closed,
    SessionState::Failed,
];

pub fn is_legal_transition(from: SessionState, to: SessionState) -> bool {
    use SessionState::*;
    if from == Closed {
        return false;
    }
    if to == Closed {
        return true;
    }
    matches!(
        (from, to),
        (Accepted, ResolveOriginalDestination)
            | (ResolveOriginalDestination, BypassCheck)
            | (BypassCheck, DirectConnecting)
            | (BypassCheck, FallbackConnecting)
            | (DirectConnecting, ProtocolProbe)
            | (DirectConnecting, FallbackConnecting)
            | (DirectConnecting, Failed)
            | (ProtocolProbe, TlsClientHelloBuffered)
            | (ProtocolProbe, HttpRequestBuffered)
            | (ProtocolProbe, DirectCommitted)
            | (ProtocolProbe, Failed)
            | (TlsClientHelloBuffered, DirectProbeWaiting)
            | (TlsClientHelloBuffered, FallbackConnecting)
            | (TlsClientHelloBuffered, Failed)
            | (HttpRequestBuffered, DirectProbeWaiting)
            | (HttpRequestBuffered, FallbackConnecting)
            | (HttpRequestBuffered, Failed)
            | (DirectProbeWaiting, DirectCommitted)
            | (DirectProbeWaiting, FallbackConnecting)
            | (DirectProbeWaiting, Failed)
            | (DirectCommitted, Relay)
            | (FallbackConnecting, FallbackCommitted)
            | (FallbackConnecting, Failed)
            | (FallbackCommitted, Relay)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IllegalTransition {
    pub from: SessionState,
    pub to: SessionState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailure {
    Reset,
    Eof,
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeDecision {
    Fallback(FailureKind),
    SuppressUnsafe,
    SuppressNoClientHello,
}

#[derive(Debug)]
pub struct SessionMachine {
    pub state: SessionState,
    pub target: SocketAddr,
    pub client_hello_buffered: bool,
    pub client_hello_bytes: usize,
    pub trailing_early_bytes: usize,
    pub client_hello_sent_to_direct: bool,

    pub non_client_hello_data_sent_to_direct: bool,
    pub http_request_buffered: bool,
    pub http_request_sent_to_direct: bool,
    pub http_replay_allowed: bool,
    pub success_domain: Option<String>,
    pub server_bytes_committed: bool,
    pub fallback_used: bool,
    pub fallback_available: bool,
}

impl SessionMachine {
    pub fn new(target: SocketAddr) -> Self {
        Self {
            state: SessionState::Accepted,
            target,
            client_hello_buffered: false,
            client_hello_bytes: 0,
            trailing_early_bytes: 0,
            client_hello_sent_to_direct: false,
            non_client_hello_data_sent_to_direct: false,
            http_request_buffered: false,
            http_request_sent_to_direct: false,
            http_replay_allowed: false,
            success_domain: None,
            server_bytes_committed: false,
            fallback_used: false,
            fallback_available: true,
        }
    }

    pub fn transition(&mut self, to: SessionState) -> Result<(), IllegalTransition> {
        if !is_legal_transition(self.state, to) {
            return Err(IllegalTransition {
                from: self.state,
                to,
            });
        }
        self.state = to;
        Ok(())
    }

    pub fn close(&mut self) {
        if self.state != SessionState::Closed {
            let _ = self.transition(SessionState::Closed);
        }
    }

    pub fn on_tls_client_hello(
        &mut self,
        consumed: usize,
        trailing: usize,
    ) -> Result<(), IllegalTransition> {
        self.client_hello_buffered = true;
        self.client_hello_bytes = consumed;
        self.trailing_early_bytes = trailing;
        self.transition(SessionState::TlsClientHelloBuffered)
    }

    pub fn on_ch_sent_to_direct(&mut self) -> Result<(), IllegalTransition> {
        if !self.client_hello_buffered || self.client_hello_sent_to_direct {
            return Err(IllegalTransition {
                from: self.state,
                to: SessionState::DirectProbeWaiting,
            });
        }
        self.client_hello_sent_to_direct = true;
        self.transition(SessionState::DirectProbeWaiting)
    }

    pub fn on_http_request_buffered(
        &mut self,
        replay_allowed: bool,
    ) -> Result<(), IllegalTransition> {
        self.http_request_buffered = true;
        self.http_replay_allowed = replay_allowed;
        self.transition(SessionState::HttpRequestBuffered)
    }

    pub fn on_http_sent_to_direct(&mut self) -> Result<(), IllegalTransition> {
        if !self.http_request_buffered || self.http_request_sent_to_direct {
            return Err(IllegalTransition {
                from: self.state,
                to: SessionState::DirectProbeWaiting,
            });
        }
        self.http_request_sent_to_direct = true;
        self.transition(SessionState::DirectProbeWaiting)
    }

    pub fn on_http_timeout_committed(&mut self) -> Result<(), IllegalTransition> {
        self.transition(SessionState::DirectCommitted)
    }

    pub fn on_direct_connect_failed(&mut self) -> Result<FailureKind, IllegalTransition> {
        let kind = FailureKind::Reset;
        self.fallback_used = true;
        self.transition(SessionState::FallbackConnecting)?;
        Ok(kind)
    }

    pub fn on_direct_server_byte(&mut self) -> Result<(), IllegalTransition> {
        if self.server_bytes_committed {
            return Err(IllegalTransition {
                from: self.state,
                to: SessionState::DirectCommitted,
            });
        }
        self.server_bytes_committed = true;
        self.transition(SessionState::DirectCommitted)
    }

    pub fn on_flush_to_direct_committed(&mut self) -> Result<(), IllegalTransition> {
        self.non_client_hello_data_sent_to_direct = true;
        self.transition(SessionState::DirectCommitted)
    }

    pub fn on_direct_probe_failure(&mut self, failure: ProbeFailure) -> ProbeDecision {
        let tls_safe = self.client_hello_buffered && self.client_hello_sent_to_direct;
        let http_safe = self.http_request_buffered
            && self.http_request_sent_to_direct
            && self.http_replay_allowed;
        let safe = self.state == SessionState::DirectProbeWaiting
            && (tls_safe || http_safe)
            && !self.non_client_hello_data_sent_to_direct
            && !self.server_bytes_committed
            && !self.fallback_used
            && self.fallback_available;
        if safe {
            let kind = match failure {
                ProbeFailure::Timeout => FailureKind::Timeout,
                ProbeFailure::Reset | ProbeFailure::Eof => FailureKind::Reset,
            };
            self.fallback_used = true;
            if self.transition(SessionState::FallbackConnecting).is_err() {
                return ProbeDecision::SuppressUnsafe;
            }
            return ProbeDecision::Fallback(kind);
        }
        if self.state == SessionState::ProtocolProbe && !self.client_hello_sent_to_direct {
            return ProbeDecision::SuppressNoClientHello;
        }
        ProbeDecision::SuppressUnsafe
    }

    pub fn on_fallback_connected(&mut self) -> Result<(), IllegalTransition> {
        self.transition(SessionState::FallbackCommitted)
    }

    pub fn on_relay(&mut self) -> Result<(), IllegalTransition> {
        self.transition(SessionState::Relay)
    }

    pub fn on_failed(&mut self) -> Result<(), IllegalTransition> {
        self.transition(SessionState::Failed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassReason {
    SelfListener,
    SelfListenerV6,
    UpstreamProxy,
    ListenerPort,
    UpstreamPort,
    ExcludePort,
    CapturePortMismatch,
    ExcludeCidr,
    CaptureCidrMismatch,
    DefaultExcluded,
}

impl BypassReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SelfListener => "self_listener",
            Self::SelfListenerV6 => "self_listener_v6",
            Self::UpstreamProxy => "upstream_proxy",
            Self::ListenerPort => "listener_port",
            Self::UpstreamPort => "upstream_port",
            Self::ExcludePort => "exclude_port",
            Self::CapturePortMismatch => "capture_port_mismatch",
            Self::ExcludeCidr => "exclude_cidr",
            Self::CaptureCidrMismatch => "capture_cidr_mismatch",
            Self::DefaultExcluded => "default_excluded",
        }
    }
}

fn ip_in_nets(ip: std::net::IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|net| net.contains(&ip))
}

pub fn bypass_reason(config: &Config, target: SocketAddr) -> Option<BypassReason> {
    let listener = config.listener.address;
    let listener_v6 = config.effective_v6_listener();
    if target == listener {
        return Some(BypassReason::SelfListener);
    }
    if config.firewall.enabled && is_default_excluded(target.ip()) {
        return Some(BypassReason::DefaultExcluded);
    }
    if target == listener_v6 {
        return Some(BypassReason::SelfListenerV6);
    }
    if target == config.upstream.address {
        return Some(BypassReason::UpstreamProxy);
    }
    if target.port() == listener.port() {
        return Some(BypassReason::ListenerPort);
    }
    if target.port() == config.upstream.address.port() {
        return Some(BypassReason::UpstreamPort);
    }
    if config.firewall.exclude_ports.contains(&target.port()) {
        return Some(BypassReason::ExcludePort);
    }
    if !config.firewall.capture_ports.is_empty()
        && !config.firewall.capture_ports.contains(&target.port())
    {
        return Some(BypassReason::CapturePortMismatch);
    }
    if ip_in_nets(target.ip(), &config.firewall.exclude_cidrs) {
        return Some(BypassReason::ExcludeCidr);
    }
    if !config.firewall.capture_cidrs.is_empty()
        && !ip_in_nets(target.ip(), &config.firewall.capture_cidrs)
    {
        return Some(BypassReason::CaptureCidrMismatch);
    }
    None
}

fn lock_cache<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn cache_lookup(state: &SharedState, target: SocketAddr) -> Option<CachedFailure> {
    if !state.cache_enabled() {
        return None;
    }
    lock_cache(&state.cache).lookup_detail(target, std::time::Instant::now())
}

fn cache_lookup_domain(state: &SharedState, domain: &str) -> Option<DomainCacheHit> {
    if !state.cache_enabled() {
        return None;
    }
    lock_cache(&state.cache).lookup_domain(domain, std::time::Instant::now())
}

// Inherited entries are not probe failures, so they leave `cache_records`
// unchanged; the domain hit is counted by `cache_hits` instead.
fn cache_record_inherited(
    state: &SharedState,
    target: SocketAddr,
    reason: FailureReason,
    sni: Option<&str>,
    expires_at: Instant,
) {
    if !state.cache_enabled() {
        return;
    }
    lock_cache(&state.cache).record_inherited(target, reason, sni, expires_at, Instant::now());
}

fn cache_record(state: &SharedState, target: SocketAddr, reason: FailureReason, sni: Option<&str>) {
    if !state.cache_enabled() {
        return;
    }
    lock_cache(&state.cache).record_with(
        target,
        reason.kind(),
        reason,
        sni,
        std::time::Instant::now(),
    );
    state.counters.inc_cache_records(1);
}

fn cache_success(state: &SharedState, target: SocketAddr) {
    if state.cache_enabled() {
        lock_cache(&state.cache).success(target);
    }
}

fn cache_success_domain(state: &SharedState, domain: &str) {
    if state.cache_enabled() {
        lock_cache(&state.cache).success_domain(domain);
    }
}

fn record_failure_event(
    state: &SharedState,
    target: SocketAddr,
    domain: Option<&str>,
    proto: Option<FailureProto>,
    failure: FailureReason,
    source: FailureSource,
    fallback_ok: bool,
) {
    if !state.cache_enabled() {
        return;
    }
    let event = FailureEvent {
        timestamp_unix_ms: crate::cache::unix_time_ms(),
        target: target.to_string(),
        domain: domain.map(str::to_string),
        proto,
        failure,
        source,
        fallback_ok,
    };
    lock_cache(&state.cache).record_event(event);
}

fn cache_remove(state: &SharedState, target: SocketAddr) {
    if state.cache_enabled() {
        lock_cache(&state.cache).remove(target);
    }
}

async fn write_counted(
    stream: &mut TcpStream,
    data: &[u8],
    counters: &crate::observability::Counters,
    to_upstream: bool,
) -> std::io::Result<()> {
    let mut offset = 0_usize;
    while offset < data.len() {
        let written = stream.write(&data[offset..]).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "peer accepted zero bytes",
            ));
        }
        offset += written;
        if to_upstream {
            counters.inc_bytes_client_to_upstream(written as u64);
        } else {
            counters.inc_bytes_upstream_to_client(written as u64);
        }
    }
    Ok(())
}

pub async fn handle_session(
    state: Arc<SharedState>,
    mut client: TcpStream,
    target: SocketAddr,
    _guard: ActiveConnectionGuard,
) {
    let mut machine = SessionMachine::new(target);
    let session_started = std::time::Instant::now();
    if machine
        .transition(SessionState::ResolveOriginalDestination)
        .is_err()
    {
        return;
    }
    if let Some(reason) = bypass_reason(&state.config, target) {
        tracing::debug!(reason = reason.as_str(), "bypassing target");
        machine.close();
        return;
    }
    if machine.transition(SessionState::BypassCheck).is_err() {
        machine.close();
        return;
    }

    if let Some(cached) = cache_lookup(&state, target) {
        state.counters.inc_cache_hits(1);
        tracing::debug!(failure = cached.kind.as_str(), "failure cache hit");
        if let Err(error) = machine.transition(SessionState::FallbackConnecting) {
            tracing::error!(
                from = machine.state.as_str(),
                to = error.to.as_str(),
                "illegal transition"
            );
            machine.close();
            return;
        }
        machine.fallback_used = true;
        run_fallback_connect(
            state.clone(),
            machine,
            client,
            target,
            FallbackReplay::new(
                Vec::new(),
                Vec::new(),
                session_started,
                cached.reason,
                FailureSource::CacheHit,
                cached.sni,
            )
            .with_cache_entry(target),
            _guard,
        )
        .await;
        return;
    }

    if machine.transition(SessionState::DirectConnecting).is_err() {
        machine.close();
        return;
    }
    state.counters.inc_direct_attempts(1);
    let connect_timeout = Duration::from_millis(state.config.probe.connect_timeout_ms);
    let require_mark = state.config.firewall.enabled;
    let direct_connect_started = std::time::Instant::now();
    let connect_result = tokio::select! {
        _ = state.wait_shutdown() => {
            state.counters.inc_aborted_conns(1);
            machine.close();
            return;
        }
        result = connect_direct(target, connect_timeout, require_mark) => result,
    };
    state
        .counters
        .record_direct_connect_latency(direct_connect_started.elapsed());
    let mut direct = match connect_result {
        Ok(stream) => {
            state.counters.inc_direct_successes(1);
            stream
        }
        Err(ConnectError::MarkFailed(message)) => {
            state.counters.inc_direct_connect_failures(1);
            tracing::error!(error = %sanitize_token(&message), "direct connect anti-loop mark failed, closing");
            machine.close();
            return;
        }
        Err(ConnectError::Timeout) => {
            state.counters.inc_direct_connect_failures(1);
            state.counters.inc_probe_connect_timeouts(1);
            let reason = FailureReason::Timeout;
            cache_record(&state, target, reason, None);
            if machine.on_direct_connect_failed().is_err() {
                machine.close();
                return;
            }
            run_fallback_connect(
                state.clone(),
                machine,
                client,
                target,
                FallbackReplay::new(
                    Vec::new(),
                    Vec::new(),
                    session_started,
                    reason,
                    FailureSource::DirectProbeFailed,
                    None,
                ),
                _guard,
            )
            .await;
            return;
        }
        Err(ConnectError::Failed(_)) => {
            state.counters.inc_direct_connect_failures(1);
            state.counters.inc_probe_connect_failures(1);
            let reason = FailureReason::ConnectFailed;
            cache_record(&state, target, reason, None);
            if machine.on_direct_connect_failed().is_err() {
                machine.close();
                return;
            }
            run_fallback_connect(
                state.clone(),
                machine,
                client,
                target,
                FallbackReplay::new(
                    Vec::new(),
                    Vec::new(),
                    session_started,
                    reason,
                    FailureSource::DirectProbeFailed,
                    None,
                ),
                _guard,
            )
            .await;
            return;
        }
    };

    if machine.transition(SessionState::ProtocolProbe).is_err() {
        machine.close();
        return;
    }

    let probe_cfg = &state.config.probe;
    let max_ch = probe_cfg.max_client_hello_bytes;
    let max_early = probe_cfg.max_early_data_bytes;
    let max_http = state.config.http.max_header_bytes;
    let capacity = max_ch.max(max_http).saturating_add(max_early);
    let chunk_bound = max_early.clamp(1, 8192);
    let mut buffer: Vec<u8> = Vec::new();
    let mut direct_buffer = [0_u8; 16_384];
    let mut client_buffer = [0_u8; 8192];

    enum ProbeLoopOutcome {
        TlsComplete {
            consumed: usize,
            trailing: Vec<u8>,
            info: ClientHelloInfo,
        },
        HttpRequest {
            header: Vec<u8>,
            trailing: Vec<u8>,
            info: HttpRequestInfo,
        },
        NonTls(Vec<u8>),
        Malformed(Vec<u8>),
        BufferOverflow(Vec<u8>),
        ClientHelloTimeout(Vec<u8>),
        ServerFirst(Vec<u8>),
        DirectClosed,
        ClientIncompleteEof,
        Shutdown,
    }

    let hello_deadline =
        tokio::time::Instant::now() + Duration::from_millis(probe_cfg.client_hello_timeout_ms);
    let mut http_mode = false;
    let probe_outcome = loop {
        let remaining = capacity.saturating_sub(buffer.len());
        if remaining == 0 {
            break ProbeLoopOutcome::BufferOverflow(std::mem::take(&mut buffer));
        }
        let chunk_limit = chunk_bound.min(remaining);
        tokio::select! {
            _ = state.wait_shutdown() => {
                break ProbeLoopOutcome::Shutdown;
            }
            result = client.read(&mut client_buffer[..chunk_limit]) => {
                match result {
                    Ok(0) => {
                        state.counters.inc_tls_client_hello_incomplete_eof(1);
                        break ProbeLoopOutcome::ClientIncompleteEof;
                    }
                    Ok(read) => {
                        buffer.extend_from_slice(&client_buffer[..read]);
                        if !http_mode {
                            match parse_client_hello(&buffer, max_ch) {
                                ParseOutcome::NeedMore => {
                                    if buffer.len() >= max_ch {
                                        break ProbeLoopOutcome::BufferOverflow(std::mem::take(&mut buffer));
                                    }
                                }
                                ParseOutcome::Complete(info) => {
                                    let consumed = info.consumed;
                                    if consumed > buffer.len() {
                                        break ProbeLoopOutcome::Malformed(std::mem::take(&mut buffer));
                                    }
                                    let trailing = buffer[consumed..].to_vec();
                                    if trailing.len() > max_early {
                                        break ProbeLoopOutcome::BufferOverflow(std::mem::take(&mut buffer));
                                    }
                                    buffer.truncate(consumed);
                                    break ProbeLoopOutcome::TlsComplete { consumed, trailing, info };
                                }
                                ParseOutcome::NotTls => {
                                    http_mode = true;
                                }
                                ParseOutcome::Malformed(_) => {
                                    break ProbeLoopOutcome::Malformed(std::mem::take(&mut buffer));
                                }
                            }
                        }
                        if http_mode {
                            match parse_http_request_header(&buffer, max_http) {
                                HttpHeaderOutcome::NeedMore => {}
                                HttpHeaderOutcome::Complete(info) => {
                                    let header_bytes = info.header_bytes;
                                    if header_bytes > buffer.len() {
                                        break ProbeLoopOutcome::Malformed(std::mem::take(&mut buffer));
                                    }
                                    let trailing = buffer[header_bytes..].to_vec();
                                    if trailing.len() > max_early {
                                        break ProbeLoopOutcome::BufferOverflow(std::mem::take(&mut buffer));
                                    }
                                    let header = buffer[..header_bytes].to_vec();
                                    break ProbeLoopOutcome::HttpRequest { header, trailing, info };
                                }
                                HttpHeaderOutcome::NotHttp | HttpHeaderOutcome::TooLarge => {
                                    break ProbeLoopOutcome::NonTls(std::mem::take(&mut buffer));
                                }
                            }
                        }
                    }
                    Err(_) => {
                        state.counters.inc_tls_client_hello_incomplete_eof(1);
                        break ProbeLoopOutcome::ClientIncompleteEof;
                    }
                }
            }
            result = direct.read(&mut direct_buffer) => {
                match result {
                    Ok(0) => break ProbeLoopOutcome::DirectClosed,
                    Ok(read) => break ProbeLoopOutcome::ServerFirst(direct_buffer[..read].to_vec()),
                    Err(_) => break ProbeLoopOutcome::DirectClosed,
                }
            }
            _ = tokio::time::sleep_until(hello_deadline) => {
                break ProbeLoopOutcome::ClientHelloTimeout(std::mem::take(&mut buffer));
            }
        }
    };

    match probe_outcome {
        ProbeLoopOutcome::Shutdown => {
            state.counters.inc_aborted_conns(1);
            machine.close();
        }
        ProbeLoopOutcome::ClientIncompleteEof => {
            machine.close();
        }
        ProbeLoopOutcome::ServerFirst(data) => {
            state.counters.inc_first_byte_committed_direct(1);
            state
                .counters
                .record_ttfb_latency(session_started.elapsed());
            cache_success(&state, target);
            if machine.on_direct_server_byte().is_err() {
                machine.close();
                return;
            }
            if write_counted(&mut client, &data, &state.counters, false)
                .await
                .is_err()
            {
                state.counters.inc_aborted_conns(1);
                machine.close();
                return;
            }
            if !buffer.is_empty() {
                if write_counted(&mut direct, &buffer, &state.counters, true)
                    .await
                    .is_err()
                {
                    state.counters.inc_aborted_conns(1);
                    machine.close();
                    return;
                }
                state.counters.inc_replay_duplicates_prevented(1);
            }
            finish_relay(
                state.clone(),
                &mut machine,
                client,
                direct,
                &_guard,
                session_started,
            )
            .await;
        }
        ProbeLoopOutcome::HttpRequest {
            header,
            trailing,
            info,
        } => {
            state.counters.inc_http_requests(1);
            let host = info.host.clone();
            let host_redacted = redact_sni(host.as_deref(), state.config.logging.log_targets);
            let target_text = redact_target(&target.to_string(), state.config.logging.log_targets);
            if state.config.logging.log_targets {
                tracing::debug!(target = %target_text, host = %host_redacted, method = info.method.as_str(), "http request header parsed");
            } else {
                tracing::debug!(host = %host_redacted, method = info.method.as_str(), "http request header parsed");
            }
            let gate = replay_gate(info.method, false, state.config.http.replay_non_idempotent);
            if machine
                .on_http_request_buffered(gate == ReplayGate::Replay)
                .is_err()
            {
                machine.close();
                return;
            }
            machine.success_domain = host.clone();
            if let Some(domain) = host.as_deref() {
                if let Some(hit) = cache_lookup_domain(&state, domain) {
                    let reason = hit.cached.reason;
                    let kind = hit.cached.kind;
                    state.counters.inc_cache_hits(1);
                    cache_record_inherited(&state, target, reason, Some(domain), hit.expires_at);
                    tracing::debug!(failure = kind.as_str(), "failure host cache hit");
                    drop(direct);
                    machine.fallback_used = true;
                    if let Err(error) = machine.transition(SessionState::FallbackConnecting) {
                        tracing::error!(
                            from = machine.state.as_str(),
                            to = error.to.as_str(),
                            "illegal transition"
                        );
                        machine.close();
                        return;
                    }
                    run_fallback_connect(
                        state.clone(),
                        machine,
                        client,
                        target,
                        FallbackReplay::new(
                            header,
                            trailing,
                            session_started,
                            reason,
                            FailureSource::CacheHit,
                            Some(domain.to_string()),
                        )
                        .with_cache_entry(hit.target)
                        .with_proto(FailureProto::Http),
                        _guard,
                    )
                    .await;
                    return;
                }
            }
            let send_timeout = Duration::from_millis(probe_cfg.server_first_byte_timeout_ms);
            let send_result = tokio::select! {
                _ = state.wait_shutdown() => {
                    state.counters.inc_aborted_conns(1);
                    machine.close();
                    return;
                }
                result = tokio::time::timeout(send_timeout, write_counted(&mut direct, &header, &state.counters, true)) => result,
            };
            if !matches!(&send_result, Ok(Ok(()))) {
                state.counters.inc_probe_rst_or_eof_before_first_byte(1);
                let (probe_failure, reason) = if send_result.is_err() {
                    (ProbeFailure::Timeout, FailureReason::ProbeFirstByteTimeout)
                } else {
                    (ProbeFailure::Reset, FailureReason::Reset)
                };
                let decision = machine.on_direct_probe_failure(probe_failure);
                match decision {
                    ProbeDecision::Fallback(_) => {
                        state.counters.inc_retry_allowed(1);
                        cache_record(&state, target, reason, host.as_deref());
                        drop(direct);
                        machine.fallback_used = true;
                        run_fallback_connect(
                            state.clone(),
                            machine,
                            client,
                            target,
                            FallbackReplay::new(
                                header,
                                trailing,
                                session_started,
                                reason,
                                FailureSource::DirectProbeFailed,
                                host.clone(),
                            )
                            .with_proto(FailureProto::Http),
                            _guard,
                        )
                        .await;
                        return;
                    }
                    ProbeDecision::SuppressUnsafe => {
                        state.counters.inc_retry_suppressed_unsafe_replay(1);
                        record_failure_event(
                            &state,
                            target,
                            host.as_deref(),
                            Some(FailureProto::Http),
                            reason,
                            FailureSource::DirectProbeFailed,
                            false,
                        );
                        machine.close();
                        return;
                    }
                    ProbeDecision::SuppressNoClientHello => {
                        state.counters.inc_retry_suppressed_no_client_hello(1);
                        machine.close();
                        return;
                    }
                }
            }
            if machine.on_http_sent_to_direct().is_err() {
                machine.close();
                return;
            }
            let first_deadline = tokio::time::Instant::now()
                + Duration::from_millis(probe_cfg.server_first_byte_timeout_ms);
            enum HttpFirstOutcome {
                Data(Vec<u8>),
                Closed { eof: bool },
                Timeout,
                Shutdown,
            }
            let first_outcome = tokio::select! {
                _ = state.wait_shutdown() => HttpFirstOutcome::Shutdown,
                result = direct.read(&mut direct_buffer) => {
                    match result {
                        Ok(0) => HttpFirstOutcome::Closed { eof: true },
                        Ok(read) => HttpFirstOutcome::Data(direct_buffer[..read].to_vec()),
                        Err(_) => HttpFirstOutcome::Closed { eof: false },
                    }
                }
                _ = tokio::time::sleep_until(first_deadline) => HttpFirstOutcome::Timeout,
            };
            match first_outcome {
                HttpFirstOutcome::Shutdown => {
                    state.counters.inc_aborted_conns(1);
                    machine.close();
                }
                HttpFirstOutcome::Data(server_data) => {
                    state.counters.inc_first_byte_committed_direct(1);
                    state
                        .counters
                        .record_ttfb_latency(session_started.elapsed());
                    cache_success(&state, target);
                    if let Some(domain) = host.as_deref() {
                        cache_success_domain(&state, domain);
                    }
                    if machine.on_direct_server_byte().is_err() {
                        machine.close();
                        return;
                    }
                    if write_counted(&mut client, &server_data, &state.counters, false)
                        .await
                        .is_err()
                    {
                        state.counters.inc_aborted_conns(1);
                        machine.close();
                        return;
                    }
                    if !trailing.is_empty() {
                        if write_counted(&mut direct, &trailing, &state.counters, true)
                            .await
                            .is_err()
                        {
                            state.counters.inc_aborted_conns(1);
                            machine.close();
                            return;
                        }
                        state.counters.inc_early_data_expanded(1);
                        state.counters.inc_replay_duplicates_prevented(1);
                    }
                    finish_relay(
                        state.clone(),
                        &mut machine,
                        client,
                        direct,
                        &_guard,
                        session_started,
                    )
                    .await;
                }
                HttpFirstOutcome::Closed { eof } => {
                    state.counters.inc_probe_rst_or_eof_before_first_byte(1);
                    let (probe_failure, reason) = if eof {
                        (ProbeFailure::Eof, FailureReason::Eof)
                    } else {
                        (ProbeFailure::Reset, FailureReason::Reset)
                    };
                    let decision = machine.on_direct_probe_failure(probe_failure);
                    drop(direct);
                    match decision {
                        ProbeDecision::Fallback(_) => {
                            state.counters.inc_retry_allowed(1);
                            cache_record(&state, target, reason, host.as_deref());
                            machine.fallback_used = true;
                            run_fallback_connect(
                                state.clone(),
                                machine,
                                client,
                                target,
                                FallbackReplay::new(
                                    header,
                                    trailing,
                                    session_started,
                                    reason,
                                    FailureSource::DirectProbeFailed,
                                    host.clone(),
                                )
                                .with_proto(FailureProto::Http),
                                _guard,
                            )
                            .await;
                        }
                        ProbeDecision::SuppressUnsafe => {
                            state.counters.inc_retry_suppressed_unsafe_replay(1);
                            record_failure_event(
                                &state,
                                target,
                                host.as_deref(),
                                Some(FailureProto::Http),
                                reason,
                                FailureSource::DirectProbeFailed,
                                false,
                            );
                            machine.close();
                        }
                        ProbeDecision::SuppressNoClientHello => {
                            state.counters.inc_retry_suppressed_no_client_hello(1);
                            machine.close();
                        }
                    }
                }
                HttpFirstOutcome::Timeout => {
                    state.counters.inc_probe_first_byte_timeouts(1);
                    if machine.on_http_timeout_committed().is_err() {
                        machine.close();
                        return;
                    }
                    if !trailing.is_empty()
                        && write_counted(&mut direct, &trailing, &state.counters, true)
                            .await
                            .is_err()
                    {
                        state.counters.inc_aborted_conns(1);
                        machine.close();
                        return;
                    }
                    finish_relay(
                        state.clone(),
                        &mut machine,
                        client,
                        direct,
                        &_guard,
                        session_started,
                    )
                    .await;
                }
            }
        }
        ProbeLoopOutcome::NonTls(data) => {
            state.counters.inc_non_tls(1);
            if machine.on_flush_to_direct_committed().is_err() {
                machine.close();
                return;
            }
            if !data.is_empty()
                && write_counted(&mut direct, &data, &state.counters, true)
                    .await
                    .is_err()
            {
                state.counters.inc_aborted_conns(1);
                machine.close();
                return;
            }
            finish_relay(
                state.clone(),
                &mut machine,
                client,
                direct,
                &_guard,
                session_started,
            )
            .await;
        }
        ProbeLoopOutcome::Malformed(data) => {
            state.counters.inc_tls_malformed(1);
            if machine.on_flush_to_direct_committed().is_err() {
                machine.close();
                return;
            }
            if !data.is_empty()
                && write_counted(&mut direct, &data, &state.counters, true)
                    .await
                    .is_err()
            {
                state.counters.inc_aborted_conns(1);
                machine.close();
                return;
            }
            finish_relay(
                state.clone(),
                &mut machine,
                client,
                direct,
                &_guard,
                session_started,
            )
            .await;
        }
        ProbeLoopOutcome::BufferOverflow(data) => {
            state.counters.inc_retry_suppressed_buffer_overflow(1);
            if machine.on_flush_to_direct_committed().is_err() {
                machine.close();
                return;
            }
            if !data.is_empty()
                && write_counted(&mut direct, &data, &state.counters, true)
                    .await
                    .is_err()
            {
                state.counters.inc_aborted_conns(1);
                machine.close();
                return;
            }
            finish_relay(
                state.clone(),
                &mut machine,
                client,
                direct,
                &_guard,
                session_started,
            )
            .await;
        }
        ProbeLoopOutcome::ClientHelloTimeout(data) => {
            state.counters.inc_tls_client_hello_timeouts(1);
            if machine.on_flush_to_direct_committed().is_err() {
                machine.close();
                return;
            }
            if !data.is_empty()
                && write_counted(&mut direct, &data, &state.counters, true)
                    .await
                    .is_err()
            {
                state.counters.inc_aborted_conns(1);
                machine.close();
                return;
            }
            finish_relay(
                state.clone(),
                &mut machine,
                client,
                direct,
                &_guard,
                session_started,
            )
            .await;
        }
        ProbeLoopOutcome::DirectClosed => {
            state.counters.inc_probe_rst_or_eof_before_first_byte(1);
            let decision = machine.on_direct_probe_failure(ProbeFailure::Reset);
            match decision {
                ProbeDecision::Fallback(_) => {
                    // complete ClientHello was never sent; this path only happens with partial data.
                    state.counters.inc_retry_suppressed_unsafe_replay(1);
                }
                ProbeDecision::SuppressUnsafe => {
                    state.counters.inc_retry_suppressed_unsafe_replay(1);
                }
                ProbeDecision::SuppressNoClientHello => {
                    state.counters.inc_retry_suppressed_no_client_hello(1);
                }
            }
            machine.close();
        }
        ProbeLoopOutcome::TlsComplete {
            consumed,
            trailing,
            info,
        } => {
            state.counters.inc_tls_client_hello(1);
            let sni_redacted = redact_sni(info.sni.as_deref(), state.config.logging.log_targets);
            let target_text = redact_target(&target.to_string(), state.config.logging.log_targets);
            if state.config.logging.log_targets {
                tracing::debug!(target = %target_text, sni = %sni_redacted, ech = info.ech_present, "tls client hello parsed");
            } else {
                tracing::debug!(sni = %sni_redacted, ech = info.ech_present, "tls client hello parsed");
            }
            let trailing_len = trailing.len();
            if machine.on_tls_client_hello(consumed, trailing_len).is_err() {
                machine.close();
                return;
            }
            if trailing_len > 0 {
                state.counters.inc_early_data_buffered_connections(1);
            }
            let ch_payload = buffer[..consumed].to_vec();
            let sni_domain = info.sni.clone();
            if let Some(domain) = info.sni.as_deref() {
                if let Some(hit) = cache_lookup_domain(&state, domain) {
                    let cached = &hit.cached;
                    state.counters.inc_cache_hits(1);
                    cache_record_inherited(
                        &state,
                        target,
                        cached.reason,
                        Some(domain),
                        hit.expires_at,
                    );
                    tracing::debug!(failure = cached.kind.as_str(), "failure domain cache hit");
                    drop(direct);
                    machine.fallback_used = true;
                    if let Err(error) = machine.transition(SessionState::FallbackConnecting) {
                        tracing::error!(
                            from = machine.state.as_str(),
                            to = error.to.as_str(),
                            "illegal transition"
                        );
                        machine.close();
                        return;
                    }
                    run_fallback_connect(
                        state.clone(),
                        machine,
                        client,
                        target,
                        FallbackReplay::new(
                            ch_payload,
                            trailing,
                            session_started,
                            cached.reason,
                            FailureSource::CacheHit,
                            Some(domain.to_string()),
                        )
                        .with_cache_entry(hit.target),
                        _guard,
                    )
                    .await;
                    return;
                }
            }
            let send_timeout = Duration::from_millis(probe_cfg.server_first_byte_timeout_ms);
            let send_result = tokio::select! {
                _ = state.wait_shutdown() => {
                    state.counters.inc_aborted_conns(1);
                    machine.close();
                    return;
                }
                result = tokio::time::timeout(send_timeout, write_counted(&mut direct, &ch_payload, &state.counters, true)) => result,
            };
            let ch_sent_ok = matches!(&send_result, Ok(Ok(())));
            if !ch_sent_ok {
                state.counters.inc_probe_rst_or_eof_before_first_byte(1);
                let (failure, reason) = if send_result.is_err() {
                    (ProbeFailure::Timeout, FailureReason::ProbeFirstByteTimeout)
                } else {
                    (ProbeFailure::Reset, FailureReason::Reset)
                };
                let decision = machine.on_direct_probe_failure(failure);
                match decision {
                    ProbeDecision::Fallback(_) => {
                        state.counters.inc_retry_allowed(1);
                        cache_record(&state, target, reason, sni_domain.as_deref());
                        drop(direct);
                        machine.fallback_used = true;
                        let replay_ch = ch_payload;
                        run_fallback_connect(
                            state.clone(),
                            machine,
                            client,
                            target,
                            FallbackReplay::new(
                                replay_ch,
                                trailing,
                                session_started,
                                reason,
                                FailureSource::DirectProbeFailed,
                                sni_domain.clone(),
                            ),
                            _guard,
                        )
                        .await;
                        return;
                    }
                    ProbeDecision::SuppressUnsafe => {
                        state.counters.inc_retry_suppressed_unsafe_replay(1);
                        machine.close();
                        return;
                    }
                    ProbeDecision::SuppressNoClientHello => {
                        state.counters.inc_retry_suppressed_no_client_hello(1);
                        machine.close();
                        return;
                    }
                }
            }
            if machine.on_ch_sent_to_direct().is_err() {
                machine.close();
                return;
            }

            let first_deadline = tokio::time::Instant::now()
                + Duration::from_millis(probe_cfg.server_first_byte_timeout_ms);
            enum FirstOutcome {
                Data(Vec<u8>),
                Closed { eof: bool },
                Timeout,
                Shutdown,
            }
            let first_outcome = tokio::select! {
                _ = state.wait_shutdown() => FirstOutcome::Shutdown,
                result = direct.read(&mut direct_buffer) => {
                    match result {
                        Ok(0) => FirstOutcome::Closed { eof: true },
                        Ok(read) => FirstOutcome::Data(direct_buffer[..read].to_vec()),
                        Err(_) => FirstOutcome::Closed { eof: false },
                    }
                }
                _ = tokio::time::sleep_until(first_deadline) => FirstOutcome::Timeout,
            };

            match first_outcome {
                FirstOutcome::Shutdown => {
                    state.counters.inc_aborted_conns(1);
                    machine.close();
                }
                FirstOutcome::Data(server_data) => {
                    state.counters.inc_first_byte_committed_direct(1);
                    state
                        .counters
                        .record_tls_handshake_latency(session_started.elapsed());
                    state
                        .counters
                        .record_ttfb_latency(session_started.elapsed());
                    cache_success(&state, target);
                    if let Some(domain) = sni_domain.as_deref() {
                        cache_success_domain(&state, domain);
                    }
                    if machine.on_direct_server_byte().is_err() {
                        machine.close();
                        return;
                    }
                    if write_counted(&mut client, &server_data, &state.counters, false)
                        .await
                        .is_err()
                    {
                        state.counters.inc_aborted_conns(1);
                        machine.close();
                        return;
                    }
                    if !trailing.is_empty() {
                        if write_counted(&mut direct, &trailing, &state.counters, true)
                            .await
                            .is_err()
                        {
                            state.counters.inc_aborted_conns(1);
                            machine.close();
                            return;
                        }
                        state.counters.inc_early_data_expanded(1);
                        state.counters.inc_replay_duplicates_prevented(1);
                    }
                    finish_relay(
                        state.clone(),
                        &mut machine,
                        client,
                        direct,
                        &_guard,
                        session_started,
                    )
                    .await;
                }
                FirstOutcome::Closed { eof } => {
                    state.counters.inc_probe_rst_or_eof_before_first_byte(1);
                    let (probe_failure, reason) = if eof {
                        (ProbeFailure::Eof, FailureReason::Eof)
                    } else {
                        (ProbeFailure::Reset, FailureReason::Reset)
                    };
                    let decision = machine.on_direct_probe_failure(probe_failure);
                    drop(direct);
                    match decision {
                        ProbeDecision::Fallback(_) => {
                            state.counters.inc_retry_allowed(1);
                            cache_record(&state, target, reason, sni_domain.as_deref());
                            run_fallback_connect(
                                state.clone(),
                                machine,
                                client,
                                target,
                                FallbackReplay::new(
                                    ch_payload,
                                    trailing,
                                    session_started,
                                    reason,
                                    FailureSource::DirectProbeFailed,
                                    sni_domain.clone(),
                                ),
                                _guard,
                            )
                            .await;
                        }
                        ProbeDecision::SuppressUnsafe => {
                            state.counters.inc_retry_suppressed_unsafe_replay(1);
                            machine.close();
                        }
                        ProbeDecision::SuppressNoClientHello => {
                            state.counters.inc_retry_suppressed_no_client_hello(1);
                            machine.close();
                        }
                    }
                }
                FirstOutcome::Timeout => {
                    state.counters.inc_probe_first_byte_timeouts(1);
                    let decision = machine.on_direct_probe_failure(ProbeFailure::Timeout);
                    drop(direct);
                    match decision {
                        ProbeDecision::Fallback(_) => {
                            state.counters.inc_retry_allowed(1);
                            cache_record(
                                &state,
                                target,
                                FailureReason::ProbeFirstByteTimeout,
                                sni_domain.as_deref(),
                            );
                            run_fallback_connect(
                                state.clone(),
                                machine,
                                client,
                                target,
                                FallbackReplay::new(
                                    ch_payload,
                                    trailing,
                                    session_started,
                                    FailureReason::ProbeFirstByteTimeout,
                                    FailureSource::DirectProbeFailed,
                                    sni_domain.clone(),
                                ),
                                _guard,
                            )
                            .await;
                        }
                        ProbeDecision::SuppressUnsafe => {
                            state.counters.inc_retry_suppressed_unsafe_replay(1);
                            machine.close();
                        }
                        ProbeDecision::SuppressNoClientHello => {
                            state.counters.inc_retry_suppressed_no_client_hello(1);
                            machine.close();
                        }
                    }
                }
            }
        }
    }
}

struct FallbackReplay {
    client_hello: Vec<u8>,
    trailing: Vec<u8>,
    session_started: Instant,
    failure: FailureReason,
    source: FailureSource,
    domain: Option<String>,
    cache_entry: Option<SocketAddr>,
    proto: FailureProto,
}

impl FallbackReplay {
    fn new(
        client_hello: Vec<u8>,
        trailing: Vec<u8>,
        session_started: Instant,
        failure: FailureReason,
        source: FailureSource,
        domain: Option<String>,
    ) -> Self {
        Self {
            client_hello,
            trailing,
            session_started,
            failure,
            source,
            domain,
            cache_entry: None,
            proto: FailureProto::Tls,
        }
    }

    fn with_cache_entry(mut self, entry: SocketAddr) -> Self {
        self.cache_entry = Some(entry);
        self
    }

    fn with_proto(mut self, proto: FailureProto) -> Self {
        self.proto = proto;
        self
    }
}

async fn run_fallback_connect(
    state: Arc<SharedState>,
    mut machine: SessionMachine,
    client: TcpStream,
    target: SocketAddr,
    replay: FallbackReplay,
    _guard: ActiveConnectionGuard,
) {
    state.counters.inc_fallback_attempts(1);
    let proxy = state.config.upstream.address;
    let upstream_cfg = state.config.upstream.clone();
    let require_mark = state.config.firewall.enabled;
    let fallback_connect_started = std::time::Instant::now();
    let connect_result = tokio::select! {
        _ = state.wait_shutdown() => {
            state.counters.inc_aborted_conns(1);
            machine.close();
            return;
        }
        result = connect_via_http_proxy(proxy, target, &upstream_cfg, &state.counters, require_mark) => result,
    };
    state
        .counters
        .record_fallback_connect_latency(fallback_connect_started.elapsed());
    let mut fallback = match connect_result {
        Ok(stream) => stream,
        Err(error) => {
            state.counters.inc_fallback_failures(1);
            tracing::debug!(error = %describe_upstream_error(&error), "fallback upstream connection failed");
            if let Some(entry) = replay.cache_entry {
                cache_remove(&state, entry);
            }
            if replay.source == FailureSource::CacheHit {
                cache_remove(&state, target);
            }
            record_failure_event(
                &state,
                target,
                replay.domain.as_deref(),
                Some(replay.proto),
                replay.failure,
                replay.source,
                false,
            );
            machine.close();
            return;
        }
    };
    if machine.on_fallback_connected().is_err() {
        state.counters.inc_fallback_failures(1);
        machine.close();
        return;
    }
    state.counters.inc_fallback_successes(1);
    record_failure_event(
        &state,
        target,
        replay.domain.as_deref(),
        Some(replay.proto),
        replay.failure,
        replay.source,
        true,
    );
    if !replay.client_hello.is_empty()
        && write_counted(&mut fallback, &replay.client_hello, &state.counters, true)
            .await
            .is_err()
    {
        state.counters.inc_aborted_conns(1);
        machine.close();
        return;
    }
    if !replay.trailing.is_empty() {
        if write_counted(&mut fallback, &replay.trailing, &state.counters, true)
            .await
            .is_err()
        {
            state.counters.inc_aborted_conns(1);
            machine.close();
            return;
        }
        state.counters.inc_early_data_expanded(1);
        state.counters.inc_replay_duplicates_prevented(1);
    }
    finish_relay(
        state,
        &mut machine,
        client,
        fallback,
        &_guard,
        replay.session_started,
    )
    .await;
}

fn describe_upstream_error(error: &UpstreamError) -> String {
    match error {
        UpstreamError::ConnectTimeout => "connect_timeout".to_string(),
        UpstreamError::ConnectFailed(_) => "connect_failed".to_string(),
        UpstreamError::ResponseTimeout => "response_timeout".to_string(),
        UpstreamError::HeaderOverflow(_) => "header_overflow".to_string(),
        UpstreamError::AuthUnsupported => "auth_unsupported".to_string(),
        UpstreamError::StatusNon200(code) => format!("status_non200({code})"),
        UpstreamError::BadResponse(_) => "bad_response".to_string(),
        UpstreamError::WriteFailed(_) => "write_failed".to_string(),
    }
}

async fn finish_relay(
    state: Arc<SharedState>,
    machine: &mut SessionMachine,
    client: TcpStream,
    upstream: TcpStream,
    _guard: &ActiveConnectionGuard,
    session_started: Instant,
) {
    let idle_timeout = if state.config.limits.relay_idle_timeout_ms == 0 {
        None
    } else {
        Some(Duration::from_millis(
            state.config.limits.relay_idle_timeout_ms,
        ))
    };
    if machine.on_relay().is_err() {
        machine.close();
        return;
    }
    let relay_started = std::time::Instant::now();
    let shutdown = state.shutdown_receiver();
    let (result, upstream_first_byte_after) = relay_bidirectional_with_metrics(
        client,
        upstream,
        &state.counters,
        idle_timeout,
        Some(shutdown),
    )
    .await;
    state
        .counters
        .record_relay_duration(relay_started.elapsed());
    if machine.fallback_used || !machine.server_bytes_committed {
        if let Some(after) = upstream_first_byte_after {
            let elapsed = relay_started
                .saturating_duration_since(session_started)
                .saturating_add(after);
            state.counters.record_ttfb_latency(elapsed);
            if machine.client_hello_buffered {
                state.counters.record_tls_handshake_latency(elapsed);
            }
        }
    }
    match result {
        Ok(_) => {
            if !machine.fallback_used {
                cache_success(&state, machine.target);
                let domain = machine.success_domain.clone();
                if let Some(domain) = domain.as_deref() {
                    cache_success_domain(&state, domain);
                }
            }
            machine.close();
        }
        Err(RelayError::IdleTimeout) => {
            state.counters.inc_aborted_conns(1);
            machine.close();
        }
        Err(RelayError::Shutdown) => {
            state.counters.inc_aborted_conns(1);
            machine.close();
        }
        Err(RelayError::Io { direction, .. }) => {
            state.counters.inc_relay_errors(1);
            state.counters.inc_aborted_conns(1);
            let direct_path = machine.state == SessionState::Relay && !machine.fallback_used;
            let committed =
                machine.server_bytes_committed || machine.non_client_hello_data_sent_to_direct;
            if direction == RelayDirection::Upstream && direct_path && committed {
                state.counters.inc_retry_suppressed_unsafe_replay(1);
            }
            machine.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::FailureKind;

    fn test_config() -> Config {
        let text = r#"
[listener]
address = "127.0.0.1:17890"
[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 1500
[firewall]
enabled = false
capture_ports = [18080]
[probe]
connect_timeout_ms = 600
client_hello_timeout_ms = 800
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 900
[cache]
enabled = true
max_entries = 16
reset_ttl_seconds = 60
timeout_ttl_seconds = 90
persist_path = ""
[logging]
level = "info"
"#;
        Config::from_toml(text).expect("config valid")
    }

    fn machine_at_protocol_probe() -> SessionMachine {
        let mut machine = SessionMachine::new("192.0.2.10:18080".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        machine.transition(SessionState::ProtocolProbe).unwrap();
        machine
    }

    #[test]
    fn legal_and_illegal_transition_table_is_exact() {
        use SessionState::*;
        let legal: Vec<(SessionState, SessionState)> = vec![
            (Accepted, ResolveOriginalDestination),
            (ResolveOriginalDestination, BypassCheck),
            (BypassCheck, DirectConnecting),
            (BypassCheck, FallbackConnecting),
            (DirectConnecting, ProtocolProbe),
            (DirectConnecting, FallbackConnecting),
            (DirectConnecting, Failed),
            (ProtocolProbe, TlsClientHelloBuffered),
            (ProtocolProbe, HttpRequestBuffered),
            (ProtocolProbe, DirectCommitted),
            (ProtocolProbe, Failed),
            (TlsClientHelloBuffered, DirectProbeWaiting),
            (TlsClientHelloBuffered, FallbackConnecting),
            (TlsClientHelloBuffered, Failed),
            (HttpRequestBuffered, DirectProbeWaiting),
            (HttpRequestBuffered, FallbackConnecting),
            (HttpRequestBuffered, Failed),
            (DirectProbeWaiting, DirectCommitted),
            (DirectProbeWaiting, FallbackConnecting),
            (DirectProbeWaiting, Failed),
            (DirectCommitted, Relay),
            (FallbackConnecting, FallbackCommitted),
            (FallbackConnecting, Failed),
            (FallbackCommitted, Relay),
        ];
        for from in ALL_STATES {
            for to in ALL_STATES {
                let expected = legal.contains(&(from, to)) || (to == Closed && from != Closed);
                assert_eq!(
                    is_legal_transition(from, to),
                    expected,
                    "transition {from:?} -> {to:?}"
                );
            }
        }
    }

    #[test]
    fn direct_connect_failure_always_allows_single_fallback() {
        let target = "192.0.2.10:443".parse().unwrap();
        let mut machine = SessionMachine::new(target);
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        let kind = machine.on_direct_connect_failed().unwrap();
        assert_eq!(kind, FailureKind::Reset);
        assert_eq!(machine.state, SessionState::FallbackConnecting);
        assert!(machine.fallback_used);
        let conn = machine.transition(SessionState::ProtocolProbe);
        assert!(conn.is_err());
    }

    #[test]
    fn direct_probe_failure_before_client_hello_suppressed() {
        let mut machine = SessionMachine::new("192.0.2.10:443".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        machine.transition(SessionState::ProtocolProbe).unwrap();
        let decision = machine.on_direct_probe_failure(ProbeFailure::Reset);
        assert_eq!(decision, ProbeDecision::SuppressNoClientHello);
        assert_eq!(machine.state, SessionState::ProtocolProbe);
    }

    #[test]
    fn client_hello_probe_failure_replays_once_with_kind() {
        let mut machine = SessionMachine::new("192.0.2.10:443".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        machine.transition(SessionState::ProtocolProbe).unwrap();
        machine.on_tls_client_hello(120, 0).unwrap();
        machine.on_ch_sent_to_direct().unwrap();
        assert_eq!(machine.state, SessionState::DirectProbeWaiting);
        let decision = machine.on_direct_probe_failure(ProbeFailure::Timeout);
        assert_eq!(decision, ProbeDecision::Fallback(FailureKind::Timeout));
        assert_eq!(machine.state, SessionState::FallbackConnecting);
        // A second probe failure cannot fall back again.
        let second = machine.on_direct_probe_failure(ProbeFailure::Reset);
        assert_eq!(second, ProbeDecision::SuppressUnsafe);
    }

    #[test]
    fn client_hello_probe_failure_after_trailing_data_sent_is_unsafe() {
        let mut machine = SessionMachine::new("192.0.2.10:443".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        machine.transition(SessionState::ProtocolProbe).unwrap();
        machine.on_tls_client_hello(120, 8).unwrap();
        machine.on_ch_sent_to_direct().unwrap();
        machine.non_client_hello_data_sent_to_direct = true;
        let decision = machine.on_direct_probe_failure(ProbeFailure::Reset);
        assert_eq!(decision, ProbeDecision::SuppressUnsafe);
        assert_eq!(machine.state, SessionState::DirectProbeWaiting);
    }

    #[test]
    fn http_get_probe_failure_before_first_byte_falls_back_once() {
        let mut machine = machine_at_protocol_probe();
        machine.on_http_request_buffered(true).unwrap();
        assert_eq!(machine.state, SessionState::HttpRequestBuffered);
        machine.on_http_sent_to_direct().unwrap();
        assert_eq!(machine.state, SessionState::DirectProbeWaiting);
        let decision = machine.on_direct_probe_failure(ProbeFailure::Reset);
        assert_eq!(decision, ProbeDecision::Fallback(FailureKind::Reset));
        assert_eq!(machine.state, SessionState::FallbackConnecting);
        assert!(machine.fallback_used);
        assert_eq!(
            machine.on_direct_probe_failure(ProbeFailure::Reset),
            ProbeDecision::SuppressUnsafe
        );
    }

    #[test]
    fn http_post_probe_failure_is_suppressed_without_replay() {
        let mut machine = machine_at_protocol_probe();
        machine.on_http_request_buffered(false).unwrap();
        machine.on_http_sent_to_direct().unwrap();
        let decision = machine.on_direct_probe_failure(ProbeFailure::Reset);
        assert_eq!(decision, ProbeDecision::SuppressUnsafe);
        assert_eq!(machine.state, SessionState::DirectProbeWaiting);
        assert!(!machine.fallback_used);
    }

    #[test]
    fn http_server_byte_commits_direct_and_forbids_fallback() {
        let mut machine = machine_at_protocol_probe();
        machine.on_http_request_buffered(true).unwrap();
        machine.on_http_sent_to_direct().unwrap();
        machine.on_direct_server_byte().unwrap();
        assert_eq!(machine.state, SessionState::DirectCommitted);
        assert!(machine.server_bytes_committed);
        assert!(machine
            .transition(SessionState::FallbackConnecting)
            .is_err());
        assert_eq!(
            machine.on_direct_probe_failure(ProbeFailure::Reset),
            ProbeDecision::SuppressUnsafe
        );
    }

    #[test]
    fn http_timeout_commits_direct_without_fallback() {
        let mut machine = machine_at_protocol_probe();
        machine.on_http_request_buffered(true).unwrap();
        machine.on_http_sent_to_direct().unwrap();
        machine.on_http_timeout_committed().unwrap();
        assert_eq!(machine.state, SessionState::DirectCommitted);
        assert!(!machine.server_bytes_committed);
        assert!(!machine.fallback_used);
        assert_eq!(
            machine.on_direct_probe_failure(ProbeFailure::Timeout),
            ProbeDecision::SuppressUnsafe
        );
    }

    #[test]
    fn server_first_byte_commit_forbids_fallback_forever() {
        let mut machine = SessionMachine::new("192.0.2.10:443".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        machine.transition(SessionState::ProtocolProbe).unwrap();
        machine.on_tls_client_hello(120, 0).unwrap();
        machine.on_ch_sent_to_direct().unwrap();
        machine.on_direct_server_byte().unwrap();
        assert_eq!(machine.state, SessionState::DirectCommitted);
        assert_eq!(
            machine.transition(SessionState::FallbackConnecting),
            Err(IllegalTransition {
                from: SessionState::DirectCommitted,
                to: SessionState::FallbackConnecting
            })
        );
        let decision = machine.on_direct_probe_failure(ProbeFailure::Reset);
        assert_eq!(decision, ProbeDecision::SuppressUnsafe);
    }

    #[test]
    fn non_tls_flush_marks_app_data_and_commits_direct() {
        let mut machine = SessionMachine::new("192.0.2.10:443".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine.transition(SessionState::DirectConnecting).unwrap();
        machine.transition(SessionState::ProtocolProbe).unwrap();
        machine.on_flush_to_direct_committed().unwrap();
        assert_eq!(machine.state, SessionState::DirectCommitted);
        assert!(machine.non_client_hello_data_sent_to_direct);
        assert!(machine
            .transition(SessionState::FallbackConnecting)
            .is_err());
    }

    #[test]
    fn fallback_flow_reaches_relay_only_after_commit() {
        let mut machine = SessionMachine::new("192.0.2.10:443".parse().unwrap());
        machine
            .transition(SessionState::ResolveOriginalDestination)
            .unwrap();
        machine.transition(SessionState::BypassCheck).unwrap();
        machine
            .transition(SessionState::FallbackConnecting)
            .unwrap();
        assert!(machine.transition(SessionState::Relay).is_err());
        machine.on_fallback_connected().unwrap();
        assert_eq!(machine.state, SessionState::FallbackCommitted);
        machine.on_relay().unwrap();
        assert_eq!(machine.state, SessionState::Relay);
        machine.close();
        assert_eq!(machine.state, SessionState::Closed);
    }

    #[test]
    fn bypass_reasons_cover_self_proxy_ports_cidrs() {
        let mut cfg = test_config();
        assert_eq!(
            bypass_reason(&cfg, "127.0.0.1:17890".parse().unwrap()),
            Some(BypassReason::SelfListener)
        );
        assert_eq!(
            bypass_reason(&cfg, "127.0.0.1:17891".parse().unwrap()),
            Some(BypassReason::UpstreamProxy)
        );
        assert_eq!(
            bypass_reason(&cfg, "192.0.2.10:18080".parse().unwrap()),
            None
        );
        assert_eq!(
            bypass_reason(&cfg, "192.0.2.10:443".parse().unwrap()),
            Some(BypassReason::CapturePortMismatch)
        );
        cfg.firewall.exclude_ports = vec![18080];
        assert_eq!(
            bypass_reason(&cfg, "192.0.2.10:18080".parse().unwrap()),
            Some(BypassReason::ExcludePort)
        );
        cfg.firewall.exclude_ports.clear();
        cfg.firewall.exclude_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
        assert_eq!(
            bypass_reason(&cfg, "192.0.2.10:18080".parse().unwrap()),
            Some(BypassReason::ExcludeCidr)
        );
        cfg.firewall.exclude_cidrs.clear();
        cfg.firewall.capture_cidrs = vec!["198.51.100.0/24".parse().unwrap()];
        assert_eq!(
            bypass_reason(&cfg, "192.0.2.10:18080".parse().unwrap()),
            Some(BypassReason::CaptureCidrMismatch)
        );
        assert_eq!(
            bypass_reason(&cfg, "198.51.100.7:18080".parse().unwrap()),
            None
        );
    }

    #[test]
    fn ipv6_self_and_capture_bypass() {
        let mut cfg = test_config();
        cfg.listener.address = "[::1]:17890".parse().unwrap();
        cfg.firewall.capture_ports = vec![18080];
        assert_eq!(
            bypass_reason(&cfg, "[::1]:17890".parse().unwrap()),
            Some(BypassReason::SelfListener)
        );
        assert_eq!(
            bypass_reason(&cfg, "[2001:db8::10]:18080".parse().unwrap()),
            None
        );
        cfg.firewall.capture_cidrs = vec!["2001:db8::/32".parse().unwrap()];
        assert_eq!(
            bypass_reason(&cfg, "[2001:db8::10]:18080".parse().unwrap()),
            None
        );
        assert_eq!(
            bypass_reason(&cfg, "[2001:db9::10]:18080".parse().unwrap()),
            Some(BypassReason::CaptureCidrMismatch)
        );
    }
}
