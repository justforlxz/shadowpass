use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::observability::Counters;
use crate::platform::linux::set_linger_zero;
use crate::relay::relay_bidirectional;
use crate::tls::{parse_client_hello, ParseOutcome};

const MAX_CLIENT_HELLO_BYTES: usize = 65_536;
const MAX_PROXY_HEADER_BYTES: usize = 16_384;

fn set_rst(stream: &TcpStream) {
    let _ = set_linger_zero(stream.as_raw_fd());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum OriginBehavior {
    Echo,
    EchoDelayFirstByte { delay_ms: u64 },
    RstBeforeClientHello,
    RstAfterClientHello,
    RstBeforeFirstByte,
    RstAfterFirstByte { first_byte: u8, rst_delay_ms: u64 },
    TlsHttp { delay_first_response_ms: u64 },
    Refuse,
}

impl OriginBehavior {
    fn label(&self) -> &'static str {
        match self {
            OriginBehavior::Echo => "echo",
            OriginBehavior::EchoDelayFirstByte { .. } => "echo-delay-first-byte",
            OriginBehavior::RstBeforeClientHello => "rst-before-client-hello",
            OriginBehavior::RstAfterClientHello => "rst-after-client-hello",
            OriginBehavior::RstBeforeFirstByte => "rst-before-first-byte",
            OriginBehavior::RstAfterFirstByte { .. } => "rst-after-first-byte",
            OriginBehavior::TlsHttp { .. } => "tls-http",
            OriginBehavior::Refuse => "refuse",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct OriginConnectionRecord {
    pub id: u64,
    pub peer: Option<SocketAddr>,
    pub behavior: String,
    pub client_hello_seen: bool,
    pub client_hello_chunks: u64,
    pub client_hello_bytes: u64,
    pub application_chunks: u64,
    pub application_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct OriginStats {
    pub accepted_connections: u64,
    pub rst_before_client_hello: u64,
    pub rst_after_client_hello: u64,
    pub rst_before_first_byte: u64,
    pub rst_after_first_byte: u64,
    pub client_hello_connections: u64,
    pub client_hello_chunks: u64,
    pub client_hello_bytes: u64,
    pub application_data_chunks: u64,
    pub application_data_bytes: u64,
    pub connections: Vec<OriginConnectionRecord>,
}

fn record_accepted(
    stats: &Arc<Mutex<OriginStats>>,
    peer: Option<SocketAddr>,
    behavior: OriginBehavior,
) -> usize {
    let mut guard = stats.lock().expect("origin stats lock");
    guard.accepted_connections += 1;
    let index = guard.connections.len();
    guard.connections.push(OriginConnectionRecord {
        id: index as u64,
        peer,
        behavior: behavior.label().to_string(),
        client_hello_seen: false,
        client_hello_chunks: 0,
        client_hello_bytes: 0,
        application_chunks: 0,
        application_bytes: 0,
    });
    index
}

fn record_client_hello(stats: &Arc<Mutex<OriginStats>>, index: usize, chunks: u64, bytes: u64) {
    let mut guard = stats.lock().expect("origin stats lock");
    guard.client_hello_connections += 1;
    guard.client_hello_chunks += chunks;
    guard.client_hello_bytes += bytes;
    if let Some(record) = guard.connections.get_mut(index) {
        record.client_hello_seen = true;
        record.client_hello_chunks += chunks;
        record.client_hello_bytes += bytes;
    }
}

fn record_application(stats: &Arc<Mutex<OriginStats>>, index: usize, bytes: u64) {
    let mut guard = stats.lock().expect("origin stats lock");
    guard.application_data_chunks += 1;
    guard.application_data_bytes += bytes;
    if let Some(record) = guard.connections.get_mut(index) {
        record.application_chunks += 1;
        record.application_bytes += bytes;
    }
}

fn record_rst(stats: &Arc<Mutex<OriginStats>>, which: fn(&mut OriginStats) -> &mut u64) {
    let mut guard = stats.lock().expect("origin stats lock");
    *which(&mut guard) += 1;
}

fn pick_rst_before(stats: &mut OriginStats) -> &mut u64 {
    &mut stats.rst_before_client_hello
}

fn pick_rst_after_hello(stats: &mut OriginStats) -> &mut u64 {
    &mut stats.rst_after_client_hello
}

fn pick_rst_after_first(stats: &mut OriginStats) -> &mut u64 {
    &mut stats.rst_after_first_byte
}

fn pick_rst_before_first(stats: &mut OriginStats) -> &mut u64 {
    &mut stats.rst_before_first_byte
}

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn build_tls_acceptor() -> io::Result<(String, TlsAcceptor)> {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .map_err(|error| io::Error::other(error.to_string()))?;
    let cert_pem = certified.cert.pem();
    let cert_der = certified.cert.der().clone();
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| io::Error::other(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok((cert_pem, TlsAcceptor::from(Arc::new(config))))
}

pub struct MockOrigin {
    pub addr: SocketAddr,
    behavior: OriginBehavior,
    stats: Arc<Mutex<OriginStats>>,
    task: Option<JoinHandle<()>>,
    cert_pem: Option<String>,
}

impl MockOrigin {
    pub async fn start(behavior: OriginBehavior) -> io::Result<Self> {
        Self::start_at(None, behavior).await
    }

    pub async fn start_at(
        listen: Option<SocketAddr>,
        behavior: OriginBehavior,
    ) -> io::Result<Self> {
        let requested = listen.unwrap_or_else(|| "127.0.0.1:0".parse().expect("loopback addr"));
        let stats = Arc::new(Mutex::new(OriginStats::default()));
        if behavior == OriginBehavior::Refuse {
            let listener = TcpListener::bind(requested).await?;
            let addr = listener.local_addr()?;
            drop(listener);
            return Ok(Self {
                addr,
                behavior,
                stats,
                task: None,
                cert_pem: None,
            });
        }
        let tls = if matches!(behavior, OriginBehavior::TlsHttp { .. }) {
            let (cert_pem, acceptor) = build_tls_acceptor()?;
            Some((cert_pem, acceptor))
        } else {
            None
        };
        let listener = TcpListener::bind(requested).await?;
        let addr = listener.local_addr()?;
        let cert_pem = tls.as_ref().map(|(pem, _)| pem.clone());
        let acceptor = tls.map(|(_, acceptor)| acceptor);
        let stats_task = stats.clone();
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let stats = stats_task.clone();
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            handle_origin_connection(stream, behavior, stats, acceptor).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        });
        Ok(Self {
            addr,
            behavior,
            stats,
            task: Some(task),
            cert_pem,
        })
    }

    pub fn stats(&self) -> OriginStats {
        self.stats.lock().expect("origin stats lock").clone()
    }

    pub fn behavior(&self) -> OriginBehavior {
        self.behavior
    }

    pub fn cert_pem(&self) -> Option<&str> {
        self.cert_pem.as_deref()
    }
}

impl Drop for MockOrigin {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn handle_origin_connection(
    mut stream: TcpStream,
    behavior: OriginBehavior,
    stats: Arc<Mutex<OriginStats>>,
    acceptor: Option<TlsAcceptor>,
) {
    let peer = stream.peer_addr().ok();
    let index = record_accepted(&stats, peer, behavior);
    match behavior {
        OriginBehavior::Refuse => {
            drop(stream);
        }
        OriginBehavior::RstBeforeClientHello => {
            record_rst(&stats, pick_rst_before);
            set_rst(&stream);
            drop(stream);
        }
        OriginBehavior::RstAfterClientHello => {
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 4096];
            let mut chunks = 0_u64;
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => {
                        break;
                    }
                    Ok(n) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        chunks += 1;
                        if buffer.len() > MAX_CLIENT_HELLO_BYTES {
                            record_application(&stats, index, buffer.len() as u64);
                            break;
                        }
                        match parse_client_hello(&buffer, MAX_CLIENT_HELLO_BYTES) {
                            ParseOutcome::NeedMore => continue,
                            ParseOutcome::Complete(info) => {
                                record_client_hello(&stats, index, chunks, info.consumed as u64);
                                if buffer.len() > info.consumed {
                                    record_application(
                                        &stats,
                                        index,
                                        (buffer.len() - info.consumed) as u64,
                                    );
                                }
                                record_rst(&stats, pick_rst_after_hello);
                                set_rst(&stream);
                                drop(stream);
                                return;
                            }
                            ParseOutcome::NotTls | ParseOutcome::Malformed(_) => {
                                record_application(&stats, index, buffer.len() as u64);
                                record_rst(&stats, pick_rst_after_hello);
                                set_rst(&stream);
                                drop(stream);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
            drop(stream);
        }
        OriginBehavior::RstBeforeFirstByte => {
            let mut chunk = [0_u8; 4096];
            if let Ok(n) = stream.read(&mut chunk).await {
                if n > 0 {
                    record_application(&stats, index, n as u64);
                    record_rst(&stats, pick_rst_before_first);
                    set_rst(&stream);
                }
            }
        }
        OriginBehavior::RstAfterFirstByte {
            first_byte,
            rst_delay_ms,
        } => {
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 4096];
            let mut chunks = 0_u64;
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        chunks += 1;
                        if buffer.len() > MAX_CLIENT_HELLO_BYTES {
                            record_application(&stats, index, buffer.len() as u64);
                            break;
                        }
                        match parse_client_hello(&buffer, MAX_CLIENT_HELLO_BYTES) {
                            ParseOutcome::NeedMore => continue,
                            ParseOutcome::Complete(info) => {
                                record_client_hello(&stats, index, chunks, info.consumed as u64);
                                if buffer.len() > info.consumed {
                                    record_application(
                                        &stats,
                                        index,
                                        (buffer.len() - info.consumed) as u64,
                                    );
                                }
                                break;
                            }
                            ParseOutcome::NotTls | ParseOutcome::Malformed(_) => {
                                record_application(&stats, index, buffer.len() as u64);
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = stream.write_all(&[first_byte]).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(rst_delay_ms)).await;
            record_rst(&stats, pick_rst_after_first);
            set_rst(&stream);
            drop(stream);
        }
        OriginBehavior::Echo | OriginBehavior::EchoDelayFirstByte { .. } => {
            let delay_ms = match behavior {
                OriginBehavior::EchoDelayFirstByte { delay_ms } => delay_ms,
                _ => 0,
            };
            let mut chunk = [0_u8; 8192];
            let mut ch_buffer: Vec<u8> = Vec::new();
            let mut ch_chunks = 0_u64;
            let mut classified = false;
            let mut delaying = delay_ms > 0;
            let mut pending: Vec<u8> = Vec::new();
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let data = &chunk[..n];
                        if !classified && ch_buffer.is_empty() {
                            let outcome = parse_client_hello(data, MAX_CLIENT_HELLO_BYTES);
                            match outcome {
                                ParseOutcome::NeedMore => {
                                    ch_buffer.extend_from_slice(data);
                                    ch_chunks += 1;
                                    continue;
                                }
                                ParseOutcome::Complete(info) => {
                                    record_client_hello(&stats, index, 1, info.consumed as u64);
                                    if n > info.consumed {
                                        record_application(
                                            &stats,
                                            index,
                                            (n - info.consumed) as u64,
                                        );
                                    }
                                    pending.extend_from_slice(data);
                                    classified = true;
                                }
                                ParseOutcome::NotTls | ParseOutcome::Malformed(_) => {
                                    record_application(&stats, index, n as u64);
                                    pending.extend_from_slice(data);
                                    classified = true;
                                }
                            }
                        } else if !classified {
                            ch_buffer.extend_from_slice(data);
                            ch_chunks += 1;
                            if ch_buffer.len() > MAX_CLIENT_HELLO_BYTES {
                                record_application(&stats, index, ch_buffer.len() as u64);
                                pending.extend_from_slice(&ch_buffer);
                                ch_buffer.clear();
                                classified = true;
                            } else {
                                match parse_client_hello(&ch_buffer, MAX_CLIENT_HELLO_BYTES) {
                                    ParseOutcome::NeedMore => continue,
                                    ParseOutcome::Complete(info) => {
                                        record_client_hello(
                                            &stats,
                                            index,
                                            ch_chunks,
                                            info.consumed as u64,
                                        );
                                        if ch_buffer.len() > info.consumed {
                                            record_application(
                                                &stats,
                                                index,
                                                (ch_buffer.len() - info.consumed) as u64,
                                            );
                                        }
                                        pending.extend_from_slice(&ch_buffer);
                                        ch_buffer.clear();
                                        classified = true;
                                    }
                                    ParseOutcome::NotTls | ParseOutcome::Malformed(_) => {
                                        record_application(&stats, index, ch_buffer.len() as u64);
                                        pending.extend_from_slice(&ch_buffer);
                                        ch_buffer.clear();
                                        classified = true;
                                    }
                                }
                            }
                        } else {
                            record_application(&stats, index, n as u64);
                            pending.extend_from_slice(data);
                        }
                        if !pending.is_empty() {
                            if delaying {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                delaying = false;
                            }
                            if stream.write_all(&pending).await.is_err() {
                                break;
                            }
                            if stream.flush().await.is_err() {
                                break;
                            }
                            pending.clear();
                        }
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
            drop(stream);
        }
        OriginBehavior::TlsHttp {
            delay_first_response_ms,
        } => {
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 4096];
            let mut chunks = 0_u64;
            let mut complete = false;
            while buffer.len() <= MAX_CLIENT_HELLO_BYTES {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        chunks += 1;
                        match parse_client_hello(&buffer, MAX_CLIENT_HELLO_BYTES) {
                            ParseOutcome::NeedMore => continue,
                            ParseOutcome::Complete(info) => {
                                record_client_hello(&stats, index, chunks, info.consumed as u64);
                                complete = true;
                                break;
                            }
                            ParseOutcome::NotTls | ParseOutcome::Malformed(_) => {
                                record_application(&stats, index, buffer.len() as u64);
                                set_rst(&stream);
                                drop(stream);
                                return;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            if !complete {
                drop(stream);
                return;
            }
            if delay_first_response_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_first_response_ms)).await;
            }
            let Some(acceptor) = acceptor else {
                drop(stream);
                return;
            };
            let prefixed = PrefixedStream {
                prefix: buffer,
                pos: 0,
                inner: stream,
            };
            let mut tls_stream = match acceptor.accept(prefixed).await {
                Ok(stream) => stream,
                Err(_) => {
                    return;
                }
            };
            let mut request_chunk = [0_u8; 4096];
            match tls_stream.read(&mut request_chunk).await {
                Ok(0) | Err(_) => {}
                Ok(n) => {
                    record_application(&stats, index, n as u64);
                    let response =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                    let _ = tls_stream.write_all(response).await;
                    let _ = tls_stream.flush().await;
                    let _ = tls_stream.shutdown().await;
                }
            }
            drop(tls_stream);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockProxyMode {
    Ok,
    Status(u16),
    DelayResponse { delay_ms: u64, status: u16 },
    DisconnectBeforeResponse,
}

#[derive(Debug, Clone)]
pub struct MockProxyConfig {
    pub mode: MockProxyMode,
    pub target_map: HashMap<SocketAddr, SocketAddr>,
}

impl Default for MockProxyConfig {
    fn default() -> Self {
        Self {
            mode: MockProxyMode::Ok,
            target_map: HashMap::new(),
        }
    }
}

impl MockProxyConfig {
    pub fn with_mode(mode: MockProxyMode) -> Self {
        Self {
            mode,
            target_map: HashMap::new(),
        }
    }

    pub fn map(mut self, target: SocketAddr, actual: SocketAddr) -> Self {
        self.target_map.insert(target, actual);
        self
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProxyRequestRecord {
    pub id: u64,
    pub target: Option<SocketAddr>,
    pub mapped: Option<SocketAddr>,
    pub request_at_ms: u64,
    pub response_status: u16,
    pub response_at_ms: u64,
    pub client_to_origin_bytes: u64,
    pub origin_to_client_bytes: u64,
    pub duration_ms: u64,
    pub tunneled: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MockProxyStats {
    pub accepted_connections: u64,
    pub connect_requests: u64,
    pub malformed_requests: u64,
    pub bytes_client_to_origin: u64,
    pub bytes_origin_to_client: u64,
    pub requests: Vec<ProxyRequestRecord>,
}

pub struct MockProxy {
    pub addr: SocketAddr,
    stats: Arc<Mutex<MockProxyStats>>,
    task: Option<JoinHandle<()>>,
}

impl MockProxy {
    pub async fn start(config: MockProxyConfig) -> io::Result<Self> {
        Self::start_at("127.0.0.1:0".parse().expect("loopback addr"), config).await
    }

    pub async fn start_at(listen: SocketAddr, config: MockProxyConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let addr = listener.local_addr()?;
        let stats = Arc::new(Mutex::new(MockProxyStats::default()));
        let started = Instant::now();
        let stats_task = stats.clone();
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let stats = stats_task.clone();
                        let config = config.clone();
                        tokio::spawn(async move {
                            handle_proxy_connection(stream, config, stats, started).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        });
        Ok(Self {
            addr,
            stats,
            task: Some(task),
        })
    }

    pub fn stats(&self) -> MockProxyStats {
        self.stats.lock().expect("proxy stats lock").clone()
    }
}

impl Drop for MockProxy {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn parse_authority(authority: &str) -> Option<SocketAddr> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':')?;
        let ip = host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = port.parse::<u16>().ok()?;
        return Some(SocketAddr::new(ip.into(), port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    let ip = host.parse::<std::net::Ipv4Addr>().ok()?;
    let port = port.parse::<u16>().ok()?;
    Some(SocketAddr::new(ip.into(), port))
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        502 => "Bad Gateway",
        _ => "Status",
    }
}

fn increment_malformed(stats: &Arc<Mutex<MockProxyStats>>) {
    let mut guard = stats.lock().expect("proxy stats lock");
    guard.malformed_requests += 1;
}

fn update_proxy_record<F: FnOnce(&mut ProxyRequestRecord)>(
    stats: &Arc<Mutex<MockProxyStats>>,
    index: usize,
    f: F,
) {
    let mut guard = stats.lock().expect("proxy stats lock");
    if let Some(record) = guard.requests.get_mut(index) {
        f(record);
    }
}

fn record_response(
    stats: &Arc<Mutex<MockProxyStats>>,
    index: usize,
    status: u16,
    started: Instant,
) {
    update_proxy_record(stats, index, |record| {
        record.response_status = status;
        record.response_at_ms = started.elapsed().as_millis() as u64;
    });
}

async fn handle_proxy_connection(
    mut stream: TcpStream,
    config: MockProxyConfig,
    stats: Arc<Mutex<MockProxyStats>>,
    proxy_started: Instant,
) {
    {
        let mut guard = stats.lock().expect("proxy stats lock");
        guard.accepted_connections += 1;
    }
    let mut header = Vec::new();
    let mut chunk = [0_u8; 1024];
    let mut header_complete = false;
    while header.len() <= MAX_PROXY_HEADER_BYTES {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                header.extend_from_slice(&chunk[..n]);
                if header.windows(4).any(|window| window == b"\r\n\r\n") {
                    header_complete = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if !header_complete {
        if !header.is_empty() || header.len() > MAX_PROXY_HEADER_BYTES {
            increment_malformed(&stats);
        }
        drop(stream);
        return;
    }
    let text = String::from_utf8_lossy(&header);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    let target = if method == "CONNECT" && (version == "HTTP/1.1" || version == "HTTP/1.0") {
        parse_authority(authority)
    } else {
        None
    };
    let Some(target) = target else {
        increment_malformed(&stats);
        let response =
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(response).await;
        drop(stream);
        return;
    };
    let request_at_ms = proxy_started.elapsed().as_millis() as u64;
    let mapped = config.target_map.get(&target).copied();
    let index = {
        let mut guard = stats.lock().expect("proxy stats lock");
        guard.connect_requests += 1;
        let index = guard.requests.len();
        guard.requests.push(ProxyRequestRecord {
            id: index as u64,
            target: Some(target),
            mapped,
            request_at_ms,
            ..ProxyRequestRecord::default()
        });
        index
    };
    let response_started = Instant::now();
    let (delay_ms, status) = match config.mode {
        MockProxyMode::Ok => (0, 200),
        MockProxyMode::Status(code) => (0, code),
        MockProxyMode::DelayResponse { delay_ms, status } => (delay_ms, status),
        MockProxyMode::DisconnectBeforeResponse => {
            update_proxy_record(&stats, index, |record| {
                record.duration_ms = response_started.elapsed().as_millis() as u64;
            });
            drop(stream);
            return;
        }
    };
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    if status != 200 {
        let response = format!(
            "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            reason_phrase(status)
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.flush().await;
        record_response(&stats, index, status, response_started);
        update_proxy_record(&stats, index, |record| {
            record.duration_ms = response_started.elapsed().as_millis() as u64;
        });
        drop(stream);
        return;
    }
    let actual = mapped.unwrap_or(target);
    let origin =
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(actual)).await {
            Ok(Ok(stream)) => stream,
            _ => {
                let response =
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(response).await;
                let _ = stream.flush().await;
                record_response(&stats, index, 502, response_started);
                update_proxy_record(&stats, index, |record| {
                    record.duration_ms = response_started.elapsed().as_millis() as u64;
                });
                drop(stream);
                return;
            }
        };
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    if stream.write_all(response).await.is_err() || stream.flush().await.is_err() {
        drop(stream);
        drop(origin);
        return;
    }
    update_proxy_record(&stats, index, |record| {
        record.tunneled = true;
    });
    record_response(&stats, index, 200, response_started);
    let tunnel_counters = Counters::new();
    let relay_result = relay_bidirectional(stream, origin, &tunnel_counters, None, None).await;
    let c2o = tunnel_counters.bytes_client_to_upstream();
    let o2c = tunnel_counters.bytes_upstream_to_client();
    let _ = relay_result;
    let mut guard = stats.lock().expect("proxy stats lock");
    guard.bytes_client_to_origin += c2o;
    guard.bytes_origin_to_client += o2c;
    if let Some(record) = guard.requests.get_mut(index) {
        record.client_to_origin_bytes += c2o;
        record.origin_to_client_bytes += o2c;
        record.duration_ms = response_started.elapsed().as_millis() as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_authority_handles_ipv4_and_bracketed_ipv6() {
        assert_eq!(
            parse_authority("192.0.2.10:443"),
            Some("192.0.2.10:443".parse().unwrap())
        );
        assert_eq!(
            parse_authority("[2001:db8::10]:443"),
            Some("[2001:db8::10]:443".parse().unwrap())
        );
        assert_eq!(parse_authority("[2001:db8::10]"), None);
        assert_eq!(parse_authority("example.com:443"), None);
        assert_eq!(parse_authority("192.0.2.10"), None);
        assert_eq!(parse_authority("192.0.2.10:99999"), None);
    }
}
