use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::cache::CacheSnapshot;
use crate::observability::StatsSnapshot;
use crate::runtime::SharedState;

const MAX_CONTROL_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "command", rename_all = "kebab-case")]
pub enum ControlRequest {
    Status,
    Stats,
    CacheList,
    CacheFlush,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusResponse {
    pub pid: u32,
    pub uptime_seconds: u64,
    pub firewall_enabled: bool,
    pub firewall_priority: Option<i32>,
    pub listener: String,
    pub listener_v6: String,
    pub upstream: String,
    pub active_connections: u64,
    pub max_connections: usize,
    pub cache_enabled: bool,
    pub control_socket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<StatsSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flushed: Option<bool>,
}

impl ControlResponse {
    fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
            status: None,
            stats: None,
            cache: None,
            flushed: None,
        }
    }

    fn empty_ok() -> Self {
        Self {
            ok: true,
            error: None,
            status: None,
            stats: None,
            cache: None,
            flushed: None,
        }
    }
}

fn status_response(state: &SharedState) -> StatusResponse {
    let summary = state.config.summary();
    let firewall_priority = state
        .firewall_installed_priority
        .lock()
        .ok()
        .and_then(|guard| *guard);
    StatusResponse {
        pid: std::process::id(),
        uptime_seconds: state.started_at.elapsed().as_secs(),
        firewall_enabled: summary.firewall_enabled,
        firewall_priority,
        listener: summary.listener.to_string(),
        listener_v6: summary.listener_v6.to_string(),
        upstream: summary.upstream.to_string(),
        active_connections: state.counters.active_connections(),
        max_connections: state.config.listener.max_connections,
        cache_enabled: state.cache_enabled(),
        control_socket: summary.control_socket,
    }
}

pub fn handle_request(state: &SharedState, request: ControlRequest) -> ControlResponse {
    match request {
        ControlRequest::Status => {
            let mut response = ControlResponse::empty_ok();
            response.status = Some(status_response(state));
            response
        }
        ControlRequest::Stats => {
            let mut response = ControlResponse::empty_ok();
            response.stats = Some(state.counters.snapshot());
            response
        }
        ControlRequest::CacheList => {
            let now = Instant::now();
            let cache = match state.cache.lock() {
                Ok(mut guard) => guard.snapshot(now),
                Err(_) => return ControlResponse::error("failure cache lock poisoned"),
            };
            let mut response = ControlResponse::empty_ok();
            response.cache = Some(cache);
            response
        }
        ControlRequest::CacheFlush => {
            let now = Instant::now();
            let snapshot = match state.cache.lock() {
                Ok(mut guard) => {
                    guard.clear();
                    guard.snapshot(now)
                }
                Err(_) => return ControlResponse::error("failure cache lock poisoned"),
            };
            let mut response = ControlResponse::empty_ok();
            response.cache = Some(snapshot);
            response.flushed = Some(true);
            response
        }
    }
}

async fn read_line_capped(stream: &mut UnixStream, cap: usize) -> io::Result<Option<Vec<u8>>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Ok(Some(buffer));
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
            buffer.truncate(position);
            return Ok(Some(buffer));
        }
        if buffer.len() > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control message exceeds maximum size",
            ));
        }
    }
}

async fn handle_client(state: Arc<SharedState>, mut stream: UnixStream) {
    match read_line_capped(&mut stream, MAX_CONTROL_LINE_BYTES).await {
        Ok(Some(line)) => {
            let response = match serde_json::from_slice::<ControlRequest>(&line) {
                Ok(request) => handle_request(&state, request),
                Err(error) => ControlResponse::error(format!("invalid control request: {error}")),
            };
            if let Ok(mut encoded) = serde_json::to_vec(&response) {
                encoded.push(b'\n');
                let _ = stream.write_all(&encoded).await;
                let _ = stream.flush().await;
            }
        }
        Ok(None) => {}
        Err(error) => {
            let response = ControlResponse::error(error.to_string());
            if let Ok(mut encoded) = serde_json::to_vec(&response) {
                encoded.push(b'\n');
                let _ = stream.write_all(&encoded).await;
                let _ = stream.flush().await;
            }
        }
    }
}

fn remove_stale_socket(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_socket() {
                std::fs::remove_file(path)?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "control socket path exists and is not a unix socket",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

pub async fn serve_control(state: Arc<SharedState>, path: PathBuf) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    remove_stale_socket(&path)?;
    let listener = UnixListener::bind(&path)?;
    tracing::info!(control_socket = %path.display(), "control socket listening");
    loop {
        tokio::select! {
            _ = state.wait_shutdown() => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            handle_client(state, stream).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

pub async fn send_control_request(
    socket_path: &Path,
    request: &ControlRequest,
) -> io::Result<ControlResponse> {
    let mut stream = UnixStream::connect(socket_path).await?;
    let mut encoded = serde_json::to_vec(request)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    encoded.push(b'\n');
    stream.write_all(&encoded).await?;
    stream.flush().await?;
    let line = read_line_capped(&mut stream, MAX_CONTROL_LINE_BYTES)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty control response"))?;
    serde_json::from_slice(&line)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
}
