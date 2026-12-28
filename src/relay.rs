use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::observability::Counters;

const COPY_BUFFER_SIZE: usize = 65_536;
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayDirection {
    Client,
    Upstream,
}

impl fmt::Display for RelayDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client => write!(f, "client"),
            Self::Upstream => write!(f, "upstream"),
        }
    }
}

#[derive(Debug)]
pub enum RelayOperation {
    Read { client_data_sent: bool },
    Write,
}

#[derive(Debug)]
pub enum RelayError {
    Io {
        direction: RelayDirection,
        operation: RelayOperation,
        kind: io::ErrorKind,
        message: String,
    },
    IdleTimeout,
    Shutdown,
}

impl RelayError {
    pub fn direction(&self) -> Option<RelayDirection> {
        match self {
            Self::Io { direction, .. } => Some(*direction),
            _ => None,
        }
    }

    fn io(direction: RelayDirection, error: io::Error, operation: RelayOperation) -> Self {
        Self::Io {
            direction,
            operation,
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                direction,
                kind,
                message,
                ..
            } => write!(f, "relay io error on {direction}: {kind:?}: {message}"),
            Self::IdleTimeout => write!(f, "relay idle timeout"),
            Self::Shutdown => write!(f, "relay cancelled by shutdown"),
        }
    }
}

impl std::error::Error for RelayError {}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayResult {
    pub client_to_upstream: u64,
    pub upstream_to_client: u64,
    pub client_eof: bool,
    pub upstream_eof: bool,
    pub upstream_first_byte_after: Option<Duration>,
}

#[derive(Clone, Copy)]
enum ByteCounter {
    ClientToUpstream,
    UpstreamToClient,
}

fn first_byte_after(first_upstream_us: &AtomicU64) -> Option<Duration> {
    let microseconds = first_upstream_us.load(Ordering::Relaxed);
    (microseconds != u64::MAX).then(|| Duration::from_micros(microseconds))
}

pub async fn relay_bidirectional<C, U>(
    client: C,
    upstream: U,
    counters: &Counters,
    idle_timeout: Option<Duration>,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<RelayResult, RelayError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    relay_bidirectional_with_metrics(client, upstream, counters, idle_timeout, shutdown)
        .await
        .0
}

pub async fn relay_bidirectional_with_metrics<C, U>(
    client: C,
    upstream: U,
    counters: &Counters,
    idle_timeout: Option<Duration>,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> (Result<RelayResult, RelayError>, Option<Duration>)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let relay_started = std::time::Instant::now();
    let first_upstream_us = Arc::new(AtomicU64::new(u64::MAX));
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);

    let activity = Arc::new(AtomicU64::new(0));
    let client_data_sent = AtomicBool::new(false);
    let mut c2u = Box::pin(copy_loop(
        client_read,
        upstream_write,
        RelayDirection::Client,
        ByteCounter::ClientToUpstream,
        CopyContext {
            counters,
            activity: activity.clone(),
            first_upstream_us: None,
            client_data_sent: &client_data_sent,
            relay_started,
        },
    ));
    let mut u2c = Box::pin(copy_loop(
        upstream_read,
        client_write,
        RelayDirection::Upstream,
        ByteCounter::UpstreamToClient,
        CopyContext {
            counters,
            activity: activity.clone(),
            first_upstream_us: Some(first_upstream_us.clone()),
            client_data_sent: &client_data_sent,
            relay_started,
        },
    ));

    let mut c2u_result: Option<Result<u64, RelayError>> = None;
    let mut u2c_result: Option<Result<u64, RelayError>> = None;

    let mut idle_duration = idle_timeout.filter(|d| !d.is_zero());
    let mut observed_activity = activity.load(Ordering::Relaxed);
    let mut deadline = idle_duration.map(|d| tokio::time::Instant::now() + d);

    let shutdown_wait = async {
        match shutdown.as_mut() {
            Some(rx) => {
                let _ = rx.wait_for(|v| *v).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(shutdown_wait);

    loop {
        if c2u_result.is_some() && u2c_result.is_some() {
            break;
        }
        if idle_duration.is_none() && (c2u_result.is_some() || u2c_result.is_some()) {
            idle_duration = Some(HALF_CLOSE_IDLE_TIMEOUT);
            observed_activity = activity.load(Ordering::Relaxed);
            deadline = Some(tokio::time::Instant::now() + HALF_CLOSE_IDLE_TIMEOUT);
        }
        let idle_sleep = async {
            match deadline {
                Some(deadline) => {
                    tokio::time::sleep_until(deadline).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            _ = &mut shutdown_wait => {
                return (Err(RelayError::Shutdown), first_byte_after(&first_upstream_us));
            }
            _ = idle_sleep => {
                let current = activity.load(Ordering::Relaxed);
                if current != observed_activity {
                    observed_activity = current;
                    if let Some(d) = idle_duration {
                        deadline = Some(tokio::time::Instant::now() + d);
                    }
                    continue;
                }
                counters.inc_idle_timeouts(1);
                return (Err(RelayError::IdleTimeout), first_byte_after(&first_upstream_us));
            }
            result = &mut c2u, if c2u_result.is_none() => {
                match result {
                    Ok(bytes) => c2u_result = Some(Ok(bytes)),
                    Err(error) => return (Err(error), first_byte_after(&first_upstream_us)),
                }
            }
            result = &mut u2c, if u2c_result.is_none() => {
                match result {
                    Ok(bytes) => u2c_result = Some(Ok(bytes)),
                    Err(error) => return (Err(error), first_byte_after(&first_upstream_us)),
                }
            }
        }
    }

    let c2u_bytes = match c2u_result.unwrap_or(Ok(0)) {
        Ok(bytes) => bytes,
        Err(error) => return (Err(error), first_byte_after(&first_upstream_us)),
    };
    let u2c_bytes = match u2c_result.unwrap_or(Ok(0)) {
        Ok(bytes) => bytes,
        Err(error) => return (Err(error), first_byte_after(&first_upstream_us)),
    };
    let first_byte = first_byte_after(&first_upstream_us);
    (
        Ok(RelayResult {
            client_to_upstream: c2u_bytes,
            upstream_to_client: u2c_bytes,
            client_eof: true,
            upstream_eof: true,
            upstream_first_byte_after: first_byte,
        }),
        first_byte,
    )
}

struct CopyContext<'a> {
    client_data_sent: &'a AtomicBool,
    counters: &'a Counters,
    activity: Arc<AtomicU64>,
    first_upstream_us: Option<Arc<AtomicU64>>,
    relay_started: std::time::Instant,
}

async fn copy_loop<R, W>(
    mut reader: tokio::io::ReadHalf<R>,
    mut writer: tokio::io::WriteHalf<W>,
    direction: RelayDirection,
    counter_kind: ByteCounter,
    ctx: CopyContext<'_>,
) -> Result<u64, RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    let mut total = 0_u64;
    loop {
        let read = reader.read(&mut buffer).await.map_err(|error| {
            let operation = RelayOperation::Read {
                client_data_sent: ctx.client_data_sent.load(Ordering::Relaxed),
            };
            RelayError::io(direction, error, operation)
        })?;
        ctx.activity.fetch_add(1, Ordering::Relaxed);
        if read == 0 {
            ctx.counters.inc_half_closes(1);
            writer
                .shutdown()
                .await
                .map_err(|error| RelayError::io(direction, error, RelayOperation::Write))?;
            return Ok(total);
        }
        if let Some(first_upstream_us) = &ctx.first_upstream_us {
            let now_us = ctx
                .relay_started
                .elapsed()
                .as_micros()
                .min(u64::MAX as u128) as u64;
            let _ = first_upstream_us.compare_exchange(
                u64::MAX,
                now_us,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        let mut offset = 0_usize;
        while offset < read {
            let written = writer
                .write(&buffer[offset..read])
                .await
                .map_err(|error| RelayError::io(direction, error, RelayOperation::Write))?;
            if written == 0 {
                return Err(RelayError::Io {
                    direction,
                    operation: RelayOperation::Write,
                    kind: io::ErrorKind::WriteZero,
                    message: "write returned zero".to_string(),
                });
            }
            if total == 0 && direction == RelayDirection::Client {
                ctx.client_data_sent.store(true, Ordering::Relaxed);
            }
            offset += written;
            total = total.saturating_add(written as u64);
            ctx.activity.fetch_add(1, Ordering::Relaxed);
            match counter_kind {
                ByteCounter::ClientToUpstream => {
                    ctx.counters.inc_bytes_client_to_upstream(written as u64)
                }
                ByteCounter::UpstreamToClient => {
                    ctx.counters.inc_bytes_upstream_to_client(written as u64)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    fn duplex_pair(capacity: usize) -> (DuplexStream, DuplexStream) {
        tokio::io::duplex(capacity)
    }

    async fn read_all(stream: &mut DuplexStream) -> Vec<u8> {
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.expect("read to end");
        data
    }

    #[tokio::test]
    async fn bidirectional_large_transfer_no_loss() {
        let counters = Counters::new();
        let (relay_client, mut client_peer) = duplex_pair(8 * 1024);
        let (relay_upstream, mut upstream_peer) = duplex_pair(8 * 1024);
        let payload = vec![b'x'; 512 * 1024];

        let relay = tokio::spawn({
            let counters = counters.clone();
            async move { relay_bidirectional(relay_client, relay_upstream, &counters, None, None).await }
        });

        let expected_len = payload.len();
        let client_payload = payload.clone();
        let server_payload = payload.clone();
        let client_task = tokio::spawn(async move {
            client_peer.write_all(&client_payload).await.unwrap();
            client_peer.shutdown().await.unwrap();
            read_all(&mut client_peer).await
        });
        let server_task = tokio::spawn(async move {
            let received = read_all(&mut upstream_peer).await;
            assert_eq!(received.len(), expected_len);
            upstream_peer.write_all(&server_payload).await.unwrap();
            upstream_peer.shutdown().await.unwrap();
            received
        });
        let result = relay.await.unwrap().expect("relay ok");
        let response = client_task.await.unwrap();
        let received = server_task.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(response.len(), payload.len());
        assert_eq!(result.client_to_upstream, payload.len() as u64);
        assert_eq!(result.upstream_to_client, payload.len() as u64);
        assert_eq!(counters.bytes_client_to_upstream(), payload.len() as u64);
        assert_eq!(counters.bytes_upstream_to_client(), payload.len() as u64);
        assert_eq!(counters.half_closes(), 2);
    }

    #[tokio::test]
    async fn backpressure_small_buffers_and_tail_data() {
        let counters = Counters::new();
        let (relay_client, mut client_peer) = duplex_pair(512);
        let (relay_upstream, mut upstream_peer) = duplex_pair(512);
        let request = vec![b'a'; 128 * 1024];
        let response = vec![b'b'; 64 * 1024];

        let relay = tokio::spawn({
            let counters = counters.clone();
            async move { relay_bidirectional(relay_client, relay_upstream, &counters, None, None).await }
        });

        let request_clone = request.clone();
        let client = tokio::spawn(async move {
            client_peer.write_all(&request_clone).await.unwrap();
            client_peer.shutdown().await.unwrap();
            let reply = read_all(&mut client_peer).await;
            (reply, client_peer)
        });
        let client_peer_handle = client;
        let server = tokio::spawn(async move {
            let got = read_all(&mut upstream_peer).await;
            assert_eq!(got, vec![b'a'; 128 * 1024]);
            upstream_peer
                .write_all(&vec![b'b'; 64 * 1024])
                .await
                .unwrap();
            upstream_peer.shutdown().await.unwrap();
        });
        let result = relay.await.unwrap().expect("relay ok");
        let (reply, _peer) = client_peer_handle.await.unwrap();
        server.await.unwrap();
        assert_eq!(reply, response);
        assert_eq!(result.client_to_upstream, 128 * 1024);
        assert_eq!(result.upstream_to_client, 64 * 1024);
    }

    #[tokio::test]
    async fn half_close_keeps_reverse_direction_open() {
        let counters = Counters::new();
        let (relay_client, mut client_peer) = duplex_pair(1024);
        let (relay_upstream, mut upstream_peer) = duplex_pair(1024);
        let relay = tokio::spawn({
            let counters = counters.clone();
            async move { relay_bidirectional(relay_client, relay_upstream, &counters, None, None).await }
        });
        client_peer.write_all(b"ping").await.unwrap();
        client_peer.shutdown().await.unwrap();
        let mut got = Vec::new();
        upstream_peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping");
        upstream_peer.write_all(b"pong").await.unwrap();
        upstream_peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client_peer.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"pong");
        let result = relay.await.unwrap().expect("relay ok");
        assert_eq!(result.client_to_upstream, 4);
        assert_eq!(result.upstream_to_client, 4);
        assert_eq!(counters.half_closes(), 2);
    }

    #[tokio::test]
    async fn idle_timeout_fires_when_no_activity() {
        let counters = Counters::new();
        let (relay_client, _client_peer) = duplex_pair(1024);
        let (relay_upstream, _upstream_peer) = duplex_pair(1024);
        let started = std::time::Instant::now();
        let error = relay_bidirectional(
            relay_client,
            relay_upstream,
            &counters,
            Some(Duration::from_millis(60)),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, RelayError::IdleTimeout));
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert_eq!(counters.idle_timeouts(), 1);
    }

    #[tokio::test]
    async fn shutdown_interrupts_idle_relay() {
        let counters = Counters::new();
        let (relay_client, _client_peer) = duplex_pair(1024);
        let (relay_upstream, _upstream_peer) = duplex_pair(1024);
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = tx.send(true);
        });
        let error = relay_bidirectional(relay_client, relay_upstream, &counters, None, Some(rx))
            .await
            .unwrap_err();
        assert!(matches!(error, RelayError::Shutdown));
    }

    struct FailingStream {
        read_delay_bytes: Option<Vec<u8>>,
    }

    impl AsyncRead for FailingStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if let Some(bytes) = self.read_delay_bytes.take() {
                _buf.put_slice(&bytes);
                return std::task::Poll::Ready(Ok(()));
            }
            std::task::Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "rst")))
        }
    }

    impl AsyncWrite for FailingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn upstream_error_reports_direction() {
        let counters = Counters::new();
        let (relay_client, mut client_peer) = duplex_pair(1024);
        let failing_upstream = FailingStream {
            read_delay_bytes: None,
        };
        let client_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 1024];
            let _ = client_peer.read(&mut buffer).await;
        });
        let error = relay_bidirectional(relay_client, failing_upstream, &counters, None, None)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RelayError::Io {
                direction: RelayDirection::Upstream,
                ..
            }
        ));
        drop(client_task);
    }
}
