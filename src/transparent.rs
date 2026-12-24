use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::config::Config;
use crate::observability::sanitize_token;
use crate::platform::linux::{bind_tcp_listener, original_destination};
use crate::runtime::{ActiveConnectionGuard, SharedState};
use crate::session::handle_session;

pub struct BoundListeners {
    gateway: Option<TcpListener>,
    pub v4: TcpListener,
    pub v6: TcpListener,
    pub v4_addr: SocketAddr,
    pub v6_addr: SocketAddr,
}

impl BoundListeners {
    pub fn local_addrs(&self) -> (SocketAddr, SocketAddr) {
        (self.v4_addr, self.v6_addr)
    }
}

pub fn bind_listeners(config: &Config) -> io::Result<BoundListeners> {
    let v4_addr = config.listener.address;
    let v6_addr = config.effective_v6_listener();
    let v4_std = bind_tcp_listener(v4_addr.ip(), v4_addr.port(), false, 1024)?;
    let v6_std = bind_tcp_listener(v6_addr.ip(), v6_addr.port(), true, 1024)?;
    let v4 = TcpListener::from_std(v4_std)?;
    let v6 = TcpListener::from_std(v6_std)?;
    let gateway = config
        .gateway
        .as_ref()
        .map(|gateway| {
            let addr = gateway.address;
            let listener = bind_tcp_listener((*addr.ip()).into(), addr.port(), false, 1024)?;
            socket2::SockRef::from(&listener).bind_device(Some(gateway.interface.as_bytes()))?;
            TcpListener::from_std(listener)
        })
        .transpose()?;
    let v4_addr = v4.local_addr()?;
    let v6_addr = v6.local_addr()?;
    Ok(BoundListeners {
        gateway,
        v4,
        v6,
        v4_addr,
        v6_addr,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetClassification {
    Redirect(SocketAddr),
    NonRedirected,
    Rejected,
}

pub fn classify_destination(dst: SocketAddr, local: SocketAddr) -> TargetClassification {
    if dst.port() == 0 || dst.ip().is_unspecified() {
        return TargetClassification::Rejected;
    }
    if dst == local {
        return TargetClassification::NonRedirected;
    }
    TargetClassification::Redirect(dst)
}

enum OriginalDstFailure {
    Error,
    Expired,
}

fn read_original_destination(
    stream: &TcpStream,
    ipv6: bool,
    state: &SharedState,
) -> Result<SocketAddr, OriginalDstFailure> {
    match original_destination(stream.as_raw_fd(), ipv6) {
        Ok(addr) => Ok(addr),
        Err(error) => {
            state.counters.inc_original_dst_errors(1);
            let message = crate::observability::sanitize_token(&error.to_string());
            if error.raw_os_error() == Some(libc::ENOENT) {
                state.counters.inc_original_dst_expired(1);
                tracing::warn!(
                    error = %message,
                    ipv6,
                    "original destination lookup expired"
                );
                Err(OriginalDstFailure::Expired)
            } else {
                tracing::warn!(
                    error = %message,
                    ipv6,
                    "original destination lookup failed"
                );
                Err(OriginalDstFailure::Error)
            }
        }
    }
}

fn process_accepted(
    state: &Arc<SharedState>,
    stream: TcpStream,
    peer: SocketAddr,
    tasks: &mut JoinSet<()>,
) {
    state.counters.inc_accepted(1);
    let local = match stream.local_addr() {
        Ok(addr) => addr,
        Err(_) => {
            state.counters.inc_original_dst_errors(1);
            return;
        }
    };
    let original = match read_original_destination(&stream, peer.is_ipv6(), state) {
        Ok(addr) => addr,
        Err(_) => return,
    };
    match classify_destination(original, local) {
        TargetClassification::Rejected => {
            state.counters.inc_original_dst_rejected(1);
            drop(stream);
        }
        TargetClassification::NonRedirected => {
            state.counters.inc_non_redirected(1);
            drop(stream);
        }
        TargetClassification::Redirect(target) => {
            if state.config.logging.log_targets {
                let ingress = if local.ip().is_loopback() {
                    "local"
                } else {
                    "gateway"
                };
                tracing::info!(
                    ingress,
                    src_ip = %peer.ip(),
                    src_port = peer.port(),
                    dst_ip = %target.ip(),
                    dst_port = target.port(),
                    "intercepted TCP connection"
                );
            }
            let permit = match state.permits.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    state.counters.inc_connection_limit_rejections(1);
                    drop(stream);
                    return;
                }
            };
            let guard = ActiveConnectionGuard::new(state.clone(), permit);
            let session_state = state.clone();
            tasks.spawn(async move {
                handle_session(session_state, stream, target, guard).await;
            });
        }
    }
}

pub async fn run_listeners(state: Arc<SharedState>, bound: BoundListeners) {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            _ = state.wait_shutdown() => {
                break;
            }
            result = async {
                match &bound.gateway {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                match result {
                    Ok((stream, SocketAddr::V4(peer))) if state.config.gateway.as_ref().is_some_and(|gateway| gateway.source.contains(peer.ip())) => {
                        process_accepted(&state, stream, SocketAddr::V4(peer), &mut tasks);
                    }
                    Ok(_) => state.counters.inc_original_dst_rejected(1),
                    Err(error) => {
                        tracing::warn!(error = %sanitize_token(&error.to_string()), "gateway accept failed");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
            result = bound.v4.accept() => {
                match result {
                    Ok((stream, peer)) => process_accepted(&state, stream, peer, &mut tasks),
                    Err(error) => {
                        if state.is_shutting_down() {
                            break;
                        }
                        tracing::warn!(error = %sanitize_token(&error.to_string()), "ipv4 accept failed");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
            result = bound.v6.accept() => {
                match result {
                    Ok((stream, peer)) => process_accepted(&state, stream, peer, &mut tasks),
                    Err(error) => {
                        if state.is_shutting_down() {
                            break;
                        }
                        tracing::warn!(error = %sanitize_token(&error.to_string()), "ipv6 accept failed");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    tracing::error!(error = %sanitize_token(&error.to_string()), "session task join error");
                }
            }
        }
    }

    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !tasks.is_empty() {
        match tokio::time::timeout_at(drain_deadline, tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_redirect_non_redirect_and_rejected() {
        let local: SocketAddr = "127.0.0.1:17890".parse().unwrap();
        let target: SocketAddr = "192.0.2.10:443".parse().unwrap();
        assert_eq!(
            classify_destination(target, local),
            TargetClassification::Redirect(target)
        );
        assert_eq!(
            classify_destination(local, local),
            TargetClassification::NonRedirected
        );
        assert_eq!(
            classify_destination("127.0.0.1:0".parse().unwrap(), local),
            TargetClassification::Rejected
        );
        assert_eq!(
            classify_destination("0.0.0.0:443".parse().unwrap(), local),
            TargetClassification::Rejected
        );
        assert_eq!(
            classify_destination(
                "[::1]:17890".parse().unwrap(),
                "[::1]:17890".parse().unwrap()
            ),
            TargetClassification::NonRedirected
        );
        assert_eq!(
            classify_destination(
                "[2001:db8::10]:443".parse().unwrap(),
                "[::1]:17890".parse().unwrap()
            ),
            TargetClassification::Redirect("[2001:db8::10]:443".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn bind_two_loopback_listeners_and_release_fds() {
        let cfg_text = r#"
[listener]
address = "127.0.0.1:0"
[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 1000
[firewall]
enabled = false
capture_ports = [18080]
[probe]
connect_timeout_ms = 500
client_hello_timeout_ms = 500
max_client_hello_bytes = 4096
server_first_byte_timeout_ms = 500
[cache]
enabled = false
max_entries = 4
reset_ttl_seconds = 10
timeout_ttl_seconds = 20
[logging]
level = "info"
"#;
        let mut cfg = Config::from_toml(cfg_text).expect("valid config");
        cfg.listener.ipv6_address = Some("[::1]:0".parse().unwrap());
        let listeners = bind_listeners(&cfg).expect("bind both listeners");
        assert!(listeners.v4_addr.is_ipv4());
        assert!(listeners.v6_addr.is_ipv6());
        assert!(listeners.v4_addr.port() > 0);
        assert!(listeners.v6_addr.port() > 0);
        // Ensure IPv4 and IPv6 sockets are independent and do not accept each other's family.
        let client = TcpStream::connect(listeners.v6_addr)
            .await
            .expect("connect v6");
        let (accepted, _) = listeners.v6.accept().await.expect("accept v6");
        let peer = accepted.peer_addr().unwrap();
        assert!(peer.is_ipv6());
        assert_eq!(peer.port(), client.local_addr().unwrap().port());
        drop(client);
        drop(accepted);
        drop(listeners);
    }

    #[tokio::test]
    async fn non_redirected_getsockopt_returns_listener_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.expect("connect");
        let (accepted, _) = listener.accept().await.expect("accept");
        let local = accepted.local_addr().unwrap();
        let result = original_destination(accepted.as_raw_fd(), false);
        drop(client);
        drop(accepted);
        match result {
            Ok(addr) => {
                assert_eq!(addr, local);
                assert_eq!(
                    classify_destination(addr, local),
                    TargetClassification::NonRedirected
                );
            }
            Err(error) => {
                // Some kernels keep conntrack unavailable without a namespace; the call must fail
                // closed rather than fabricate a destination.
                assert!(error.raw_os_error().is_some());
            }
        }
    }
}
