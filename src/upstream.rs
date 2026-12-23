use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

use crate::config::UpstreamConfig;
use crate::observability::Counters;
use crate::platform::linux::{set_mark, SELF_MARK};

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("connect timed out")]
    Timeout,
    #[error("connect failed: {0}")]
    Failed(String),
    #[error("failed to set SO_MARK anti-loop mark: {0}")]
    MarkFailed(String),
}

pub async fn connect_marked(
    addr: SocketAddr,
    timeout: Duration,
    require_mark: bool,
) -> Result<TcpStream, ConnectError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|e| ConnectError::Failed(e.to_string()))?;

    if let Err(e) = set_mark(socket.as_raw_fd(), SELF_MARK) {
        if require_mark {
            return Err(ConnectError::MarkFailed(e.to_string()));
        }
        tracing::debug!("SO_MARK not permitted (firewall disabled), continuing without mark");
    }

    match tokio::time::timeout(timeout, socket.connect(addr)).await {
        Err(_) => Err(ConnectError::Timeout),
        Ok(Err(e)) => Err(ConnectError::Failed(e.to_string())),
        Ok(Ok(stream)) => Ok(stream),
    }
}

pub async fn connect_direct(
    target: SocketAddr,
    timeout: Duration,
    require_mark: bool,
) -> Result<TcpStream, ConnectError> {
    connect_marked(target, timeout, require_mark).await
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("proxy connect timed out")]
    ConnectTimeout,
    #[error("proxy connect failed: {0}")]
    ConnectFailed(String),
    #[error("proxy response timed out")]
    ResponseTimeout,
    #[error("proxy response header exceeded limit of {0} bytes")]
    HeaderOverflow(usize),
    #[error("proxy authentication required (HTTP 407) but authentication is not supported")]
    AuthUnsupported,
    #[error("proxy returned non-200 status: {0}")]
    StatusNon200(u16),
    #[error("malformed proxy response: {0}")]
    BadResponse(String),
    #[error("proxy CONNECT write failed: {0}")]
    WriteFailed(String),
}

pub fn format_authority(target: SocketAddr) -> String {
    match target {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

pub fn connect_request(target: SocketAddr) -> String {
    let authority = format_authority(target);
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
}

pub fn parse_connect_response(head: &[u8]) -> Result<(u16, String), UpstreamError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| UpstreamError::BadResponse("non-UTF8 response header".into()))?;
    let first = text
        .split("\r\n")
        .next()
        .ok_or_else(|| UpstreamError::BadResponse("empty response".into()))?;
    let mut parts = first.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| UpstreamError::BadResponse("missing HTTP version".into()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(UpstreamError::BadResponse(format!(
            "bad HTTP version {version:?}"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| UpstreamError::BadResponse("missing status code".into()))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpstreamError::BadResponse(format!(
            "bad status code {code_str:?}"
        )));
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| UpstreamError::BadResponse("bad status code".into()))?;
    let reason = parts.collect::<Vec<_>>().join(" ");
    Ok((code, reason))
}

pub async fn connect_via_http_proxy(
    proxy: SocketAddr,
    target: SocketAddr,
    cfg: &UpstreamConfig,
    counters: &Counters,
    require_mark: bool,
) -> Result<TcpStream, UpstreamError> {
    let mut stream = match connect_marked(
        proxy,
        Duration::from_millis(cfg.connect_timeout_ms),
        require_mark,
    )
    .await
    {
        Ok(s) => s,
        Err(ConnectError::Timeout) => {
            counters.inc_http_connect_timeouts(1);
            return Err(UpstreamError::ConnectTimeout);
        }
        Err(e) => {
            counters.inc_http_connect_errors(1);
            return Err(UpstreamError::ConnectFailed(e.to_string()));
        }
    };

    let request = connect_request(target);
    let timeout = Duration::from_millis(cfg.response_timeout_ms);
    let max_bytes = cfg.max_response_bytes;

    let result: Result<(u16, String), UpstreamError> = tokio::time::timeout(timeout, async {
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| UpstreamError::WriteFailed(e.to_string()))?;
        let mut head: Vec<u8> = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        loop {
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|e| UpstreamError::BadResponse(format!("read failed: {e}")))?;
            if n == 0 {
                return Err(UpstreamError::BadResponse(format!(
                    "connection closed before end of headers ({} bytes)",
                    head.len()
                )));
            }
            head.push(byte[0]);
            if head.len() > max_bytes {
                return Err(UpstreamError::HeaderOverflow(max_bytes));
            }
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        parse_connect_response(&head)
    })
    .await
    .map_err(|_| UpstreamError::ResponseTimeout)?;

    let (code, reason) = match result {
        Ok(v) => v,
        Err(e) => {
            match &e {
                UpstreamError::HeaderOverflow(_) => counters.inc_http_connect_header_overflow(1),
                UpstreamError::BadResponse(_) | UpstreamError::WriteFailed(_) => {
                    counters.inc_http_connect_errors(1)
                }
                _ => {}
            }
            return Err(e);
        }
    };

    match code {
        200 => Ok(stream),
        407 => {
            counters.inc_http_connect_auth_unsupported(1);
            Err(UpstreamError::AuthUnsupported)
        }
        other => {
            counters.inc_http_connect_status_non200(1);
            tracing::debug!(
                status = other,
                reason = %crate::observability::sanitize_token(&reason),
                "http connect upstream returned non-200 status"
            );
            Err(UpstreamError::StatusNon200(other))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }
    fn v6(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    }

    fn cfg(port: u16) -> UpstreamConfig {
        UpstreamConfig {
            kind: "http-connect".into(),
            address: v4(port),
            connect_timeout_ms: 500,
            response_timeout_ms: 500,
            max_response_bytes: 256,
            auth: None,
        }
    }

    #[test]
    fn authority_formats_ipv4_and_ipv6() {
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 443);
        assert_eq!(format_authority(a), "192.0.2.10:443");
        let b = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            8443,
        );
        assert_eq!(format_authority(b), "[2001:db8::1]:8443");
        assert_eq!(
            connect_request(a),
            "CONNECT 192.0.2.10:443 HTTP/1.1\r\nHost: 192.0.2.10:443\r\n\r\n"
        );
    }

    #[test]
    fn parses_status_lines() {
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap()
                .0,
            200
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.0 407 Proxy Auth\r\n\r\n")
                .unwrap()
                .0,
            407
        );
        assert!(matches!(
            parse_connect_response(b"garbage\r\n\r\n"),
            Err(UpstreamError::BadResponse(_))
        ));
        assert!(matches!(
            parse_connect_response(b"HTTP/1.1 20x nope\r\n\r\n"),
            Err(UpstreamError::BadResponse(_))
        ));
        assert!(matches!(
            parse_connect_response(b"HTTP/1.1 2000 nope\r\n\r\n"),
            Err(UpstreamError::BadResponse(_))
        ));
    }

    async fn one_shot_proxy(
        response: &'static [u8],
        delay_ms: u64,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind(v4(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = buf[..n].to_vec();
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let _ = s.write_all(response).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            req
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn http_connect_200_sends_authority_and_returns_stream() {
        let (addr, handle) =
            one_shot_proxy(b"HTTP/1.1 200 Connection established\r\n\r\n", 0).await;
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 443);
        let counters = Counters::new();
        let stream = connect_via_http_proxy(addr, target, &cfg(addr.port()), &counters, false)
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
        let req = handle.await.unwrap();
        assert_eq!(String::from_utf8(req).unwrap(), connect_request(target));
        assert_eq!(counters.fallback_attempts(), 0);
    }

    #[tokio::test]
    async fn http_connect_407_reports_auth_unsupported() {
        let (addr, _h) =
            one_shot_proxy(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", 0).await;
        let counters = Counters::new();
        let err = connect_via_http_proxy(addr, v4(443), &cfg(addr.port()), &counters, false)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::AuthUnsupported));
        assert_eq!(counters.http_connect_auth_unsupported(), 1);
    }

    #[tokio::test]
    async fn http_connect_non_200_reports_status() {
        let (addr, _h) = one_shot_proxy(b"HTTP/1.1 403 Forbidden\r\n\r\n", 0).await;
        let counters = Counters::new();
        let err = connect_via_http_proxy(addr, v4(443), &cfg(addr.port()), &counters, false)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::StatusNon200(403)));
        assert_eq!(counters.http_connect_status_non200(), 1);
    }

    #[tokio::test]
    async fn http_connect_header_overflow() {
        let big = vec![b'X'; 400];
        let response: &'static [u8] = Box::leak(
            [b"HTTP/1.1 200 OK\r\nX-Pad: ".as_slice(), &big, b"\r\n\r\n"]
                .concat()
                .into_boxed_slice(),
        );
        let (addr, _h) = one_shot_proxy(response, 0).await;
        let counters = Counters::new();
        let err = connect_via_http_proxy(addr, v4(443), &cfg(addr.port()), &counters, false)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::HeaderOverflow(256)));
        assert_eq!(counters.http_connect_header_overflow(), 1);
    }

    #[tokio::test]
    async fn http_connect_timeout() {
        let (addr, _h) = one_shot_proxy(b"HTTP/1.1 200 OK\r\n\r\n", 1500).await;
        let mut c = cfg(addr.port());
        c.response_timeout_ms = 100;
        let counters = Counters::new();
        let err = connect_via_http_proxy(addr, v4(443), &c, &counters, false)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::ResponseTimeout));
    }

    #[tokio::test]
    async fn http_connect_eof_before_headers_is_bad_response() {
        let (addr, _h) = one_shot_proxy(b"", 0).await;
        let counters = Counters::new();
        let err = connect_via_http_proxy(addr, v4(443), &cfg(addr.port()), &counters, false)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::BadResponse(_)));
    }

    #[tokio::test]
    async fn http_connect_refused_is_connect_failed() {
        let listener = TcpListener::bind(v4(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let counters = Counters::new();
        let err = connect_via_http_proxy(addr, v4(443), &cfg(addr.port()), &counters, false)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::ConnectFailed(_)));
        assert_eq!(counters.http_connect_errors(), 1);
    }

    #[tokio::test]
    async fn direct_connect_success_and_refused() {
        let listener = TcpListener::bind(v4(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let s = connect_direct(addr, Duration::from_millis(500), false)
            .await
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), addr);
        accept.await.unwrap();

        let listener = TcpListener::bind(v4(0)).await.unwrap();
        let dead = listener.local_addr().unwrap();
        drop(listener);
        let err = connect_direct(dead, Duration::from_millis(500), false)
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectError::Failed(_)));
    }

    #[tokio::test]
    async fn direct_connect_timeout() {
        // TEST-NET-1 is unroutable in the test environment; connect should time out.
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)), 9);
        let err = connect_direct(target, Duration::from_millis(80), false)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Timeout | ConnectError::Failed(_)
        ));
    }

    #[tokio::test]
    async fn ipv6_connect_via_proxy() {
        let listener = match TcpListener::bind(v6(0)).await {
            Ok(l) => l,
            Err(_) => return,
        };
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            buf[..n].to_vec()
        });
        let target = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            443,
        );
        let counters = Counters::new();
        let _stream = connect_via_http_proxy(addr, target, &cfg(addr.port()), &counters, false)
            .await
            .unwrap();
        let req = handle.await.unwrap();
        assert!(String::from_utf8(req)
            .unwrap()
            .starts_with("CONNECT [2001:db8::2]:443 HTTP/1.1\r\n"));
    }
}
