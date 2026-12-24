//! Plaintext HTTP/1.x request header recognition used by the protocol probe.
//!
//! Only the request line method and the `Host` header are extracted so a
//! transparently intercepted plain HTTP connection can be routed by the same
//! logical host key as TLS SNI.

pub const DEFAULT_MAX_HEADER_BYTES: usize = 16_384;
const MAX_METHOD_LEN: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Options,
    Patch,
    Trace,
    Connect,
}

impl HttpMethod {
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "GET" => Some(Self::Get),
            "HEAD" => Some(Self::Head),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "DELETE" => Some(Self::Delete),
            "OPTIONS" => Some(Self::Options),
            "PATCH" => Some(Self::Patch),
            "TRACE" => Some(Self::Trace),
            "CONNECT" => Some(Self::Connect),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Patch => "PATCH",
            Self::Trace => "TRACE",
            Self::Connect => "CONNECT",
        }
    }

    pub fn is_idempotent(&self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options | Self::Trace)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    pub method: HttpMethod,
    /// Lowercased host with any port removed; IPv6 literals keep their brackets.
    pub host: Option<String>,
    pub header_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpHeaderOutcome {
    NeedMore,
    Complete(HttpRequestInfo),
    NotHttp,
    TooLarge,
}

/// Replay gate for retrying a request that was already sent to the direct path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayGate {
    Replay,
    Suppress,
}

pub fn replay_gate(
    method: HttpMethod,
    body_started: bool,
    allow_non_idempotent: bool,
) -> ReplayGate {
    if body_started {
        return ReplayGate::Suppress;
    }
    if method.is_idempotent() || allow_non_idempotent {
        ReplayGate::Replay
    } else {
        ReplayGate::Suppress
    }
}

/// Normalize a `Host` header value: trim, strip any `:port`, lowercase and drop a trailing dot.
pub fn normalize_host_value(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let host = if let Some(rest) = raw.strip_prefix('[') {
        let close = rest.find(']')?;
        let after = &rest[close + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return None;
        }
        raw[..close + 2].to_string()
    } else if let Some((name, port)) = raw.rsplit_once(':') {
        if !name.is_empty()
            && !name.contains(':')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            name.to_string()
        } else {
            raw.to_string()
        }
    } else {
        raw.to_string()
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

pub fn parse_http_request_header(buffer: &[u8], max_header_bytes: usize) -> HttpHeaderOutcome {
    let method = match match_method_prefix(buffer) {
        MethodPrefix::Pending => return HttpHeaderOutcome::NeedMore,
        MethodPrefix::NotHttp => return HttpHeaderOutcome::NotHttp,
        MethodPrefix::Method(method) => method,
    };

    let search_limit = buffer.len().min(max_header_bytes);
    let Some(pos) = find_header_end(&buffer[..search_limit]) else {
        if buffer.len() >= max_header_bytes {
            return HttpHeaderOutcome::TooLarge;
        }
        return HttpHeaderOutcome::NeedMore;
    };
    let header_bytes = pos + 4;
    if header_bytes > max_header_bytes {
        return HttpHeaderOutcome::TooLarge;
    }

    let header = &buffer[..header_bytes];
    let first_line_end = find_crlf(header).unwrap_or(header_bytes - 4);
    let mut host = None;
    let mut line_start = first_line_end + 2;
    let headers_end = header_bytes - 4;
    while line_start < headers_end {
        let rest = &header[line_start..headers_end];
        let line_len = find_crlf(rest).unwrap_or(rest.len());
        let line = &rest[..line_len];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"host") {
                let value = String::from_utf8_lossy(&line[colon + 1..]);
                host = normalize_host_value(&value);
                break;
            }
        }
        line_start += line_len + 2;
    }

    HttpHeaderOutcome::Complete(HttpRequestInfo {
        method,
        host,
        header_bytes,
    })
}

enum MethodPrefix {
    Pending,
    NotHttp,
    Method(HttpMethod),
}

fn match_method_prefix(buffer: &[u8]) -> MethodPrefix {
    if buffer.is_empty() {
        return MethodPrefix::Pending;
    }
    match buffer.iter().position(|&b| b == b' ') {
        Some(idx) => {
            if idx == 0 || idx > MAX_METHOD_LEN {
                return MethodPrefix::NotHttp;
            }
            match std::str::from_utf8(&buffer[..idx])
                .ok()
                .and_then(HttpMethod::from_token)
            {
                Some(method) => MethodPrefix::Method(method),
                None => MethodPrefix::NotHttp,
            }
        }
        None => {
            if buffer.len() > MAX_METHOD_LEN {
                return MethodPrefix::NotHttp;
            }
            let pending = [
                HttpMethod::Get,
                HttpMethod::Head,
                HttpMethod::Post,
                HttpMethod::Put,
                HttpMethod::Delete,
                HttpMethod::Options,
                HttpMethod::Patch,
                HttpMethod::Trace,
                HttpMethod::Connect,
            ]
            .iter()
            .any(|method| method.as_str().as_bytes().starts_with(buffer));
            if pending {
                MethodPrefix::Pending
            } else {
                MethodPrefix::NotHttp
            }
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn find_crlf(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|window| window == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_get_with_host() {
        let request = b"GET /resolve?host=example.test HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let outcome = parse_http_request_header(request, DEFAULT_MAX_HEADER_BYTES);
        match outcome {
            HttpHeaderOutcome::Complete(info) => {
                assert_eq!(info.method, HttpMethod::Get);
                assert_eq!(info.host.as_deref(), Some("example.test"));
                assert_eq!(info.header_bytes, request.len());
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn needs_more_until_header_terminator() {
        let full = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        for split in [1, 4, 10, full.len() - 2] {
            assert_eq!(
                parse_http_request_header(&full[..split], DEFAULT_MAX_HEADER_BYTES),
                HttpHeaderOutcome::NeedMore,
                "split {split}"
            );
        }
        assert!(matches!(
            parse_http_request_header(full, DEFAULT_MAX_HEADER_BYTES),
            HttpHeaderOutcome::Complete(_)
        ));
    }

    #[test]
    fn rejects_non_http_and_overlong_headers() {
        assert_eq!(
            parse_http_request_header(b"SSH-2.0-OpenSSH_9.0\r\n", DEFAULT_MAX_HEADER_BYTES),
            HttpHeaderOutcome::NotHttp
        );
        assert_eq!(
            parse_http_request_header(b"GETX / HTTP/1.1\r\n", DEFAULT_MAX_HEADER_BYTES),
            HttpHeaderOutcome::NotHttp
        );
        let mut long = b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Pad: ".to_vec();
        long.resize(200, b'a');
        assert_eq!(
            parse_http_request_header(&long, 128),
            HttpHeaderOutcome::TooLarge
        );
    }

    #[test]
    fn parses_all_methods_and_optional_host() {
        for (token, method) in [
            ("GET", HttpMethod::Get),
            ("HEAD", HttpMethod::Head),
            ("POST", HttpMethod::Post),
            ("PUT", HttpMethod::Put),
            ("DELETE", HttpMethod::Delete),
            ("OPTIONS", HttpMethod::Options),
            ("PATCH", HttpMethod::Patch),
            ("TRACE", HttpMethod::Trace),
            ("CONNECT", HttpMethod::Connect),
        ] {
            let req = format!("{token} / HTTP/1.1\r\nHost: example.test\r\n\r\n");
            match parse_http_request_header(req.as_bytes(), DEFAULT_MAX_HEADER_BYTES) {
                HttpHeaderOutcome::Complete(info) => {
                    assert_eq!(info.method, method);
                    assert_eq!(info.host.as_deref(), Some("example.test"));
                }
                other => panic!("unexpected outcome for {token}: {other:?}"),
            }
        }
        match parse_http_request_header(
            b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n",
            DEFAULT_MAX_HEADER_BYTES,
        ) {
            HttpHeaderOutcome::Complete(info) => assert_eq!(info.host, None),
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn strips_port_and_keeps_ipv6_brackets() {
        let outcome = parse_http_request_header(
            b"GET / HTTP/1.1\r\nHost: Example.TEST:8080\r\n\r\n",
            DEFAULT_MAX_HEADER_BYTES,
        );
        match outcome {
            HttpHeaderOutcome::Complete(info) => {
                assert_eq!(info.host.as_deref(), Some("example.test"))
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        let outcome = parse_http_request_header(
            b"GET / HTTP/1.1\r\nHost: [2001:db8::10]:8080\r\n\r\n",
            DEFAULT_MAX_HEADER_BYTES,
        );
        match outcome {
            HttpHeaderOutcome::Complete(info) => {
                assert_eq!(info.host.as_deref(), Some("[2001:db8::10]"))
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn idempotent_replay_gate() {
        for method in [
            HttpMethod::Get,
            HttpMethod::Head,
            HttpMethod::Options,
            HttpMethod::Trace,
        ] {
            assert_eq!(replay_gate(method, false, false), ReplayGate::Replay);
        }
        for method in [
            HttpMethod::Post,
            HttpMethod::Put,
            HttpMethod::Patch,
            HttpMethod::Delete,
            HttpMethod::Connect,
        ] {
            assert_eq!(replay_gate(method, false, false), ReplayGate::Suppress);
            assert_eq!(replay_gate(method, false, true), ReplayGate::Replay);
        }
        assert_eq!(
            replay_gate(HttpMethod::Get, true, true),
            ReplayGate::Suppress
        );
    }
}
