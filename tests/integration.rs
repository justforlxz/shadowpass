use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use shadowpass::config::Config;
use shadowpass::mock::{MockOrigin, MockProxy, MockProxyConfig, MockProxyMode, OriginBehavior};
use shadowpass::runtime::{ActiveConnectionGuard, SharedState};
use shadowpass::session::handle_session;
use shadowpass::tls::test_build::{client_hello_stream, record};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn test_config(proxy: SocketAddr) -> Config {
    let toml = format!(
        r#"
[listener]
address = "127.0.0.1:17890"

[upstream]
kind = "http-connect"
address = "{proxy}"
connect_timeout_ms = 500
response_timeout_ms = 500

[firewall]
enabled = false
table = "shadowpass"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = []
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 300
client_hello_timeout_ms = 500
max_client_hello_bytes = 65536
server_first_byte_timeout_ms = 300

[cache]
enabled = true
max_entries = 64
reset_ttl_seconds = 1
timeout_ttl_seconds = 1

[logging]
level = "info"
"#
    );
    Config::from_toml(&toml).expect("valid test config")
}

async fn spawn_session(
    state: Arc<SharedState>,
    target: SocketAddr,
) -> (TcpStream, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let connect =
        tokio::spawn(async move { TcpStream::connect(addr).await.expect("client connect") });
    let (server, _) = listener.accept().await.expect("accept");
    let client = connect.await.expect("connect task");
    let permit = state.permits.clone().acquire_owned().await.expect("permit");
    let guard = ActiveConnectionGuard::new(state.clone(), permit);
    let handle = tokio::spawn(async move {
        handle_session(state, server, target, guard).await;
    });
    (client, handle)
}

async fn wait_for<F: Fn() -> bool>(cond: F, timeout_ms: u64, label: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    while !cond() {
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn refused_target(avoid: SocketAddr) -> SocketAddr {
    loop {
        let origin = MockOrigin::start(OriginBehavior::Refuse)
            .await
            .expect("refuse origin");
        if origin.addr != avoid {
            return origin.addr;
        }
    }
}

async fn read_exact_with_timeout(stream: &mut TcpStream, len: usize, timeout_ms: u64) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    let result = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        stream.read_exact(&mut out),
    )
    .await;
    result.expect("read timeout").expect("read failed");
    out
}

#[tokio::test]
async fn direct_non_tls_echo_bypasses_proxy_and_relays_once() {
    let origin = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let proxy = MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok))
        .await
        .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), origin.addr).await;

    client.write_all(b"ping").await.unwrap();
    let echoed = read_exact_with_timeout(&mut client, 4, 1000).await;
    assert_eq!(echoed, b"ping");
    drop(client);

    wait_for(
        || state.counters.active_connections() == 0,
        1000,
        "active connections zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert_eq!(stats.direct_successes, 1);
    assert_eq!(stats.fallback_attempts, 0);
    assert_eq!(stats.non_tls, 1);
    assert_eq!(stats.bytes_client_to_upstream, 4);
    assert_eq!(stats.bytes_upstream_to_client, 4);
    assert_eq!(stats.direct_connect_latency.count, 1);
    assert_eq!(stats.relay_duration_latency.count, 1);
    assert!(stats.direct_connect_latency.sum_us > 0);
    assert_eq!(proxy.stats().connect_requests, 0);
    let origin_stats = origin.stats();
    assert_eq!(origin_stats.accepted_connections, 1);
    assert_eq!(origin_stats.application_data_bytes, 4);
}

#[tokio::test]
async fn direct_large_payload_is_relayed_without_duplication_or_loss() {
    let origin = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let proxy = MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok))
        .await
        .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), origin.addr).await;

    let payload: Vec<u8> = (0..16_384).map(|i| b'a' + (i % 23) as u8).collect();
    client.write_all(&payload).await.unwrap();
    let echoed = read_exact_with_timeout(&mut client, payload.len(), 2000).await;
    assert_eq!(echoed, payload);
    drop(client);

    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert_eq!(stats.bytes_client_to_upstream, payload.len() as u64);
    assert_eq!(stats.bytes_upstream_to_client, payload.len() as u64);
    assert_eq!(stats.direct_attempts, 1);
    assert_eq!(proxy.stats().connect_requests, 0);
    let origin_stats = origin.stats();
    assert_eq!(origin_stats.application_data_bytes, payload.len() as u64);
}

#[tokio::test]
async fn direct_connect_failure_falls_back_via_http_connect() {
    let live = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let target = refused_target(live.addr).await;
    let proxy =
        MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok).map(target, live.addr))
            .await
            .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), target).await;

    client.write_all(b"hello").await.unwrap();
    let echoed = read_exact_with_timeout(&mut client, 5, 1500).await;
    assert_eq!(echoed, b"hello");
    drop(client);

    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert_eq!(stats.direct_connect_failures, 1);
    assert_eq!(stats.fallback_attempts, 1);
    assert_eq!(stats.fallback_successes, 1);
    assert_eq!(stats.cache_records, 1);
    let proxy_stats = proxy.stats();
    assert_eq!(proxy_stats.connect_requests, 1);
    assert_eq!(proxy_stats.requests[0].target, Some(target));
    assert!(proxy_stats.requests[0].tunneled);
    assert_eq!(proxy_stats.bytes_client_to_origin, 5);
    assert_eq!(live.stats().application_data_bytes, 5);
}

#[tokio::test]
async fn client_hello_reset_on_direct_falls_back_and_replays_hello_once_without_early_dup() {
    let direct = MockOrigin::start(OriginBehavior::RstAfterClientHello)
        .await
        .unwrap();
    let fallback_origin = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let proxy = MockProxy::start(
        MockProxyConfig::with_mode(MockProxyMode::Ok).map(direct.addr, fallback_origin.addr),
    )
    .await
    .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), direct.addr).await;

    let hello = client_hello_stream(Some("example.test"), false);
    let early = record(0x17, b"early-data");
    let mut combined = hello.clone();
    combined.extend_from_slice(&early);
    client.write_all(&combined).await.unwrap();

    let mut buf = [0_u8; 64];
    let _ = tokio::time::timeout(Duration::from_millis(400), client.read(&mut buf)).await;
    drop(client);

    wait_for(
        || fallback_origin.stats().client_hello_bytes == hello.len() as u64,
        1500,
        "fallback origin receives replayed hello",
    )
    .await;
    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;

    let proxy_stats = proxy.stats();
    assert_eq!(proxy_stats.connect_requests, 1);
    assert_eq!(proxy_stats.requests[0].target, Some(direct.addr));
    assert_eq!(
        proxy_stats.bytes_client_to_origin,
        (hello.len() + early.len()) as u64
    );
    let direct_stats = direct.stats();
    assert_eq!(direct_stats.accepted_connections, 1);
    assert_eq!(direct_stats.client_hello_bytes, hello.len() as u64);
    assert_eq!(direct_stats.application_data_bytes, 0);
    let fallback_stats = fallback_origin.stats();
    assert_eq!(fallback_stats.application_data_bytes, early.len() as u64);
    let stats = state.counters.snapshot();
    assert_eq!(stats.fallback_attempts, 1);
    assert_eq!(stats.fallback_successes, 1);
    assert_eq!(stats.retry_allowed, 1);
    assert_eq!(stats.early_data_buffered_connections, 1);
    assert_eq!(stats.early_data_expanded, 1);
    assert!(stats.replay_duplicates_prevented >= 1);
    assert_eq!(stats.direct_connect_latency.count, 1);
    assert_eq!(stats.fallback_connect_latency.count, 1);
    assert_eq!(stats.tls_handshake_latency.count, 1);
    assert_eq!(stats.ttfb_latency.count, 1);
    assert_eq!(stats.relay_duration_latency.count, 1);
}

#[tokio::test]
async fn client_hello_fragmentation_one_two_five_and_arbitrary_reassembles() {
    let hello = client_hello_stream(Some("fragment.example"), false);
    for chunk_size in [1_usize, 2, 5, 13] {
        let direct = MockOrigin::start(OriginBehavior::RstAfterClientHello)
            .await
            .unwrap();
        let fallback_origin = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
        let proxy = MockProxy::start(
            MockProxyConfig::with_mode(MockProxyMode::Ok).map(direct.addr, fallback_origin.addr),
        )
        .await
        .unwrap();
        let state = SharedState::new(test_config(proxy.addr));
        let (mut client, _handle) = spawn_session(state.clone(), direct.addr).await;

        let mut offset = 0_usize;
        while offset < hello.len() {
            let end = (offset + chunk_size).min(hello.len());
            client.write_all(&hello[offset..end]).await.unwrap();
            offset = end;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        drop(client);

        wait_for(
            || fallback_origin.stats().client_hello_bytes == hello.len() as u64,
            2000,
            "fallback receives reassembled hello",
        )
        .await;
        wait_for(
            || state.counters.active_connections() == 0,
            1500,
            "active zero",
        )
        .await;

        let direct_stats = direct.stats();
        assert_eq!(
            direct_stats.client_hello_bytes,
            hello.len() as u64,
            "chunk size {chunk_size}"
        );
        assert_eq!(proxy.stats().connect_requests, 1, "chunk size {chunk_size}");
        let stats = state.counters.snapshot();
        assert_eq!(stats.retry_allowed, 1);
        assert_eq!(stats.fallback_successes, 1);
    }
}

#[tokio::test]
async fn server_first_byte_then_reset_commits_direct_without_fallback_or_replay() {
    let direct = MockOrigin::start(OriginBehavior::RstAfterFirstByte {
        first_byte: b'Z',
        rst_delay_ms: 60,
    })
    .await
    .unwrap();
    let fallback_origin = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let proxy = MockProxy::start(
        MockProxyConfig::with_mode(MockProxyMode::Ok).map(direct.addr, fallback_origin.addr),
    )
    .await
    .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), direct.addr).await;

    let hello = client_hello_stream(Some("commit.example"), false);
    client.write_all(&hello).await.unwrap();
    let first = read_exact_with_timeout(&mut client, 1, 1000).await;
    assert_eq!(first, vec![b'Z']);
    let mut tail = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(400), client.read_to_end(&mut tail)).await;
    drop(client);

    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert!(stats.first_byte_committed_direct >= 1);
    assert_eq!(stats.fallback_attempts, 0);
    assert_eq!(proxy.stats().connect_requests, 0);
    assert_eq!(fallback_origin.stats().accepted_connections, 0);
    assert_eq!(direct.stats().accepted_connections, 1);
    assert_eq!(direct.stats().client_hello_bytes, hello.len() as u64);
}

#[tokio::test]
async fn non_tls_app_data_then_reset_does_not_fallback_or_replay() {
    let payload = b"GET / HTTP/1.0\r\n\r\n";
    let direct = MockOrigin::start(OriginBehavior::RstAfterFirstByte {
        first_byte: b'Z',
        rst_delay_ms: 250,
    })
    .await
    .unwrap();
    let proxy = MockProxy::start(
        MockProxyConfig::with_mode(MockProxyMode::Ok).map(direct.addr, direct.addr),
    )
    .await
    .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), direct.addr).await;

    client.write_all(payload).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(500), client.read_to_end(&mut buf)).await;
    drop(client);

    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert_eq!(stats.non_tls, 1);
    assert_eq!(stats.fallback_attempts, 0);
    assert_eq!(proxy.stats().connect_requests, 0);
    assert_eq!(direct.stats().accepted_connections, 1);
    assert_eq!(direct.stats().application_data_bytes, payload.len() as u64);
}

#[tokio::test]
async fn non_tls_connect_failure_falls_back_and_sends_app_data_once() {
    let live = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let target = refused_target(live.addr).await;
    let proxy =
        MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok).map(target, live.addr))
            .await
            .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), target).await;

    let payload = b"GET /plain HTTP/1.0\r\n\r\n";
    client.write_all(payload).await.unwrap();
    let echoed = read_exact_with_timeout(&mut client, payload.len(), 1500).await;
    assert_eq!(&echoed, payload);
    drop(client);

    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let proxy_stats = proxy.stats();
    assert_eq!(proxy_stats.connect_requests, 1);
    assert_eq!(proxy_stats.bytes_client_to_origin, payload.len() as u64);
    assert_eq!(live.stats().application_data_bytes, payload.len() as u64);
    assert_eq!(state.counters.fallback_successes(), 1);
}

#[tokio::test]
async fn fallback_non_200_status_fails_fast_without_recursion() {
    for status in [403_u16, 407] {
        let target = MockOrigin::start(OriginBehavior::Refuse)
            .await
            .unwrap()
            .addr;
        let proxy = MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Status(status)))
            .await
            .unwrap();
        let state = SharedState::new(test_config(proxy.addr));
        let (mut client, _handle) = spawn_session(state.clone(), target).await;
        let mut buf = [0_u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(1000), client.read(&mut buf))
            .await
            .expect("session closes promptly")
            .expect("read result");
        assert_eq!(read, 0);
        drop(client);
        wait_for(
            || state.counters.active_connections() == 0,
            1000,
            "active zero",
        )
        .await;
        let stats = state.counters.snapshot();
        assert_eq!(stats.fallback_attempts, 1, "status {status}");
        assert_eq!(stats.fallback_failures, 1, "status {status}");
        assert_eq!(stats.fallback_successes, 0, "status {status}");
        assert_eq!(proxy.stats().connect_requests, 1, "status {status}");
        if status == 403 {
            assert_eq!(stats.http_connect_status_non200, 1);
        } else {
            assert_eq!(stats.http_connect_auth_unsupported, 1);
        }
    }
}

#[tokio::test]
async fn failure_cache_skips_direct_for_ttl_then_reprobes() {
    let live = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let target = refused_target(live.addr).await;
    let proxy =
        MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok).map(target, live.addr))
            .await
            .unwrap();
    let state = SharedState::new(test_config(proxy.addr));

    for (attempt, payload) in [(1_usize, b"one".as_slice()), (2, b"two"), (3, b"three")] {
        if attempt == 3 {
            tokio::time::sleep(Duration::from_millis(1150)).await;
        }
        let (mut client, _handle) = spawn_session(state.clone(), target).await;
        client.write_all(payload).await.unwrap();
        let echoed = read_exact_with_timeout(&mut client, payload.len(), 1500).await;
        assert_eq!(&echoed, payload);
        drop(client);
        wait_for(
            || proxy.stats().connect_requests == attempt as u64,
            1500,
            "proxy connect count",
        )
        .await;
        if attempt == 2 {
            let stats = state.counters.snapshot();
            assert_eq!(stats.direct_attempts, 1, "cache hit must skip direct");
            assert_eq!(stats.cache_hits, 1);
        }
    }
    wait_for(
        || state.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert_eq!(stats.direct_attempts, 2, "ttl expiry must re-probe direct");
    assert_eq!(stats.cache_hits, 1);
    assert_eq!(stats.fallback_attempts, 3);
    assert_eq!(stats.fallback_successes, 3);
}

#[tokio::test]
async fn ipv6_direct_and_fallback_use_bracketed_authority() {
    let live_v6 = MockOrigin::start_at(Some("[::1]:0".parse().unwrap()), OriginBehavior::Echo)
        .await
        .unwrap();
    let proxy = MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok))
        .await
        .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let (mut client, _handle) = spawn_session(state.clone(), live_v6.addr).await;
    client.write_all(b"v6").await.unwrap();
    assert_eq!(read_exact_with_timeout(&mut client, 2, 1000).await, b"v6");
    drop(client);
    wait_for(
        || state.counters.active_connections() == 0,
        1000,
        "active zero",
    )
    .await;
    assert_eq!(proxy.stats().connect_requests, 0);
    assert_eq!(state.counters.direct_successes(), 1);

    let live_v6_fallback =
        MockOrigin::start_at(Some("[::1]:0".parse().unwrap()), OriginBehavior::Echo)
            .await
            .unwrap();
    let refused_v6 = loop {
        let candidate =
            MockOrigin::start_at(Some("[::1]:0".parse().unwrap()), OriginBehavior::Refuse)
                .await
                .unwrap();
        if candidate.addr != live_v6_fallback.addr {
            break candidate.addr;
        }
    };
    let proxy_v6 = MockProxy::start(
        MockProxyConfig::with_mode(MockProxyMode::Ok).map(refused_v6, live_v6_fallback.addr),
    )
    .await
    .unwrap();
    let state_v6 = SharedState::new(test_config(proxy_v6.addr));
    let (mut client6, _handle) = spawn_session(state_v6.clone(), refused_v6).await;
    client6.write_all(b"v6f").await.unwrap();
    assert_eq!(read_exact_with_timeout(&mut client6, 3, 1500).await, b"v6f");
    drop(client6);
    wait_for(
        || state_v6.counters.active_connections() == 0,
        1500,
        "active zero",
    )
    .await;
    let proxy_stats = proxy_v6.stats();
    assert_eq!(proxy_stats.connect_requests, 1);
    assert_eq!(proxy_stats.requests[0].target, Some(refused_v6));
    assert!(proxy_stats.requests[0].tunneled);
    assert_eq!(state_v6.counters.fallback_successes(), 1);
}

#[tokio::test]
async fn bypass_rules_skip_self_excluded_port_and_cidr() {
    let origin = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let proxy = MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok))
        .await
        .unwrap();

    let mut cfg = test_config(proxy.addr);
    cfg.firewall.exclude_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
    let state = SharedState::new(cfg);
    let (mut client, _handle) =
        spawn_session(state.clone(), "192.0.2.10:443".parse().unwrap()).await;
    let mut buf = [0_u8; 8];
    let read = tokio::time::timeout(Duration::from_millis(500), client.read(&mut buf))
        .await
        .expect("bypass closes promptly")
        .expect("read");
    assert_eq!(read, 0);
    assert_eq!(state.counters.direct_attempts(), 0);
    assert_eq!(state.counters.fallback_attempts(), 0);

    let mut cfg_port = test_config(proxy.addr);
    cfg_port.firewall.exclude_ports = vec![origin.addr.port()];
    let state_port = SharedState::new(cfg_port);
    let (mut client_port, _handle) = spawn_session(state_port.clone(), origin.addr).await;
    let read = tokio::time::timeout(Duration::from_millis(500), client_port.read(&mut buf))
        .await
        .expect("bypass closes promptly")
        .expect("read");
    assert_eq!(read, 0);
    assert_eq!(state_port.counters.direct_attempts(), 0);
    assert_eq!(origin.stats().accepted_connections, 0);

    let mut cfg_self = test_config(proxy.addr);
    let self_target = cfg_self.listener.address;
    let state_self = SharedState::new(cfg_self.clone());
    let (mut client_self, _handle) = spawn_session(state_self.clone(), self_target).await;
    let read = tokio::time::timeout(Duration::from_millis(500), client_self.read(&mut buf))
        .await
        .expect("bypass closes promptly")
        .expect("read");
    assert_eq!(read, 0);
    assert_eq!(state_self.counters.direct_attempts(), 0);
    cfg_self.firewall.exclude_cidrs.clear();
}

#[tokio::test]
async fn concurrent_fallback_sessions_complete_and_release_connections() {
    let live = MockOrigin::start(OriginBehavior::Echo).await.unwrap();
    let target = refused_target(live.addr).await;
    let proxy =
        MockProxy::start(MockProxyConfig::with_mode(MockProxyMode::Ok).map(target, live.addr))
            .await
            .unwrap();
    let state = SharedState::new(test_config(proxy.addr));
    let mut tasks = Vec::new();
    for i in 0..12_usize {
        let state = state.clone();
        tasks.push(tokio::spawn(async move {
            let payload = format!("conn-{i:02}");
            let (mut client, _handle) = spawn_session(state, target).await;
            client.write_all(payload.as_bytes()).await.unwrap();
            let echoed = read_exact_with_timeout(&mut client, payload.len(), 3000).await;
            assert_eq!(echoed, payload.as_bytes());
            let _ = client.shutdown().await;
            drop(client);
        }));
    }
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("task timeout")
            .expect("task panic");
    }
    wait_for(
        || state.counters.active_connections() == 0,
        2000,
        "active zero",
    )
    .await;
    let stats = state.counters.snapshot();
    assert_eq!(stats.fallback_successes, 12);
    assert_eq!(stats.fallback_failures, 0);
    assert_eq!(proxy.stats().connect_requests, 12);
    assert_eq!(live.stats().accepted_connections, 12);
    assert_eq!(stats.active_connections, 0);
}
