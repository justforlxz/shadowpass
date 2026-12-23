# Self Review — shadowpass stage 1

## 1. Implemented scope

| Module / file | What it does |
| --- | --- |
| `src/config.rs` | TOML config with `deny_unknown_fields`, section structs (`listener`, `upstream`, `firewall`, `probe`, `cache`, `logging`, `control`, `limits`), validation, built-in exclusion CIDRs, runtime priority config (`auto` or fixed integer), `ConfigSummary` for `check-config`. |
| `src/cli.rs`, `src/main.rs`, `src/bin/sp-mock.rs` | Required CLI: `run`, `check-config`, `status`, `stats`, `cache list|flush`, `firewall check|install|remove`; daemon startup/shutdown orchestration; independent mock proxy/origin binary. |
| `src/firewall.rs` | Owned `inet` table management with ownership comment, runtime output-hook priority probing across nft families and legacy iptables, Mihomo-aware ordering, atomic `nft -f -` batch install/replace/rollback, ownership-checked removal, read-back verification. |
| `src/platform/linux.rs` | Sole module containing unsafe code: `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` getsockopt, 16/28-byte `sockaddr` parsing, `SO_MARK=0x5350`, `SO_LINGER` RST helper, `IPV6_V6ONLY` bind helper, listener socket creation via `socket2`, default-excluded address classes, mark capability probe. Safety comments explain each `unsafe` block. |
| `src/transparent.rs` | Dual-stack loopback listeners, immediate original-destination resolution after `accept`, fail-closed handling, non-redirect guard, connection limit, accept-loop task tracking/shutdown drain. |
| `src/tls.rs` | Incremental, allocation-bounded pure ClientHello parser: TCP/record fragmentation, cross-record handshake, glued records, partial reads, malformed/truncated/length overflow/unknown extensions/ECH/no SNI, trailing early-record boundary (`consumed`), max size limit. SNI is only logged/cache-auxiliary. |
| `src/session.rs` | Explicit `SessionState` transition table and probe/replay logic: direct connect failure fallback; ClientHello-only direct send; server-first-byte commit; pre-first-byte RST/EOF/timeout safe fallback with single ClientHello + trailing data replay; unsafe replay suppression with `retry_suppressed_unsafe_replay`; trailing early-data buffering sent once; non-TLS commit without replay; bypass checks; cache integration. |
| `src/upstream.rs` | Marked direct connector (`SO_MARK=0x5350`, connect timeout, mark-required fail-closed for firewall-enabled daemon), HTTP CONNECT client with `authority` (bracketed IPv6), status parsing (200/407/other), header-byte cap, response timeout, explicit errors. |
| `src/relay.rs` | Bidirectional relay with backpressure-safe bounded buffers, byte counters updated on partial writes, half-close propagation, optional idle timeout, shutdown interruption, error direction reporting. |
| `src/cache.rs` | Per-target failure cache (IPv4/IPv6 `SocketAddr` keys), Reset/Timeout TTLs, LRU capacity/eviction, expiry purge, success clearing, atomic snapshot/clear. |
| `src/observability.rs` | Atomic counters and snapshots covering accept/original-dst/direct/fallback/TLS/probe/replay suppression/cache/relay/HTTP CONNECT/bytes/active connections; log target/SNI redaction default. |
| `src/control.rs` | Unix-socket JSON-line control API for read-only status/stats/cache list and cache flush; stale-socket handling and shutdown cleanup. |
| `src/mock.rs`, `scripts/mock_http_origin.py`, `scripts/raw_tls_probe.py`, `scripts/tls_https_client.py` | Independent mock HTTP CONNECT proxy (200/4xx/delay/disconnect, target mapping, request/byte/time records), mock origin (echo/TLS HTTP/RST before/after ClientHello/after first byte/refuse/delay), raw TLS fragmentation probe, TLS HTTP client. No Mihomo dependency; no public traffic. |
| `tests/integration.rs`, `scripts/e2e-netns.sh`, `scripts/perf-netns.sh`/`scripts/perf_bench.py` | Module-level integration tests, 13-case netns+veth e2e script with trap cleanup, and performance harness. |

## 2. Explicitly not implemented (per handoff non-goals)

- No TLS MITM, local CA, certificate generation for interception, or decryption.
- No DNS service, DNS hijacking, or DNS capture (`capture_ports` rejects port 53).
- No UDP/QUIC/HTTP3 capture (config rejects non-`tcp` protocols).
- No general rule engine (only capture ports/CIDRs and exclusion ports/CIDRs/UIDs).
- No upstream switching after any server byte has been received (DIRECT is permanently committed after first server byte).
- No replay of ordinary application data already sent to DIRECT.
- `upstream.auth` is rejected at config validation; HTTP 407 is reported as an explicit auth-unsupported error and fails fast.
- No Mihomo control/modification; read-only CLI commands never write Mihomo state. Live Mihomo coexistence was not tested (not installed); table ownership and priority ordering logic is covered by unit tests only.

## 3. Design decisions, simplifications and trade-offs

- **Privilege model**: the daemon currently runs as one process with `CAP_NET_ADMIN`, needed for nftables table management and `SO_MARK` on upstream sockets. A separate minimal privileged helper (e.g. helper performs nft transactions and passes marked sockets via `SCM_RIGHTS`) was evaluated but not implemented; the systemd unit uses `AmbientCapabilities=CAP_NET_ADMIN` with `NoNewPrivileges=yes` and filesystem hardening. This is broader than a split-helper design; see §5.
- **SO_MARK and unprivileged tests**: setting `SO_MARK` requires `CAP_NET_ADMIN`. When `firewall.enabled=true`, daemon startup probes this capability and fails closed; upstream connects also require the mark. Module/integration tests use direct/session paths without the firewall, so they pass without root or capabilities. Netns e2e runs inside rootless `unshare -Urn` where the mark is permitted.
- **Direct connect timeout**: direct connects use `probe.connect_timeout_ms` (fast fallback on unreachable targets); the fallback HTTP CONNECT dial uses `upstream.connect_timeout_ms` and `upstream.response_timeout_ms`. This distinction is documented in the example config comments implicitly via probe/upstream sections.
- **Fallback transport**: only `http-connect` upstream kind is implemented; HTTP header parsing is byte-wise with `max_response_bytes` cap and overall response timeout.
- **Failure cache**: records reset/timeout kinds with separate TTLs, LRU capacity bound, and deterministic snapshots; cache is disabled by `[cache] enabled=false`. A cache hit skips DIRECT probing and dials fallback; a cached fallback failure clears the entry; a direct success clears any stale entry.
- **UID exclusion**: `exclude_uids` is emitted as `meta skuid <uid> counter return` rules and covered by generated-ruleset unit tests. A live netns capture test with a second UID was not run because rootless `unshare -Urn` maps only uid 0 (a second mapped UID requires subuid range setup); this is a known test gap, not claimed as verified end-to-end.
- **Systemd unit**: `deploy/shadowpass.service` includes `ExecStartPre` config check, `ExecStart`, `ExecStopPost` best-effort `firewall remove` (ownership-checked), `Restart=on-failure`, journal logging, capability bounding/ambient `CAP_NET_ADMIN`, dedicated user/group, runtime dir, and hardening (`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`, `RestrictAddressFamilies`). The unit file was not installed on a live systemd host; its config check and firewall install/remove flows were exercised manually/e2e.
- **Logs/redaction**: target addresses and SNI are redacted by default (`log_targets=false`); enabling `log_targets=true` is explicit. No real internal hostnames/IPs/credentials are embedded in source, tests, docs, or logs.
- **Unsafe code**: all `unsafe` is confined to `src/platform/linux.rs`; each block has a safety rationale comment (valid fd from owned socket, buffer sizes 16/28, sockaddr family checks). Other modules use safe wrappers.

## 4. Performance result review (honest status)

- Direct transparent path throughput vs baseline: concurrency 1 = 54.3%, conc 10 = 60.9%, conc 100 = 128.8%, conc 500 = 89.7%. The handoff target (direct ≥ 90% of baseline throughput) is **NOT met at low concurrency** on this machine. Bottleneck: extra userspace relay hop and tokio copy loop (64 KiB buffer, per-chunk counters) between loopback REDIRECT and veth origin; baseline has no userspace relay. Full data and analysis are in `docs/PERFORMANCE-REPORT.md`.
- Direct p95 TTFB additional latency: HTTP −2.40 ms vs baseline (lower), TLS +0.10 ms (within ≤ 2 ms target). Medians: HTTP −0.08 ms, TLS +0.14 ms.
- Fallback adds the mock CONNECT proxy hop and, on uncached first attempts, a failed direct connect; fallback/cached throughput at conc 1 is ~29 MB/s vs direct ~92 MB/s (~32% of direct). Cached fallback skips direct probing; cached and uncached fallback are close at low concurrency (proxy hop dominates).
- Concurrency 500: fallback bulk had 2 client resets and cached bulk had 75 client resets (`Connection reset by peer`) across 3 repeats; all other runs had 0 errors, no forced aborts. Completed-connection byte verification was exact in all groups (`verify=True`). This is an observed high-concurrency stability caveat under the Python client/shared machine, not hidden; it should be investigated further (e.g. proxy/origin backlog, daemon probe timing, Python client pressure) before claiming production 500-concurrency stability.
- Topology limitation: loopback REDIRECT + local veth peer + Python client is not internet performance; absolute numbers are only meaningful for relative comparison on this host.

## 5. Remaining items / risks / gate status

| Item | Status | Note |
| --- | --- | --- |
| `cargo machete` | SKIP | Tool not installed (`no such command: machete`); reported as skipped, not passed. |
| Mihomo coexistence | SKIP | Mihomo not installed; read-only firewall probing/ownership code unit-tested, no live integration run. |
| Runtime priority probing against a real host ruleset | Partially verified | Unit tests cover occupied/Mihomo/legacy cases; e2e case 9 verifies second-table conflict resolution (-101) inside netns; no live host Mihomo/iptables testing. |
| UID exclusion end-to-end | Not run | Rule generation tested; live second-UID capture needs subuid mapping; documented gap. |
| Privilege split helper | Not implemented | Evaluated only; single-process `CAP_NET_ADMIN` with systemd hardening currently. |
| systemd installation | Not installed | Unit file provided and reviewed; no live `systemctl` run in this environment. |
| Performance throughput target | Missed at conc 1/10 | Real deltas and bottleneck documented; no fabricated pass. |
| 500-concurrency stability | Caveat | Client reset counts observed in two cached/fallback bulk runs; needs further investigation before production claim. |
| Real WAN / internet tests | Not run | All traffic stays local by design (PUBLIC repo + no host changes). |
| UDP/QUIC/DNS/MITM | Out of scope | Explicitly excluded per handoff. |

## 6. Final acceptance gate checklist

- Buildable Rust project with module boundaries and minimal dependencies: **PASS** (`cargo build --workspace --release`).
- Connection state machine and safe replay semantics: **PASS** (unit + integration + e2e cases 3–8; suppression counters and unsafe replay paths tested).
- Incremental TLS parser: **PASS** (13 unit tests + e2e cases 4–7).
- Original destination / fallback handling: **PASS** (platform tests + e2e IPv4/IPv6 + transparent cases).
- nftables ownership/priority/atomic/rollback/cleanup: **PASS** (14 unit tests + e2e case 9/12/cleanup).
- Anti-loop (SO_MARK + nft return) and default capture-nothing: **PASS** (e2e case 12 and ruleset tests; example config requires capture_ports).
- CLI commands and read-only behavior: **PASS** (unit tests + e2e CLI/status/stats usage).
- Independent mock proxy/origin without Mihomo: **PASS** (all tests pass without Mihomo; mocks used throughout).
- Full module test checklist: **PASS** 107 tests (94 unit + 13 integration), debug + release.
- Netns e2e 13 cases + cleanup: **PASS** (release run `PASS=15 FAIL=0 SKIP_OPTIONAL=1`).
- Performance report with measurements/env/targets/limitations: **PASS with target miss documented** — direct ≥90% baseline throughput **NOT met** at low concurrency; TTFB target met within noise.
- systemd deployment, example config, nftables install/cleanup documentation: **PASS as deliverables** (no live systemd install claimed).
- README / TEST-REPORT / PERFORMANCE-REPORT / SELF-REVIEW: **PASS**.
- Gates `fmt` / `clippy -D warnings` / tests debug+release / release build: **PASS**. `cargo machete`: **SKIP (tool unavailable)**. Mihomo coexistence: **SKIP (not installed)**.
