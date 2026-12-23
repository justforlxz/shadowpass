# Self Review — shadowpass stage 1

## 1. Implemented scope

| Module / file | What it does |
| --- | --- |
| `src/config.rs` | TOML config with `deny_unknown_fields`, sections (`listener`, `upstream`, `firewall`, `probe`, `cache`, `logging`, `control`, `limits`), validation, built-in exclusion CIDRs, runtime priority config (`auto` or fixed integer), `ConfigSummary` for `check-config`. Validation rejects non-loopback listeners, port conflicts (including capture containing upstream port), DNS port 53, non-TCP protocols, unsupported upstream kinds/auth, unsafe timeouts/limits and bad table/chain names. |
| `src/cli.rs`, `src/main.rs`, `src/bin/sp-mock.rs` | Required CLI: `run`, `check-config`, `status`, `stats`, `cache list|flush`, `firewall check|install|remove`; daemon startup/shutdown orchestration; independent mock proxy/origin binary. |
| `src/firewall.rs` | Owned `inet` table management with ownership comment (`managed-by=shadowpass`), runtime output-hook priority probing across nft families and legacy iptables with a dynamic lower bound derived from negative output route/mangle chains and legacy nat rules (negative non-route filter chains excluded and reported in `priority_lower_bound_scope`), Mihomo-aware ordering, atomic `nft -f -` batch install/replace/rollback, structure validation of owned tables before replace/remove with expected priority always derived and enforced (drift refused without overwriting), ownership-checked removal, read-back verification and rollback on failure. |
| `src/platform/linux.rs` | Sole module containing unsafe code: `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` getsockopt, 16/28-byte `sockaddr` parsing, `SO_MARK=0x5350`, `SO_LINGER` RST helper, `IPV6_V6ONLY` bind helper, listener socket creation via `socket2`, default-excluded address classes, mark capability probe, `flock` single-instance lock. Safety comments explain each unsafe block. |
| `src/transparent.rs` | Dual-stack loopback listeners, immediate original-destination resolution after `accept`, fail-closed handling with warn logs/counters, non-redirect guard, connection limit, accept-loop task tracking/shutdown drain. |
| `src/tls.rs` | Incremental, allocation-bounded pure ClientHello parser: TCP/record fragmentation, cross-record handshake, glued records, partial reads, malformed/truncated/length overflow/unknown extensions/ECH/no SNI, trailing bytes after SNI rejected, trailing early-record boundary (`consumed`), max size limit. SNI only logged/cache-auxiliary. |
| `src/session.rs` | Explicit `SessionState` transition table and probe/replay logic: direct connect failure fallback; ClientHello-only direct send; server-first-byte commit; pre-first-byte RST/EOF/timeout safe fallback with single ClientHello + trailing data replay; unsafe replay suppression with `retry_suppressed_unsafe_replay`; trailing early-data buffering sent once; non-TLS commit without replay; bypass checks (loops/self/upstream/ports/CIDRs + builtin default exclusions when firewall enabled); cache integration; latency recording for direct/fallback connect, TLS first server byte, TTFB and relay duration (`tls_handshake_latency` is session start to first server byte for TLS sessions, not pure handshake completion). |
| `src/upstream.rs` | Marked direct connector (`SO_MARK=0x5350`, connect timeout, mark-required fail-closed for firewall-enabled daemon), HTTP CONNECT client with `authority` (bracketed IPv6), status parsing (200/407/other), header-byte cap, response timeout, explicit errors and sanitized non-200 reason logging. |
| `src/relay.rs` | Bidirectional relay with backpressure-safe bounded buffers, byte counters updated on partial writes, half-close propagation, optional idle timeout, shutdown interruption, error direction reporting, and upstream-first-byte timing for TTFB/TLS-handshake metrics. |
| `src/cache.rs` | Per-target failure cache (IPv4/IPv6 `SocketAddr` keys), Reset/Timeout TTLs, LRU capacity/eviction, expiry purge, success clearing, snapshot/clear. |
| `src/observability.rs` | Atomic counters, latency histograms (fixed µs bucket bounds, count/sum/avg) and snapshots covering accept/original-dst/direct/fallback/TLS/probe/replay suppression/cache/relay/HTTP CONNECT/bytes/active connections; log target/SNI redaction default. Dead/unused counters and helpers removed. |
| `src/control.rs` | Unix-socket JSON-line control API for read-only status/stats/cache list and cache flush; synchronous bind (directory 0750, socket 0600), stale-socket handling, error logging and shutdown cleanup. |
| `src/mock.rs`, `scripts/mock_http_origin.py`, `scripts/raw_tls_probe.py`, `scripts/tls_https_client.py` | Independent mock HTTP CONNECT proxy (200/4xx/delay/disconnect, target mapping, request/byte/time records), mock origin (echo/TLS HTTP/RST before/after ClientHello/after first byte/refuse/delay), raw TLS fragmentation probe, TLS HTTP client. No Mihomo dependency; no public traffic. |
| `tests/integration.rs`, `tests/cli_firewall.rs`, `scripts/e2e-netns.sh`, `scripts/perf-netns.sh`/`scripts/perf_bench.py` | Module integration tests, CLI/daemon/control/firewall integration tests, 16-case netns+veth e2e script with trap cleanup and optional skip reporting, and performance harness with post-stress RSS/stats. |

## 2. Explicitly not implemented (per handoff non-goals)

- No TLS MITM, local CA, certificate generation for interception, or decryption.
- No DNS service, DNS hijacking, or DNS capture (`capture_ports` rejects port 53).
- No UDP/QUIC/HTTP3 capture (config rejects non-`tcp` protocols).
- No general rule engine (only capture ports/CIDRs and exclusion ports/CIDRs/UIDs).
- No upstream switching after any server byte has been received.
- No replay of ordinary application data already sent to DIRECT.
- `upstream.auth` is rejected at config validation; HTTP 407 fails fast as auth-unsupported.
- No Mihomo control/modification; read-only CLI commands never write Mihomo state. Live Mihomo coexistence not tested (not installed).
- No cgroup exclusion (skuid and SO_MARK only); UID exclusion verified live in e2e case 16 with a mapped second UID (conditionally skipped only if environment lacks subuid/setpriv/`--map-users`).
- No separate privileged helper; single-process `CAP_NET_ADMIN` deployment with systemd hardening.

## 3. Review-round blocking fixes and rationale

### B1 latency observability
Added `LatencyHistogram` (fixed bucket bounds in µs, 13 buckets, count/sum/avg, percentiles derivable from buckets) and five counters histograms: `direct_connect_latency`, `fallback_connect_latency`, `tls_handshake_latency`, `ttfb_latency`, `relay_duration_latency`. The session records:
- direct connect duration (success or failure) from pre-connect to select result,
- fallback CONNECT attempt duration inside `run_fallback_connect`,
- TLS first-server-byte / TTFB durations when the direct server-first byte or fallback relay completes/errors using `RelayResult.upstream_first_byte_after` (recorded via `relay_bidirectional_with_metrics` even if the relay ends in an upstream reset after first byte); `tls_handshake_latency` is documented as session start to first server byte for TLS sessions (same instant as TLS TTFB for the direct path), not pure TLS handshake completion,
They are exposed in `stats`/`StatsSnapshot` and covered by observability unit tests and integration assertions (`count == 1` for each path). Documented in TEST-REPORT and README.

### B2 nftables ownership structure validation
`install_firewall` validates an owned existing table's structure before replacing; `remove_firewall` validates it before deleting. Validation checks exactly one chain named as configured, `type nat hook output`, policy accept, the expected installed priority (always derived: fixed config value or auto resolution ignoring the owned table itself), all rules confined to that chain, and the rule descriptor sequence equals the expected generated rule set (with CIDR normalization because nft JSON prints bare host addresses). External added chains/rules, changed policy/type/hook/priority or rule drift produce `FirewallError::StructureMismatch` and refusals on both remove and install/replace paths; the table is left untouched/not overwritten. Tests include `owned_priority_drift_is_rejected_by_plan_install_and_matching_priority_replaces`, existing structure drift tests, fake `nft` rollback and removal-refusal tests, and real-netns e2e case 15 proving priority -100→-99 drift causes `firewall remove` and `firewall install` nonzero exits with priority/expected diagnostics and identical table hash before/after.

### B3 bypass coverage
E2e case 12 now sends real traffic: loopback `127.0.0.1:18080` and private `10.0.0.1:18080` origins (capture_cidrs deliberately include `127.0.0.0/8` and `10.0.0.0/8` in the test netns), excluded CIDR `198.51.100.99:18080`, excluded port `198.51.100.10:18084`, self-listener `127.0.0.1:17890` (accepted then rejected non-redirected, no upstream dial/proxy), and fallback listener `127.0.0.1:17891` (accepted/proxy delta 0). Loopback/private bypass accepted delta 0, origin bytes/request OK. `bypass_reason` now also checks `is_default_excluded` when firewall is enabled (previously only nft enforced builtin exclusions). UID exclusion now runs live in e2e case 16: when `/etc/subuid` provides a range and `setpriv` + `unshare --user --map-users` with a second UID work, UID 1000 is mapped in the rootless user+net namespace, `exclude_uids=[1000]` bypasses real traffic (accepted delta 0, origin OK) while root control traffic is captured; otherwise it SKIPs conditionally with the real environment reason. cgroup exclusion is not implemented (SKIP); Mihomo coexistence is SKIP when binary missing; total optional skips in the reference run = 2 (`SKIP_OPTIONAL=2`).

### B4 performance report
Rewrote `docs/PERFORMANCE-REPORT.md` from final committed artifact `experiments/evidence/perf-results-stage1.json` with reproducible command, environment, topology limits, repeats/warmup/duration methodology, all latency stages (connect, HTTP connect/TTFB, TLS connect/handshake/TTFB with med/p95/p99), bulk throughput/conn rate, CPU% and derived CPU ms/conn and CPU ms/Gbit formulas and values, RSS/per-conn delta, post-stress RSS + active connections, byte verification and no-duplicate/no-loss evidence, target ratios and honest misses, fallback/cached overhead, and §8 next-step optimization suggestions with expected benefit/verification (explicitly not implemented). Late-added 0.5s post-stress RSS/stats sampling and error stage prefixes are in `perf_bench.py`; final run verified all groups `True`.

### B5 dead code cleanup
Removed unused counters (`direct_format_errors`, `bytes_upstream_to_client_buffered_early`), unused helper methods (`bytes_c2u`, `bytes_u2c`, `Counters::counts`, `set_active`), unused `SessionMachine::on_early_data_sent_to_direct`, redundant `handle_probe_failure_decision` Option wrapper and `error_kind_is_reset_or_eof`, removed the zero-increment call on first-byte timeout; inlined unsafe replay condition; moved `record_headers` from pub API to TLS tests. `is_default_excluded` is now wired into bypass checks and `record_headers` test-only. `cargo clippy -D warnings` passes and stats JSON fields match docs/tests. C5: the `#[allow(dead_code)]` on the observability counter macro is accepted; no hidden dead methods remain.

### C1 priority lower bound
Replaced fixed `-150` constant with `priority_lower_bound_exclusive` derived from the ruleset: starts at kernel nat floor `-200`, raises to the highest negative non-Mihomo output `route`/mangle chain priority (e.g. -150), and raises to `-100` if legacy nat OUTPUT has custom rules. Negative-priority non-route `filter` chains are not included in this scan; this boundary is exposed in `firewall check` as `priority_lower_bound_scope` and documented in README. `resolve_priority` uses this lower bound; `UnsafePriority`/`NoSafePriority` diagnostics include it; `firewall check`/install resolve consistently; README describes the dynamic rule and startup failure with diagnostics; tests cover route chain/legacy nat bound and Mihomo below dynamic floor rejection.

### C2 rollback on verify failure
`install_firewall` on read-back verification failure now deletes its newly installed table as rollback, returns `ReadBack` with both verification error and rollback outcome detail. `tests/cli_firewall.rs` uses a fake `nft` wrapper to simulate bad verify output and asserts rollback delete occurred, table not left behind, and compound error appears. Note: if rollback delete itself fails, error includes that fact (no silent claim).

### C4 e2e case 13 and perf report command
Case 13 now includes an upstream-active EOF/RST client to `198.51.100.10:18083` and asserts active connection delta 0 after EOF cleanup; case 14 rejects duplicate-daemon timeout (rc=124) and requires nonzero exit plus instance-lock message in output; case 15 proves owned-table priority drift is refused on both remove and install without changing table hash; case 16 runs real UID-excluded and captured-control traffic with mapped second UID. Perf report has reproducible command at top, committed artifact path, and documents `tls_handshake_latency` as first-server-byte timing; Mihomo branch in e2e is conditional (if present prints SKIP with reason "harness not scripted for live Mihomo"; if absent prints not installed) and counted in SKIP_OPTIONAL. Perf was not rerun round 3 (firewall/e2e/docs only); committed artifact unchanged.

### Owner-side review blockers (msg_f2af448a057f)
1. **Duplicate startup safety**: `run_daemon` now creates/validates control dir, acquires a non-blocking exclusive `flock` on `<control_socket>.lock`, binds the control socket listener synchronously, binds both loopback TCP listeners, then probes mark/installs firewall (only if earlier steps succeed). It never replaces an existing table before proving this instance owns the listener/socket. Failure before firewall install performs no firewall mutation; failure after firewall install (none expected in startup path after probes; listeners/control already bound) not part of rollback. Shutdown removes only the table this instance installed (`firewall_spec` stored with selected priority, validated against structure and priority on remove). E2e case 14 rejects timeout (`rc=124`) and `rc=0`, requires nonzero exit plus instance-lock message in output, and proves daemon1 table remains present with working traffic; `firewall install` reload succeeds preserving table; restart reinstalls table and traffic works.
2. **Control socket binding/rollback errors**: `bind_control_listener` is synchronous before daemon announces ready; failure exits nonzero with `tracing::error!` (tested bad `/proc/nonexistent-shadowpass-dir/control.sock` → nonzero + ERROR log). `serve_control_listener` logs listening, accept errors and task exit; `run_daemon` logs control task errors and cleanup errors; shutdown firewall removal failure logs WARN. Permissions: control parent directory 0750 and socket 0600 (tested). Stale non-socket path refused.
3. **Dead code**: see B5 above.

### Owner-side non-blocking items
- Performance report now has §8 next-step optimization suggestions (expected benefit + verification) and not just bottleneck analysis.
- Limitations wording corrected: each benchmark group ran 3 repeated measurements (`--repeats 3`) in sequence and median across repeats is reported (latency percentiles over 90 samples/group).
- TEST-REPORT wording corrected: netns test does not touch the host network namespace/ruleset; isolated netns and test tables are destroyed by trap cleanup.
- Config rejects `capture_ports` containing `upstream.address.port()` (would otherwise be un-capturable return rule), with test.
- Control dir 0750 and socket 0600 (`control.rs` + `tests/cli_firewall.rs`).
- `upstream.rs` non-200 reason no longer discarded: `let _ = reason;` replaced with sanitized debug log (`sanitize_token`) for troubleshooting.
- `transparent.rs` original-destination failure logs a sanitized warn distinguishing expired (ENOENT) vs other failure, alongside counters; preserves fail-closed.
- Concurrency-500 reset side conclusion added to performance report: daemon-side fallback HTTP CONNECT response timeout (`http_connect_timeouts`/`fallback_failures` match client errors; proxy completed tunnel counts/bytes exact; daemon closed session; not origin data loss/duplication); next-step mitigation suggested.

## 4. Design decisions, simplifications and trade-offs

- **Privilege model**: the daemon currently runs as one process with `CAP_NET_ADMIN`, needed for nftables table management and `SO_MARK` on upstream sockets. A separate minimal privileged helper (e.g. helper performs nft transactions and passes marked sockets via `SCM_RIGHTS`) was evaluated but not implemented; systemd unit uses `AmbientCapabilities=CAP_NET_ADMIN` with `NoNewPrivileges=yes` and filesystem hardening. This is broader than a split-helper design; see §5.
- **SO_MARK and unprivileged tests**: setting `SO_MARK` requires `CAP_NET_ADMIN`. When `firewall.enabled=true`, daemon startup probes this capability and fails closed; upstream connects also require the mark. Module/integration tests use direct/session paths without the firewall, so they pass without root or capabilities. Netns e2e runs inside rootless `unshare -Urn` where the mark is permitted.
- **Direct connect timeout**: direct connects use `probe.connect_timeout_ms` (fast fallback on unreachable targets); the fallback HTTP CONNECT dial uses `upstream.connect_timeout_ms` and `upstream.response_timeout_ms`.
- **Fallback transport**: only `http-connect` upstream kind is implemented; HTTP header parsing is byte-wise with `max_response_bytes` cap and overall response timeout.
- **Failure cache**: records reset/timeout kinds with separate TTLs, LRU capacity bound, deterministic snapshots; `[cache] enabled=false` disables. A cache hit skips DIRECT probing and dials fallback; cached fallback failure clears the entry; direct success clears stale entry.
- **UID exclusion**: `exclude_uids` emitted as `meta skuid <uid> counter return` and covered by generated-ruleset unit tests. Live netns case 16 maps a second UID `1000` inside a rootless user+net namespace via `/etc/subuid` + `setpriv`, sends excluded-UID traffic that succeeds directly with accepted delta 0 while root control traffic is captured; when the environment lacks a subuid range/setpriv/`--map-users`, it conditionally SKIPs with the real environment reason. Verified PASS in the reference release e2e run, not claimed where environment lacks support.
- **Systemd unit**: `deploy/shadowpass.service` includes `ExecStartPre` config check, `ExecStart`, `ExecStopPost` best-effort ownership-checked `firewall remove`, `Restart=on-failure`, journal logging, capability bounding/ambient `CAP_NET_ADMIN`, dedicated user/group, runtime dir, hardening. Not installed on a live systemd host; config check and firewall install/remove flows exercised via CLI in netns.
- **Logs/redaction**: target addresses/SNI redacted by default (`log_targets=false`); enabling explicit. No real internal hostnames/IPs/credentials embedded.
- **Unsafe code**: all `unsafe` confined to `src/platform/linux.rs` with safety rationale comments (valid owned fd, buffer sizes 16/28, sockaddr family checks, flock fd ownership).
- **Nftables JSON parsing and structure fingerprint**: nft JSON prints bare IPv4 host addresses without `/32` (e.g. `255.255.255.255`); normalization compares canonical CIDR text and descriptor sequences while diagnostics show first differing index. Generated rules are reproduced as descriptors for validation.

## 5. Performance result review (honest status)

- Direct transparent path throughput vs baseline (final run): concurrency 1 = 40.0% (93.3 vs 233.2 MB/s), conc 10 = 123.1% (583.6 vs 474.2), conc 100 = 101.4% (475.6 vs 468.9), conc 500 = 82.1% (348.8 vs 425.0). Handoff target (direct ≥ 90% baseline) is **NOT met at conc 1/500** on this shared loopback/veth host; met at conc 10/100. Bottleneck: extra userspace relay hop and Tokio 64 KiB copy loops with per-chunk counters; baseline has no userspace relay. Data and analysis in `docs/PERFORMANCE-REPORT.md`.
- Direct p95 TTFB additional latency vs baseline: HTTP −1.089 ms, TLS TTFB −0.128 ms, TLS handshake −1.451 ms, connect −0.212 ms (all within the ≤2 ms target in this run; within noise). Medians: HTTP −0.035 ms, TLS +0.101 ms. Note: the daemon histograms' `tls_handshake_latency` measures session start to first server byte for TLS sessions (same instant as TLS TTFB on the direct path), not pure TLS handshake completion; the TLS handshake column in the report is client-measured.
- Fallback/cached overhead: conc 1 throughput 28.4/33.4 MB/s vs direct 93.3 (30.4%/35.8%); fallback adds HTTP CONNECT hop; cached skips direct probe. HTTP p95 TTFB fallback +0.520 ms, cached +1.230 ms; TLS TTFB p95 fallback +0.175 ms, cached +0.311 ms; TLS handshake p95 fallback +0.584 ms, cached +5.108 ms.
- Concurrency 500: fallback 111 client errors, cached 80, compared to lower groups 0 errors. Post-stress daemon stats show `http_connect_timeouts` 127/96 and `fallback_failures` 127/96 matching errors, while proxy CONNECT/bytes exactly match completed connections (failed attempts never established proxy tunnels/bytes); conclusion is daemon-side 1500 ms HTTP CONNECT response timeout waiting on the single-process mock proxy under 500 concurrent streams — not origin-side loss/duplication. Next-step suggestions include raising timeout/proxy accept efficiency and native client generator. Completed connections byte verification exact (`verify=True` all groups, forced_aborts=0).
- Topology limitation: loopback REDIRECT + local veth peer + shared machine/Python client is not internet performance; absolute numbers only relative on this host. 500 concurrency stresses 6-core/15 GB host.

## 6. Remaining items / risks / gate status

| Item | Status | Note |
| --- | --- | --- |
| `cargo machete` | SKIP | Tool not installed (`no such command: machete`); reported skipped, not passed. |
| Mihomo coexistence | SKIP | Mihomo not installed; read-only firewall probing/ownership code unit-tested; e2e prints SKIP with reason. |
| Runtime priority probing against a real host ruleset | Partially verified | Unit tests cover occupied/Mihomo/legacy/lower-bound cases; e2e case 9 verifies second-table conflict resolution (-101) inside netns; no live host Mihomo/iptables host testing. |
| UID exclusion end-to-end | PASS (reference env) | Rule generation unit-tested; e2e case 16 maps UID 1000 via subuid, proves excluded traffic bypasses daemon while control traffic is captured; conditionally SKIPs only if environment lacks subuid/setpriv/`--map-users`. |
| cgroup exclusion | Not implemented (SKIP) | Stage 1 captures/excludes by skuid/mark/ports/CIDRs only; stated. |
| Privilege split helper | Not implemented | Evaluated only; single-process `CAP_NET_ADMIN` with systemd hardening. |
| systemd installation | Not installed live | Unit provided; CLI config/firewall flows exercised in netns. |
| Performance throughput target | Missed at conc 1/500 | Real deltas and bottleneck + next-step suggestions documented; no fabricated pass. |
| 500-concurrency stability | Caveat with root cause side identified | Daemon HTTP CONNECT response timeout under mock proxy load; no data loss/duplication for completed set; next-step mitigation listed; not load-tested beyond local host. |
| Real WAN / internet tests | Not run | All traffic local/documentation ranges by design (PUBLIC repo + no host changes). |
| UDP/QUIC/DNS/MITM | Out of scope | Explicitly excluded per handoff. |

## 7. Final acceptance gate checklist

- Buildable Rust project with module boundaries and minimal dependencies: **PASS** (`cargo build --workspace --release`).
- Connection state machine and safe replay semantics: **PASS** (unit + integration + e2e cases 3–8; suppression counters and unsafe replay paths tested).
- Incremental TLS parser: **PASS** (14 unit tests + e2e cases 4–7).
- Original destination / fallback handling: **PASS** (platform tests + e2e IPv4/IPv6 + transparent cases).
- nftables ownership/priority/atomic/rollback/cleanup/structure validation: **PASS** (19 unit tests + 4 cli_firewall integration tests + e2e cases 9/12/14/15/cleanup; case 15 refuses priority drift on both remove and reinstall with table hash unchanged).
- Anti-loop (SO_MARK + nft return) and default capture-nothing: **PASS** (e2e case 12 + ruleset tests; example config requires capture_ports).
- CLI commands, sync control-socket startup/cleanup, single-instance lock, read-only behavior: **PASS** (unit + cli_firewall + e2e).
- Independent mock proxy/origin without Mihomo: **PASS** (all tests pass; mocks used throughout).
- Full module test checklist: **PASS** 119 tests (102 lib unit + 4 cli_firewall + 13 integration), debug + release.
- Netns e2e 16 cases + cleanup: **PASS** (release run `PASS=18 FAIL=0 SKIP_OPTIONAL=2`; real UID-exclusion case 16 PASS; optional skips Mihomo absent + cgroup unimplemented).
- Performance report with measurements/env/targets/limitations/next steps: **PASS with target miss documented** — direct ≥90% baseline throughput **NOT met** at conc 1/500; p95 TTFB target met within noise.
- systemd deployment, example config, nftables install/cleanup documentation: **PASS as deliverables** (no live systemd install claimed; documented limitations).
- README / TEST-REPORT / PERFORMANCE-REPORT / SELF-REVIEW: **PASS**.
- Gates `fmt` / `clippy -D warnings` / tests debug+release / release build: **PASS**. `cargo machete`: **SKIP (tool unavailable)**. Mihomo coexistence: **SKIP (not installed)**. cgroup exclusion: **SKIP (not implemented)**; UID exclusion: **PASS in reference run (e2e case 16)** with conditional skip only when environment lacks subuid mapping.
