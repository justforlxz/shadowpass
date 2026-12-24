# Performance Report — shadowpass stage 1

Reproduce (release binaries must exist first; all traffic stays inside a rootless netns):

```sh
RUSTC_WRAPPER=$HOME/.local/bin/sccache cargo build --workspace --release
bash scripts/perf-netns.sh --repeats 3 --latency-samples 30 \
  --bulk-seconds 1.0 --conn-seconds 1.0 --concurrency 1,10,100,500
# harness writes ~/.cache/shadowpass/perf-results.json
```

The raw machine-readable result of the final run is committed, sanitized, at
`experiments/evidence/perf-results-stage1.json`; the harness validates byte
accounting before writing it. Final-run summary line:

```text
baseline bulk1=233.2MB/s bulk100=468.9MB/s http_p95=2.14ms tls_p95=0.68ms verify=True
direct   bulk1=93.3MB/s  bulk100=475.6MB/s http_p95=1.05ms tls_p95=0.56ms verify=True
fallback bulk1=28.4MB/s  bulk100=380.2MB/s http_p95=1.57ms tls_p95=0.73ms verify=True
cached   bulk1=33.4MB/s  bulk100=374.4MB/s http_p95=2.28ms tls_p95=0.87ms verify=True
```

## 1. Environment and methodology

| Item | Value |
| --- | --- |
| cpu_model | AMD Ryzen 5 4500U with Radeon Graphics (6 cores) |
| mem_total | 15706424 kB |
| kernel | 6.6.0-amd64-desktop |
| machine | x86_64 |
| rustc | rustc 1.103.0-nightly (bd0fb336e 2026-12-21) |
| cargo | cargo 1.103.0-nightly (27b02cce6 2026-12-18) |
| python | 3.12.13 |
| nft | nftables v1.1.3 (Commodore Bullmoose #4) |
| curl | 8.14.1 |
| topology | root netns (client + daemon + mock proxy) <-> veth `198.51.100.0/24` <-> peer netns (mock origins); listener `127.0.0.1:17890`, proxy `127.0.0.1:17891` |
| repeats | 3 independent repeats per metric (median/p95/p99 across repeats for bulk/rate; latency percentiles over 90 samples/group) |
| latency samples | 30 per repeat, total 90 per metric per group |
| bulk/conn duration | 1.0 s timed window, then graceful drain (join deadline 20 s); client close uses RST suppression to release ports |
| bulk payload | 1048576 bytes (conc 1/10/100/500) |
| warmup | one warmup request per target before latency/bulk; cached group prewarms all three targets |
| probe timeouts | connect 5000 ms, ClientHello 1000 ms, first byte 2000 ms; cache TTL 60 s |

Build: `RUSTC_WRAPPER=$HOME/.local/bin/sccache cargo build --workspace --release`
(`lto = "thin"`). Test topology is rootless `unshare -Urn`: root netns has
the Python client, shadowpass daemon and mock proxy; a veth pair connects to a
peer netns with mock origins on `198.51.100.10/.20/.30` (documentation range,
no public traffic). Baseline bypasses listener/nftables; direct is OUTPUT nat
REDIRECT to the listener then a marked direct connect to the same origin;
fallback targets `.30` where direct connect fails and the daemon uses HTTP
CONNECT via the mock proxy mapped to `.20`; cached uses the same fallback path
with the failure cache prewarmed (cache hit skips the direct probe).

CPU% is the daemon process (all threads) CPU time from
`/proc/<pid>/task/*/stat` divided by elapsed seconds of the repeat (100% = one
core). Derived columns use per-repeat values and the median:
`cpu_time_s = cpu_percent * elapsed_s / 100`;
`CPU ms per connection = cpu_time_s / completed_connections * 1000`;
`CPU ms per Gbit = cpu_time_s / (bytes * 8 / elapsed_s / 1e9) * 1000`.
RSS comes from `/proc/<pid>/status` `VmRSS`/`VmHWM`; per-connection RSS delta
is the change across the timed window divided by concurrency (approximate).
Post-stress RSS is sampled 0.5 s after the last phase, together with the
daemon `stats` snapshot.

## 2. Latency (all values in ms, 90 samples/group)

| Group | Connect med | Connect p95 | Connect p99 | HTTP connect med | HTTP connect p95 | HTTP TTFB med | HTTP TTFB p95 | HTTP TTFB p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 0.044 | 0.283 | 0.758 | 0.100 | 0.387 | 0.693 | 2.137 | 2.922 |
| direct | 0.043 | 0.071 | 0.213 | 0.091 | 0.209 | 0.658 | 1.048 | 1.248 |
| fallback | 0.045 | 0.059 | 0.154 | 0.100 | 0.310 | 0.856 | 1.568 | 2.184 |
| cached | 0.045 | 0.115 | 0.169 | 0.102 | 0.257 | 0.892 | 2.278 | 10.032 |

| Group | TLS connect med | TLS connect p95 | TLS handshake med | TLS handshake p95 | TLS handshake p99 | TLS TTFB med | TLS TTFB p95 | TLS TTFB p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 0.222 | 0.390 | 44.602 | 46.663 | 48.293 | 0.133 | 0.684 | 1.144 |
| direct | 0.171 | 0.266 | 44.048 | 45.212 | 45.635 | 0.234 | 0.556 | 0.839 |
| fallback | 0.167 | 0.262 | 44.745 | 45.796 | 46.725 | 0.380 | 0.731 | 1.132 |
| cached | 0.169 | 0.280 | 48.784 | 50.320 | 51.084 | 0.385 | 0.867 | 0.992 |

Connect is client-to-listener for transparent groups; upstream probe/fallback
time is folded into TTFB. TLS handshake is the self-signed TLS origin
handshake on the proxied stream (mock local origin). The daemon's own latency
histograms in the post-stress stats also expose `direct_connect_latency`,
`fallback_connect_latency`, `tls_handshake_latency`, `ttfb_latency` and
`relay_duration_latency` with bucket bounds and sums for ongoing monitoring.

The median is taken across three repeated measurement runs per group in sequence; latency percentiles (p50/p95/p99) are computed over 90 samples per group (30 samples × 3 repeats), and bulk/conn-run values are medians of the three repeats. Every group ran against the same local veth/loopback topology on a shared 6-core/15 GB host; absolute numbers are not internet performance. Note on latency field semantics: the daemon histogram `tls_handshake_latency` measures session start to first server byte for TLS sessions (the same instant as TLS TTFB on the direct path), not pure TLS handshake completion; the TLS handshake columns above are client-measured TLS handshake duration. Performance measurements were not rerun in review rounds 3 or 4 because only firewall/e2e harness/docs changes landed; the committed artifact is unchanged.

## 3. Bulk throughput (1 MiB echo payload)

| Group | Conc | Throughput median (MB/s) | p95 | p99 | Conn/s median | CPU% median | CPU ms/conn | CPU ms/Gbit | RSS median (KB) | RSS delta/conn (KB) | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 1 | 233.2 | 250.4 | 252.0 | 222.4 | n/a | n/a | n/a | n/a | n/a | 0 |
| baseline | 10 | 474.2 | 530.8 | 535.9 | 452.2 | n/a | n/a | n/a | n/a | n/a | 0 |
| baseline | 100 | 468.9 | 504.7 | 507.9 | 447.2 | n/a | n/a | n/a | n/a | n/a | 0 |
| baseline | 500 | 425.0 | 428.6 | 428.9 | 405.3 | n/a | n/a | n/a | n/a | n/a | 0 |
| direct | 1 | 93.3 | 104.1 | 105.1 | 89.0 | 18.79% | 2.157 | 261.1 | 6552 | 4.0 | 0 |
| direct | 10 | 583.6 | 595.0 | 596.0 | 556.6 | 141.67% | 2.532 | 307.4 | 7352 | 30.4 | 0 |
| direct | 100 | 475.6 | 497.7 | 499.6 | 453.6 | 113.85% | 2.510 | 336.7 | 20452 | 29.96 | 0 |
| direct | 500 | 348.8 | 372.1 | 374.1 | 332.7 | 78.88% | 2.460 | 533.1 | 73412 | 28.07 | 0 |
| fallback | 1 | 28.4 | 29.2 | 29.3 | 27.1 | 5.78% | 2.069 | 255.8 | 9060 | 0.0 | 0 |
| fallback | 10 | 273.4 | 276.0 | 276.2 | 260.7 | 59.35% | 2.322 | 289.2 | 9248 | 7.2 | 0 |
| fallback | 100 | 380.2 | 388.6 | 389.4 | 362.6 | 94.20% | 2.598 | 348.5 | 20120 | 48.4 | 0 |
| fallback | 500 | 343.4 | 393.4 | 397.8 | 327.4 | 84.60% | 2.609 | 506.0 | 50428 | 2.52 | 111 |
| cached | 1 | 33.4 | 35.0 | 35.2 | 31.8 | 5.98% | 2.000 | 239.2 | 8484 | 4.0 | 0 |
| cached | 10 | 246.3 | 260.7 | 262.0 | 234.9 | 54.43% | 2.311 | 283.0 | 8500 | 1.6 | 0 |
| cached | 100 | 374.4 | 378.2 | 378.6 | 357.1 | 92.51% | 2.591 | 357.2 | 22376 | 66.32 | 0 |
| cached | 500 | 314.9 | 321.9 | 322.5 | 300.3 | 74.90% | 2.675 | 730.6 | 43240 | 22.22 | 80 |

## 4. Connection rate (new connections/s, 10 workers, tiny echo)

| Group | Median conns/s | p95 | p99 | CPU% median | CPU ms/conn | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 9386.0 | 9701.5 | 9729.5 | n/a | n/a | 0 |
| direct | 6959.1 | 7269.8 | 7297.5 | 119.67% | 0.172 | 0 |
| fallback | 4165.8 | 4301.0 | 4313.0 | 122.41% | 0.291 | 0 |
| cached | 4110.3 | 4372.8 | 4396.1 | 101.66% | 0.253 | 0 |

## 5. Post-stress RSS and resource stability

Sampled 0.5 s after all bulk and connection-rate phases, then daemon stats
were read over the control socket:

| Group | RSS after stress (KB) | Peak bulk RSS median (KB) | Active connections after stress |
| --- | ---: | ---: | ---: |
| baseline | n/a | n/a | n/a |
| direct | 56960 | 73412 (conc 500) | 0 |
| fallback | 31368 | 50428 (conc 500) | 0 |
| cached | 36908 | 43240 (conc 500) | 0 |

RSS rises with concurrency (per-connection buffers/tasks) and falls back
partly after load stops; no monotonic leak is visible, and active connections
return to 0 in every group. Per-connection RSS deltas in §3 stay in the tens
of KB range at high concurrency.

## 6. Byte accounting / duplicate and loss verification

| Group | Expected bulk bytes | Origin direct bytes | Origin fallback bytes | Proxy CONNECT requests | Proxy c2o bytes | Proxy o2c bytes | Errors | Forced aborts | OK |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| baseline | 5724176384 | 5724176384 | 0 | 0 | 0 | 0 | 0 | 0 | True |
| direct | 5810159616 | 5810159616 | 0 | 0 | 0 | 0 | 0 | 0 | True |
| fallback | 4004511744 | 0 | 4004511744 | 3819 | 4004511744 | 4004511744 | 111 | 0 | True |
| cached | 4162846720 | 0 | 4162846720 | 3970 | 4162846720 | 4162846720 | 80 | 0 | True |

Every completed bulk connection delivered exactly the expected application
bytes: expected bytes == origin application bytes == proxy tunnel bytes for
fallback paths (and proxy CONNECT count == completed connection count).
Baseline and direct used zero proxy CONNECT requests and zero fallback bytes.
No forced aborts occurred. Failed concurrency-500 attempts are excluded from
the byte totals, so the exact match covers the completed set.

### Concurrency-500 reset side analysis

Final run: fallback conc 500 had 111 errors and cached conc 500 had 80 client
errors (`recv ConnectionResetError(104)` / some `send BrokenPipeError`
samples), while all lower-concurrency bulk groups and all connection-rate
runs had 0 errors. Daemon post-stress stats identify the side:

- fallback: `http_connect_timeouts=127`, `fallback_failures=127`; cached:
  `http_connect_timeouts=96`, `fallback_failures=96`.
- Proxy counters exactly match completed connections/bytes (3819 requests and
  3970 requests respectively), so failed attempts did not complete a proxy
  tunnel and did not add partial proxy bytes.
- All failures occurred in the fallback CONNECT path while the daemon waited
  for the mock proxy HTTP CONNECT response (`upstream.response_timeout_ms =
  1500`); the daemon closed the session and the client observed peer reset
  during send/recv. The mock proxy is a single Tokio process sharing the root
  netns with the daemon and client; under 500 concurrent echo streams, accept
  and scheduling delay is the likely trigger. This is a daemon-side timeout
  close (HTTP CONNECT response timeout), not an origin-side data-loss event,
  and did not duplicate bytes.

## 7. Target analysis

### Target: direct throughput ≥ 90% of baseline

| Concurrency | Direct MB/s | Baseline MB/s | Ratio | Target |
| ---: | ---: | ---: | ---: | --- |
| 1 | 93.3 | 233.2 | 40.0% | NOT met |
| 10 | 583.6 | 474.2 | 123.1% | met |
| 100 | 475.6 | 468.9 | 101.4% | met |
| 500 | 348.8 | 425.0 | 82.1% | NOT met |

The ≥90% throughput target is NOT met at concurrency 1 (40.0%) and 500
(82.1%); it is met at 10 (123.1%) and 100 (101.4%) in this run. Values are
reported as measured, not adjusted. Run-to-run variance is large because
only 3 repeats of 1.0 s each were taken on a shared machine.

Likely bottleneck: the transparent direct path adds a userspace relay hop
(client → loopback REDIRECT → daemon Tokio copy loop → veth origin) with two
64 KiB read/write copy loops and per-chunk atomic counter updates. Baseline is
a direct Python socket pair on the same veth with no userspace relay. At low
concurrency this is memory/syscall-bound in the daemon (18.79% CPU at conc 1,
141.67% at conc 10, ~2.5 CPU ms per completed connection), and the shared
6-core machine lets Python client/daemon/origin compete. At high concurrency,
pipelining amortizes the relay cost, but scheduling contention reduces both
direct and baseline throughput.

### Target: direct p95 TTFB additional latency ≤ 2 ms

- HTTP: baseline p95 2.137 ms, direct p95 1.048 ms, delta −1.089 ms (median
  delta −0.035 ms; p99 delta −1.674 ms).
- TLS TTFB: baseline p95 0.684 ms, direct p95 0.556 ms, delta −0.128 ms
  (median +0.101 ms; p99 −0.305 ms).
- TLS handshake: baseline p95 46.663 ms, direct p95 45.212 ms, delta −1.451 ms
  (median −0.554 ms).
- Connect: baseline p95 0.283 ms, direct p95 0.071 ms, delta −0.212 ms.

Result: the ≤2 ms direct p95 TTFB target is met for both streams (both are
lower than baseline in this run; measured deltas are within run noise). p95
values over 90 samples ×3 repeats are indicative rather than precision
measurements.

### Fallback / cached fallback overhead

- Throughput at conc 1: direct 93.3 MB/s, fallback 28.4 MB/s (30.4% of
  direct), cached 33.4 MB/s (35.8% of direct).
- Throughput at conc 10/100/500: fallback 273.4/380.2/343.4 MB/s, cached
  246.3/374.4/314.9 MB/s; conc 500 fallback/cached numbers include the reset
  connection losses noted above.
- HTTP TTFB p95: direct 1.048 ms, fallback 1.568 ms (+0.520 ms), cached
  2.278 ms (+1.230 ms vs direct; +0.710 ms vs fallback).
- TLS TTFB p95: direct 0.556 ms, fallback 0.731 ms (+0.175 ms), cached
  0.867 ms (+0.311 ms vs direct; +0.136 ms vs fallback).
- TLS handshake p95: direct 45.212 ms, fallback 45.796 ms (+0.584 ms), cached
  50.320 ms (+5.108 ms vs direct).
- Connection rate: baseline 9386.0/s, direct 6959.1/s (74.1% of baseline),
  fallback 4165.8/s (59.9% of direct), cached 4110.3/s (59.1% of direct).

Fallback adds a full HTTP CONNECT tunnel hop (client → daemon → mock proxy →
origin) and, on uncached first attempts, a failed direct-connect step; cached
fallback skips that probe and dials the proxy immediately. Cached latency p95
is noisy (HTTP p99 10.032 ms, TLS handshake p95 50.320 ms) due to proxy/TLS
handshake variance and shared-machine load; medians are more stable.

## 8. Next-step optimization suggestions (NOT implemented in this round)

These are recommendations with expected benefit and verification; this round
only measured and reported the current implementation.

1. **Batch/lighten relay counters and buffer handling** — move per-chunk
   atomic counter updates out of the hot copy loop (accumulate per loop/batch)
   and benchmark 128–256 KiB copy buffers vs the fixed 64 KiB loop. Expected
   benefit: lower CPU ms per connection/Gbit and higher single-stream direct
   throughput (toward the conc 1 target). Verification: rerun
   `scripts/perf-netns.sh` with the same 3 repeats and compare conc 1/500
   throughput ratio and `CPU ms/Gbit`; keep byte verification true.
2. **Reduce per-connection allocation/footprint** — allocate relay buffers
   lazily or reuse pooled buffers instead of `vec![0; 65536]` per direction per
   connection. Expected benefit: lower RSS delta/conn and peak RSS at conc
   100/500 (currently ±28–66 KB/conn and 73 MB direct peak); verification:
   compare §3 RSS columns and §5 post-stress RSS with active_connections=0.
3. **Eliminate concurrency-500 fallback timeouts** — raise the example/perf
   `upstream.response_timeout_ms` above 1500 ms under heavy concurrency and/or
   make the mock proxy accept path faster (batch accept, avoid per-request
   spawn contention). Expected benefit: zero `http_connect_timeouts` and zero
   client resets at conc 500, recovering ~80–110 completed connections/run.
   Verification: daemon stats `http_connect_timeouts=0`, client errors=0,
   proxy CONNECT count == completed connections and bytes still exact.
4. **Reduce loopback relay syscall count** — investigate `copy_buf`/vectored
   read/write or platform `splice` between client/upstream sockets for the
   Linux daemon path (keeping the same safe wrappers and no new capture
   semantics). Expected benefit: higher conc 1 direct ratio and lower CPU per
   Gbit. Verification: same perf harness + full module/e2e gates.
5. **Measure with a native (non-Python) load generator** — use a small Rust or
   compiled client with fixed thread affinity to reduce Python GIL/client
   noise at high concurrency. Expected benefit: tighter p95/p99 and clearer
   throughput signal; verification: compare same topology with the new
   generator and retain Python harness as a reference.

## 9. Notes for requirement mapping

- Handoff target: direct ≥90% baseline throughput — measured per-concurrency;
  misses documented in §7, no fabricated pass.
- Handoff target: direct p95 TTFB additional ≤2 ms — met in this run, deltas
  and noise caveat documented.
- Metrics required by handoff: throughput, connection/TLS handshake/TTFB
  p50/p95/p99 (medians used as p50 in tables; full median/p95/p99 in JSON),
  new connections/s, CPU, RSS, per-connection memory, proxy/origin byte
  verification and no-duplicate/no-loss evidence, environment, repeats,
  warmup, duration, topology limits, fallback extra time, bottleneck and next
  steps.
- Limitations: loopback REDIRECT + veth peer topology is not internet
  performance; absolute throughput and latency are not comparable to WAN
  measurements. The client, daemon, mock proxy and mock origins share the
  host kernel/CPU; concurrency 500 stresses this 6-core/15 GB machine. Each
  benchmark group ran three repeated measurements (`--repeats 3`) in
  sequence, and the median across the 3 repeats is reported (latency
  percentiles are computed over 90 samples per group).

## 10. Phase 3 impact (domain failure records, persistence, export)

Phase 3 adds work only around failure bookkeeping, not in the steady-state relay
path:

- Successful DIRECT sessions gain one extra hash lookup after the ClientHello is
  parsed (`FailureCache::lookup_domain`, keyed by the lower-cased SNI) and one
  target-keyed `success()` call that was already there. The lookup is a
  `HashMap` probe under the existing cache mutex; no allocation beyond an
  optional `String` clone of the parsed SNI, and the mutex is not held across
  await points.
- Failure paths append one `FailureEvent` line to the bounded JSONL history and
  record one cache entry; both happen only when a probe fails, never on the
  success path. Persistence is a single `write` + `flush` on an `O_APPEND` file
  opened once per append, and compaction runs only when the parsed line count
  exceeds twice `history_max_entries`.
- A domain cache hit skips the DIRECT ClientHello send, so it is cheaper than the
  stage-1 target cache hit (one fewer upstream write) and strictly cheaper than a
  probe.
- `cache export` is a control-socket request handled outside the forwarding
  path.

No re-benchmark was run for phase 3: the added work is a hash probe plus an
optional string clone on TLS sessions, and a file append only on failures. The
stage-1 numbers in §2–§7 remain the reference for the forwarding path; a
measurable regression on the direct path is not expected, but it is also not
re-measured here and is therefore not claimed as verified.

## 11. Phase 4a impact (plaintext HTTP first-packet probe)

Phase 4a identifies plaintext HTTP/1.x requests in the probe loop and gates
their replay, so the only new work sits in the probe path:

- TLS sessions are unchanged: the legacy `parse_client_hello` classification
  still runs first, and a `NotTls` verdict switches the probe buffer to the HTTP
  header parser. A TLS ClientHello never enters the HTTP parser.
- For plaintext HTTP the parser scans at most `http.max_header_bytes` (default
  16384 bytes) for the `\r\n\r\n` terminator and reads only the request line and
  the `Host` header of a buffered copy. The scan is a linear byte search over
  the already-buffered probe data; there is no per-request allocation beyond the
  extracted method token and host string.
- `cache_success` is no longer called right after the direct connect succeeds or
  on the legacy non-TLS path; it is recorded only after the first server byte
  (or when a relay finishes normally). This removes a cache write from the
  pre-first-byte window rather than adding one.
- The steady-state relay loop (`relay.rs`) is untouched, and the HTTP fallback
  replay sends the same buffered header once through the existing
  `FallbackReplay` path.

No re-benchmark was run for phase 4a: the added CPU work is a bounded header
scan on plaintext HTTP probe traffic only, and a measurable regression on the
direct or TLS paths is not expected. The stage-1 numbers in §2–§7 remain the
reference for the forwarding path; phase-4a impact is therefore not claimed as
re-measured.
