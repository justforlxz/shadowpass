# Performance Report — shadowpass stage 1

## 1. Environment and methodology

| Item | Value |
| --- | --- |
| cpu_model | AMD Ryzen 5 4500U with Radeon Graphics |
| mem_total | 15706424 kB |
| kernel | 6.6.0-amd64-desktop |
| machine | x86_64 |
| rustc | rustc 1.103.0-nightly (bd0fb336e 2026-12-21) |
| cargo | cargo 1.103.0-nightly (27b02cce6 2026-12-18) |
| python | 3.12.13 |
| nft | nftables v1.1.3 (Commodore Bullmoose #4) |
| curl | curl 8.14.1 (x86_64-pc-linux-gnu) libcurl/8.14.1 OpenSSL/3.2.4 zlib/1.3.2 brotli/1.1.0 zstd/1.5.7 libidn2/2.3.8 libpsl/0.21.2 libssh2/1.11.1 nghttp2/1.59.0 librtmp/2.3 OpenLDAP/2.5.13 |
| topology | root netns (client + daemon + mock proxy) <-> veth 198.51.100.0/24 <-> peer netns (mock origins); listener 127.0.0.1:17890 |
| repeats | 3 |
| latency samples per repeat | 30 (total 90 samples per metric per group) |
| bulk/conn duration | 1.0 s / 1.0 s |
| bulk payload | 1048576 bytes (conc 1/10/100), 1048576 bytes (conc 500), 1 MiB echo payload |
| warmup | one warmup request per target before latency/bulk; cached group prewarms all three targets |

Build: `cargo build --workspace --release` (release profile `lto = "thin"`, `RUSTC_WRAPPER=$HOME/.local/bin/sccache`).

Test topology (all traffic is local; no public internet traffic):

- Root network namespace: Python benchmark client, shadowpass daemon (listener `127.0.0.1:17890`), and mock HTTP CONNECT proxy (`127.0.0.1:17891`).
- `veth` pair `198.51.100.1/24` (root) ↔ peer netns with mock origins on `198.51.100.10`, `.20`, `.30`; IPv4 and IPv6 document ranges only.
- Baseline: client connects directly to origins on `198.51.100.10` (no daemon, no nftables).
- Direct: client connects to `198.51.100.10`, captured by nftables OUTPUT nat REDIRECT to the daemon listener; daemon probes direct to the same origin with `SO_MARK=0x5350` (nft bypass).
- Fallback: client connects to `198.51.100.30` (no local origin), direct TCP connect fails quickly; daemon dials the mock HTTP CONNECT proxy, proxy maps `.30` to peer origin `198.51.100.20`.
- Cached fallback: same as fallback with failure cache enabled (`reset_ttl_seconds = 60`) and prewarmed for all three target ports, so cache hits skip the direct probe.
- Probe timeouts in the perf config: connect 5000 ms, ClientHello 1000 ms, server first byte 2000 ms; capture ports 18080/18081/18444; capture CIDR `198.51.100.0/24`; max ClientHello 16384 bytes; max early data 4096 bytes.

Metrics: throughput = echoed payload bytes / elapsed seconds (including graceful drain after the timed window); connection rate = completed echo connections/second over 10 workers; latency percentiles are computed over all 90 samples per metric per group (median, p95, p99). CPU% = process CPU (sum of threads) / elapsed, sampled from `/proc/<pid>/task/*/stat`; RSS from `/proc/<pid>/status` (`VmRSS`, high-water `VmHWM`); per-connection RSS delta = (RSS after − RSS before) / completed connections (approximate, dominated by allocator/peak effects at low concurrency).

Limitations:

- Loopback REDIRECT + veth peer topology is not internet performance; absolute throughput and latency numbers are not comparable to WAN measurements.
- The client is a multi-threaded Python benchmark process sharing the machine with the daemon, mock proxy, and mock origins; at 100–500 concurrency the client and kernel network stack are part of the bottleneck.
- Concurrency 500 is resource-heavy on this 6-core/15 GB machine; two runs in the 500-bulk groups reported connection resets (see §5). All byte-accounting checks for completed connections still passed exactly.
- Each benchmark group ran once in sequence; system load and kernel scheduling noise is visible between runs (especially p95/p99 at low sample counts).

## 2. Latency (all values in ms)

| Group | Connect median | Connect p95 | Connect p99 | HTTP TTFB median | HTTP TTFB p95 | HTTP TTFB p99 | TLS handshake median | TLS TTFB median | TLS TTFB p95 | TLS TTFB p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 0.04 | 0.12 | 0.29 | 1.50 | 5.92 | 7.50 | 46.15 | 0.20 | 1.58 | 2.33 |
| direct | 0.05 | 0.18 | 0.60 | 1.42 | 3.52 | 5.42 | 45.98 | 0.34 | 1.68 | 3.92 |
| fallback | 0.05 | 0.40 | 1.68 | 1.84 | 6.55 | 15.34 | 47.34 | 0.59 | 2.04 | 5.30 |
| cached | 0.05 | 0.25 | 0.78 | 1.84 | 6.35 | 9.00 | 48.51 | 0.68 | 4.97 | 11.45 |

TLS handshake rows are the TLS origin handshake time (client-observed TLS handshake around the proxied stream); connect is client-to-listener connect for transparent groups. Additional per-stage numbers (HTTP/TLS connect medians and p95s) are present in `docs/` evidence JSON (`~/.cache/shadowpass/perf-results.json`, not committed).

## 3. Bulk throughput (echo payload 1 MiB)

| Group | Conc | Throughput median (MB/s) | p95 | p99 | Connections/s median | CPU% median | RSS median (KB) | RSS delta/conn (KB) | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 1 | 169.8 | 192.8 | 194.8 | 162.0 | n/a | n/a | n/a | 0 |
| baseline | 10 | 361.4 | 366.6 | 367.0 | 344.7 | n/a | n/a | n/a | 0 |
| baseline | 100 | 193.7 | 230.7 | 234.0 | 184.8 | n/a | n/a | n/a | 0 |
| baseline | 500 | 176.9 | 179.9 | 180.1 | 168.7 | n/a | n/a | n/a | 0 |
| direct | 1 | 92.2 | 124.5 | 127.3 | 87.9 | 23.0% | 6896 | 0.00 | 0 |
| direct | 10 | 220.0 | 278.9 | 284.1 | 209.8 | 82.8% | 7300 | -4.80 | 0 |
| direct | 100 | 249.5 | 250.4 | 250.5 | 237.9 | 71.9% | 21044 | 19.76 | 0 |
| direct | 500 | 158.6 | 172.2 | 173.4 | 151.3 | 42.1% | 69736 | 44.14 | 0 |
| fallback | 1 | 29.2 | 29.3 | 29.3 | 27.8 | 6.8% | 8848 | 0.00 | 0 |
| fallback | 10 | 182.7 | 186.7 | 187.0 | 174.2 | 51.4% | 9016 | 10.80 | 0 |
| fallback | 100 | 205.5 | 208.6 | 208.9 | 195.9 | 56.7% | 15380 | 15.80 | 0 |
| fallback | 500 | 165.7 | 183.9 | 185.5 | 158.1 | 46.1% | 34996 | 11.46 | 2 |
| cached | 1 | 29.7 | 32.6 | 32.8 | 28.3 | 7.6% | 10548 | 0.00 | 0 |
| cached | 10 | 152.1 | 152.8 | 152.8 | 145.0 | 38.6% | 9984 | 0.00 | 0 |
| cached | 100 | 164.2 | 167.0 | 167.2 | 156.6 | 44.0% | 20392 | 57.76 | 0 |
| cached | 500 | 168.8 | 179.1 | 180.0 | 160.9 | 44.9% | 39396 | 17.10 | 75 |

## 4. Connection rate (new connections/s, 10 workers, tiny echo)

| Group | Median conns/s | p95 | p99 | CPU% median | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 5233.1 | 5738.8 | 5783.7 | n/a | 0 |
| direct | 2885.8 | 3263.6 | 3297.2 | 62.2% | 0 |
| fallback | 1789.7 | 1809.1 | 1810.8 | 64.1% | 0 |
| cached | 1957.2 | 1995.3 | 1998.7 | 58.8% | 0 |

## 5. Byte accounting / duplicate and loss verification

| Group | Expected bulk bytes | Origin direct bytes | Origin fallback bytes | Proxy CONNECT requests | Proxy c2o bytes | Proxy o2c bytes | Errors | Forced aborts | OK |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| baseline | 4070572032 | 4070572032 | 0 | 0 | 0 | 0 | 0 | 0 | True |
| direct | 3748659200 | 3748659200 | 0 | 0 | 0 | 0 | 0 | 0 | True |
| fallback | 3221225472 | 0 | 3221225472 | 3072 | 3221225472 | 3221225472 | 2 | 0 | True |
| cached | 2818572288 | 0 | 2818572288 | 2688 | 2818572288 | 2818572288 | 75 | 0 | True |

Interpretation:

- Every completed bulk connection delivered exactly the expected number of application bytes; there is no duplication and no loss in the completed set (expected bytes == origin application bytes == proxy tunnel bytes where the fallback path is used).
- Baseline and direct groups used the direct origin path only (0 proxy CONNECT requests, 0 fallback bytes). Direct group had no fallback contamination under the final probe timeouts.
- Fallback and cached groups used the mock CONNECT proxy for every connection (CONNECT count == connection count == expected fallback connections); proxy c2o/o2c bytes match origin bytes exactly.
- Concurrency-500 runs: fallback bulk repeats reported 0, 0, 2 client `Connection reset by peer` errors (1666 completed connections); cached bulk repeats reported 0, 59, 16 resets (1525 completed connections). All other bulk runs and all connection-rate runs had 0 errors. No forced aborts occurred; the reset connections are excluded from byte totals and are an observed high-concurrency stability caveat (see SELF-REVIEW / TEST-REPORT).

## 6. Targets and analysis

### Target: direct throughput ≥ 90% of baseline

- Concurrency 1: direct 92.2 MB/s vs baseline 169.8 MB/s = 54.3% of baseline.
- Concurrency 10: direct 220.0 MB/s vs baseline 361.4 MB/s = 60.9% of baseline.
- Concurrency 100: direct 249.5 MB/s vs baseline 193.7 MB/s = 128.8% of baseline.
- Concurrency 500: direct 158.6 MB/s vs baseline 176.9 MB/s = 89.7% of baseline.

Result: the ≥90% throughput target is NOT met at concurrency 1 (54.3%) and 10 (60.9%) and is marginal at 500 (89.7%); it is met only at concurrency 100 (128.8%) in this environment. This is reported as measured, not adjusted.

Likely bottleneck: the transparent direct path adds a userspace relay hop (client → loopback REDIRECT → daemon tokio copy loop → veth origin) with two 64 KiB read/write copy loops and per-chunk counter updates; at low concurrency the single Python client, daemon, and kernel sockets compete for one or two cores (daemon CPU 23% of the machine at conc 1, ~83% at conc 10), and the single-stream copy path is memory/syscall-bound. Baseline is a direct kernel-to-kernel Python socket pair on the same veth without userspace relay. At higher concurrency, pipelining across connections amortizes the relay cost and direct reaches parity/superiority in some runs; variance between groups is large because each group ran once under shared-machine load.

### Target: direct p95 TTFB additional latency ≤ 2 ms

- HTTP: baseline p95 5.92 ms, direct p95 3.52 ms, delta -2.40 ms (median delta -0.08 ms).
- TLS: baseline p95 1.58 ms, direct p95 1.68 ms, delta +0.10 ms (median delta +0.14 ms).

Result: TLS p95 TTFB delta is +0.10 ms (within the ≤2 ms target); HTTP p95 TTFB is lower than baseline in this run (−2.40 ms), with median −0.08 ms. The target is met for both measured streams within run noise; however, p95 values are noisy (30 samples ×3 repeats) and should be treated as indicative rather than precision measurements.

### Fallback / cached fallback overhead

- Throughput at conc 1: direct 92.2 MB/s, fallback 29.2 MB/s (31.6% of direct), cached 29.7 MB/s (32.2% of direct).
- HTTP p95 TTFB: direct 3.52 ms, fallback 6.55 ms (delta +3.03 ms), cached 6.35 ms (delta vs fallback -0.20 ms).
- TLS p95 TTFB: direct 1.68 ms, fallback 2.04 ms (delta +0.36 ms), cached 4.97 ms (delta vs fallback +2.93 ms).
- Connection rate: baseline 5233.1 conns/s, direct 2885.8, fallback 1789.7, cached 1957.2.
- Fallback adds a full HTTP CONNECT tunnel hop (client → daemon → mock proxy → origin) and the direct-connect failure/probe step on first attempt; cached fallback skips the direct probe and dials the proxy immediately, so its throughput is close to uncached fallback at conc 1 (proxy dominates) and its connection rate is slightly higher. Cached latency p95 is noisy (e.g. TLS p95 4.97 ms vs fallback 2.04 ms) due to system noise and the proxy/TLS handshake variance; medians are the more stable indicator.
- Fallback/cached throughput at higher concurrency (conc 10/100) is lower than direct because each connection traverses the extra mock-proxy hop and userspace relay; cached is consistent with fallback within noise at low concurrency.

## 7. Notes for requirement mapping

- Release build was used for both binaries (`target/release/shadowpass`, `target/release/sp-mock`).
- Each group has 3 repeats; median/p95/p99 are computed over repeats for throughput/connection-rate and over all 90 samples for latency percentiles.
- Verification confirms no duplicate/lost application bytes on completed connections and exact proxy byte accounting for fallback groups.
- The measured target line (direct ≥90% baseline throughput) is missed at low concurrency on this machine; the real numbers and bottleneck explanation are recorded in §6 rather than hidden.
