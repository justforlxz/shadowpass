# shadowpass

[简体中文](README.zh_CN.md)

`shadowpass` is a small transparent TCP smart-proxy daemon for Linux. It intercepts only the TCP ports/CIDRs you explicitly configure with an nftables `inet` table, probes the original destination directly, and falls back to an HTTP CONNECT upstream proxy when direct access fails within the documented safe replay rules.

The implementation is intentionally narrow for stage 1: no TLS MITM, no local CA, no DNS service or hijacking, no UDP/QUIC/HTTP3 capture, and no general rule engine. Linux is the only supported platform.

## Repository layout

- `src/` — Rust implementation (`config`, `cli`, `firewall`, `platform/linux`, `transparent`, `tls`, `session`, `upstream`, `relay`, `cache`, `observability`, `control`, `runtime`, `mock`).
- `src/bin/sp-mock.rs` — independent mock HTTP CONNECT proxy and mock origin used by tests (does not depend on Mihomo).
- `tests/integration.rs` — module integration tests against the mocks.
- `scripts/` — netns end-to-end script, performance harness, Python mock helpers, TLS/HTTP probes.
- `deploy/shadowpass.service` — hardened systemd unit.
- `deploy/Containerfile` — multi-stage container image (`builder`, default `runtime`, and `e2e` test target).
- `deploy/podman.md` — podman build, isolated smoke test, host transparent-capture commands and caveats.
- `scripts/podman-e2e.sh` / `scripts/podman-e2e-inner.sh` — rootless podman isolated smoke test (host driver and in-container scenario).
- `config/shadowpass.example.toml` — annotated example configuration.
- `docs/NETWORK-PATH-INVESTIGATION.md` — stage 0 network-path architecture and constraints.
- `docs/TEST-REPORT.md` — gate outputs, module test matrix, netns e2e results and evidence summary.
- `docs/PERFORMANCE-REPORT.md` — benchmark environment, methodology, results and target analysis.
- `docs/SELF-REVIEW.md` — self-review checklist, simplifications, known gaps and acceptance status.

## Build and install

Prerequisites: Linux kernel with nftables/`nft`, Rust toolchain, `curl`/`jq`/`python3`/`nsenter` for the test scripts. An `sccache` wrapper is optional:

```sh
RUSTC_WRAPPER="$HOME/.local/bin/sccache" cargo build --workspace --release
```

Install binaries and files as root (adjust paths as needed):

```sh
install -Dm0755 target/release/shadowpass /usr/bin/shadowpass
install -Dm0755 target/release/sp-mock /usr/bin/sp-mock   # test helper; optional in production
install -Dm0644 config/shadowpass.example.toml /etc/shadowpass/config.toml
install -Dm0644 deploy/shadowpass.service /etc/systemd/system/shadowpass.service
useradd --system --no-create-home --shell /usr/sbin/nologin shadowpass
systemctl daemon-reload
systemctl enable --now shadowpass
```

The daemon needs `CAP_NET_ADMIN` for nftables table management and `SO_MARK` on upstream sockets. Listener ports are unprivileged; `CAP_NET_BIND_SERVICE` is not required. The systemd unit grants only `CAP_NET_ADMIN` via ambient capabilities with `NoNewPrivileges=yes` and filesystem restrictions.

## Configuration

Use `config/shadowpass.example.toml` as the starting point. Defaults intentionally capture nothing: you must set `firewall.enabled = true`, `capture_ports` (non-empty), and optionally `capture_cidrs`. Built-in exclusions (loopback, private, link-local, multicast, broadcast, unspecified, `198.18.0.0/15`, `100.64.0.0/10`, etc.) are always emitted before capture rules; loopback, the listener, upstream proxy address/port, and `exclude_*` entries are bypassed.

Key sections:

```toml
[listener]
address = "127.0.0.1:17890"       # loopback only; IPv6 uses [::1]:same-port unless set
max_connections = 4096

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"        # HTTP CONNECT proxy
connect_timeout_ms = 3000
response_timeout_ms = 3000
max_response_bytes = 8192

[firewall]
enabled = true
table = "shadowpass"               # owned table, comment managed-by=shadowpass
chain = "output"
priority = "auto"                  # runtime-probed; or fixed integer > derived lower bound (see firewall check)
capture_protocols = ["tcp"]
capture_ports = [18080, 18444]
capture_cidrs = []
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 1000          # direct connect timeout
client_hello_timeout_ms = 800
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 1000
max_early_data_bytes = 65536

[cache]
enabled = true
max_entries = 1024
reset_ttl_seconds = 300
timeout_ttl_seconds = 60

[logging]
level = "info"
log_targets = false                # opt in to connection addresses and debug SNI

[control]
socket_path = "/run/shadowpass/control.sock"

[limits]
relay_idle_timeout_ms = 0          # 0 disables idle timeout
```

Config validation rejects non-loopback addresses in `[listener]`, port conflicts (including `capture_ports` containing the upstream proxy port), unsupported upstream kinds/auth, DNS port 53 capture, non-TCP protocols, invalid table/chain names, and unsafe timeouts/limits. `priority = "auto"` probes the host ruleset at runtime: it scans output-hook chains across nft families and legacy iptables, derives a dynamic lower bound (kernel nat floor `-200`, raised to the highest negative non-Mihomo output `route`/mangle chain priority such as `-150`, and to `-100` when legacy nat OUTPUT has custom rules), avoids all occupied output priorities, and selects a value earlier than any identified Mihomo chain. Negative-priority non-route `filter` chains are **not** included in the lower-bound scan; this boundary is reported by `firewall check` as `priority_lower_bound_scope`. If no safe value exists, startup fails with diagnostics instead of guessing; `firewall check` is read-only and prints the derived lower bound, its scope and the chosen priority.

Connection logging is off by default. To enable it manually, set `log_targets = true` under `[logging]` and restart the daemon (`sudo systemctl restart shadowpass` for systemd). At `info` level, each redirected connection emits one `intercepted TCP connection` event with `ingress` (`local` or `gateway`), `src_ip`, `src_port`, `dst_ip` and `dst_port`. The destination is the original endpoint before redirection. The event contains neither payloads nor connection outcomes. At `debug` or `trace` level the same option also enables TLS SNI logging. Set `log_targets = false` and restart after troubleshooting.

### Optional IPv4 gateway

To intercept downstream TCP connections, route the clients through this Linux host and add the following section to the configuration. Replace `lan0`, the source subnet and the listener address with your LAN settings. Use the interface's primary IPv4 address and a free TCP port. A `/32` limits interception to one client. Omit the section to keep capture local to the host.

```toml
[gateway]
interface = "lan0"
source = "10.77.0.0/24"
address = "10.77.0.1:27891"
probe_ports = [80, 443, 7824, 8080, 993]
connect_ports = []
```

The gateway inherits `firewall.capture_ports` and adds both optional port lists. To capture exactly these five ports downstream and only HTTPS locally, set `capture_ports = [443]` in the existing `[firewall]` section. Keep `firewall.enabled = true` and `capture_ports` nonempty.

- `probe_ports` try direct first and ignore ordinary failure entries. ShadowPass can retry a replayable TLS ClientHello through CONNECT. It never replays application data. If the direct upstream resets after receiving the initial application data and before any reply, ShadowPass closes that connection and caches `gateway_reset` when caching is enabled. New gateway connections to the same IP and port use CONNECT until `cache.reset_ttl_seconds` expires or CONNECT fails. This entry does not affect local traffic.
- `connect_ports` go straight to the upstream HTTP CONNECT proxy. For example, move `7824` from `probe_ports` to `connect_ports` if that service needs an immediate tunnel. The two lists must be disjoint.
- Inherited ports outside both lists use the usual failure cache. The lists do not change local OUTPUT rules.

The `prerouting` NAT chain runs at priority `-101`. It matches the LAN interface and IPv4 source, skips router-local destinations and respects destination CIDRs and port exclusions. UID exclusions apply only to OUTPUT. Allow redirected connections to the device-bound listener in the host input firewall. The listener checks the source subnet again. Gateway mode does not intercept IPv6, UDP or DNS.

Before changing the managed rules, stop the daemon with its old configuration so it can remove the old table. Validate the new file with `check-config`, start the daemon and inspect `sudo nft list chain inet shadowpass prerouting` while a client connects. Substitute your table name if needed.

## Running

Validate configuration (no firewall/network changes):

```sh
shadowpass --config /etc/shadowpass/config.toml check-config
```

Run the daemon in the foreground:

```sh
sudo shadowpass --config /etc/shadowpass/config.toml run
```

On startup with `firewall.enabled = true`, the daemon first ensures the control socket directory (0750), acquires a non-blocking exclusive `flock` on `<control_socket>.lock`, binds the control socket listener (socket mode 0600), both loopback TCP listeners and the optional gateway listener synchronously, then probes `SO_MARK` capability (failing closed with an ERROR log if unavailable) and installs its owned nftables table via one atomic `nft -f -` batch, writing the selected priority to logs/status. Failures during lock, control/listener bind, or config validation exit nonzero with a logged error before any firewall mutation. On SIGTERM/SIGINT it drains connections, removes only its own table after ownership/structure validation, and removes the control socket (the flock is released when the lock fd closes); a foreign table with the configured name is never deleted or overwritten. A second daemon with the same config is rejected while the first keeps running and keeping its table.

### CLI commands

```sh
shadowpass --config /etc/shadowpass/config.toml status
shadowpass --config /etc/shadowpass/config.toml stats
shadowpass --config /etc/shadowpass/config.toml cache list
shadowpass --config /etc/shadowpass/config.toml cache flush
shadowpass --config /etc/shadowpass/config.toml firewall check
shadowpass --config /etc/shadowpass/config.toml firewall install
shadowpass --config /etc/shadowpass/config.toml firewall remove
```

- `status`, `stats`, `cache list`, and `cache flush` talk to the running daemon's Unix control socket and output JSON.
- `firewall check` is read-only and reports ownership, planned/current priority, occupied output priorities, legacy iptables usage, the derived lower-bound scope (`priority_lower_bound_scope`: negative route chains only; negative non-route filter chains are not raised), and any error/unsafe condition. It does not modify nftables or Mihomo.
- `firewall install`/`remove` create or remove only the owned table with the configured ownership comment; `install` probes priority, refuses foreign tables, and applies an atomic batch; `remove` is ownership-checked and safe when the table is absent.

## Firewall / nftables lifecycle

- The table is `inet <table>` (default `shadowpass`) with comment `managed-by=shadowpass`. Only this table is managed; the daemon never flushes the global ruleset.
- Before replacing or deleting an owned table, the daemon validates its structure (the configured OUTPUT chain and optional PREROUTING chain, their NAT hooks, accept policies, priorities and exact rule sequences after CIDR normalization). External chains/rules, policy/type/hook/priority changes or rule drift produce a structure-mismatch refusal with diagnostics; the table is left untouched. The expected OUTPUT priority is always derived (fixed config value, or auto resolution ignoring the owned table itself) and checked on **both** remove and install/replace paths; a drifted owned table (for example priority `-100` changed externally to `-99`) is refused by `firewall remove` and `firewall install` with the expected/actual priority in the error, leaving the table byte-for-byte unchanged (e2e case 15).
- OUTPUT starts with an anti-loop rule: `meta mark 0x5350 counter return` (matches `SO_MARK` set on all daemon upstream sockets). Then UID exclusions, built-in exclusions, custom exclusions, listener/upstream returns, and capture redirect rules to the loopback listener. **Production prerequisite for external proxies**: SO_MARK only covers the daemon's own sockets; an external upstream proxy (e.g. Mihomo) must run under its own UID and that UID must be listed in `firewall.exclude_uids` so proxy node connections emit `meta skuid <uid> counter return` before capture rules and are never redirected back into the listener. This is proven by e2e case 17 (proxy outbound to a captured target is excluded; accepted delta 1, single CONNECT) and a bounded negative proof (without UID exclusion accepted delta 2, would fail case 17). cgroup exclusion is not implemented.
- Installation/replacement uses a single atomic batch (`delete table` + adds when replacing an owned table, or add-only when missing); read-back verifies ownership, chain priority and the expected rule descriptor sequence. If read-back verification fails, the daemon rolls back by deleting the table it just installed and reports the compound error. On daemon shutdown the table is removed only after structure validation; `deploy/shadowpass.service` also has an ownership/structure-checked `ExecStopPost` best-effort cleanup for abnormal exits.
- Capture defaults to none; UDP, DNS (port 53), fallback listener traffic, self listener port and the upstream proxy connection are never captured.

## Run with podman

Build the image and run the rootless isolated smoke test (no host network/nftables changes):

```sh
podman build -f deploy/Containerfile -t shadowpass:local .
bash scripts/podman-e2e.sh
```

The `runtime` stage (default build target) contains `/usr/bin/shadowpass`, `/usr/bin/sp-mock`, `/etc/shadowpass/config.toml` and `nftables`; the `e2e` stage adds `curl`/`python3`/`iproute2` and the in-container scenario. The script runs a `--network=none --cap-add=NET_ADMIN` container with mock origins, the `sp-mock` HTTP CONNECT proxy and the daemon, drives plain `curl` (no `--proxy`) against captured direct/fallback ports, asserts the `inet shadowpass` table, stats deltas and fallback path, and compares read-only host `ip rule`/route/link/addr (and `nft list ruleset` when readable) snapshots before and after. It exits 77 (SKIP) when podman or a working OCI runtime cannot create a container.

**Reference-host note**: the plain `bash scripts/podman-e2e.sh` invocation on the reference host is an honest SKIP (RC=77: the image builds, then the runtime probe fails under the host's crun 1.14.4). The passing container run requires an explicit `SP_PODMAN_RUNTIME` override pointing at a documented crun 1.21 binary (source, sha256 and architecture in `deploy/podman.md`). The passing run reports `SUMMARY pass=32 fail=0`, `host-state-unchanged` and `PODMAN_E2E OK host_checks=4 container_pass=32 container_fail=0`; see `deploy/podman.md` and `experiments/evidence/podman-e2e.log`.

Transparent interception of **host** traffic requires rootful podman: a rootless container with `--network=host` lacks `CAP_NET_ADMIN` in the host network namespace. Rootless and rootful podman use separate image stores by default, so prepare the host config and put the image in rootful storage before starting the container:

```sh
sudo install -Dm0644 config/shadowpass.example.toml /etc/shadowpass/config.toml
sudo podman build -f deploy/Containerfile -t shadowpass:local .
# or reuse the rootless build: podman save shadowpass:local | sudo podman load
sudo podman run -d --name shadowpass --network=host --cap-add=NET_ADMIN \
  --security-opt no-new-privileges \
  -v /etc/shadowpass/config.toml:/etc/shadowpass/config.toml:ro \
  --tmpfs /run/shadowpass:rw,mode=0750 \
  shadowpass:local run
```

`meta skuid` rules match host UIDs in the host network namespace, so put the external proxy's host UID in `firewall.exclude_uids`. Host capture and live Mihomo coexistence are not exercised by the test script; see `deploy/podman.md` for the `/run/shadowpass` control-socket options, `shadowpass status`/`stats` access, the nftables 1.1.x (Debian trixie) requirement for JSON table comments, the rootful/rootless image-store caveat, and untested items.

## Troubleshooting

- **`check-config` fails**: read the validation error; check that `[listener]` uses loopback and `[gateway]` uses the LAN address, ports do not conflict (including capture ports vs listener/upstream), `capture_ports` are set when firewall is enabled (and contains neither port 0, 53, listener nor upstream), and no unsupported keys/auth/protocols are used.
- **Daemon exits with SO_MARK/capability error**: run with `CAP_NET_ADMIN` (see systemd unit), or set `firewall.enabled = false` for local mock/unit testing without interception. Unprivileged module/mock tests intentionally do not require the mark.
- **`firewall check` reports foreign table, structure drift, or unsafe priority**: another table named `shadowpass` exists without the ownership comment, the owned table's chain/priority/rules do not match the expected structure, or no free output priority exists earlier than Mihomo / after the derived lower bound (host route/mangle chains, legacy nat). Choose a safe fixed priority only after checking `nft list ruleset`, or stop/rename the conflicting table; never flush the global ruleset. Owned-table structure drift is refused on both install/replace and remove, leaving the table untouched.
- **Traffic is not intercepted**: verify `firewall.enabled = true`, the destination port is in `firewall.capture_ports` or a matching gateway port list, `capture_cidrs` (if non-empty) contains the destination, and destination is not loopback/private/link-local/excluded. Use `firewall check`, `status`, `stats`, and `nft list table inet shadowpass`.
- **HTTPS/TLS connections**: stage 1 does not decrypt TLS. The parser only inspects the ClientHello to apply safe fallback rules; SNI is only logged/cache-auxiliary and is redacted unless `log_targets = true`.
- **Fallback fails fast / proxy outbound loop**: 407 is reported as authentication unsupported (upstream auth is intentionally unsupported); non-200 statuses are logged (sanitized reason) and counted in stats. Daemon own sockets bypass capture via `SO_MARK 0x5350`; an external proxy's outbound node connections are a separate process and must be excluded via `firewall.exclude_uids` containing the proxy's running UID (verify with `firewall check`/`nft list chain inet shadowpass output`); otherwise captured targets can cause fallback CONNECT recursion. E2e case 17 covers this path and the harness raises the mock origin listen backlog to 512 so concurrent case 13 traffic cannot overflow accept queues.
- **Latency/stats fields**: `stats` includes `direct_connect_latency`, `fallback_connect_latency`, `tls_handshake_latency`, `ttfb_latency`, `relay_duration_latency` histograms (µs bucket bounds, buckets, count, sum_us, avg_us) alongside existing counters. `tls_handshake_latency` measures session start to first server byte for TLS sessions (the same instant as TLS TTFB for the direct path), not pure TLS protocol handshake completion. Use `shadowpass stats | jq '.stats'`.
- **Concurrency/limits**: `max_connections` bounds active sessions (default 4096); excess accepts are rejected and counted. On localhost/veth benchmarks, high 500-concurrency runs hit daemon-side fallback HTTP CONNECT response timeouts under the single-process mock proxy (`http_connect_timeouts`/`fallback_failures` match client resets; proxy bytes remain exact for completed tunnels). See `docs/PERFORMANCE-REPORT.md` for measurements, target misses, side analysis and next-step suggestions; `docs/SELF-REVIEW.md` for known caveats.

## Mihomo integration notes

- shadowpass does not modify, configure, or require Mihomo. It only reads the active nftables/legacy-iptables ruleset to choose a safe output priority earlier than detected Mihomo chains and refuses unsafe conflicts at startup.
- A typical layout points shadowpass's `[upstream] address` at Mihomo's existing HTTP CONNECT listener (for example a loopback port), while shadowpass captures only the explicit TCP ports/CIDRs it should handle. Ensure the upstream address/port is excluded from capture (the daemon does this automatically), Mihomo runs under a dedicated UID listed in `firewall.exclude_uids` so its own node connections bypass capture (required production anti-loop rule; SO_MARK only tags daemon sockets), and Mihomo's own chains are detected by the priority probe. Confirm with `shadowpass firewall check` and inspect `nft list chain inet shadowpass output` for `meta skuid <mihomo-uid> ... return` before enabling traffic.
- Live Mihomo coexistence was **not tested** in this environment (Mihomo not installed); each deployment should verify with `shadowpass firewall check` before enabling the service. Captured upstream/UDP/DNS/Mihomo fallback-listener behavior is out of scope for stage 1.

## Testing and performance

```sh
# Module unit + integration tests (no root required)
cargo test --workspace
cargo test --workspace --release

# Gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --workspace --release

# Netns end-to-end (rootless unshare -Urn; creates/destroys its own namespace, veth, tables, processes)
bash scripts/e2e-netns.sh

# Isolated podman smoke test (rootless; --network=none, host state snapshotted read-only)
bash scripts/podman-e2e.sh

# Performance harness (release binaries; local netns/veth topology; results JSON under ~/.cache/shadowpass/)
bash scripts/perf-netns.sh --repeats 3 --latency-samples 30 --bulk-seconds 1.0 --conn-seconds 1.0 --concurrency 1,10,100,500
```

The e2e script exits 77 (SKIP) if `unshare -Urn` is unavailable; module, mock integration and CLI/firewall tests still pass without root. Live UID exclusion runs when `/etc/subuid` provides a range and `setpriv` plus `unshare --user --map-users` with a second UID are available: e2e case 16 maps UID 1000 for excluded-UID real traffic and case 17 runs the mock proxy itself as UID 1000 to prove fallback proxy outbound to a captured target is not re-captured; both skip conditionally with the real environment reason only when that mapping is unavailable. The reference release e2e run reports 17 cases + 2 cleanup = `PASS=19 FAIL=0 SKIP_OPTIONAL=2` (Mihomo absent, cgroup unimplemented), verified 5/5 times consecutively (`experiments/evidence/e2e-stability.log`); a bounded negative run with proxy exclusion disabled yields accepted delta 2 and fails case 17's strict delta-1 assertion (`experiments/evidence/e2e-negative-proxy-exclusion.log`). Case 13 previously flaked under concurrency because mock origin backlog was 5 and unexcluded proxy outbound recursed; fixed by backlog 512 and proxy UID exclusion. `cargo machete` is not installed on the reference host and is reported as skipped (not passed). See `docs/TEST-REPORT.md` for the full matrix (currently 119 tests), and `docs/PERFORMANCE-REPORT.md` for measured throughput/latency targets, honest misses (direct ≥90% baseline not met at conc 1/500 in the final run), overhead and next-step suggestions; perf was not rerun in round 4 because relay behavior did not change.

The podman smoke test uses rootless podman with a private `--network=none` container and locks nothing on the host; it exits 77 (SKIP) if podman is absent or the host OCI runtime cannot create a container (a distribution crun 1.14.4 relative-mount bug was seen; `SP_PODMAN_RUNTIME` selects a working crun). The reference run with rootless podman 5.2.5 and a crun 1.21 runtime override reports `SUMMARY pass=32 fail=0`, `host-state-unchanged` and `PODMAN_E2E OK host_checks=4 container_pass=32 container_fail=0` (`experiments/evidence/podman-e2e.log`); host transparent capture via rootful podman was not run and is documented only.
