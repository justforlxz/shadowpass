# shadowpass

`shadowpass` is a small transparent TCP smart-proxy daemon for Linux. It intercepts only the TCP ports/CIDRs you explicitly configure with an nftables `inet` table, probes the original destination directly, and falls back to an HTTP CONNECT upstream proxy when direct access fails within the documented safe replay rules.

The implementation is intentionally narrow for stage 1: no TLS MITM, no local CA, no DNS service or hijacking, no UDP/QUIC/HTTP3 capture, and no general rule engine. Linux is the only supported platform.

## Repository layout

- `src/` — Rust implementation (`config`, `cli`, `firewall`, `platform/linux`, `transparent`, `tls`, `session`, `upstream`, `relay`, `cache`, `observability`, `control`, `runtime`, `mock`).
- `src/bin/sp-mock.rs` — independent mock HTTP CONNECT proxy and mock origin used by tests (does not depend on Mihomo).
- `tests/integration.rs` — module integration tests against the mocks.
- `scripts/` — netns end-to-end script, performance harness, Python mock helpers, TLS/HTTP probes.
- `deploy/shadowpass.service` — hardened systemd unit.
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
priority = "auto"                  # runtime-probed; or fixed integer > -150 and < 0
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
log_targets = false                # default redacts target/SNI in logs

[control]
socket_path = "/run/shadowpass/control.sock"

[limits]
relay_idle_timeout_ms = 0          # 0 disables idle timeout
```

Config validation rejects non-loopback listeners, port conflicts, unsupported upstream kinds/auth, DNS port 53 capture, non-TCP protocols, invalid table/chain names, and unsafe timeouts/limits. `priority = "auto"` probes the host ruleset at runtime: it scans output-hook chains across nft families and legacy iptables, requires a value above the kernel nat lower bound (`> -200`) and after host mangle OUTPUT (`> -150`), avoids all occupied output priorities, and selects a value earlier than any identified Mihomo chain; if no safe value exists, startup fails with diagnostics instead of guessing.

## Running

Validate configuration (no firewall/network changes):

```sh
shadowpass --config /etc/shadowpass/config.toml check-config
```

Run the daemon in the foreground:

```sh
sudo shadowpass --config /etc/shadowpass/config.toml run
```

On startup with `firewall.enabled = true`, the daemon probes `SO_MARK` capability and fails closed if unavailable, installs its owned nftables table via one atomic `nft -f -` batch, and writes the selected priority to logs/status. On SIGTERM/SIGINT it drains connections, removes only its own table (ownership comment checked), and removes the control socket. A foreign table with the configured name is never deleted or overwritten.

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
- `firewall check` is read-only and reports ownership, planned/current priority, occupied output priorities, legacy iptables usage, and any error/unsafe condition. It does not modify nftables or Mihomo.
- `firewall install`/`remove` create or remove only the owned table with the configured ownership comment; `install` probes priority, refuses foreign tables, and applies an atomic batch; `remove` is ownership-checked and safe when the table is absent.

## Firewall / nftables lifecycle

- The table is `inet <table>` (default `shadowpass`) with comment `managed-by=shadowpass`. Only this table is managed; the daemon never flushes the global ruleset.
- First rule is anti-loop: `meta mark 0x5350 counter return` (matches `SO_MARK` set on all daemon upstream sockets). Then UID exclusions, built-in exclusions, custom exclusions, listener/upstream returns, and capture redirect rules to the loopback listener.
- Installation/replacement uses a single atomic batch (`delete table` + adds when replacing an owned table, or add-only when missing); read-back verifies ownership and chain priority. On daemon shutdown the table is removed; `deploy/shadowpass.service` also has an ownership-checked `ExecStopPost` best-effort cleanup for abnormal exits.
- Capture defaults to none; UDP, DNS (port 53), fallback listener traffic, and the upstream proxy connection are never captured.

## Troubleshooting

- **`check-config` fails**: read the validation error; ensure addresses are loopback, ports do not conflict, `capture_ports` are set when firewall is enabled, and no unsupported keys/auth/protocols are used.
- **Daemon exits with SO_MARK/capability error**: run with `CAP_NET_ADMIN` (see systemd unit), or set `firewall.enabled = false` for local mock/unit testing without interception. Unprivileged module/mock tests intentionally do not require the mark.
- **`firewall check` reports foreign table or unsafe priority**: another table named `shadowpass` exists without the ownership comment, or no free output priority exists earlier than Mihomo / after mangle OUTPUT. Choose a safe fixed priority only after checking `nft list ruleset`, or stop/rename the conflicting table; never flush the global ruleset.
- **Traffic is not intercepted**: verify `firewall.enabled = true`, `capture_ports` contains the destination port, `capture_cidrs` (if non-empty) contains the destination, and destination is not loopback/private/link-local/excluded. Use `firewall check`, `status`, `stats`, and `nft list table inet shadowpass`.
- **HTTPS/TLS connections**: stage 1 does not decrypt TLS. The parser only inspects the ClientHello to apply safe fallback rules; SNI is only logged/cache-auxiliary and is redacted unless `log_targets = true`.
- **Fallback fails fast**: 407 is reported as authentication unsupported (upstream auth is intentionally unsupported); non-200 statuses are reported in stats/logs; fallback never recurses back into the capture rules because upstream/proxy addresses and mark are excluded.
- **Concurrency/limits**: `max_connections` bounds active sessions (default 4096); excess accepts are rejected and counted. On localhost/veth benchmarks, high 500-concurrency runs showed occasional client resets in cached/fallback bulk groups; see `docs/PERFORMANCE-REPORT.md` and `docs/SELF-REVIEW.md`.

## Mihomo integration notes

- shadowpass does not modify, configure, or require Mihomo. It only reads the active nftables/legacy-iptables ruleset to choose a safe output priority earlier than detected Mihomo chains and refuses unsafe conflicts at startup.
- A typical layout points shadowpass's `[upstream] address` at Mihomo's existing HTTP CONNECT listener (for example a loopback port), while shadowpass captures only the explicit TCP ports/CIDRs it should handle. Ensure the upstream address/port is excluded from capture (the daemon does this automatically) and that Mihomo's own chains are detected by the priority probe.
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

# Performance harness (release binaries; local netns/veth topology; results JSON under ~/.cache/shadowpass/)
bash scripts/perf-netns.sh --repeats 3 --latency-samples 30 --bulk-seconds 1.0 --conn-seconds 1.0 --concurrency 1,10,100,500
```

The e2e script exits 77 (SKIP) if `unshare -Urn` is unavailable; module and mock integration tests still pass without root. `cargo machete` is not installed on the reference host and is reported as skipped. See `docs/TEST-REPORT.md` for the full matrix and exact results, and `docs/PERFORMANCE-REPORT.md` for measured throughput/latency targets and known misses.
