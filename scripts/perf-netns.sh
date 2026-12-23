#!/usr/bin/env bash
# Performance harness for shadowpass phase 1.
# All network setup happens inside a rootless user+net namespace (unshare -Urn).
# It never modifies host routes, nftables, or host processes.
set -u

if [[ "${SP_PERF_INSIDE:-0}" != "1" ]]; then
    if ! command -v unshare >/dev/null 2>&1 || ! unshare -Urn true 2>/dev/null; then
        echo "SKIP: unshare -Urn is not available" >&2
        exit 77
    fi
    BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
    exec unshare -Urn env SP_PERF_INSIDE=1 BASE_DIR="$BASE_DIR" PERF_OUT="${PERF_OUT:-$HOME/.cache/shadowpass/perf-results.json}" bash "$0" "$@"
fi

set -e
ROOT="$BASE_DIR"
SP_BIN="${SP_BIN:-$ROOT/target/release/shadowpass}"
SP_MOCK="${SP_MOCK:-$ROOT/target/release/sp-mock}"
WORK="${PERF_WORK:-$HOME/.cache/shadowpass-perf-$$}"
RESULTS_OUT="${PERF_OUT:-$HOME/.cache/shadowpass-perf-results.json}"
mkdir -p "$WORK" "$(dirname "$RESULTS_OUT")"

PIDS=()
PEER=""
cleanup() {
    rc=$?
    set +e
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do kill "$pid" 2>/dev/null; done
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do wait "$pid" 2>/dev/null; done
    if [[ -n "$PEER" ]]; then kill "$PEER" 2>/dev/null; wait "$PEER" 2>/dev/null; fi
    nft delete table inet shadowpass 2>/dev/null
    if [[ "${PERF_KEEP_WORK:-0}" != "1" ]]; then
        rm -rf "$WORK" 2>/dev/null || rm -rf "$WORK" 2>/dev/null || true
    else
        echo "kept work dir: $WORK" >&2
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

for tool in ip nft python3 nsenter unshare; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool"; exit 1; }
done
[[ -x "$SP_BIN" && -x "$SP_MOCK" ]] || { echo "missing binaries: $SP_BIN $SP_MOCK"; exit 1; }

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

ip link set lo up
# Inside the rootless netns these settings are isolated from the host.
sysctl -qw net.ipv4.ip_local_port_range="1024 65535" 2>/dev/null || true
sysctl -qw net.ipv4.tcp_tw_reuse=1 2>/dev/null || true
ip link add v0 type veth peer name v1
ip addr add 198.51.100.1/24 dev v0
ip link set v0 up

unshare -n sleep 600 &
PEER=$!
sleep 0.2
ns() { nsenter -t "$PEER" -n --no-fork -- "$@"; }
ns ip link set lo up
ip link set v1 netns "$PEER"
ns ip link set v1 up
ns ip addr add 198.51.100.2/24 dev v1
ns ip addr add 198.51.100.10/32 dev v1
ns ip addr add 198.51.100.20/32 dev v1
ns ip addr add 198.51.100.30/32 dev v1

start_origin() {
    local name="$1" listen="$2" mode="$3"
    nsenter -t "$PEER" -n --no-fork -- "$SP_MOCK" origin --listen "$listen" --mode "$mode" \
        --stats-file "$WORK/$name.stats.json" --ready-file "$WORK/$name.ready" \
        >"$WORK/$name.log" 2>&1 &
    PIDS+=($!)
}
start_http() {
    local name="$1" listen="$2"
    nsenter -t "$PEER" -n --no-fork -- python3 "$ROOT/scripts/mock_http_origin.py" --listen "$listen" --body PERF_OK \
        --stats-file "$WORK/$name.stats.json" --ready-file "$WORK/$name.ready" \
        >"$WORK/$name.log" 2>&1 &
    PIDS+=($!)
}

# Direct origins (captured target ports 18080/18081/18444).
start_origin origin_direct 198.51.100.10:18080 echo
start_http http_direct 198.51.100.10:18081
start_origin tls_direct 198.51.100.10:18444 tls-http
# Fallback origins on ports NOT in capture_ports (18082/18083/18445).
start_origin origin_fallback 198.51.100.20:18082 echo
start_http http_fallback 198.51.100.20:18083
start_origin tls_fallback 198.51.100.20:18445 tls-http

"$SP_MOCK" proxy --listen 127.0.0.1:17891 --mode ok \
    --map 198.51.100.30:18080=198.51.100.20:18082 \
    --map 198.51.100.30:18081=198.51.100.20:18083 \
    --map 198.51.100.30:18444=198.51.100.20:18445 \
    --stats-file "$WORK/proxy.stats.json" --ready-file "$WORK/proxy.ready" \
    >"$WORK/proxy.log" 2>&1 &
PIDS+=($!)

for f in origin_direct http_direct tls_direct origin_fallback http_fallback tls_fallback proxy; do
    for _ in $(seq 1 100); do
        [[ -s "$WORK/$f.ready" ]] && break
        sleep 0.05
    done
    [[ -s "$WORK/$f.ready" ]] || { echo "mock not ready: $f"; cat "$WORK/$f.log" 2>/dev/null; exit 1; }
done

write_config() {
    local path="$1" cache_enabled="$2"
    cat >"$path" <<EOF
[listener]
address = "127.0.0.1:17890"
max_connections = 4096

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 500
response_timeout_ms = 1500
max_response_bytes = 4096

[firewall]
enabled = true
table = "shadowpass"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = [18080, 18081, 18444]
capture_cidrs = ["198.51.100.0/24"]
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 5000
client_hello_timeout_ms = 1000
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 2000
max_early_data_bytes = 4096

[cache]
enabled = $cache_enabled
max_entries = 256
reset_ttl_seconds = 60
timeout_ttl_seconds = 60

[logging]
level = "info"
log_targets = false

[control]
socket_path = "$WORK/control.sock"
EOF
}
write_config "$WORK/config-cache.toml" true
write_config "$WORK/config-nocache.toml" false

export PATH="$HOME/.cargo/bin:$PATH"
python3 "$ROOT/scripts/perf_bench.py" \
    --out "$WORK/perf-results.json" \
    --work "$WORK" \
    --bin "$SP_BIN" \
    --config-cache "$WORK/config-cache.toml" \
    --config-nocache "$WORK/config-nocache.toml" \
    --proxy-stats "$WORK/proxy.stats.json" \
    --origin-direct "$WORK/origin_direct.stats.json" \
    --origin-fallback "$WORK/origin_fallback.stats.json" \
    --http-direct "$WORK/http_direct.stats.json" \
    --http-fallback "$WORK/http_fallback.stats.json" \
    --tls-direct "$WORK/tls_direct.stats.json" \
    --tls-fallback "$WORK/tls_fallback.stats.json" \
    "$@"

cp "$WORK/perf-results.json" "$RESULTS_OUT"
echo "PERF RESULTS: $RESULTS_OUT"
