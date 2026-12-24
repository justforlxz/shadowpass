#!/usr/bin/env bash
# End-to-end tests for shadowpass inside a rootless user+network namespace.
# The host network, routing table and nftables ruleset are never touched.
#
# Topology:
#   root netns (client + shadowpass daemon + mock HTTP CONNECT proxy)
#     lo: listener 127.0.0.1:17890, upstream proxy 127.0.0.1:17891
#     veth0 198.51.100.1/24, 2001:db8:1::1/64
#   peer netns (origins, entered through `nsenter -n`)
#     veth1 198.51.100.2/24, 2001:db8:1::2/64
#     lo: 198.51.100.{10,20,30,99}, 2001:db8:1::{10,20,30}
set -uo pipefail

BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [[ "${SP_E2E_INSIDE:-}" != "1" ]]; then
    if ! command -v unshare >/dev/null 2>&1; then
        echo "SKIP: unshare not available"
        exit 77
    fi
    E2E_UID_MAP=0
    E2E_UID_SKIP_REASON=""
    E2E_ME_UID=$(id -u)
    E2E_ME_GID=$(id -g)
    E2E_SUBUID=""
    if [[ -r /etc/subuid ]]; then
        E2E_SUBUID=$(awk -F: -v u="$(id -un)" '$1==u {print $2; exit}' /etc/subuid)
    fi
    if [[ -z "${E2E_SUBUID:-}" ]]; then
        E2E_UID_SKIP_REASON="no /etc/subuid range for current user"
    elif ! command -v setpriv >/dev/null 2>&1; then
        E2E_UID_SKIP_REASON="setpriv is not available"
    elif unshare --user --map-users="0:$E2E_ME_UID:1" --map-users="1000:$E2E_SUBUID:1" \
        --map-groups="0:$E2E_ME_GID:1" --map-groups="1000:$E2E_SUBUID:1" --net true >/dev/null 2>&1; then
        E2E_UID_MAP=1
    else
        E2E_UID_SKIP_REASON="unshare --user --map-users with a second UID is unavailable"
    fi
    if (( E2E_UID_MAP == 1 )); then
        exec unshare --user --map-users="0:$E2E_ME_UID:1" --map-users="1000:$E2E_SUBUID:1" \
            --map-groups="0:$E2E_ME_GID:1" --map-groups="1000:$E2E_SUBUID:1" --net \
            env SP_E2E_INSIDE=1 SP_E2E_UID_MAP=1 SP_E2E_UID_SKIP_REASON="" BASE_DIR="$BASE_DIR" \
            bash "$0" "$@"
    fi
    if ! unshare -Urn true >/dev/null 2>&1; then
        echo "SKIP: rootless unshare -Urn unavailable (no user namespaces or CAP_SYS_ADMIN)"
        exit 77
    fi
    exec unshare -Urn env SP_E2E_INSIDE=1 SP_E2E_UID_MAP=0 \
        SP_E2E_UID_SKIP_REASON="$E2E_UID_SKIP_REASON" BASE_DIR="$BASE_DIR" bash "$0" "$@"
fi

unset http_proxy https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy || true

BIN_DIR="${SP_BIN_DIR:-target/release}"
SP_BIN="${SP_BIN:-$BASE_DIR/$BIN_DIR/shadowpass}"
SP_MOCK="${SP_MOCK:-$BASE_DIR/$BIN_DIR/sp-mock}"
if [[ ! -x "$SP_BIN" || ! -x "$SP_MOCK" ]]; then
    echo "error: $SP_BIN or $SP_MOCK not found; run cargo build --release (or set SP_BIN_DIR=target/debug)" >&2
    exit 1
fi
for tool in curl jq python3 nft ip nsenter timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool missing: $tool" >&2
        exit 1
    fi
done

WORK="${SP_E2E_WORK:-$HOME/.cache/shadowpass-e2e-$$}"
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"
chmod 0755 "$WORK"
PROXY_WORK="$WORK/proxy-uid"
mkdir -p "$PROXY_WORK"
chmod 0777 "$PROXY_WORK"
PROXY_MAIN="$PROXY_WORK/proxy_main.json"
PROXY_MAIN_READY="$PROXY_WORK/proxy_main.ready"
CFG="$WORK/config.toml"
CFG2="$WORK/config2.toml"
PIDS=()
PEER=""
DAEMON=""
PASS=0
FAIL=0
FAILED_NAMES=()
CASE_FAILED=0
CASE_NAME=""

die() {
    echo "FATAL: $*" >&2
    exit 1
}

cleanup() {
    local rc=$?
    set +e
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do
        kill "$pid" 2>/dev/null
    done
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do
        wait "$pid" 2>/dev/null
    done
    if [[ -n "$PEER" ]]; then
        kill "$PEER" 2>/dev/null
        wait "$PEER" 2>/dev/null
    fi
    nft delete table inet shadowpass 2>/dev/null
    nft delete table inet shadowpass2 2>/dev/null
    nft delete table inet shadowpass_drift 2>/dev/null
    if [[ "${SP_E2E_KEEP_WORK:-0}" != "1" ]]; then rm -rf "$WORK" 2>/dev/null || rm -rf "$WORK" 2>/dev/null || true; fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

case_fail() {
    echo "  detail: $*"
    CASE_FAILED=1
}
eq() {
    local label="$1" got="$2" want="$3"
    if [[ "$got" != "$want" ]]; then
        case_fail "$label: got='$got' want='$want'"
    fi
}
numeq() {
    local label="$1" got="$2" want="$3"
    if [[ "$got" != "$want" ]]; then
        case_fail "$label: got=$got want=$want"
    fi
}
numge() {
    local label="$1" got="$2" want="$3"
    if [[ -z "$got" ]] || (( got < want )); then
        case_fail "$label: got=$got want>=$want"
    fi
}
record_case() {
    if (( CASE_FAILED == 0 )); then
        echo "PASS $1"
        PASS=$((PASS + 1))
    else
        echo "FAIL $1"
        FAIL=$((FAIL + 1))
        FAILED_NAMES+=("$1")
    fi
}

wait_file() {
    local path="$1"
    for _ in $(seq 1 100); do
        if [[ -s "$path" ]]; then
            return 0
        fi
        sleep 0.05
    done
    return 1
}

# Start a process in the peer netns.
ns() {
    nsenter -t "$PEER" -n --no-fork -- "$@"
}

start_http_origin() {
    local name="$1" listen="$2" body="$3"
    nsenter -t "$PEER" -n --no-fork -- python3 "$BASE_DIR/scripts/mock_http_origin.py" --listen "$listen" \
        --body "$body" --stats-file "$WORK/$name.json" --ready-file "$WORK/$name.ready" \
        >"$WORK/$name.log" 2>&1 &
    PIDS+=($!)
    wait_file "$WORK/$name.ready" || die "http origin $name did not become ready"
}

start_root_http_origin() {
    local name="$1" listen="$2" body="$3"
    python3 "$BASE_DIR/scripts/mock_http_origin.py" --listen "$listen" \
        --body "$body" --stats-file "$WORK/$name.json" --ready-file "$WORK/$name.ready" \
        >"$WORK/$name.log" 2>&1 &
    PIDS+=($!)
    wait_file "$WORK/$name.ready" || die "root http origin $name did not become ready"
}

start_mock_origin() {
    local name="$1" listen="$2" mode="$3"
    shift 3
    nsenter -t "$PEER" -n --no-fork -- "$SP_MOCK" origin --mode "$mode" --listen "$listen" \
        --stats-file "$WORK/$name.json" --ready-file "$WORK/$name.ready" "$@" \
        >"$WORK/$name.log" 2>&1 &
    PIDS+=($!)
    wait_file "$WORK/$name.ready" || die "mock origin $name did not become ready"
}

wait_daemon() {
    local cfg="$1" out="$2"
    for _ in $(seq 1 120); do
        if "$SP_BIN" --config "$cfg" status >"$out" 2>/dev/null; then
            if jq -e '.ok == true' "$out" >/dev/null 2>&1; then
                return 0
            fi
        fi
        sleep 0.05
    done
    return 1
}

stats_field() {
    local cfg="$1" field="$2"
    "$SP_BIN" --config "$cfg" stats 2>/dev/null | jq -r ".stats.$field // 0"
}
main_stat() {
    stats_field "$CFG" "$1"
}
proxy_count() {
    local file="$1" target="${2:-}"
    if [[ ! -f "$file" ]]; then
        echo 0
        return
    fi
    if [[ -n "$target" ]]; then
        jq --arg t "$target" '[.requests[]? | select(.target == $t)] | length' "$file" 2>/dev/null || echo 0
    else
        jq -r '.connect_requests // 0' "$file" 2>/dev/null || echo 0
    fi
}
proxy_c2o() {
    local file="$1" target="$2"
    if [[ ! -f "$file" ]]; then
        echo 0
        return
    fi
    jq --arg t "$target" '[.requests[]? | select(.target == $t) | .client_to_origin_bytes] | add // 0' "$file" 2>/dev/null || echo 0
}
origin_field() {
    local file="$1" field="$2"
    if [[ ! -f "$file" ]]; then
        echo 0
        return
    fi
    jq -r ".$field // 0" "$file" 2>/dev/null || echo 0
}
o_field() {
    origin_field "$WORK/$1.json" "$2"
}
proxy_field() {
    local file="$1" field="$2"
    origin_field "$file" "$field"
}

sleep_short() {
    sleep 0.25
}

skuid_return_counter() {
    nft -j list table inet shadowpass 2>/dev/null | python3 -c '
import json
import sys
try:
    data = json.load(sys.stdin)
except Exception:
    print(0)
    raise SystemExit(0)
best = 0
for item in data.get("nftables", []):
    rule = item.get("rule")
    if not isinstance(rule, dict):
        continue
    exprs = rule.get("expr") or []
    has_skuid = any(
        isinstance(e, dict)
        and isinstance(e.get("match"), dict)
        and isinstance(e["match"].get("left"), dict)
        and isinstance(e["match"]["left"].get("meta"), dict)
        and e["match"]["left"]["meta"].get("key") == "skuid"
        and e["match"].get("right") == 1000
        for e in exprs
    )
    if not has_skuid:
        continue
    for e in exprs:
        if isinstance(e, dict) and isinstance(e.get("counter"), dict):
            best = max(best, int(e["counter"].get("packets", 0)))
print(best)
'
}

# --- namespace and network setup -------------------------------------------
ip link set lo up || die "root lo up"
ip addr add 10.0.0.1/32 dev lo || die "root lo 10.0.0.1"
unshare -n sleep 600 &
PEER=$!
sleep 0.2
kill -0 "$PEER" 2>/dev/null || die "peer netns holder did not start"
ip link add v0 type veth peer name v1 || die "veth add"
ip link set v1 netns "$PEER" || die "move v1 into peer netns"
ip link set v0 up || die "v0 up"
ip addr add 198.51.100.1/24 dev v0 || die "v0 v4 addr"
ip -6 addr add 2001:db8:1::1/64 dev v0 nodad || die "v0 v6 addr"
ns ip link set lo up || die "peer lo up"
ns ip link set v1 up || die "peer v1 up"
ns ip addr add 198.51.100.2/24 dev v1 || die "peer v1 v4 addr"
ns ip -6 addr add 2001:db8:1::2/64 dev v1 nodad || die "peer v1 v6 addr"
for addr in 198.51.100.10 198.51.100.20 198.51.100.30 198.51.100.99; do
    ns ip addr add "$addr/32" dev lo || die "peer lo $addr"
done
for addr in 2001:db8:1::10 2001:db8:1::20 2001:db8:1::30; do
    ns ip -6 addr add "$addr/64" dev v1 nodad || die "peer v1 $addr"
done

# --- origins in the peer netns ---------------------------------------------
start_http_origin http_direct "198.51.100.10:18080" DIRECT_OK
start_http_origin http_v6_direct "[2001:db8:1::10]:18080" V6DIRECT_OK
start_http_origin http_fallback "198.51.100.20:18081" FALLBACK_OK
start_http_origin http_v6_fallback "[2001:db8:1::20]:18081" V6FALLBACK_OK
start_http_origin http_bypass_cidr "198.51.100.99:18080" BYPASS_OK
start_http_origin http_bypass_port "198.51.100.10:18084" BYPORT_OK
start_http_origin http_direct_only "198.51.100.10:18089" EXTRA_OK
start_http_origin http_proxy_target "198.51.100.20:18080" PROXY_TARGET_OK

start_mock_origin rst_ch_18443 "198.51.100.10:18443" rst-after-ch
for port in 18445 18446 18447 18448 18449; do
    start_mock_origin "rst_ch_$port" "198.51.100.10:$port" rst-after-ch
done
start_mock_origin rst_domain_a "198.51.100.10:18451" rst-after-ch
start_mock_origin rst_domain_b "198.51.100.30:18452" rst-after-ch
start_mock_origin tls_http "198.51.100.20:18444" tls-http
start_mock_origin direct_firstbyte "198.51.100.10:18082" rst-after-first --first-byte 90 --rst-delay-ms 150
start_mock_origin direct_nontls_rst "198.51.100.10:18083" rst-after-first --first-byte 90 --rst-delay-ms 100
start_mock_origin echo_half "198.51.100.10:18088" echo
start_mock_origin http_rst_before_first_get "198.51.100.30:18095" rst-before-first-byte
start_mock_origin http_rst_before_first_post "198.51.100.10:18096" rst-before-first-byte
start_mock_origin http_rst_negative "198.51.100.30:18097" rst-before-first-byte

# Root-netns origins used to prove loopback/private default exclusions.
start_root_http_origin http_loopback "127.0.0.1:18080" LOOPBACK_OK
start_root_http_origin http_private "10.0.0.1:18080" PRIVATE_OK

# --- mock proxies in the root netns ---------------------------------------
PROXY_CMD=("$SP_MOCK" proxy --listen 127.0.0.1:17891 --mode ok \
    --stats-file "$PROXY_MAIN" --ready-file "$PROXY_MAIN_READY" \
    --map 198.51.100.30:18080=198.51.100.20:18081 \
    --map 198.51.100.30:18086=198.51.100.20:18081 \
    --map 198.51.100.30:18087=198.51.100.20:18081 \
    --map 198.51.100.30:18091=198.51.100.20:18080 \
    --map 198.51.100.10:18443=198.51.100.20:18444 \
    --map 198.51.100.10:18445=198.51.100.20:18444 \
    --map 198.51.100.10:18446=198.51.100.20:18444 \
    --map 198.51.100.10:18447=198.51.100.20:18444 \
    --map 198.51.100.10:18448=198.51.100.20:18444 \
    --map 198.51.100.10:18449=198.51.100.20:18444 \
    --map 198.51.100.10:18451=198.51.100.20:18444 \
    --map 198.51.100.30:18452=198.51.100.20:18444 \
    --map 198.51.100.30:18095=198.51.100.20:18081 \
    --map 198.51.100.10:18096=198.51.100.20:18081 \
    --map 198.51.100.30:18097=198.51.100.20:18081 \
    "--map" "[2001:db8:1::30]:18080=[2001:db8:1::20]:18081")
if [[ "${SP_E2E_UID_MAP:-0}" == "1" && "${SP_E2E_NEGATIVE_PROXY_EXCLUDE:-0}" != "1" ]]; then
    # Production model: the external upstream (e.g. Mihomo) runs under its own
    # UID and exclude_uids makes its outbound connections bypass capture.
    setpriv --reuid=1000 --regid=1000 --clear-groups "${PROXY_CMD[@]}" >"$WORK/proxy_main.log" 2>&1 &
else
    "${PROXY_CMD[@]}" >"$WORK/proxy_main.log" 2>&1 &
fi
PROXY_PID=$!
PIDS+=($PROXY_PID)
wait_file "$PROXY_MAIN_READY" || die "main mock proxy did not become ready"

"$SP_MOCK" proxy --listen 127.0.0.1:17892 --mode status --status 403 \
    --stats-file "$WORK/proxy2.json" --ready-file "$WORK/proxy2.ready" \
    >"$WORK/proxy2.log" 2>&1 &
PIDS+=($!)
wait_file "$WORK/proxy2.ready" || die "403 mock proxy did not become ready"

# --- shadowpass configs and daemons ---------------------------------------
cat >"$CFG" <<EOF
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
capture_ports = [18080, 18082, 18083, 18084, 18085, 18086, 18087, 18088, 18089, 18091, 18095, 18096, 18443, 18445, 18446, 18447, 18448, 18449, 18451, 18452]
capture_cidrs = ["198.51.100.0/24", "2001:db8:1::/64", "127.0.0.0/8", "10.0.0.0/8"]
exclude_uids = [1000]
exclude_cidrs = ["198.51.100.99/32", "203.0.113.0/24"]
exclude_ports = [18084]

[probe]
connect_timeout_ms = 500
client_hello_timeout_ms = 400
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 500
max_early_data_bytes = 4096

[http]
max_header_bytes = 16384
replay_non_idempotent = false

[cache]
enabled = true
max_entries = 256
reset_ttl_seconds = 2
timeout_ttl_seconds = 2
persist_path = "$WORK/failures.jsonl"
history_max_entries = 256

[logging]
level = "info"
log_targets = false

[control]
socket_path = "$WORK/control/control.sock"
EOF

cat >"$CFG2" <<EOF
[listener]
address = "127.0.0.1:17895"
max_connections = 256

[upstream]
kind = "http-connect"
address = "127.0.0.1:17892"
connect_timeout_ms = 500
response_timeout_ms = 1500
max_response_bytes = 4096

[firewall]
enabled = true
table = "shadowpass2"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = [18085]
capture_cidrs = ["198.51.100.30/32"]
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 500
client_hello_timeout_ms = 400
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 500
max_early_data_bytes = 4096

[cache]
enabled = true
max_entries = 64
reset_ttl_seconds = 1
timeout_ttl_seconds = 1
persist_path = "$WORK/failures2.jsonl"

[logging]
level = "info"
log_targets = false

[control]
socket_path = "$WORK/control2/control2.sock"
EOF

cat >"$WORK/config3.toml" <<EOF
[listener]
address = "127.0.0.1:17896"
max_connections = 256

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 500
response_timeout_ms = 1500
max_response_bytes = 4096

[firewall]
enabled = true
table = "shadowpass_drift"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = [18097]
capture_cidrs = ["198.51.100.30/32"]
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 500
client_hello_timeout_ms = 400
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 500
max_early_data_bytes = 4096

[http]
max_header_bytes = 16384
replay_non_idempotent = true

[cache]
enabled = true
max_entries = 64
reset_ttl_seconds = 1
timeout_ttl_seconds = 1
persist_path = "$WORK/failures3.jsonl"

[logging]
level = "info"
log_targets = false

[control]
socket_path = "$WORK/control3/control3.sock"
EOF

"$SP_BIN" --config "$CFG" check-config >"$WORK/check_config.json" 2>"$WORK/check_config.err" \
    || die "check-config failed"
"$SP_BIN" --config "$CFG" run >"$WORK/daemon.log" 2>&1 &
DAEMON=$!
PIDS+=($!)
wait_daemon "$CFG" "$WORK/status.json" || die "main daemon did not become ready"
sleep 0.25

CH_LEN=$(python3 - "$BASE_DIR/scripts" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import raw_tls_probe
print(len(raw_tls_probe.client_hello("example.test")))
PY
)
sni_ch_len() {
    python3 - "$BASE_DIR/scripts" "$1" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import raw_tls_probe
print(len(raw_tls_probe.client_hello(sys.argv[2])))
PY
}
EARLY_RECORD_LEN=15
GET_LEN=$(printf 'GET / HTTP/1.0\r\nHost: example.test\r\nConnection: close\r\n\r\n' | wc -c | tr -d ' ')

# --- case 1: transparent capture by plain curl (no --proxy) ----------------
case1() {
    CASE_FAILED=0
    local acc0 direct0 accepted body
    acc0=$(main_stat accepted)
    direct0=$(main_stat direct_successes)
    body=$(curl -sS --max-time 3 "http://198.51.100.10:18080/case1")
    sleep_short
    eq "response body" "$body" "DIRECT_OK"
    numeq "accepted_delta" "$(( $(main_stat accepted) - acc0 ))" 1
    numeq "direct_successes_delta" "$(( $(main_stat direct_successes) - direct0 ))" 1
    numeq "proxy_connect_requests" "$(proxy_count "$PROXY_MAIN")" 0
    numeq "http_direct_requests" "$(origin_field "$WORK/http_direct.json" requests)" 1
    record_case "1 transparent-capture-plain-curl"
}

# --- case 2: direct success bypasses upstream proxy ------------------------
case2() {
    CASE_FAILED=0
    local direct0 body
    direct0=$(main_stat direct_successes)
    body=$(curl -sS --max-time 3 "http://198.51.100.10:18080/case2")
    sleep_short
    eq "response body" "$body" "DIRECT_OK"
    numeq "direct_successes_delta" "$(( $(main_stat direct_successes) - direct0 ))" 1
    numeq "proxy_connect_requests" "$(proxy_count "$PROXY_MAIN")" 0
    numeq "http_direct_requests" "$(origin_field "$WORK/http_direct.json" requests)" 2
    record_case "2 direct-success-no-proxy"
}

# --- case 3: TCP connect failure falls back through HTTP CONNECT -----------
case3() {
    CASE_FAILED=0
    local da0 dcf0 fa0 fs0 cr0 target="198.51.100.30:18080"
    local fb_req0 acc0 pc0 body
    da0=$(main_stat direct_attempts)
    dcf0=$(main_stat direct_connect_failures)
    fa0=$(main_stat fallback_attempts)
    fs0=$(main_stat fallback_successes)
    cr0=$(main_stat cache_records)
    acc0=$(main_stat accepted)
    fb_req0=$(origin_field "$WORK/http_fallback.json" requests)
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    body=$(curl -sS --max-time 3 "http://$target/case3")
    sleep_short
    eq "response body" "$body" "FALLBACK_OK"
    numeq "direct_attempts_delta" "$(( $(main_stat direct_attempts) - da0 ))" 1
    numeq "direct_connect_failures_delta" "$(( $(main_stat direct_connect_failures) - dcf0 ))" 1
    numeq "fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "fallback_successes_delta" "$(( $(main_stat fallback_successes) - fs0 ))" 1
    numeq "cache_records_delta" "$(( $(main_stat cache_records) - cr0 ))" 1
    numeq "accepted_delta" "$(( $(main_stat accepted) - acc0 ))" 1
    numeq "proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 1
    numeq "fallback_origin_requests_delta" "$(( $(origin_field "$WORK/http_fallback.json" requests) - fb_req0 ))" 1
    numge "proxy_target_c2o" "$(proxy_c2o "$PROXY_MAIN" "$target")" 1
    record_case "3 connect-failure-fallback"
}

# --- case 4: ClientHello then RST falls back once, business request once ---
case4() {
    CASE_FAILED=0
    local target="198.51.100.10:18443"
    local d_acc0 d_ch0 d_rst0 d_app0 f_acc0 f_ch0 f_appc0 f_appb0 pc0
    local fa0 tls0 fb0 pc1 d_ch d_f_ch
    d_acc0=$(o_field rst_ch_18443 accepted_connections)
    d_ch0=$(o_field rst_ch_18443 client_hello_bytes)
    d_rst0=$(o_field rst_ch_18443 rst_after_client_hello)
    d_app0=$(o_field rst_ch_18443 application_data_bytes)
    f_acc0=$(o_field tls_http accepted_connections)
    f_ch0=$(o_field tls_http client_hello_bytes)
    f_appc0=$(o_field tls_http application_data_chunks)
    f_appb0=$(o_field tls_http application_data_bytes)
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    fa0=$(main_stat fallback_attempts)
    tls0=$(main_stat tls_client_hello)
    fb0=$(main_stat fallback_successes)
    local out rc cmt0
    cmt0=$(main_stat first_byte_committed_direct)
    out=$(python3 "$BASE_DIR/scripts/tls_https_client.py" --target "$target" --path / --expect OK 2>&1)
    rc=$?
    if (( rc != 0 )); then
        case_fail "tls client rc=$rc output=$out"
    fi
    case_fail_if_no_ok=$(grep -c OK <<<"$out" || true)
    if (( case_fail_if_no_ok < 1 )); then
        case_fail "tls client did not get OK body: $out"
    fi
    sleep_short
    numeq "direct_accepted_delta" "$(( $(o_field rst_ch_18443 accepted_connections) - d_acc0 ))" 1
    numeq "direct_rst_after_ch_delta" "$(( $(o_field rst_ch_18443 rst_after_client_hello) - d_rst0 ))" 1
    d_ch=$(( $(o_field rst_ch_18443 client_hello_bytes) - d_ch0 ))
    d_f_ch=$(( $(o_field tls_http client_hello_bytes) - f_ch0 ))
    numge "direct_ch_bytes_delta" "$d_ch" 1
    numeq "fallback_ch_bytes_equals_direct" "$d_f_ch" "$d_ch"
    numeq "direct_app_bytes_delta" "$(( $(o_field rst_ch_18443 application_data_bytes) - d_app0 ))" 0
    numeq "fallback_accepted_delta" "$(( $(o_field tls_http accepted_connections) - f_acc0 ))" 1
    numge "fallback_app_chunks_delta" "$(( $(o_field tls_http application_data_chunks) - f_appc0 ))" 1
    numeq "fallback_get_bytes_delta" "$(( $(o_field tls_http application_data_bytes) - f_appb0 ))" "$GET_LEN"
    numeq "proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 1
    numeq "fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "tls_client_hello_delta" "$(( $(main_stat tls_client_hello) - tls0 ))" 1
    numeq "fallback_successes_delta" "$(( $(main_stat fallback_successes) - fb0 ))" 1
    numeq "first_byte_committed_direct_delta" "$(( $(main_stat first_byte_committed_direct) - cmt0 ))" 0
    record_case "4 client-hello-rst-fallback-once"
}

# --- case 5: ClientHello fragmentation 1/2/5/arbitrary --------------------
case5() {
    CASE_FAILED=0
    local spec port sizes target tag sni ch_len
    for spec in "18445:1" "18446:2" "18447:5" "18448:13,7,3,1"; do
        port="${spec%%:*}"
        sizes="${spec#*:}"
        target="198.51.100.10:$port"
        tag="rst_ch_$port"
        sni="fragment-$port.example.test"
        ch_len=$(sni_ch_len "$sni")
        local d_acc0 d_ch0 d_ch d_f_ch f_ch0 pc0 pc1 f_ch_delta
        d_acc0=$(o_field "$tag" accepted_connections)
        d_ch0=$(o_field "$tag" client_hello_bytes)
        f_ch0=$(o_field tls_http client_hello_bytes)
        pc0=$(proxy_count "$PROXY_MAIN" "$target")
        local rc=0
        python3 "$BASE_DIR/scripts/raw_tls_probe.py" --target "$target" --mode ch \
            --sni "$sni" --chunk-sizes "$sizes" --settle-ms 300 >"$WORK/raw_$port.out" 2>&1 || rc=$?
        if (( rc != 0 )); then
            case_fail "raw probe port $port rc=$rc: $(cat "$WORK/raw_$port.out")"
        fi
        sleep_short
        pc1=$(proxy_count "$PROXY_MAIN" "$target")
        d_ch=$(( $(o_field "$tag" client_hello_bytes) - d_ch0 ))
        d_f_ch=$(( $(o_field tls_http client_hello_bytes) - f_ch0 ))
        numeq "port=$port direct_accepted_delta" "$(( $(o_field "$tag" accepted_connections) - d_acc0 ))" 1
        numeq "port=$port direct_ch_bytes_delta" "$d_ch" "$ch_len"
        numeq "port=$port fallback_ch_bytes_delta" "$d_f_ch" "$ch_len"
        numeq "port=$port proxy_count_delta" "$(( pc1 - pc0 ))" 1
        numeq "port=$port proxy_c2o" "$(proxy_c2o "$PROXY_MAIN" "$target")" "$ch_len"
    done
    record_case "5 client-hello-fragmentation"
}

# --- case 6: trailing early TLS record buffered, sent once to final upstream
case6() {
    CASE_FAILED=0
    local target="198.51.100.10:18449"
    local sni="early.example.test"
    local ch_len
    local d_app0 f_ch0 pc0 c_buf0 c_exp0 c_dup0 fa0
    ch_len=$(sni_ch_len "$sni")
    d_app0=$(o_field rst_ch_18449 application_data_bytes)
    f_ch0=$(o_field tls_http client_hello_bytes)
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    c_buf0=$(main_stat early_data_buffered_connections)
    c_exp0=$(main_stat early_data_expanded)
    c_dup0=$(main_stat replay_duplicates_prevented)
    fa0=$(main_stat fallback_attempts)
    local rc=0
    python3 "$BASE_DIR/scripts/raw_tls_probe.py" --target "$target" --mode ch-early --sni "$sni" \
        --settle-ms 300 >"$WORK/raw_early.out" 2>&1 || rc=$?
    if (( rc != 0 )); then
        case_fail "raw early probe rc=$rc: $(cat "$WORK/raw_early.out")"
    fi
    sleep_short
    numeq "direct_app_bytes_delta" "$(( $(o_field rst_ch_18449 application_data_bytes) - d_app0 ))" 0
    numeq "fallback_ch_bytes_delta" "$(( $(o_field tls_http client_hello_bytes) - f_ch0 ))" "$ch_len"
    numeq "proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 1
    numeq "proxy_c2o_exact_once" "$(proxy_c2o "$PROXY_MAIN" "$target")" "$(( ch_len + EARLY_RECORD_LEN ))"
    numeq "early_data_buffered_delta" "$(( $(main_stat early_data_buffered_connections) - c_buf0 ))" 1
    numeq "early_data_expanded_delta" "$(( $(main_stat early_data_expanded) - c_exp0 ))" 1
    numeq "replay_duplicates_prevented_delta" "$(( $(main_stat replay_duplicates_prevented) - c_dup0 ))" 1
    numeq "fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    record_case "6 early-record-not-duplicated"
}

# --- case 7: server first byte then RST commits DIRECT, no fallback/replay -
case7() {
    CASE_FAILED=0
    local sni="direct-commit.example.test"
    local ch_len
    local d_acc0 d_ch0 d_rst0 d_app0 fb0 pc0 retry0 cmt0
    ch_len=$(sni_ch_len "$sni")
    d_acc0=$(o_field direct_firstbyte accepted_connections)
    d_ch0=$(o_field direct_firstbyte client_hello_bytes)
    d_rst0=$(o_field direct_firstbyte rst_after_first_byte)
    d_app0=$(o_field direct_firstbyte application_data_bytes)
    fb0=$(main_stat fallback_attempts)
    retry0=$(main_stat retry_allowed)
    cmt0=$(main_stat first_byte_committed_direct)
    pc0=$(proxy_count "$PROXY_MAIN")
    local out rc=0
    out=$(python3 "$BASE_DIR/scripts/raw_tls_probe.py" --target "198.51.100.10:18082" --mode ch --sni "$sni" --settle-ms 250 --read-first-byte 2>&1) || rc=$?
    sleep_short
    if (( rc != 0 )); then
        case_fail "raw tls probe rc=$rc output=$out"
    fi
    if ! grep -q 'first_byte=5a' <<<"$out"; then
        case_fail "client did not receive server first byte 0x5a: $out"
    fi
    numeq "direct_accepted_delta" "$(( $(o_field direct_firstbyte accepted_connections) - d_acc0 ))" 1
    numeq "direct_ch_bytes_delta" "$(( $(o_field direct_firstbyte client_hello_bytes) - d_ch0 ))" "$ch_len"
    numeq "direct_rst_after_first_byte_delta" "$(( $(o_field direct_firstbyte rst_after_first_byte) - d_rst0 ))" 1
    numeq "direct_app_bytes_delta" "$(( $(o_field direct_firstbyte application_data_bytes) - d_app0 ))" 0
    numeq "fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fb0 ))" 0
    numeq "retry_allowed_delta" "$(( $(main_stat retry_allowed) - retry0 ))" 0
    numeq "first_byte_committed_direct_delta" "$(( $(main_stat first_byte_committed_direct) - cmt0 ))" 1
    numeq "proxy_connect_total_delta" "$(( $(proxy_count "$PROXY_MAIN") - pc0 ))" 0
    record_case "7 first-byte-rst-no-fallback"
}

# --- case 8: non-TLS direct, connect-failure fallback, no replay after data
case8() {
    CASE_FAILED=0
    local body rc
    local acc0 direct0
    acc0=$(main_stat accepted)
    direct0=$(main_stat direct_successes)
    body=$(curl -sS --max-time 3 -X POST --data-binary "payload-xyz" "http://198.51.100.10:18080/case8")
    sleep_short
    eq "non-tls direct body" "$body" "DIRECT_OK"
    numeq "non-tls direct_successes_delta" "$(( $(main_stat direct_successes) - direct0 ))" 1
    numeq "non-tls direct accepted_delta" "$(( $(main_stat accepted) - acc0 ))" 1

    local target="198.51.100.30:18086"
    local fa0 fs0 pc0 fb_req0 fb_bytes0
    fa0=$(main_stat fallback_attempts)
    fs0=$(main_stat fallback_successes)
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    fb_req0=$(origin_field "$WORK/http_fallback.json" requests)
    fb_bytes0=$(origin_field "$WORK/http_fallback.json" request_bytes)
    body=$(curl -sS --max-time 3 -X POST --data-binary "payload-xyz" "http://$target/case8fb")
    sleep_short
    eq "connect-fail fallback body" "$body" "FALLBACK_OK"
    numeq "fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "fallback_successes_delta" "$(( $(main_stat fallback_successes) - fs0 ))" 1
    numeq "proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 1
    numeq "fallback_origin_requests_delta" "$(( $(origin_field "$WORK/http_fallback.json" requests) - fb_req0 ))" 1
    numeq "fallback_origin_post_bytes_delta" "$(( $(origin_field "$WORK/http_fallback.json" request_bytes) - fb_bytes0 ))" 11

    local n_acc0 n_rst0 n_app0 fb1 retry1 pc_before
    n_acc0=$(o_field direct_nontls_rst accepted_connections)
    n_rst0=$(o_field direct_nontls_rst rst_after_first_byte)
    n_app0=$(o_field direct_nontls_rst application_data_bytes)
    fb1=$(main_stat fallback_attempts)
    retry1=$(main_stat retry_allowed)
    pc_before=$(proxy_count "$PROXY_MAIN")
    rc=0
    curl -sS --max-time 2 "http://198.51.100.10:18083/case8app" -o "$WORK/case8app.out" \
        2>"$WORK/case8app.err" || rc=$?
    sleep_short
    numeq "non-tls-rst accepted_delta" "$(( $(o_field direct_nontls_rst accepted_connections) - n_acc0 ))" 1
    numeq "non-tls-rst rst_after_first_byte_delta" "$(( $(o_field direct_nontls_rst rst_after_first_byte) - n_rst0 ))" 1
    numge "non-tls-rst app_bytes_delta" "$(( $(o_field direct_nontls_rst application_data_bytes) - n_app0 ))" 1
    numeq "non-tls-rst fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fb1 ))" 0
    numeq "non-tls-rst retry_allowed_delta" "$(( $(main_stat retry_allowed) - retry1 ))" 0
    numeq "non-tls-rst proxy_connect_delta" "$(( $(proxy_count "$PROXY_MAIN") - pc_before ))" 0
    record_case "8 non-tls-behavior"
}

# --- case 9: fallback non-200 fails fast, no recursion --------------------
case9() {
    CASE_FAILED=0
    "$SP_BIN" --config "$CFG2" run >"$WORK/daemon2.log" 2>&1 &
    local daemon2=$!
    PIDS+=($daemon2)
    if ! wait_daemon "$CFG2" "$WORK/status2.json"; then
        case_fail "second daemon did not start: $(tail -5 "$WORK/daemon2.log")"
        record_case "9 fallback-non200-fail-fast"
        return
    fi
    sleep 0.15
    local prio2
    prio2=$(jq -r '.status.firewall_priority // empty' "$WORK/status2.json")
    if [[ -n "$prio2" ]] && (( prio2 < 0 && prio2 > -150 && prio2 != -100 )); then
        :
    else
        case_fail "second daemon priority expected in (-150,0) excluding -100, got '$prio2'"
    fi
    echo "  info: second table shadowpass2 runtime priority=$prio2"

    local d2_dcf0 d2_fa0 d2_ff0 d2_sn0 d2_fs0 p2c0
    d2_dcf0=$(stats_field "$CFG2" direct_connect_failures)
    d2_fa0=$(stats_field "$CFG2" fallback_attempts)
    d2_ff0=$(stats_field "$CFG2" fallback_failures)
    d2_sn0=$(stats_field "$CFG2" http_connect_status_non200)
    d2_fs0=$(stats_field "$CFG2" fallback_successes)
    p2c0=$(proxy_count "$WORK/proxy2.json")
    local start_ns end_ns elapsed_ms rc=0
    start_ns=$(date +%s%N)
    timeout 2 curl -sS --max-time 1 "http://198.51.100.30:18085/case9" \
        -o "$WORK/case9.out" 2>"$WORK/case9.err" || rc=$?
    end_ns=$(date +%s%N)
    elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
    sleep_short
    if (( rc == 0 )); then
        case_fail "curl unexpectedly succeeded with fallback 403"
    fi
    if (( rc == 124 )); then
        case_fail "curl hung until timeout wrapper"
    fi
    if (( elapsed_ms > 1500 )); then
        case_fail "fail-fast took ${elapsed_ms}ms > 1500ms"
    fi
    numeq "direct_connect_failures_delta" "$(( $(stats_field "$CFG2" direct_connect_failures) - d2_dcf0 ))" 1
    numeq "fallback_attempts_delta" "$(( $(stats_field "$CFG2" fallback_attempts) - d2_fa0 ))" 1
    numeq "fallback_failures_delta" "$(( $(stats_field "$CFG2" fallback_failures) - d2_ff0 ))" 1
    numeq "http_connect_status_non200_delta" "$(( $(stats_field "$CFG2" http_connect_status_non200) - d2_sn0 ))" 1
    numeq "fallback_successes_delta" "$(( $(stats_field "$CFG2" fallback_successes) - d2_fs0 ))" 0
    numeq "proxy2_connect_requests_delta" "$(( $(proxy_count "$WORK/proxy2.json") - p2c0 ))" 1
    numeq "proxy2_requests_count" "$(jq -r '.requests | length' "$WORK/proxy2.json")" 1
    numeq "proxy2_status" "$(jq -r '.requests[0].response_status' "$WORK/proxy2.json")" 403

    kill -TERM "$daemon2" 2>/dev/null
    for _ in $(seq 1 60); do
        if ! kill -0 "$daemon2" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    wait "$daemon2" 2>/dev/null || true
    if nft list table inet shadowpass2 >/dev/null 2>&1; then
        case_fail "daemon2 SIGTERM did not remove its table"
    fi
    if ! nft list table inet shadowpass >/dev/null 2>&1; then
        case_fail "main table disappeared during daemon2 cleanup"
    fi
    record_case "9 fallback-non200-fail-fast"
}

# --- case 10: failure cache TTL expiry re-probes --------------------------
case10() {
    CASE_FAILED=0
    local target="198.51.100.30:18087"
    local da0 fa0 ch0 cr0 pc0 fb_req0 body
    da0=$(main_stat direct_attempts)
    fa0=$(main_stat fallback_attempts)
    ch0=$(main_stat cache_hits)
    cr0=$(main_stat cache_records)
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    fb_req0=$(origin_field "$WORK/http_fallback.json" requests)
    body=$(curl -sS --max-time 3 "http://$target/case10-1")
    sleep 0.2
    eq "attempt1 body" "$body" "FALLBACK_OK"
    numeq "attempt1 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da0 ))" 1
    numeq "attempt1 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "attempt1 cache_records_delta" "$(( $(main_stat cache_records) - cr0 ))" 1
    numeq "attempt1 cache_hits_delta" "$(( $(main_stat cache_hits) - ch0 ))" 0
    numeq "attempt1 proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 1

    local da1 ch1 fa1 body2
    da1=$(main_stat direct_attempts)
    ch1=$(main_stat cache_hits)
    fa1=$(main_stat fallback_attempts)
    body2=$(curl -sS --max-time 3 "http://$target/case10-2")
    sleep 0.2
    eq "attempt2 body" "$body2" "FALLBACK_OK"
    numeq "attempt2 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da1 ))" 0
    numeq "attempt2 cache_hits_delta" "$(( $(main_stat cache_hits) - ch1 ))" 1
    numeq "attempt2 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa1 ))" 1
    numeq "attempt2 proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 2

    sleep 2.15
    local da2 ch2 fa2 cr2 body3
    da2=$(main_stat direct_attempts)
    ch2=$(main_stat cache_hits)
    fa2=$(main_stat fallback_attempts)
    cr2=$(main_stat cache_records)
    body3=$(curl -sS --max-time 3 "http://$target/case10-3")
    sleep 0.2
    eq "attempt3 body" "$body3" "FALLBACK_OK"
    numeq "attempt3 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da2 ))" 1
    numeq "attempt3 cache_hits_delta" "$(( $(main_stat cache_hits) - ch2 ))" 0
    numeq "attempt3 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa2 ))" 1
    numeq "attempt3 cache_records_delta" "$(( $(main_stat cache_records) - cr2 ))" 1
    numeq "attempt3 proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 3
    numeq "fallback_origin_requests_delta" "$(( $(origin_field "$WORK/http_fallback.json" requests) - fb_req0 ))" 3
    record_case "10 cache-ttl-reprobe"
}

# --- case 11: IPv4 and IPv6 original destination / authority --------------
case11() {
    CASE_FAILED=0
    local v6target="[2001:db8:1::10]:18080"
    local acc0 direct0 body pc_v6 fb0
    acc0=$(main_stat accepted)
    direct0=$(main_stat direct_successes)
    pc_v6="[2001:db8:1::30]:18080"
    local pc0=$(proxy_count "$PROXY_MAIN" "$pc_v6")
    body=$(curl -sS --max-time 3 "http://$v6target/ipv6-direct")
    sleep_short
    eq "ipv6 direct body" "$body" "V6DIRECT_OK"
    numeq "ipv6 direct accepted_delta" "$(( $(main_stat accepted) - acc0 ))" 1
    numeq "ipv6 direct direct_successes_delta" "$(( $(main_stat direct_successes) - direct0 ))" 1
    numeq "ipv6 direct proxy_target_count" "$(proxy_count "$PROXY_MAIN" "$pc_v6")" 0
    numeq "ipv6 direct origin requests" "$(origin_field "$WORK/http_v6_direct.json" requests)" 1

    local fb=0 d_a0 d_c0 f_a0 fs0 req0
    d_a0=$(main_stat direct_attempts)
    d_c0=$(main_stat direct_connect_failures)
    f_a0=$(main_stat fallback_attempts)
    fs0=$(main_stat fallback_successes)
    req0=$(origin_field "$WORK/http_v6_fallback.json" requests)
    body=$(curl -sS --max-time 3 "http://$pc_v6/ipv6-fallback")
    sleep_short
    eq "ipv6 fallback body" "$body" "V6FALLBACK_OK"
    numeq "ipv6 fallback direct_attempts_delta" "$(( $(main_stat direct_attempts) - d_a0 ))" 1
    numeq "ipv6 fallback direct_connect_failures_delta" "$(( $(main_stat direct_connect_failures) - d_c0 ))" 1
    numeq "ipv6 fallback fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - f_a0 ))" 1
    numeq "ipv6 fallback fallback_successes_delta" "$(( $(main_stat fallback_successes) - fs0 ))" 1
    numeq "ipv6 fallback proxy_target_count_delta" "$(( $(proxy_count "$PROXY_MAIN" "$pc_v6") - pc0 ))" 1
    numge "ipv6 fallback proxy_target_c2o" "$(proxy_c2o "$PROXY_MAIN" "$pc_v6")" 1
    numeq "ipv6 fallback origin requests_delta" "$(( $(origin_field "$WORK/http_v6_fallback.json" requests) - req0 ))" 1
    record_case "11 ipv4-ipv6"
}

# --- case 12: bypass rules ------------------------------------------------
case12() {
    CASE_FAILED=0
    local acc0 da0 pc0 direct0 body
    acc0=$(main_stat accepted)
    da0=$(main_stat direct_attempts)
    direct0=$(main_stat direct_successes)
    pc0=$(proxy_count "$PROXY_MAIN")
    body=$(curl -sS --max-time 3 "http://198.51.100.99:18080/bypass")
    sleep_short
    eq "bypass cidr body" "$body" "BYPASS_OK"
    numeq "bypass cidr accepted_delta" "$(( $(main_stat accepted) - acc0 ))" 0
    numeq "bypass cidr direct_attempts_delta" "$(( $(main_stat direct_attempts) - da0 ))" 0
    numeq "bypass cidr direct_successes_delta" "$(( $(main_stat direct_successes) - direct0 ))" 0
    numeq "bypass cidr origin requests" "$(origin_field "$WORK/http_bypass_cidr.json" requests)" 1

    local acc1 da1
    acc1=$(main_stat accepted)
    da1=$(main_stat direct_attempts)
    body=$(curl -sS --max-time 3 "http://198.51.100.10:18084/byport")
    sleep_short
    eq "bypass port body" "$body" "BYPORT_OK"
    numeq "bypass port accepted_delta" "$(( $(main_stat accepted) - acc1 ))" 0
    numeq "bypass port direct_attempts_delta" "$(( $(main_stat direct_attempts) - da1 ))" 0
    numeq "bypass port origin requests" "$(origin_field "$WORK/http_bypass_port.json" requests)" 1
    numeq "bypass rules proxy_connect_total" "$(proxy_count "$PROXY_MAIN")" "$pc0"

    local acc2 body
    acc2=$(main_stat accepted)
    body=$(curl -sS --max-time 3 "http://127.0.0.1:18080/loop")
    sleep_short
    eq "bypass loopback body" "$body" "LOOPBACK_OK"
    numeq "bypass loopback accepted_delta" "$(( $(main_stat accepted) - acc2 ))" 0
    numeq "bypass loopback origin requests" "$(origin_field "$WORK/http_loopback.json" requests)" 1

    local acc3
    acc3=$(main_stat accepted)
    body=$(curl -sS --max-time 3 "http://10.0.0.1:18080/private")
    sleep_short
    eq "bypass private body" "$body" "PRIVATE_OK"
    numeq "bypass private accepted_delta" "$(( $(main_stat accepted) - acc3 ))" 0
    numeq "bypass private origin requests" "$(origin_field "$WORK/http_private.json" requests)" 1

    local acc4 nr0 da4 pc_before
    acc4=$(main_stat accepted)
    nr0=$(main_stat non_redirected)
    da4=$(main_stat direct_attempts)
    pc_before=$(proxy_count "$PROXY_MAIN")
    curl -sS --max-time 1 "http://127.0.0.1:17890/self-listener" >/dev/null 2>&1 || true
    sleep_short
    numeq "bypass self listener accepted_delta" "$(( $(main_stat accepted) - acc4 ))" 1
    numeq "bypass self listener non_redirected_delta" "$(( $(main_stat non_redirected) - nr0 ))" 1
    numeq "bypass self listener direct_attempts_delta" "$(( $(main_stat direct_attempts) - da4 ))" 0

    local acc5
    acc5=$(main_stat accepted)
    curl -sS --max-time 1 "http://127.0.0.1:17891/fallback-listener" >/dev/null 2>&1 || true
    sleep_short
    numeq "bypass fallback listener accepted_delta" "$(( $(main_stat accepted) - acc5 ))" 0
    numeq "bypass fallback listener connect_requests_delta" "$(( $(proxy_count "$PROXY_MAIN") - pc_before ))" 0

    local rules
    rules=$(nft list table inet shadowpass 2>&1)
    if ! grep -q 'managed-by=shadowpass' <<<"$rules"; then
        case_fail "nft table missing ownership comment"
    fi
    if ! grep -qE 'meta mark 0x0*5350 .*return' <<<"$rules"; then
        case_fail "nft table missing 0x5350 mark return rule"
    fi
    if ! grep -q 'redirect to :17890' <<<"$rules"; then
        case_fail "nft table missing redirect rule to listener port"
    fi
    if grep -qi 'udp' <<<"$rules"; then
        case_fail "nft table unexpectedly mentions udp"
    fi
    if grep -q 'dport 53' <<<"$rules"; then
        case_fail "nft table unexpectedly captures DNS port 53"
    fi
    if ! grep -q '2001:db8:1::/64' <<<"$rules"; then
        case_fail "nft table missing IPv6 capture CIDR scope"
    fi
    record_case "12 bypass-rules"
}

# --- case 13: concurrency, early close, half-close, no leak/hang ----------
case13() {
    CASE_FAILED=0
    local fd_before fd_after active0 direct0 direct_req0 fb_req0 pc0 half0
    fd_before=$(ls "/proc/$DAEMON/fd" 2>/dev/null | wc -l | tr -d ' ')
    active0=$(main_stat active_connections)
    direct0=$(main_stat direct_successes)
    direct_req0=$(origin_field "$WORK/http_direct.json" requests)
    fb_req0=$(origin_field "$WORK/http_fallback.json" requests)
    pc0=$(proxy_count "$PROXY_MAIN" "198.51.100.30:18080")
    half0=$(main_stat half_closes)
    local jobs=() p
    for i in $(seq 1 12); do
        (
            out=$(curl -sS --max-time 5 "http://198.51.100.30:18080/case13-fb-$i") || exit 1
            [[ "$out" == "FALLBACK_OK" ]]
        ) &
        jobs+=($!)
        (
            out=$(curl -sS --max-time 5 "http://198.51.100.10:18080/case13-direct-$i") || exit 1
            [[ "$out" == "DIRECT_OK" ]]
        ) &
        jobs+=($!)
    done
    local job_fail=0
    for p in "${jobs[@]}"; do
        if ! wait "$p"; then
            job_fail=$((job_fail + 1))
        fi
    done
    numeq "parallel curl failures" "$job_fail" 0
    sleep 0.4
    numeq "direct concurrency requests_delta" "$(( $(origin_field "$WORK/http_direct.json" requests) - direct_req0 ))" 12
    numeq "fallback concurrency requests_delta" "$(( $(origin_field "$WORK/http_fallback.json" requests) - fb_req0 ))" 12
    local proxy_delta=$(( $(proxy_count "$PROXY_MAIN" "198.51.100.30:18080") - pc0 ))
    numeq "fallback concurrency proxy_target_delta" "$proxy_delta" 12

    timeout 10 python3 - "198.51.100.10" 18080 <<'PY' || case_fail "early-close clients failed or hung"
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
for i in range(6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect((host, port))
    s.sendall(b"GET /early-close HTTP/1.0\r\n\r\n")
    s.close()
PY
    sleep 0.2
    timeout 10 python3 - "198.51.100.10" 18088 <<'PY' || case_fail "half-close echo clients failed or hung"
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
payload = b"hello-half-close"
for _ in range(3):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect((host, port))
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    received = bytearray()
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        received.extend(chunk)
    s.close()
    if bytes(received) != payload:
        raise SystemExit(f"half-close echo mismatch: {bytes(received)!r}")
PY
    timeout 10 python3 - "198.51.100.10" 18083 <<'PY' || case_fail "upstream active EOF/RST cleanup client failed or hung"
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
s.connect((host, port))
s.sendall(b"upstream-eof-case13")
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
except (ConnectionResetError, BrokenPipeError):
    pass
s.close()
PY
    sleep 0.2
    numeq "active_connections_after_upstream_eof" "$(main_stat active_connections)" 0
    sleep 0.5
    numeq "active_connections_after" "$(main_stat active_connections)" 0
    numeq "active_connections_before" "$active0" 0
    numge "half_close_counter_delta" "$(( $(main_stat half_closes) - half0 ))" 1
    numge "direct_successes_delta" "$(( $(main_stat direct_successes) - direct0 ))" 12
    if ! kill -0 "$DAEMON" 2>/dev/null; then
        case_fail "daemon died during concurrency/close tests"
    fi
    fd_after=$(ls "/proc/$DAEMON/fd" 2>/dev/null | wc -l | tr -d ' ')
    if (( fd_after > fd_before + 4 )); then
        case_fail "fd leak: before=$fd_before after=$fd_after"
    fi
    record_case "13 concurrency-close-halfclose-no-leak"
}

# --- case 14: duplicate start, rules reload, daemon restart ----------------
case14() {
    CASE_FAILED=0
    local rc out body
    out=$(timeout 3 "$SP_BIN" --config "$CFG" run 2>&1)
    rc=$?
    if (( rc == 124 )); then
        case_fail "duplicate daemon timed out instead of failing fast (rc=124)"
    fi
    if (( rc == 0 )); then
        case_fail "duplicate daemon unexpectedly succeeded"
    fi
    if ! grep -qE 'another shadowpass instance|control socket lock' <<<"$out"; then
        case_fail "duplicate daemon rejection lacks instance-lock message: $out"
    fi
    if ! nft list table inet shadowpass >/dev/null 2>&1; then
        case_fail "duplicate daemon removed daemon1 table"
    fi
    if ! "$SP_BIN" --config "$CFG" status | jq -e '.ok == true' >/dev/null 2>&1; then
        case_fail "daemon1 unhealthy after duplicate start attempt"
    fi

    out=$("$SP_BIN" --config "$CFG" firewall install 2>&1)
    if [[ $? -ne 0 ]]; then
        case_fail "rules reload via firewall install failed: $out"
    fi
    if ! nft list table inet shadowpass >/dev/null 2>&1; then
        case_fail "table missing after rules reload"
    fi
    if ! "$SP_BIN" --config "$CFG" status | jq -e '.ok == true' >/dev/null 2>&1; then
        case_fail "daemon1 unhealthy after rules reload"
    fi
    body=$(curl -sS --max-time 3 "http://198.51.100.10:18080/case14-reload")
    eq "reload traffic body" "$body" "DIRECT_OK"

    kill -TERM "$DAEMON" 2>/dev/null
    wait "$DAEMON" 2>/dev/null || true
    if nft list table inet shadowpass >/dev/null 2>&1; then
        case_fail "table remained after daemon stop before restart"
    fi
    "$SP_BIN" --config "$CFG" run >"$WORK/daemon_restart.log" 2>&1 &
    DAEMON=$!
    PIDS+=($!)
    if ! wait_daemon "$CFG" "$WORK/status_restart.json"; then
        case_fail "restarted daemon did not become ready"
    fi
    sleep 0.25
    if ! nft list table inet shadowpass >/dev/null 2>&1; then
        case_fail "table missing after restart"
    fi
    body=$(curl -sS --max-time 3 "http://198.51.100.10:18080/case14-restart")
    eq "restart traffic body" "$body" "DIRECT_OK"
    record_case "14 duplicate-start-reload-restart"
}

# --- case 15: owned-table priority drift refuses remove and reinstall ------
case15() {
    CASE_FAILED=0
    local cfg3="$WORK/config3.toml" install_json prio drift_prio script out rc
    local prio_before before after
    cat >"$cfg3" <<EOF
[listener]
address = "127.0.0.1:17896"
max_connections = 64

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 500
response_timeout_ms = 1500
max_response_bytes = 4096

[firewall]
enabled = true
table = "shadowpass_drift"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = [18090]
capture_cidrs = ["198.51.100.30/32"]
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 500
client_hello_timeout_ms = 400
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 500
max_early_data_bytes = 4096

[cache]
enabled = true
max_entries = 16
reset_ttl_seconds = 1
timeout_ttl_seconds = 1

[logging]
level = "info"
log_targets = false

[control]
socket_path = "$WORK/control3/control3.sock"
EOF
    install_json=$("$SP_BIN" --config "$cfg3" firewall install 2>"$WORK/case15-install.err")
    if [[ $? -ne 0 ]]; then
        case_fail "initial firewall install failed: $(cat "$WORK/case15-install.err")"
    else
        prio=$(jq -r '.priority' <<<"$install_json")
        script=$(jq -r '.script' <<<"$install_json")
        drift_prio=$((prio + 1))
        if (( drift_prio >= 0 )); then drift_prio=$((prio - 1)); fi
        nft delete table inet shadowpass_drift
        if ! sed "s/priority $prio;/priority $drift_prio;/" <<<"$script" | nft -f - 2>"$WORK/case15-nft.err"; then
            case_fail "could not apply drifted table: $(cat "$WORK/case15-nft.err")"
        fi
        prio_before=$(nft -j list table inet shadowpass_drift 2>/dev/null | jq -r '[.nftables[] | select(.chain) | .chain.prio][0]')
        numeq "drift table priority rewritten" "$prio_before" "$drift_prio"
        before=$(nft -j list table inet shadowpass_drift 2>/dev/null | jq -S . | sha256sum)

        out=$("$SP_BIN" --config "$cfg3" firewall remove 2>&1)
        rc=$?
        if (( rc == 0 )); then
            case_fail "firewall remove accepted drifted table priority"
        fi
        if ! grep -q "priority is" <<<"$out" || ! grep -q "expected" <<<"$out"; then
            case_fail "firewall remove drift refusal lacks priority diagnostic: $out"
        fi
        if ! nft list table inet shadowpass_drift >/dev/null 2>&1; then
            case_fail "firewall remove deleted drifted table"
        fi
        after=$(nft -j list table inet shadowpass_drift 2>/dev/null | jq -S . | sha256sum)
        eq "table unchanged after refused remove" "$after" "$before"

        out=$("$SP_BIN" --config "$cfg3" firewall install 2>&1)
        rc=$?
        if (( rc == 0 )); then
            case_fail "firewall install overwrote drifted table priority"
        fi
        if ! grep -q "priority is" <<<"$out" || ! grep -q "expected" <<<"$out"; then
            case_fail "firewall install drift refusal lacks priority diagnostic: $out"
        fi
        if ! nft list table inet shadowpass_drift >/dev/null 2>&1; then
            case_fail "firewall install deleted drifted table"
        fi
        after=$(nft -j list table inet shadowpass_drift 2>/dev/null | jq -S . | sha256sum)
        eq "table unchanged after refused reinstall" "$after" "$before"
        if [[ -e "$WORK/control3/control3.sock" ]]; then
            case_fail "firewall CLI drift refusal touched control socket"
        fi
        nft delete table inet shadowpass_drift 2>/dev/null
    fi
    record_case "15 owned-priority-drift-refused-remove-install"
}
# --- case 18: domain-level fallback cache, export, persistence ------------
case18() {
    CASE_FAILED=0
    local sni="case18.example.test"
    local t_a="198.51.100.10:18451" t_b="198.51.100.30:18452"
    local https="$BASE_DIR/scripts/tls_https_client.py"
    local out export_json domain_events domain_hits domain_targets

    local da0 ch0 cr0 fa0 fs0 acc_a0 acc_b0
    da0=$(main_stat direct_attempts)
    ch0=$(main_stat cache_hits)
    cr0=$(main_stat cache_records)
    fa0=$(main_stat fallback_attempts)
    fs0=$(main_stat fallback_successes)
    acc_a0=$(o_field rst_domain_a accepted_connections)
    acc_b0=$(o_field rst_domain_b accepted_connections)
    out=$(python3 "$https" --target "$t_a" --sni "$sni" --path / --expect OK 2>&1) || true
    sleep 0.25
    if [[ "$out" != *"OK"* ]]; then
        case_fail "attempt1 response missing OK: $out"
    fi
    numeq "attempt1 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da0 ))" 1
    numeq "attempt1 cache_records_delta" "$(( $(main_stat cache_records) - cr0 ))" 1
    numeq "attempt1 cache_hits_delta" "$(( $(main_stat cache_hits) - ch0 ))" 0
    numeq "attempt1 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "attempt1 fallback_successes_delta" "$(( $(main_stat fallback_successes) - fs0 ))" 1
    numeq "attempt1 origin_a accepted_delta" "$(( $(o_field rst_domain_a accepted_connections) - acc_a0 ))" 1
    numge "attempt1 origin_a client_hello_bytes" "$(o_field rst_domain_a client_hello_bytes)" 1
    numeq "attempt1 origin_b untouched" "$(( $(o_field rst_domain_b accepted_connections) - acc_b0 ))" 0

    local da1 ch1 cr1 fa1
    da1=$(main_stat direct_attempts)
    ch1=$(main_stat cache_hits)
    cr1=$(main_stat cache_records)
    fa1=$(main_stat fallback_attempts)
    out=$(python3 "$https" --target "$t_b" --sni "$sni" --path / --expect OK 2>&1) || true
    sleep 0.1
    if [[ "$out" != *"OK"* ]]; then
        case_fail "attempt2 response missing OK: $out"
    fi
    numeq "attempt2 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da1 ))" 1
    numeq "attempt2 cache_hits_delta" "$(( $(main_stat cache_hits) - ch1 ))" 1
    numeq "attempt2 cache_records_delta" "$(( $(main_stat cache_records) - cr1 ))" 0
    numeq "attempt2 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa1 ))" 1
    numeq "attempt2 origin_b accepted_delta" "$(( $(o_field rst_domain_b accepted_connections) - acc_b0 ))" 1
    numeq "attempt2 origin_b client_hello_bytes" "$(o_field rst_domain_b client_hello_bytes)" 0

    local hit_export rem_a rem_b
    hit_export=$("$SP_BIN" --config "$CFG" cache export 2>&1) || case_fail "cache export after attempt2 failed: $hit_export"
    rem_a=$(jq -r --arg t "$t_a" '.export.failures[] | select(.target==$t) | .remaining_ms' <<<"$hit_export" | head -n1)
    rem_b=$(jq -r --arg t "$t_b" '.export.failures[] | select(.target==$t) | .remaining_ms' <<<"$hit_export" | head -n1)
    if [[ -z "$rem_a" || -z "$rem_b" || "$rem_b" -gt "$rem_a" ]]; then
        case_fail "attempt2 inherited remaining_ms exceeds the first entry: a=$rem_a b=$rem_b"
    fi

    sleep 1.7
    local da2 ch2 cr2
    da2=$(main_stat direct_attempts)
    ch2=$(main_stat cache_hits)
    cr2=$(main_stat cache_records)
    out=$(python3 "$https" --target "$t_b" --sni "$sni" --path / --expect OK 2>&1) || true
    sleep 0.1
    if [[ "$out" != *"OK"* ]]; then
        case_fail "attempt3 response missing OK: $out"
    fi
    numeq "attempt3 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da2 ))" 1
    numeq "attempt3 cache_hits_delta" "$(( $(main_stat cache_hits) - ch2 ))" 0
    numeq "attempt3 cache_records_delta" "$(( $(main_stat cache_records) - cr2 ))" 1

    export_json=$("$SP_BIN" --config "$CFG" cache export 2>&1) || case_fail "cache export failed: $export_json"
    echo "export sample: $(jq -c '{active_entries:.export.active_entries,history_entries:.export.history_entries,persist_configured:.export.persist_configured,domains:.export.domains,failures:.export.failures}' <<<"$export_json")"
    domain_events=$(jq -r --arg d "$sni" '.export.domains[] | select(.domain==$d) | .events' <<<"$export_json" | head -n1)
    domain_hits=$(jq -r --arg d "$sni" '.export.domains[] | select(.domain==$d) | .cache_hits' <<<"$export_json" | head -n1)
    domain_targets=$(jq -r --arg d "$sni" '.export.domains[] | select(.domain==$d) | .targets' <<<"$export_json" | head -n1)
    numeq "export domain events" "${domain_events:-0}" 3
    numeq "export domain cache_hits" "${domain_hits:-0}" 1
    numeq "export domain targets" "${domain_targets:-0}" 2
    if ! jq -e --arg d "$sni" --arg t "$t_b" '.export.failures[] | select(.domain==$d and .target==$t and .cache_hits>=1)' <<<"$export_json" >/dev/null; then
        case_fail "export missing domain+target failure row for $sni $t_b"
    fi
    if ! jq -e '.export.persist_configured == true' <<<"$export_json" >/dev/null; then
        case_fail "export reports persistence not configured"
    fi
    out=$("$SP_BIN" --config "$CFG" cache export --format table 2>&1)
    if [[ "$out" != *"$sni"* ]]; then
        case_fail "table export missing domain $sni"
    fi
    out=$("$SP_BIN" --config "$CFG" cache export --format table --redact 2>&1)
    if [[ "$out" == *"$sni"* ]] || [[ "$out" != *"<redacted>"* ]]; then
        case_fail "redacted table export must not contain the domain"
    fi

    kill -TERM "$DAEMON" 2>/dev/null
    wait "$DAEMON" 2>/dev/null || true
    "$SP_BIN" --config "$CFG" run >"$WORK/daemon_case18.log" 2>&1 &
    DAEMON=$!
    PIDS+=($!)
    if ! wait_daemon "$CFG" "$WORK/status_case18.json"; then
        case_fail "restarted daemon did not become ready"
    fi
    sleep 1.15
    export_json=$("$SP_BIN" --config "$CFG" cache export 2>&1) || case_fail "cache export after restart failed: $export_json"
    domain_events=$(jq -r --arg d "$sni" '.export.domains[] | select(.domain==$d) | .events' <<<"$export_json" | head -n1)
    numge "restart history domain events" "${domain_events:-0}" 3
    if jq -e --arg d "$sni" '[.export.failures[] | select(.domain==$d) | .cached] | any' <<<"$export_json" >/dev/null; then
        case_fail "expired ttl entries should not be reported as cached after restart"
    fi
    record_case "18 domain-cache-export-persist"
}

# --- case 16: UID exclusion real traffic with a mapped second UID -----------
case16() {
    CASE_FAILED=0
    local acc0 req0 acc1 req1 acc2 req2 body body2
    acc0=$(main_stat accepted)
    req0=$(origin_field "$WORK/http_direct.json" requests)
    if ! body=$(setpriv --reuid=1000 --regid=1000 --clear-groups curl -q -sS --max-time 5 "http://198.51.100.10:18080/case16-uid-excluded" 2>&1); then
        case_fail "uid 1000 bypass curl failed: $body"
    fi
    eq "uid1000 bypass body" "$body" "DIRECT_OK"
    sleep_short
    acc1=$(main_stat accepted)
    req1=$(origin_field "$WORK/http_direct.json" requests)
    numeq "uid1000 excluded accepted delta" "$((acc1 - acc0))" 0
    numeq "uid1000 bypass origin requests delta" "$((req1 - req0))" 1

    if ! body2=$(curl -sS --max-time 5 "http://198.51.100.10:18080/case16-uid-control" 2>&1); then
        case_fail "root control curl failed: $body2"
    fi
    eq "root control body" "$body2" "DIRECT_OK"
    sleep_short
    acc2=$(main_stat accepted)
    req2=$(origin_field "$WORK/http_direct.json" requests)
    numeq "root control accepted delta" "$((acc2 - acc1))" 1
    numeq "root control origin requests delta" "$((req2 - req1))" 1
    if ! grep -q 'meta skuid 1000' <<<"$(nft list chain inet shadowpass output 2>/dev/null)"; then
        case_fail "nft table missing meta skuid 1000 return rule"
    fi
    record_case "16 uid-exclusion-real-traffic"
}

# --- case 17: fallback proxy outbound to a captured target is excluded by UID
case17() {
    CASE_FAILED=0
    local target="198.51.100.30:18091"
    local acc0 da0 dcf0 fa0 fs0 pt0 pc0 req0 body puid counter0 counter1
    acc0=$(main_stat accepted)
    da0=$(main_stat direct_attempts)
    dcf0=$(main_stat direct_connect_failures)
    fa0=$(main_stat fallback_attempts)
    fs0=$(main_stat fallback_successes)
    pt0=$(proxy_count "$PROXY_MAIN")
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    req0=$(origin_field "$WORK/http_proxy_target.json" requests)
    counter0=$(skuid_return_counter)
    if ! body=$(curl -sS --max-time 5 "http://$target/case17-proxy-outbound-excluded" 2>&1); then
        case_fail "case17 curl failed: $body"
    fi
    sleep_short
    eq "case17 body" "$body" "PROXY_TARGET_OK"
    numeq "case17 accepted_delta" "$(( $(main_stat accepted) - acc0 ))" 1
    numeq "case17 direct_attempts_delta" "$(( $(main_stat direct_attempts) - da0 ))" 1
    numeq "case17 direct_connect_failures_delta" "$(( $(main_stat direct_connect_failures) - dcf0 ))" 1
    numeq "case17 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "case17 fallback_successes_delta" "$(( $(main_stat fallback_successes) - fs0 ))" 1
    numeq "case17 proxy_connect_total_delta" "$(( $(proxy_count "$PROXY_MAIN") - pt0 ))" 1
    numeq "case17 proxy_target_delta" "$(( $(proxy_count "$PROXY_MAIN" "$target") - pc0 ))" 1
    numeq "case17 origin_requests_delta" "$(( $(origin_field "$WORK/http_proxy_target.json" requests) - req0 ))" 1
    numge "case17 proxy_target_bytes" "$(proxy_c2o "$PROXY_MAIN" "$target")" 1
    counter1=$(skuid_return_counter)
    numge "case17 skuid_return_counter_delta" "$(( counter1 - counter0 ))" 1
    puid=$(awk '/^Uid:/{print $2}' "/proc/$PROXY_PID/status" 2>/dev/null || echo "")
    numeq "case17 proxy_uid" "$puid" "1000"
    record_case "17 fallback-proxy-outbound-not-recaptured"
}

# --- case 19: plaintext HTTP first-packet fallback and replay safety gate ---
case19() {
    CASE_FAILED=0
    local host="http-case19.example.test"
    local post_host="post-case19.example.test"
    local get_target="198.51.100.30:18095"
    local post_target="198.51.100.10:18096"
    local body rc=0 export_json
    local hr0 ra0 fa0 fs0 pc0 req0 fb_bytes0 rst0 app0

    hr0=$(main_stat http_requests)
    ra0=$(main_stat retry_allowed)
    fa0=$(main_stat fallback_attempts)
    fs0=$(main_stat fallback_successes)
    pc0=$(proxy_count "$PROXY_MAIN" "$get_target")
    req0=$(origin_field "$WORK/http_fallback.json" requests)
    fb_bytes0=$(origin_field "$WORK/http_fallback.json" request_bytes)
    rst0=$(o_field http_rst_before_first_get rst_before_first_byte)
    app0=$(o_field http_rst_before_first_get application_data_bytes)

    body=$(curl -sS --max-time 3 -H "Host: $host" "http://$get_target/resolve?host=$host" 2>&1) || rc=$?
    sleep_short
    eq "case19 get body" "$body" "FALLBACK_OK"
    numeq "case19 http_requests_delta" "$(( $(main_stat http_requests) - hr0 ))" 1
    numeq "case19 retry_allowed_delta" "$(( $(main_stat retry_allowed) - ra0 ))" 1
    numeq "case19 fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - fa0 ))" 1
    numeq "case19 fallback_successes_delta" "$(( $(main_stat fallback_successes) - fs0 ))" 1
    numeq "case19 direct_rst_delta" "$(( $(o_field http_rst_before_first_get rst_before_first_byte) - rst0 ))" 1
    numge "case19 direct_app_bytes_delta" "$(( $(o_field http_rst_before_first_get application_data_bytes) - app0 ))" 1
    numeq "case19 proxy_target_delta" "$(( $(proxy_count "$PROXY_MAIN" "$get_target") - pc0 ))" 1
    numge "case19 proxy_c2o_bytes" "$(proxy_c2o "$PROXY_MAIN" "$get_target")" 1
    numeq "case19 fallback_origin_requests_delta" "$(( $(origin_field "$WORK/http_fallback.json" requests) - req0 ))" 1
    if ! jq -e --arg p "/resolve?host=$host" '.paths | index($p) != null' "$WORK/http_fallback.json" >/dev/null; then
        case_fail "case19 fallback origin did not record GET path: $(cat "$WORK/http_fallback.json")"
    fi

    export_json=$("$SP_BIN" --config "$CFG" cache export 2>&1) || case_fail "case19 cache export failed: $export_json"
    if ! jq -e --arg d "$host" '.export.failures[] | select(.domain==$d and .proto=="http" and .last_fallback_ok==true and .cached==true)' <<<"$export_json" >/dev/null; then
        case_fail "case19 export missing http get failure row: $export_json"
    fi
    if ! jq -e --arg d "$host" '.export.domains[] | select(.domain==$d and .events>=1)' <<<"$export_json" >/dev/null; then
        case_fail "case19 export missing http get domain row: $export_json"
    fi
    echo "export sample: $(jq -c --arg d "$host" '{failure:([.export.failures[]|select(.domain==$d)]|first),domain:([.export.domains[]|select(.domain==$d)]|first)}' <<<"$export_json")"

    local p_hr0 p_fa0 p_fs0 p_pc0 p_sup0 p_rst0 p_app0 rcp=0
    p_hr0=$(main_stat http_requests)
    p_fa0=$(main_stat fallback_attempts)
    p_fs0=$(main_stat fallback_successes)
    p_pc0=$(proxy_count "$PROXY_MAIN" "$post_target")
    p_sup0=$(main_stat retry_suppressed_unsafe_replay)
    p_rst0=$(o_field http_rst_before_first_post rst_before_first_byte)
    p_app0=$(o_field http_rst_before_first_post application_data_bytes)
    curl -sS --max-time 2 -X POST -H "Host: $post_host" --data-binary "post-body" \
        "http://$post_target/submit" -o "$WORK/case19post.out" 2>"$WORK/case19post.err" || rcp=$?
    sleep_short
    if [[ "$rcp" == "0" ]]; then
        case_fail "case19 post unexpectedly succeeded"
    fi
    numeq "case19 post http_requests_delta" "$(( $(main_stat http_requests) - p_hr0 ))" 1
    numeq "case19 post suppressed_delta" "$(( $(main_stat retry_suppressed_unsafe_replay) - p_sup0 ))" 1
    numeq "case19 post fallback_attempts_delta" "$(( $(main_stat fallback_attempts) - p_fa0 ))" 0
    numeq "case19 post fallback_successes_delta" "$(( $(main_stat fallback_successes) - p_fs0 ))" 0
    numeq "case19 post proxy_target_delta" "$(( $(proxy_count "$PROXY_MAIN" "$post_target") - p_pc0 ))" 0
    numeq "case19 post direct_rst_delta" "$(( $(o_field http_rst_before_first_post rst_before_first_byte) - p_rst0 ))" 1
    numge "case19 post direct_app_bytes_delta" "$(( $(o_field http_rst_before_first_post application_data_bytes) - p_app0 ))" 1

    export_json=$("$SP_BIN" --config "$CFG" cache export 2>&1) || case_fail "case19 post cache export failed: $export_json"
    if ! jq -e --arg d "$post_host" '.export.failures[] | select(.domain==$d and .proto=="http" and .last_fallback_ok==false and .cached==false)' <<<"$export_json" >/dev/null; then
        case_fail "case19 post failure row missing or cached: $export_json"
    fi
    record_case "19 http-first-packet-fallback-safe-replay"
}

negative_http_replay_check() {
    local target="198.51.100.30:18097"
    local host="negative-post.example.test"
    local body rc=0 fa0 sup0 pc0 rst0 fa1 sup1 pc1 rst1
    "$SP_BIN" --config "$WORK/config3.toml" run >"$WORK/daemon_neg_http.log" 2>&1 &
    local neg_daemon=$!
    PIDS+=($neg_daemon)
    if ! wait_daemon "$WORK/config3.toml" "$WORK/status_neg_http.json"; then
        echo "NEGATIVE-PROOF FAIL: negative daemon did not start: $(tail -5 "$WORK/daemon_neg_http.log")"
        return 1
    fi
    sleep 0.2
    fa0=$("$SP_BIN" --config "$WORK/config3.toml" stats 2>/dev/null | jq -r '.stats.fallback_attempts // 0')
    sup0=$("$SP_BIN" --config "$WORK/config3.toml" stats 2>/dev/null | jq -r '.stats.retry_suppressed_unsafe_replay // 0')
    pc0=$(proxy_count "$PROXY_MAIN" "$target")
    rst0=$(o_field http_rst_negative rst_before_first_byte)
    body=$(curl -sS --max-time 3 -X POST -H "Host: $host" --data-binary "post-body" "http://$target/submit" 2>&1) || rc=$?
    sleep 0.3
    fa1=$("$SP_BIN" --config "$WORK/config3.toml" stats 2>/dev/null | jq -r '.stats.fallback_attempts // 0')
    sup1=$("$SP_BIN" --config "$WORK/config3.toml" stats 2>/dev/null | jq -r '.stats.retry_suppressed_unsafe_replay // 0')
    pc1=$(proxy_count "$PROXY_MAIN" "$target")
    rst1=$(o_field http_rst_negative rst_before_first_byte)
    echo "NEGATIVE-PROOF: replay_non_idempotent=true post fallback_delta=$((fa1 - fa0)) suppressed_delta=$((sup1 - sup0)) proxy_delta=$((pc1 - pc0)) rst_delta=$((rst1 - rst0)) curl_rc=$rc body=$body"
    if (( fa1 - fa0 >= 1 )) && (( sup1 - sup0 == 0 )) && (( pc1 - pc0 >= 1 )); then
        echo "NEGATIVE-PROOF PASS: with replay_non_idempotent=true the POST falls back, so case19 suppressed_delta=1 assertion would fail"
        return 0
    fi
    echo "NEGATIVE-PROOF FAIL: expected POST fallback when replay_non_idempotent=true"
    return 1
}

if [[ "${SP_E2E_NEGATIVE_HTTP_REPLAY:-0}" == "1" ]]; then
    if ! negative_http_replay_check; then
        exit 1
    fi
    exit 0
fi

# Bounded negative validation: proxy deliberately runs as uid 0 so its outbound
# connection to the captured target is re-captured by the listener exactly once
# (no recursive storm because the nested direct connect succeeds).
negative_proxy_exclusion_check() {
    local acc0 body rc=0 delta puid
    acc0=$(main_stat accepted)
    body=$(timeout 5 curl -sS --max-time 3 "http://198.51.100.30:18091/negative-proxy-exclude" 2>&1) || rc=$?
    sleep 0.3
    delta=$(( $(main_stat accepted) - acc0 ))
    puid=$(awk '/^Uid:/{print $2}' "/proc/$PROXY_PID/status" 2>/dev/null || echo "")
    echo "NEGATIVE-PROOF: proxy_uid=${puid:-unknown} no_exclude_match accepted_delta=$delta curl_rc=$rc body=$body"
    if (( delta >= 2 )) && [[ "$body" == "PROXY_TARGET_OK" ]]; then
        echo "NEGATIVE-PROOF PASS: without UID exclusion proxy outbound was re-captured by listener (accepted_delta=$delta); case17 accepted_delta=1 assertion would fail"
        return 0
    fi
    echo "NEGATIVE-PROOF FAIL: expected recapture (accepted_delta>=2, body PROXY_TARGET_OK), got accepted_delta=$delta body=$body"
    return 1
}

if [[ "${SP_E2E_NEGATIVE_PROXY_EXCLUDE:-0}" == "1" ]]; then
    if ! negative_proxy_exclusion_check; then
        exit 1
    fi
    exit 0
fi

case1
case2
case3
case4
case5
case6
case7
case8
case9
case10
case11
case12
case13
case14
case15
case18
case19
if [[ "${SP_E2E_UID_MAP:-0}" == "1" ]]; then
    case16
    case17
else
    UID_SKIPPED=1
    PROXY_UID_SKIPPED=1
fi

# --- daemon SIGTERM cleanup check -----------------------------------------
if kill -TERM "$DAEMON" 2>/dev/null; then
    for _ in $(seq 1 100); do
        if ! kill -0 "$DAEMON" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    wait "$DAEMON" 2>/dev/null || true
fi
if nft list table inet shadowpass >/dev/null 2>&1; then
    echo "FAIL cleanup-sigterm-removes-table"
    FAIL=$((FAIL + 1))
    FAILED_NAMES+=("cleanup-sigterm-removes-table")
else
    echo "PASS cleanup-sigterm-removes-table"
    PASS=$((PASS + 1))
fi
if [[ -e "$WORK/control/control.sock" ]]; then
    echo "FAIL cleanup-removes-control-socket"
    FAIL=$((FAIL + 1))
    FAILED_NAMES+=("cleanup-removes-control-socket")
else
    echo "PASS cleanup-removes-control-socket"
    PASS=$((PASS + 1))
fi

SKIP_OPTIONAL=0
if command -v mihomo >/dev/null 2>&1; then
    echo "SKIP optional-mihomo-coexistence: mihomo present but coexistence harness (tproxy/tun chain setup) is not scripted in this environment"
else
    echo "SKIP optional-mihomo-coexistence: mihomo not installed (optional per handoff)"
fi
SKIP_OPTIONAL=$((SKIP_OPTIONAL + 1))
if [[ "${UID_SKIPPED:-0}" == "1" ]]; then
    echo "SKIP optional-uid-exclusion: ${SP_E2E_UID_SKIP_REASON:-second UID mapping unavailable}"
    SKIP_OPTIONAL=$((SKIP_OPTIONAL + 1))
fi
if [[ "${PROXY_UID_SKIPPED:-0}" == "1" ]]; then
    echo "SKIP optional-proxy-uid-exclusion: ${SP_E2E_UID_SKIP_REASON:-second UID mapping unavailable}"
    SKIP_OPTIONAL=$((SKIP_OPTIONAL + 1))
fi
echo "SKIP optional-cgroup-exclusion: cgroup exclusion is not implemented in this MVP (skuid and SO_MARK only)"
SKIP_OPTIONAL=$((SKIP_OPTIONAL + 1))

echo "E2E SUMMARY: PASS=$PASS FAIL=$FAIL SKIP_OPTIONAL=$SKIP_OPTIONAL"
if (( FAIL > 0 )); then
    echo "FAILED: ${FAILED_NAMES[*]}"
    echo "daemon log tail:"
    tail -n 30 "$WORK/daemon.log" 2>/dev/null || true
    exit 1
fi
exit 0
