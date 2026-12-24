#!/usr/bin/env bash
# In-container scenario for scripts/podman-e2e.sh, executed from the "e2e"
# image stage. Runs inside the container's own network namespace only; all
# addresses are documentation-range 198.51.100.0/24 addresses bound on the
# container loopback, and nothing here may run on the host.
set -uo pipefail

CFG=/tmp/shadowpass-podman-e2e.toml
WORK=/tmp/shadowpass-podman-e2e
MOCK_ORIGIN=/usr/local/lib/shadowpass/mock_http_origin.py

rm -rf "$WORK"
mkdir -p "$WORK"

PASS=0
FAIL=0
ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1: $2"; FAIL=$((FAIL + 1)); }
check_eq() {
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected $3, got $2"; fi
}
delta() { echo $(( $2 - $1 )); }

wait_file() {
  local path="$1" i
  for i in $(seq 1 60); do
    [ -e "$path" ] && return 0
    sleep 0.1
  done
  return 1
}

sp_stats() {
  shadowpass --config "$CFG" stats 2>/dev/null |
    python3 -c 'import json,sys
try:
    print(json.load(sys.stdin)["stats"].get(sys.argv[1], 0))
except Exception:
    print(0)' "$1"
}

origin_requests() {
  python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1]))["requests"])
except Exception:
    print(0)' "$1"
}

proxy_connect_requests() {
  python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1]))["connect_requests"])
except Exception:
    print(0)' "$1"
}

proxy_target_count() {
  python3 -c 'import json,sys
try:
    d = json.load(open(sys.argv[1]))
    print(sum(1 for r in d["requests"] if str(r.get("target")) == sys.argv[2]))
except Exception:
    print(0)' "$1" "$2"
}

proxy_target_status() {
  python3 -c 'import json,sys
try:
    d = json.load(open(sys.argv[1]))
    rs = [r for r in d["requests"] if str(r.get("target")) == sys.argv[2]]
    print(rs[-1].get("response_status", 0) if rs else 0)
except Exception:
    print(0)' "$1" "$2"
}

http_get() {
  env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
    curl -sS --max-time 5 "$1" 2>"$WORK/curl.err"
}

cleanup() {
  [ -n "${SP_PID:-}" ] && kill "$SP_PID" 2>/dev/null
  [ -n "${PROXY_PID:-}" ] && kill "$PROXY_PID" 2>/dev/null
  [ -n "${DIRECT_PID:-}" ] && kill "$DIRECT_PID" 2>/dev/null
  [ -n "${FALLBACK_PID:-}" ] && kill "$FALLBACK_PID" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT

ip link set lo up || bad "lo-up" "ip link set lo up failed"
ip addr add 198.51.100.10/32 dev lo
ip addr add 198.51.100.20/32 dev lo
ip addr add 198.51.100.30/32 dev lo

python3 "$MOCK_ORIGIN" --listen 198.51.100.10:18080 --body DIRECT_OK \
  --stats-file "$WORK/direct.json" --ready-file "$WORK/direct.ready" >"$WORK/direct.log" 2>&1 &
DIRECT_PID=$!
python3 "$MOCK_ORIGIN" --listen 198.51.100.20:18081 --body FALLBACK_OK \
  --stats-file "$WORK/fallback.json" --ready-file "$WORK/fallback.ready" >"$WORK/fallback.log" 2>&1 &
FALLBACK_PID=$!

sp-mock proxy --listen 127.0.0.1:17891 --mode ok \
  --map 198.51.100.30:18080=198.51.100.20:18081 \
  --stats-file "$WORK/proxy.json" --ready-file "$WORK/proxy.ready" >"$WORK/proxy.log" 2>&1 &
PROXY_PID=$!

for f in direct fallback proxy; do
  wait_file "$WORK/$f.ready" || bad "ready-$f" "mock $f did not become ready"
done

cat >"$CFG" <<'EOF'
[listener]
address = "127.0.0.1:17890"
max_connections = 4096

[upstream]
address = "127.0.0.1:17891"
kind = "http-connect"
connect_timeout_ms = 500
response_timeout_ms = 1500
max_response_bytes = 4096

[firewall]
enabled = true
table = "shadowpass"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = [18080]
capture_cidrs = ["198.51.100.0/24"]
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
max_entries = 256
reset_ttl_seconds = 1
timeout_ttl_seconds = 1

[logging]
level = "info"
log_targets = false

[control]
socket_path = "/run/shadowpass/control.sock"
EOF

shadowpass --config "$CFG" run >"$WORK/daemon.log" 2>&1 &
SP_PID=$!
ready=0
for i in $(seq 1 80); do
  ok_json=$(shadowpass --config "$CFG" status 2>/dev/null | python3 -c 'import json,sys
try:
    print("1" if json.load(sys.stdin).get("ok") else "0")
except Exception:
    print("0")')
  if [ "$ok_json" = "1" ]; then ready=1; break; fi
  sleep 0.1
done
if [ "$ready" = "1" ]; then
  ok "daemon-ready"
else
  bad "daemon-ready" "status never reported ok"
  tail -n 20 "$WORK/daemon.log"
fi

if nft list table inet shadowpass >"$WORK/table.txt" 2>/dev/null; then
  ok "nft-table-present"
  if grep -q 'managed-by=shadowpass' "$WORK/table.txt"; then ok "nft-table-owner-comment"; else bad "nft-table-owner-comment" "comment missing"; fi
  if grep -Eq 'meta mark 0x0*5350' "$WORK/table.txt"; then ok "nft-table-mark-return"; else bad "nft-table-mark-return" "mark return rule missing"; fi
  if grep -q 'redirect to :17890' "$WORK/table.txt"; then ok "nft-table-redirect"; else bad "nft-table-redirect" "redirect rule missing"; fi
  if grep -q 'udp' "$WORK/table.txt"; then bad "nft-table-no-udp" "unexpected udp rule"; else ok "nft-table-no-udp"; fi
else
  bad "nft-table-present" "table inet shadowpass not listed"
fi

# --- captured port, direct probe succeeds (curl without --proxy) ----------
acc0=$(sp_stats accepted); da0=$(sp_stats direct_attempts); ds0=$(sp_stats direct_successes)
dcf0=$(sp_stats direct_connect_failures); fa0=$(sp_stats fallback_attempts)
pc0=$(proxy_connect_requests "$WORK/proxy.json"); od0=$(origin_requests "$WORK/direct.json")
body=$(http_get "http://198.51.100.10:18080/direct")
sleep 0.25
check_eq "direct-response-body" "$body" "DIRECT_OK"
check_eq "direct-accepted-delta" "$(delta "$acc0" "$(sp_stats accepted)")" "1"
check_eq "direct-attempts-delta" "$(delta "$da0" "$(sp_stats direct_attempts)")" "1"
check_eq "direct-successes-delta" "$(delta "$ds0" "$(sp_stats direct_successes)")" "1"
check_eq "direct-connect-failures-delta" "$(delta "$dcf0" "$(sp_stats direct_connect_failures)")" "0"
check_eq "direct-fallback-attempts-delta" "$(delta "$fa0" "$(sp_stats fallback_attempts)")" "0"
check_eq "direct-proxy-connects-delta" "$(delta "$pc0" "$(proxy_connect_requests "$WORK/proxy.json")")" "0"
check_eq "direct-origin-requests-delta" "$(delta "$od0" "$(origin_requests "$WORK/direct.json")")" "1"

# --- captured port with no direct listener falls back via HTTP CONNECT ----
target="198.51.100.30:18080"
acc0=$(sp_stats accepted); da0=$(sp_stats direct_attempts); dcf0=$(sp_stats direct_connect_failures)
fa0=$(sp_stats fallback_attempts); fs0=$(sp_stats fallback_successes); cr0=$(sp_stats cache_records)
fb0=$(origin_requests "$WORK/fallback.json")
ptc0=$(proxy_target_count "$WORK/proxy.json" "$target")
body=$(http_get "http://$target/fallback")
sleep 0.25
check_eq "fallback-response-body" "$body" "FALLBACK_OK"
check_eq "fallback-accepted-delta" "$(delta "$acc0" "$(sp_stats accepted)")" "1"
check_eq "fallback-attempts-delta" "$(delta "$da0" "$(sp_stats direct_attempts)")" "1"
check_eq "fallback-connect-failures-delta" "$(delta "$dcf0" "$(sp_stats direct_connect_failures)")" "1"
check_eq "fallback-fallback-attempts-delta" "$(delta "$fa0" "$(sp_stats fallback_attempts)")" "1"
check_eq "fallback-fallback-successes-delta" "$(delta "$fs0" "$(sp_stats fallback_successes)")" "1"
check_eq "fallback-cache-records-delta" "$(delta "$cr0" "$(sp_stats cache_records)")" "1"
check_eq "fallback-proxy-target-delta" "$(delta "$ptc0" "$(proxy_target_count "$WORK/proxy.json" "$target")")" "1"
check_eq "fallback-proxy-status" "$(proxy_target_status "$WORK/proxy.json" "$target")" "200"
check_eq "fallback-origin-requests-delta" "$(delta "$fb0" "$(origin_requests "$WORK/fallback.json")")" "1"

# --- port outside capture_ports is not intercepted -------------------------
acc0=$(sp_stats accepted); fb0=$(origin_requests "$WORK/fallback.json")
pc0=$(proxy_connect_requests "$WORK/proxy.json")
body=$(http_get "http://198.51.100.20:18081/uncaptured")
sleep 0.25
check_eq "uncaptured-response-body" "$body" "FALLBACK_OK"
check_eq "uncaptured-accepted-delta" "$(delta "$acc0" "$(sp_stats accepted)")" "0"
check_eq "uncaptured-origin-requests-delta" "$(delta "$fb0" "$(origin_requests "$WORK/fallback.json")")" "1"
check_eq "uncaptured-proxy-connects-delta" "$(delta "$pc0" "$(proxy_connect_requests "$WORK/proxy.json")")" "0"

# --- read-only firewall check ---------------------------------------------
fc=$(shadowpass --config "$CFG" firewall check 2>/dev/null | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    clean = "1" if d.get("priority_error") is None and d.get("structure_error") is None else "0"
    prio = d.get("planned_priority")
    print(str(d.get("ownership", "none")), "none" if prio is None else str(prio), clean)
except Exception:
    print("none none 0")')
read -r f_own f_prio f_clean <<<"$fc"
check_eq "firewall-check-ownership" "$f_own" "Owned"
if [ "$f_prio" != "none" ] && [ -n "$f_prio" ]; then ok "firewall-check-priority"; else bad "firewall-check-priority" "no planned priority"; fi
check_eq "firewall-check-clean" "$f_clean" "1"

# --- shutdown removes only the owned table ---------------------------------
kill -TERM "$SP_PID" 2>/dev/null
gone=0
for i in $(seq 1 60); do
  if ! nft list table inet shadowpass >/dev/null 2>&1; then gone=1; break; fi
  sleep 0.1
done
check_eq "shutdown-table-removed" "$gone" "1"
SP_PID=""

echo "SUMMARY pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
