#!/usr/bin/env bash
# Why TPROXY/mark/policy-routing is not a drop-in alternative for local OUTPUT.
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/tproxy-output-limit.log"
: > "$LOG"

section "$LOG" "tproxy-hook-support"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
nft add table inet t

echo "--- tproxy in nat OUTPUT"
nft add chain inet t natout "{ type nat hook output priority -100; policy accept; }"
nft add rule inet t natout tcp dport 8080 tproxy to :17890; echo nat_output_tproxy_rc=$?

echo "--- tproxy in filter OUTPUT"
nft add chain inet t fout "{ type filter hook output priority 0; policy accept; }"
nft add rule inet t fout tcp dport 8080 tproxy to :17890; echo filter_output_tproxy_rc=$?

echo "--- tproxy in filter PREROUTING (mangle)"
nft add chain inet t pre "{ type filter hook prerouting priority mangle; policy accept; }"
nft add rule inet t pre tcp dport 8080 tproxy to :17890; echo prerouting_tproxy_rc=$?
nft list ruleset
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

section "$LOG" "mark-policy-routing-does-not-capture-local-output"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
ip addr add 198.51.100.1/24 dev v0

# Policy routing: packets marked 0x1 should use table 100 with a local route.
ip rule add fwmark 0x1 lookup 100
ip route add local 198.51.100.0/24 dev lo table 100
ip route get 198.51.100.7 mark 1 || true

nft add table inet t
nft add chain inet t mout "{ type filter hook output priority mangle; policy accept; }"
nft add rule inet t mout meta mark set 0x1 tcp dport 8080 counter
nft add chain inet t pre "{ type filter hook prerouting priority mangle; policy accept; }"
nft add rule inet t pre tcp dport 8080 counter tproxy to :17890

echo "--- counters after a local connect attempt (mark set by nft OUTPUT):"
python3 - <<"PY"
import socket, time
s = socket.socket()
s.settimeout(1.5)
t0 = time.time()
try:
    s.connect(("198.51.100.7", 8080))
    print("connect: OK (unexpected for this test)")
except Exception as e:
    print("connect: ERROR", repr(e))
print("elapsed=%.2fs" % (time.time() - t0))
PY
nft list ruleset
ip rule show
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

section "$LOG" "so-mark-route-lookup-vs-connect"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
ip addr add 198.51.100.1/24 dev v0
ip rule add fwmark 0x1 lookup 100
ip route add local 198.51.100.0/24 dev lo table 100
echo "--- ip route get with mark:"
ip route get 198.51.100.7 mark 1
echo "--- python connect with SO_MARK:"
python3 - <<"PY"
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x1)
s.settimeout(1.0)
try:
    s.connect(("198.51.100.7", 8080))
    print("connect OK")
except Exception as e:
    print("connect ERROR", repr(e))
PY
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"


section "$LOG" "local-route-with-src-and-transparent-listener"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
ip addr add 198.51.100.1/24 dev v0

# Same local route, but this time with a usable source address.
ip rule add fwmark 0x1 lookup 100
ip route add local 198.51.100.0/24 dev lo table 100 src 198.51.100.1

python3 - <<"PY" &
import socket
s = socket.socket()
s.setsockopt(socket.SOL_IP, 19, 1)  # IP_TRANSPARENT
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(8)
s.settimeout(5)
try:
    c, peer = s.accept()
    print("transparent listener accepted peer", peer, "local", c.getsockname(), flush=True)
    c.close()
except Exception as e:
    print("transparent listener error", repr(e), flush=True)
s.close()
PY
listener_pid=$!
sleep 0.3

python3 - <<"PY"
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x1)
s.settimeout(2)
try:
    s.connect(("198.51.100.7", 8080))
    print("connect with SO_MARK + src route: OK")
except Exception as e:
    print("connect with SO_MARK + src route: ERROR", repr(e))
s.close()
PY
sleep 0.3
kill "$listener_pid" 2>/dev/null
wait "$listener_pid" 2>/dev/null || true
echo "--- ip rule:"
ip rule show
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

sanitize_log "$LOG"
echo "wrote $LOG"