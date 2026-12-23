#!/usr/bin/env bash
# Reproduce the host's policy-routing structure in a rootless netns and prove
# which interface packets actually leave through, using nft output counters.
# The host-side read-only capture cannot inject traffic; this simulation closes
# the mechanism question, not the host-specific actual-path question.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/routing-path-sim.log"
: > "$LOG"

cat > "$CACHE_DIR/routing-path-sim.sh" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail
ip link set lo up
ip link add wan0 type veth peer name wanpeer
ip link add ts0 type veth peer name tspeer
for i in wan0 wanpeer ts0 tspeer; do ip link set "$i" up; done
ip addr add 192.0.2.10/24 dev wan0
ip addr add 192.0.2.1/24 dev wanpeer
ip addr add 100.64.0.2/24 dev ts0
ip addr add 100.64.0.1/24 dev tspeer

ip route add default via 192.0.2.1 dev wan0
ip route add 1.1.1.1 dev ts0 table 52
ip route add 198.18.0.0/16 dev ts0 table 52
ip route add 198.19.0.0/16 dev ts0 table 52

# Same rule priorities as the host, but with test addresses/interfaces.
ip rule add priority 5210 fwmark 0x80000/0xff0000 lookup main
ip rule add priority 5230 fwmark 0x80000/0xff0000 lookup default
ip rule add priority 5250 fwmark 0x80000/0xff0000 unreachable
ip rule add priority 5270 lookup 52

nft add table inet path
nft add chain inet path out "{ type filter hook output priority 0; policy accept; }"
nft add rule inet path out ip daddr 1.1.1.1 oifname "ts0" counter
nft add rule inet path out ip daddr 1.1.1.1 oifname "wan0" counter
nft add rule inet path out ip daddr 223.5.5.5 oifname "wan0" counter
nft add rule inet path out ip daddr 198.18.0.1 oifname "ts0" counter

echo "--- replicated rules:"
ip rule show
echo "--- route lookup:"
ip route get 1.1.1.1
ip route get 223.5.5.5
ip route get 198.18.0.1

# One UDP datagram per target; the output hook sees the resolved oifname.
python3 - <<'PY'
import socket
for dst in ("1.1.1.1", "223.5.5.5", "198.18.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"shadowpass-path-test", (dst, 9))
    s.close()
    print("sent", dst)
PY
sleep 0.3

echo "--- output counters:"
nft -a list chain inet path out

get_packets() {
    nft -a list chain inet path out \
        | grep -F "$1" \
        | sed -n 's/.*counter packets \([0-9][0-9]*\).*/\1/p'
}

ts_111=$(get_packets 'ip daddr 1.1.1.1 oifname "ts0"')
wan_111=$(get_packets 'ip daddr 1.1.1.1 oifname "wan0"')
wan_223=$(get_packets 'ip daddr 223.5.5.5 oifname "wan0"')
ts_198=$(get_packets 'ip daddr 198.18.0.1 oifname "ts0"')
echo "RESULT 1.1.1.1_ts0_packets=${ts_111:-0} 1.1.1.1_wan0_packets=${wan_111:-0} 223.5.5.5_wan0_packets=${wan_223:-0} 198.18.0.1_ts0_packets=${ts_198:-0}"
INNER
section "$LOG" "replicated-policy-routing-and-counter-check"
set +e
out="$(unshare -Urn bash "$CACHE_DIR/routing-path-sim.sh" 2>&1)"
rc=$?
set -e
{
    printf '$ unshare -Urn bash %s\n' "$CACHE_DIR/routing-path-sim.sh"
    printf '%s\n' "$out"
    printf 'rc=%d\n\n' "$rc"
} >> "$LOG"

sanitize_log "$LOG"
if ((rc != 0)); then
    exit "$rc"
fi
echo "wrote $LOG"