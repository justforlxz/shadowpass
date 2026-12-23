#!/usr/bin/env bash
# Priority ordering experiment in a rootless netns.
# - smaller priority executes earlier
# - equal priority order is not defined (observed to be reverse creation order)
# - a probe chain at an unused priority can be inserted/removed in one batch
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/priority-order.log"
: > "$LOG"

run_case() {
    local label="$1" script="$2"
    section "$LOG" "$label"
    {
        printf '### %s\n' "$label"
        printf '$ unshare -Urn bash %s\n' "$script"
        unshare -Urn bash "$script" 2>&1
        printf 'rc=%d\n\n' "$?"
    } >> "$LOG"
}

cat > "$CACHE_DIR/priority-order.sh" <<'EOS'
#!/usr/bin/env bash
ip link set lo up
nft add table inet t
nft add chain inet t a "{ type filter hook output priority 10; policy accept; }"
nft add chain inet t b "{ type filter hook output priority -50; policy accept; }"
nft add chain inet t c "{ type filter hook output priority 0; policy accept; }"
nft add rule inet t a meta nftrace set 1
nft add rule inet t b meta nftrace set 1
nft add rule inet t c meta nftrace set 1
nft list ruleset
nft monitor trace > "$SHADOWPASS_CACHE_DIR/priority-order-trace.txt" 2>&1 &
mpid=$!
sleep 1
ping -c 1 -W 1 127.0.0.1 >/dev/null 2>&1
sleep 1
kill "$mpid" 2>/dev/null
wait "$mpid" 2>/dev/null
echo "--- observed execution order:"
sed -n 's/.*inet t \([abc]\) packet:.*/\1/p' "$SHADOWPASS_CACHE_DIR/priority-order-trace.txt" | awk '!seen[$0]++'
EOS
run_case "smaller-priority-runs-earlier" "$CACHE_DIR/priority-order.sh"

cat > "$CACHE_DIR/same-priority.sh" <<'EOS'
#!/usr/bin/env bash
ip link set lo up
nft add table inet t
nft add chain inet t x "{ type filter hook output priority 5; policy accept; }"
nft add chain inet t y "{ type filter hook output priority 5; policy accept; }"
nft add rule inet t x meta nftrace set 1
nft add rule inet t y meta nftrace set 1
nft monitor trace > "$SHADOWPASS_CACHE_DIR/same-priority-trace.txt" 2>&1 &
mpid=$!
sleep 1
ping -c 1 -W 1 127.0.0.1 >/dev/null 2>&1
sleep 1
kill "$mpid" 2>/dev/null
wait "$mpid" 2>/dev/null
echo "--- chain creation order and priority:"
nft -j list ruleset | python3 -c '
import sys, json
for o in json.load(sys.stdin)["nftables"]:
    c = o.get("chain")
    if c:
        print(c["table"], c["name"], "prio=", c.get("prio"), "handle=", c.get("handle"))
'
echo "--- observed execution order:"
sed -n 's/.*inet t \([xy]\) packet:.*/\1/p' "$SHADOWPASS_CACHE_DIR/same-priority-trace.txt" | awk '!seen[$0]++'
EOS
run_case "equal-priority-order-is-not-guaranteed" "$CACHE_DIR/same-priority.sh"

cat > "$CACHE_DIR/probe-chain.sh" <<'EOS'
#!/usr/bin/env bash
ip link set lo up
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
cat > "$SHADOWPASS_CACHE_DIR/probe-on.nft" <<EOF
add table inet shadowpass_probe
add chain inet shadowpass_probe p { type filter hook output priority -155; policy accept; }
EOF
nft -f "$SHADOWPASS_CACHE_DIR/probe-on.nft"; echo probe_add_rc=$?
nft -j list ruleset | python3 -c '
import sys, json
for o in json.load(sys.stdin)["nftables"]:
    c = o.get("chain")
    if c and c["table"] == "shadowpass_probe":
        print(c)
'
cat > "$SHADOWPASS_CACHE_DIR/probe-off.nft" <<EOF
delete table inet shadowpass_probe
EOF
nft -f "$SHADOWPASS_CACHE_DIR/probe-off.nft"; echo probe_remove_rc=$?
nft list ruleset
EOS
run_case "probe-chain-insert-and-remove-one-batch" "$CACHE_DIR/probe-chain.sh"

echo "wrote $LOG"