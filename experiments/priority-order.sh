#!/usr/bin/env bash
# Priority ordering experiments in a rootless netns.
# - smaller priority executes earlier
# - equal priority order is not defined, including across families
# - iptables-nft creates an `ip nat OUTPUT` chain that an inet-only probe misses
# - a probe chain at an unused priority can be inserted/removed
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

cat > "$CACHE_DIR/cross-family-priority.sh" <<'EOS'
#!/usr/bin/env bash
ip link set lo up

run_order() {
    local order="$1"
    nft delete table ip t4 2>/dev/null || true
    nft delete table inet t6 2>/dev/null || true

    if [ "$order" = "ip-first" ]; then
        nft add table ip t4
        nft add chain ip t4 o "{ type filter hook output priority 5; policy accept; }"
        nft add rule ip t4 o meta nftrace set 1
        nft add table inet t6
        nft add chain inet t6 o "{ type filter hook output priority 5; policy accept; }"
        nft add rule inet t6 o meta nftrace set 1
    else
        nft add table inet t6
        nft add chain inet t6 o "{ type filter hook output priority 5; policy accept; }"
        nft add rule inet t6 o meta nftrace set 1
        nft add table ip t4
        nft add chain ip t4 o "{ type filter hook output priority 5; policy accept; }"
        nft add rule ip t4 o meta nftrace set 1
    fi

    local trace="$SHADOWPASS_CACHE_DIR/cross-family-$order.trace"
    nft monitor trace > "$trace" 2>&1 &
    local mpid=$!
    sleep 1
    ping -c 1 -W 1 127.0.0.1 >/dev/null 2>&1
    sleep 1
    kill "$mpid" 2>/dev/null
    wait "$mpid" 2>/dev/null

    local observed
    observed=$(grep -oE 'ip t4 o|inet t6 o' "$trace" | awk '!seen[$0]++' | tr '\n' ',' | sed 's/,$//')
    echo "creation_order=$order observed=$observed"
}

echo "--- both chains use priority 5, in two different families"
run_order ip-first
run_order inet-first
echo "--- JSON view (both are in one shared output ordering space):"
nft -j list ruleset | python3 -c '
import sys, json
for o in json.load(sys.stdin)["nftables"]:
    c = o.get("chain")
    if c and c.get("hook") == "output":
        print(c["family"], c["table"], c["name"], "prio=", c.get("prio"))
'
EOS
run_case "cross-family-equal-priority" "$CACHE_DIR/cross-family-priority.sh"

cat > "$CACHE_DIR/iptables-nft-chain.sh" <<'EOS'
#!/usr/bin/env bash
ip link set lo up
if ! command -v iptables-nft >/dev/null 2>&1; then
    echo "iptables-nft not installed; skip"
    exit 0
fi
iptables-nft -t nat -A OUTPUT -p tcp --dport 8080 -j REDIRECT --to-ports 17890
echo "iptables_nft_rc=$?"
echo "--- nft JSON view of the iptables-nft chain:"
nft -j list ruleset | python3 -c '
import sys, json
for o in json.load(sys.stdin)["nftables"]:
    c = o.get("chain")
    if c and c.get("hook") == "output":
        print("family=%s table=%s name=%s type=%s prio=%s" % (
            c.get("family"), c.get("table"), c.get("name"), c.get("type"), c.get("prio")))
'
echo "--- text view:"
nft -a list ruleset
EOS
run_case "iptables-nft-nat-output-chain-is-visible-in-json" "$CACHE_DIR/iptables-nft-chain.sh"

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
run_case "probe-chain-insert-and-remove" "$CACHE_DIR/probe-chain.sh"

sanitize_log "$LOG"
echo "wrote $LOG"