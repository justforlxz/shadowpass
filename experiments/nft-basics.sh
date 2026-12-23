#!/usr/bin/env bash
# nftables basics in a rootless netns:
# - OUTPUT nat chain works and lists as "priority dstnat"
# - table/chain add is idempotent, rule add is not
# - table/chain comments are supported and visible in JSON
# - nat chain priority must be > -200
# - `nft -j list ruleset` exposes numeric prio for runtime probing
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/nft-basics.log"
: > "$LOG"

run_nft_case() {
    local label="$1" script="$2"
    section "$LOG" "$label"
    {
        printf '### %s\n' "$label"
        printf '$ unshare -Urn bash -c %q\n' "$script"
        unshare -Urn bash -c "ip link set lo up; $script" 2>&1
        printf 'rc=%d\n\n' "$?"
    } >> "$LOG"
}

run_nft_case "nat-output-chain-and-redirect" '
set -x
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
nft list ruleset
'

run_nft_case "idempotency-add-table-chain-rule" '
set -x
nft add table inet sp
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
nft add rule inet sp out tcp dport 8080 redirect to :17890
nft list ruleset
'

run_nft_case "table-and-chain-comments-json" '
nft add table inet sp2 "{ comment \"managed-by=shadowpass\"; }"
nft add chain inet sp2 out "{ type nat hook output priority -100; policy accept; comment \"managed-by=shadowpass\"; }"
nft list ruleset
nft -j list ruleset | python3 -c "
import sys, json
d = json.load(sys.stdin)
for o in d[\"nftables\"]:
    if \"table\" in o and o[\"table\"][\"family\"] == \"inet\":
        print(\"TABLE\", o[\"table\"])
    if \"chain\" in o and o[\"chain\"][\"family\"] == \"inet\":
        print(\"CHAIN\", o[\"chain\"])
"
'

run_nft_case "nat-priority-bounds" '
for p in -201 -200 -199 -150 -100 0 50 100; do
  nft delete table inet bound 2>/dev/null || true
  nft add table inet bound
  out=$(nft add chain inet bound out "{ type nat hook output priority $p; policy accept; }" 2>&1)
  rc=$?
  echo "priority=$p rc=$rc ${out//$'\''\n'\''/ | }"
  nft delete table inet bound 2>/dev/null || true
done
'

run_nft_case "priority-probe-via-json" '
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
nft add table inet other
nft add chain inet other c "{ type filter hook output priority 0; policy accept; }"
nft -j list ruleset | python3 -c "
import sys, json
d = json.load(sys.stdin)
for o in d[\"nftables\"]:
    c = o.get(\"chain\")
    if c:
        print(\"chain\", c[\"family\"], c[\"table\"], c[\"name\"], \"hook=\", c.get(\"hook\"), \"prio=\", c.get(\"prio\"))
"
'

sanitize_log "$LOG"
echo "wrote $LOG"