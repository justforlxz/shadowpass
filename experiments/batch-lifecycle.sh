#!/usr/bin/env bash
# Batch lifecycle experiment in a rootless netns:
# - one nft -f batch is atomic: a failing rule rolls back the whole batch
# - delete own table + recreate in one batch replaces rules atomically
# - deleting a missing table fails with a diagnostic (no silent success)
# - a table comment set at creation identifies service ownership
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/batch-lifecycle.log"
: > "$LOG"

section "$LOG" "atomic-rollback-and-replace"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
cat > "$SHADOWPASS_CACHE_DIR/v1.nft" <<EOF
add table inet sp
add chain inet sp out { type nat hook output priority -100 ; policy accept ; }
add rule inet sp out tcp dport 8080 redirect to :17890
EOF
nft -f "$SHADOWPASS_CACHE_DIR/v1.nft"; echo v1_rc=$?
echo "--- v1 installed:"
nft list ruleset

cat > "$SHADOWPASS_CACHE_DIR/v2bad.nft" <<EOF
delete table inet sp
add table inet sp
add chain inet sp out { type nat hook output priority -100 ; policy accept ; }
add rule inet sp out tcp dport 8081 redirect to :17891
add rule inet sp out this is invalid
EOF
nft -f "$SHADOWPASS_CACHE_DIR/v2bad.nft"; echo v2bad_rc=$?
echo "--- after failed replace (must still be v1):"
nft list ruleset

cat > "$SHADOWPASS_CACHE_DIR/v2.nft" <<EOF
delete table inet sp
add table inet sp
add chain inet sp out { type nat hook output priority -100 ; policy accept ; }
add rule inet sp out tcp dport 8081 redirect to :17891
EOF
nft -f "$SHADOWPASS_CACHE_DIR/v2.nft"; echo v2_rc=$?
echo "--- after successful replace:"
nft list ruleset

nft delete table inet does_not_exist; echo delete_missing_rc=$?
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

section "$LOG" "table-ownership-comment"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
nft add table inet sp "{ comment \"managed-by=shadowpass\"; }"
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; comment \"managed-by=shadowpass\"; }"
echo "--- ownership comment at creation:"
nft list ruleset
echo "--- re-adding the table with a different comment leaves the original unchanged:"
nft add table inet sp "{ comment \"different-comment\"; }" 2>&1; echo re_add_rc=$?
nft list ruleset
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

section "$LOG" "reload-duplicate-start-and-abnormal-exit"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
cat > "$SHADOWPASS_CACHE_DIR/install.nft" <<EOF
add table inet sp
add chain inet sp out { type nat hook output priority -100 ; policy accept ; }
add rule inet sp out tcp dport 8080 redirect to :17890
EOF
cat > "$SHADOWPASS_CACHE_DIR/replace.nft" <<EOF
delete table inet sp
add table inet sp
add chain inet sp out { type nat hook output priority -100 ; policy accept ; }
add rule inet sp out tcp dport 8080 redirect to :17890
EOF

echo "--- first start (table absent):"
nft -f "$SHADOWPASS_CACHE_DIR/install.nft"; echo install_rc=$?

echo "--- reload / duplicate start (atomic replace, applied twice):"
nft -f "$SHADOWPASS_CACHE_DIR/replace.nft"; echo replace1_rc=$?
nft -f "$SHADOWPASS_CACHE_DIR/replace.nft"; echo replace2_rc=$?
echo "--- rule count after two replaces (must be 1):"
nft -a list table inet sp

echo "--- abnormal exit: a process installs rules and is killed; rules stay in kernel:"
bash -c "nft -f \"$SHADOWPASS_CACHE_DIR/replace.nft\"; sleep 30" &
bg=$!
sleep 0.5
kill -9 "$bg" 2>/dev/null
wait "$bg" 2>/dev/null
echo "background process killed, table still present:"
nft list table inet sp | head -8

echo "--- explicit cleanup removes only our table:"
nft delete table inet sp; echo cleanup_rc=$?
nft list ruleset
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

sanitize_log "$LOG"
echo "wrote $LOG"