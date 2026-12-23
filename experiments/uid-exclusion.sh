#!/usr/bin/env bash
# Verify that `meta skuid <uid> ... return` can exclude one process UID from the
# OUTPUT REDIRECT. This models a non-root Mihomo process; the Smart Proxy's own
# sockets use the mark-based exclusion in mark-exclusion.sh.
#
# The namespace maps the current user to root and one subordinate UID to 1000, so
# the test can create sockets owned by a different UID without touching the host.
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/uid-exclusion.log"
: > "$LOG"
PROBE="$(build_probe)" || { echo "failed to build probe" >&2; exit 1; }
export SHADOWPASS_PROBE_BIN="$PROBE"

ME_UID=$(id -u)
ME_GID=$(id -g)
SUBUID=$(awk -F: -v u="$(id -un)" '$1==u {print $2; exit}' /etc/subuid)
if [[ -z "${SUBUID:-}" ]]; then
    echo "no /etc/subuid range for $(id -un); cannot map a second UID" >&2
    exit 1
fi

cat > "$CACHE_DIR/uid-exclusion-inner.sh" <<'INNER'
#!/usr/bin/env bash
set -u
ip link set lo up
ip addr add 192.0.2.1/32 dev lo

# Direct listener on 127.0.0.1:8080, the "Mihomo already handles it" path.
python3 - <<'PY' &
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 8080))
s.listen(8)
s.settimeout(5)
try:
    c, peer = s.accept()
    print("DIRECT accepted", peer, flush=True)
    c.close()
except Exception as e:
    print("DIRECT error", repr(e), flush=True)
s.close()
PY
direct_pid=$!

nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
nft add rule inet sp out meta skuid 1000 counter return
nft add rule inet sp out tcp dport 8080 redirect to :17890

echo "--- UID 1000 client to 127.0.0.1:8080 must bypass REDIRECT"
setpriv --reuid=1000 --regid=1000 --clear-groups python3 - <<'PY'
import socket
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", 8080))
    print("uid1000 client connected OK")
except Exception as e:
    print("uid1000 client connect ERROR", repr(e))
s.close()
PY

echo "--- unmarked root client to 192.0.2.1:8080 must still be redirected"
"$SHADOWPASS_PROBE_BIN" v4-roundtrip 127.0.0.1:17890 192.0.2.1:8080 1

sleep 0.2
kill "$direct_pid" 2>/dev/null
wait "$direct_pid" 2>/dev/null || true
echo "--- counters (the first rule must show a nonzero packet count):"
nft -a list chain inet sp out
INNER

section "$LOG" "uid-based-exclusion"
{
    printf '$ unshare --user --map-users=0:%s:1 --map-users=1000:%s:1 --map-groups=0:%s:1 --map-groups=1000:%s:1 --net bash %s\n' \
        "$ME_UID" "$SUBUID" "$ME_GID" "$SUBUID" "$CACHE_DIR/uid-exclusion-inner.sh"
    unshare --user --map-users="0:$ME_UID:1" --map-users="1000:$SUBUID:1" \
        --map-groups="0:$ME_GID:1" --map-groups="1000:$SUBUID:1" --net \
        bash "$CACHE_DIR/uid-exclusion-inner.sh" 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

sanitize_log "$LOG"
echo "wrote $LOG"