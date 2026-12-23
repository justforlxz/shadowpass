#!/usr/bin/env bash
# Mark-based self-exclusion: Smart Proxy's own outbound sockets bypass the
# OUTPUT redirect. Mark 0x5350 is outside the host's tailscale mask 0x80000/0xff0000.
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/mark-exclusion.log"
: > "$LOG"
PROBE="$(build_probe)" || { echo "failed to build $PROBE_BIN" >&2; exit 1; }

section "$LOG" "marked-client-bypasses-redirect"
{
    printf '$ unshare -Urn bash -c ...\n'
    unshare -Urn bash -c '
ip link set lo up
ip addr add 192.0.2.1/32 dev lo

# Direct listener on 127.0.0.1:8080, records what reaches it.
python3 - <<"PY" &
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 8080)); s.listen(8); s.settimeout(5)
try:
    c, peer = s.accept()
    print("direct listener accepted", peer, flush=True)
    c.close()
except Exception as e:
    print("direct listener error", repr(e), flush=True)
s.close()
PY
direct_pid=$!

nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out meta mark 0x5350 return
nft add rule inet sp out tcp dport 8080 redirect to :17890

echo "--- unmarked client to 192.0.2.1:8080 must be redirected to 127.0.0.1:17890"
'"$PROBE"' v4-roundtrip 127.0.0.1:17890 192.0.2.1:8080 1

echo "--- marked client (SO_MARK 0x5350) to 127.0.0.1:8080 must bypass redirect and reach direct listener"
python3 - <<"PY"
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x5350)
s.settimeout(2)
try:
    s.connect(("127.0.0.1", 8080))
    print("marked client connected OK")
except Exception as e:
    print("marked client connect ERROR", repr(e))
s.close()
PY
sleep 0.2
kill "$direct_pid" 2>/dev/null
wait "$direct_pid" 2>/dev/null || true
nft list ruleset
' 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

sanitize_log "$LOG"
echo "wrote $LOG"