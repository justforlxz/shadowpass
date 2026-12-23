#!/usr/bin/env bash
# Minimal IPV6_V6ONLY experiment: prove what happens when setsockopt is called
# before and after bind, instead of asserting it from memory.
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/v6only.log"
: > "$LOG"

cat > "$CACHE_DIR/v6only-inner.py" <<'PY'
import socket

before = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
try:
    before.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    print("before_bind_setsockopt=OK")
except OSError as e:
    print(f"before_bind_setsockopt=ERR errno={e.errno} {e.strerror}")
before.bind(("::1", 0))
before.close()

after = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
after.bind(("::1", 0))
for value in (1, 0):
    try:
        after.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, value)
        print(f"after_bind_setsockopt_value_{value}=OK")
    except OSError as e:
        print(f"after_bind_setsockopt_value_{value}=ERR errno={e.errno} {e.strerror}")
after.close()
PY

section "$LOG" "setsockopt-before-vs-after-bind"
{
    printf '$ unshare -Urn bash -c "ip link set lo up; python3 ..."\n'
    unshare -Urn bash -c "ip link set lo up; python3 '$CACHE_DIR/v6only-inner.py'" 2>&1
    printf 'rc=%d\n\n' "$?"
} >> "$LOG"

sanitize_log "$LOG"
echo "wrote $LOG"