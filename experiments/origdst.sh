#!/usr/bin/env bash
# Original-destination experiments for local OUTPUT + nat REDIRECT + conntrack.
# Runs entirely in rootless netns; the host network is untouched.
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/origdst.log"
: > "$LOG"
PROBE="$(build_probe)" || { echo "failed to build $PROBE_BIN" >&2; exit 1; }

run_netns() {
    local label="$1" script="$2"
    local f="$CACHE_DIR/origdst-$label.sh"
    printf '#!/usr/bin/env bash\nip link set lo up\n%s\n' "$script" > "$f"
    section "$LOG" "$label"
    {
        printf '### %s\n' "$label"
        printf '$ unshare -Urn bash %s\n' "$f"
        unshare -Urn bash "$f" 2>&1
        printf 'rc=%d\n\n' "$?"
    } >> "$LOG"
}

common_v4='
ip addr add 192.0.2.1/32 dev lo
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
'

common_v6='
ip -6 addr add 2001:db8::1/128 dev lo
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
'

run_netns "v4-roundtrip-loopback-destination" "$common_v4
$PROBE v4-roundtrip 127.0.0.1:17890 192.0.2.1:8080 5
"

run_netns "v4-roundtrip-routed-destination-via-veth" '
ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
ip addr add 198.51.100.1/24 dev v0
ip route get 198.51.100.7
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
'"$PROBE"' v4-roundtrip 127.0.0.1:17890 198.51.100.7:8080 5
'

run_netns "v6-roundtrip-loopback-destination" "$common_v6
$PROBE v6-roundtrip [::1]:17890 [2001:db8::1]:8080 5
"

run_netns "v6-roundtrip-routed-destination-via-veth" '
ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
ip -6 addr add 2001:db8:1::1/64 dev v0
ip -6 route get 2001:db8:1::7
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
'"$PROBE"' v6-roundtrip [::1]:17890 [2001:db8:1::7]:8080 5
'

run_netns "non-redirected-direct-connection-guard" "$common_v4
$PROBE v4-roundtrip 127.0.0.1:17890 127.0.0.1:17890 3
"

run_netns "v4-rapid-RST-before-accept" "$common_v4
$PROBE v4-roundtrip 127.0.0.1:17890 192.0.2.1:8080 50 --rst
"

run_netns "conntrack-entry-expiry-v4" '
ip addr add 192.0.2.1/32 dev lo
echo 2 > /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
'"$PROBE"' v4-single 127.0.0.1:17890 192.0.2.1:8080 --sleep-before-orig 4
probe_rc=$?
echo "expected failure: conntrack entry expired after 4s, probe_rc=$probe_rc"
'

run_netns "conntrack-entry-expiry-v6" '
ip -6 addr add 2001:db8::1/128 dev lo
echo 2 > /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
'"$PROBE"' v6-single [::1]:17890 [2001:db8::1]:8080 --sleep-before-orig 4
probe_rc=$?
echo "expected failure: conntrack entry expired after 4s, probe_rc=$probe_rc"
'

# Buffer-size boundary and concurrent stress use python3 (stdlib only), in a
# separate netns so the nft rules cannot leak.
run_netns "getsockopt-buffer-size-boundaries" '
ip addr add 192.0.2.1/32 dev lo
ip -6 addr add 2001:db8::1/128 dev lo
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
python3 - <<"PY"
import socket

def one(family, dst, listen, level, opt, size):
    srv = socket.socket(family)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(listen)
    srv.listen(4)
    cli = socket.socket(family)
    cli.settimeout(2)
    cli.connect(dst)
    conn, _ = srv.accept()
    try:
        raw = conn.getsockopt(level, opt, size)
        print(f"family={family} size={size} OK len={len(raw)} raw={raw.hex()}")
    except OSError as e:
        print(f"family={family} size={size} ERR errno={e.errno} {e.strerror}")
    conn.close(); cli.close(); srv.close()

print("--- IPv4 SO_ORIGINAL_DST buffer sizes")
for size in (8, 12, 16, 20):
    one(socket.AF_INET, ("192.0.2.1", 8080), ("127.0.0.1", 17890), socket.SOL_IP, 80, size)
print("--- IPv6 IP6T_SO_ORIGINAL_DST buffer sizes")
for size in (8, 12, 16, 20, 28):
    one(socket.AF_INET6, ("2001:db8::1", 8080), ("::1", 17890), socket.IPPROTO_IPV6, 80, size)
PY
'

run_netns "v4-500-concurrent-connections" '
ip addr add 192.0.2.1/32 dev lo
nft add table inet sp
nft add chain inet sp out "{ type nat hook output priority -100 ; policy accept ; }"
nft add rule inet sp out tcp dport 8080 redirect to :17890
python3 - <<"PY"
import socket, struct, threading, time

N = 500
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 17890))
listener.listen(1024)
listener.settimeout(10)

clients = []
errors = []
lock = threading.Lock()
go = threading.Event()

def worker():
    try:
        s = socket.create_connection(("192.0.2.1", 8080), timeout=5)
        with lock:
            clients.append(s)
        go.wait(10)
        s.close()
    except Exception as e:
        with lock:
            errors.append(repr(e))

threads = [threading.Thread(target=worker) for _ in range(N)]
for t in threads:
    t.start()

deadline = time.time() + 15
while time.time() < deadline:
    with lock:
        if len(clients) + len(errors) >= N:
            break
    time.sleep(0.05)

accepted = ok = wrong = opt_err = 0
sample = None
for _ in range(len(clients)):
    try:
        conn, _peer = listener.accept()
    except Exception as e:
        errors.append(f"accept: {e!r}")
        break
    accepted += 1
    try:
        raw = conn.getsockopt(socket.SOL_IP, 80, 16)
        family = struct.unpack("=H", raw[0:2])[0]
        port = struct.unpack("!H", raw[2:4])[0]
        ip = socket.inet_ntoa(raw[4:8])
        if family == 2 and port == 8080 and ip == "192.0.2.1":
            ok += 1
            if sample is None:
                sample = f"{ip}:{port}"
        else:
            wrong += 1
    except OSError as e:
        opt_err += 1
    conn.close()

go.set()
for t in threads:
    t.join(10)
listener.close()
print(f"RESULT requested={N} connected={len(clients)} errors={len(errors)} accepted={accepted} ok={ok} wrong={wrong} opt_err={opt_err} sample={sample}")
print("first_errors=", errors[:3])
PY
'

sanitize_log "$LOG"
echo "wrote $LOG"