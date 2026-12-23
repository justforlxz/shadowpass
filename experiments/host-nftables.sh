#!/usr/bin/env bash
# Read-only capture of the host nftables and routing state.
#
# This is the only script in experiments/ that intentionally runs commands as
# root, because `nft list ruleset` is not readable by a normal user. It never
# installs, deletes or flushes anything. The sudo password is read from the
# owner-provided account JSON by python3 and passed to `sudo -S` over stdin; it
# is never echoed, never stored in the repository and never written to the
# evidence file.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

CAP="$CACHE_DIR/host-capture"
ACCOUNT_JSON="${SHADOWPASS_ACCOUNT_JSON:-$HOME/.config/uniontech-account.json}"
LOG="$EVIDENCE_DIR/host-nftables.log"

mkdir -p "$CAP"
chmod 700 "$CAP" 2>/dev/null || true

if [[ ! -r "$ACCOUNT_JSON" ]]; then
    printf 'cannot read credential file: %s\n' "$ACCOUNT_JSON" >&2
    exit 1
fi

# Validate without printing the password. The password value stays in the
# python process and is only emitted into the pipe consumed by sudo.
if ! python3 -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
p = d.get("default", {}).get("password")
assert isinstance(p, str) and p
' "$ACCOUNT_JSON" >/dev/null 2>&1; then
    printf 'credential file has no usable default.password: %s\n' "$ACCOUNT_JSON" >&2
    exit 1
fi

# Usage: sudo_capture <basename> <shell command>
# The command runs as root but writes its stdout/stderr/rc into the cache dir,
# so the sudo process's own PAM banner never gets mixed into the captured text.
sudo_capture() {
    local name="$1" cmd="$2"
    python3 -c '
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["default"]["password"])
' "$ACCOUNT_JSON" 2>/dev/null \
        | sudo -S -p '' bash -c "$cmd > '$CAP/$name.out' 2> '$CAP/$name.err'; echo \$? > '$CAP/$name.rc'" \
            >/dev/null 2>&1

    if [[ ! -f "$CAP/$name.rc" ]]; then
        printf 'capture failed (no rc file): %s\n' "$name" >&2
        return 1
    fi
    local rcval
    rcval="$(cat "$CAP/$name.rc")"
    printf 'captured %s rc=%s\n' "$name" "$rcval"
    if [[ "$rcval" != "0" ]]; then
        printf 'capture failed: %s rc=%s\n' "$name" "$rcval" >&2
        return 1
    fi
}

sudo_capture nft-text  'nft -a list ruleset'
sudo_capture nft-json  'nft -j list ruleset'
sudo_capture ip-rule   'ip rule show'
sudo_capture ip6-rule  'ip -6 rule show'
sudo_capture routes-all 'ip route show table all'

python3 - "$CAP" "$LOG" <<'PY'
import json
import os
import re
import sys

cap = sys.argv[1]
log_path = sys.argv[2]


# Concrete Tailscale CGNAT peer/interface addresses are personal identifiers.
# CIDR ranges (e.g. 100.x.x.x/10) are kept: they are part of the design input.
V4_CGNAT = re.compile(r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+(?![\d/])")
V6_TAILSCALE = re.compile(r"fd7a:115c:a1e0::[0-9a-f]+(?::[0-9a-f]+)*(?![\da-f:/])")


def sanitize(text):
    text = V4_CGNAT.sub("100.x.x.x", text)
    text = V6_TAILSCALE.sub("fd7a:115c:a1e0::x", text)
    # Drop only the localized PAM banner; keep every other line, including
    # blank lines and tool errors, so failures are never silently swallowed.
    return "\n".join(line for line in text.splitlines() if line.strip() != "验证成功")


def read(name):
    path = os.path.join(cap, name)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return sanitize(fh.read())
    except FileNotFoundError:
        return ""


def rc(name):
    try:
        with open(os.path.join(cap, name + ".rc"), encoding="utf-8") as fh:
            return fh.read().strip()
    except FileNotFoundError:
        return "missing"


def emit_command(out, label, name):
    body = read(name + ".out").rstrip("\n")
    err = read(name + ".err").rstrip("\n")
    out.append(f"### {label}")
    out.append(f"$ {label}")
    if body:
        out.append(body)
    if err:
        out.append("# stderr:")
        out.append(err)
    out.append(f"rc={rc(name)}")
    out.append("")


def main():
    out = []
    out.append("# Host nftables and routing capture (read-only, sudo)")
    out.append("")
    out.append("Captured by `experiments/host-nftables.sh` on <host>.")
    out.append("This file is generated evidence; do not edit it by hand.")
    out.append("")
    out.append("- The script runs only read-only commands: `nft -a list ruleset`, `nft -j list ruleset`,")
    out.append("  `ip rule show`, `ip -6 rule show`, `ip route show table all`.")
    out.append("- The sudo password is read by python3 from a local owner credential file and piped to")
    out.append("  `sudo -S` on stdin. It is never echoed, written to this file or committed.")
    out.append("- Sanitization: this generator redacts concrete Tailscale CGNAT peers to `100.x.x.x` and")
    out.append("  concrete Tailscale IPv6 addresses to `fd7a:115c:a1e0::x`; the common sanitizer then")
    out.append("  x-forms RFC1918 IPv4 addresses (keeping the first two octets and CIDR suffix), host")
    out.append("  names, home paths and UIDs before the file is committed.")
    out.append("")

    out.append("\n===== nftables (text) =====\n")
    emit_command(out, "nft -a list ruleset", "nft-text")

    out.append("\n===== nftables (JSON metadata) =====\n")
    raw_json = read("nft-json.out").strip()
    out.append("### nft -j list ruleset (parsed summary)")
    out.append("$ nft -j list ruleset")
    if not raw_json:
        out.append("(no JSON output)")
        out.append(f"rc={rc('nft-json')}")
        out.append("")
    else:
        try:
            doc = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            out.append(f"JSON parse failed: {exc}")
            out.append(f"rc={rc('nft-json')}")
            out.append("")
        else:
            entries = doc.get("nftables", [])
            tables = [e["table"] for e in entries if "table" in e]
            chains = [e["chain"] for e in entries if "chain" in e]
            rules = [e["rule"] for e in entries if "rule" in e]
            out.append("tables:")
            for t in tables:
                out.append(
                    "  family={family} name={name} handle={handle}".format(
                        family=t.get("family"), name=t.get("name"), handle=t.get("handle")
                    )
                )
            out.append("")
            out.append(f"chains={len(chains)} rules={len(rules)}")
            out.append("")
            out.append("chain metadata:")
            for c in chains:
                out.append(
                    "  family={family} table={table} name={name} type={type} hook={hook} "
                    "prio={prio} policy={policy} comment={comment}".format(
                        family=c.get("family", ""),
                        table=c.get("table", ""),
                        name=c.get("name", ""),
                        type=c.get("type", "-"),
                        hook=c.get("hook", "-"),
                        prio=c.get("prio", "-"),
                        policy=c.get("policy", "-"),
                        comment=c.get("comment", "-"),
                    )
                )
            out.append("")
            out.append("OUTPUT and PREROUTING base chains:")
            found = False
            for c in chains:
                if c.get("hook") in ("output", "prerouting"):
                    found = True
                    out.append(
                        "  {family}/{table} {name}: type={type} hook={hook} prio={prio} policy={policy}".format(
                            family=c.get("family", ""),
                            table=c.get("table", ""),
                            name=c.get("name", ""),
                            type=c.get("type", "-"),
                            hook=c.get("hook", ""),
                            prio=c.get("prio", "-"),
                            policy=c.get("policy", "-"),
                        )
                    )
            if not found:
                out.append("  (none)")
            out.append("")
            out.append("chain-name matches for mihomo/clash:")
            matches = [
                f"{c.get('family')}/{c.get('table')} {c.get('name')}"
                for c in chains
                if "mihomo" in str(c.get("name", "")).lower()
                or "clash" in str(c.get("name", "")).lower()
            ]
            out.extend(("  " + m for m in matches) if matches else ["  (none)"])
            out.append(f"rc={rc('nft-json')}")
            out.append("")

    out.append("\n===== ip rule =====\n")
    emit_command(out, "ip rule show", "ip-rule")

    out.append("\n===== ip -6 rule =====\n")
    emit_command(out, "ip -6 rule show", "ip6-rule")

    out.append("\n===== routes, all tables =====\n")
    emit_command(out, "ip route show table all", "routes-all")

    with open(log_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
        fh.write("\n")
    print(f"wrote {log_path}")


main()
PY

sanitize_log "$LOG"