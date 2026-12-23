#!/usr/bin/env bash
# Shared helpers for phase-0 network path experiments.
# Every experiment must run inside a rootless user+network namespace so the
# host network, routes, ip rules and nftables are never touched.

set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${SHADOWPASS_CACHE_DIR:-$HOME/.cache/shadowpass}"
EVIDENCE_DIR="${SHADOWPASS_EVIDENCE_DIR:-$REPO_ROOT/experiments/evidence}"
PROBE_BIN="${SHADOWPASS_PROBE_BIN:-$CACHE_DIR/origdst-probe}"
SCCACHE="${SCCACHE_BIN:-$HOME/.local/bin/sccache}"

export SHADOWPASS_CACHE_DIR="$CACHE_DIR"
export SHADOWPASS_EVIDENCE_DIR="$EVIDENCE_DIR"
mkdir -p "$CACHE_DIR" "$EVIDENCE_DIR"

# Record a command with its exit code and combined output into a log file.
# Usage: record <logfile> <label> <command...>
record() {
    local logfile="$1" label="$2"
    shift 2
    local out rc
    out="$("$@" 2>&1)"
    rc=$?
    {
        printf '### %s\n' "$label"
        printf '$ %s\n' "$*"
        printf '%s\n' "$out"
        printf 'rc=%d\n\n' "$rc"
    } >> "$logfile"
    return "$rc"
}

section() {
    local logfile="$1" title="$2"
    printf '\n===== %s =====\n\n' "$title" >> "$logfile"
}

# Apply the repository-wide redaction policy to a generated evidence file.
sanitize_log() {
    python3 "$REPO_ROOT/experiments/sanitize-evidence.py" "$1" >/dev/null
}

build_probe() {
    local src="$REPO_ROOT/experiments/origdst-probe.rs"
    if [[ ! -x "$PROBE_BIN" || "$src" -nt "$PROBE_BIN" ]]; then
        "$SCCACHE" rustc -O --edition 2021 -o "$PROBE_BIN" "$src" >&2 || return 1
    fi
    printf '%s\n' "$PROBE_BIN"
}