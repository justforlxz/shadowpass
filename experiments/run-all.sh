#!/usr/bin/env bash
# Re-run every phase-0 experiment and refresh experiments/evidence/*.log.
# Requires: unshare, nft, ip, python3, rustc in ~/.cargo/bin, sccache.
# host-nftables.sh is intentionally separate: it is a read-only root capture.
set -euo pipefail
cd "$(dirname "$0")"
source ./lib.sh

if [[ ! -f "$EVIDENCE_DIR/host-nftables.log" ]]; then
    printf 'error: missing required file: %s/host-nftables.log\n' "$EVIDENCE_DIR" >&2
    printf 'run ./experiments/host-nftables.sh first (read-only root capture), or copy the existing log into that evidence directory.\n' >&2
    exit 1
fi

scripts=(
    host-facts.sh
    nft-basics.sh
    priority-order.sh
    batch-lifecycle.sh
    origdst.sh
    tproxy-output-limit.sh
    mark-exclusion.sh
    v6only.sh
    routing-path-sim.sh
    uid-exclusion.sh
)
failed=()
for s in "${scripts[@]}"; do
    echo "=== running $s ==="
    if "./$s"; then
        echo "=== $s: PASS ==="
    else
        rc=$?
        echo "=== $s: FAIL rc=$rc ==="
        failed+=("$s")
    fi
done

echo "=== re-applying redaction to all evidence logs ==="
shopt -s nullglob
logs=("$EVIDENCE_DIR"/*.log)
if ((${#logs[@]} == 0)); then
    echo "error: no evidence logs found in $EVIDENCE_DIR" >&2
    exit 1
fi
for log in "${logs[@]}"; do
    python3 "$REPO_ROOT/experiments/sanitize-evidence.py" "$log"
done

echo "=== evidence gate ==="
if ! python3 "$REPO_ROOT/experiments/verify-evidence.py" --evidence "$EVIDENCE_DIR"; then
    failed+=("verify-evidence.py")
fi

echo "=== evidence gate self-test ==="
if ! python3 "$REPO_ROOT/experiments/verify-evidence.py" --evidence "$EVIDENCE_DIR" --self-test; then
    failed+=("verify-evidence.py --self-test")
fi

if ((${#failed[@]} > 0)); then
    echo "=== FAILED: ${failed[*]} ===" >&2
    exit 1
fi
echo "=== all experiments finished; evidence in $(pwd)/evidence ==="