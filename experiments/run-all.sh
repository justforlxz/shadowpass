#!/usr/bin/env bash
# Re-run every phase-0 experiment and refresh experiments/evidence/*.log.
# Requires: unshare, nft, ip, python3, rustc in ~/.cargo/bin, sccache.
set -euo pipefail
cd "$(dirname "$0")"

for s in host-facts.sh nft-basics.sh priority-order.sh batch-lifecycle.sh \
         origdst.sh tproxy-output-limit.sh mark-exclusion.sh; do
    echo "=== running $s ==="
    "./$s"
done

echo "=== all experiments finished; evidence in $(pwd)/evidence ==="