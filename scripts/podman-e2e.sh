#!/usr/bin/env bash
# Isolated rootless podman smoke test for shadowpass.
#
# Runs the daemon, a mock HTTP CONNECT proxy and two mock HTTP origins inside
# one rootless podman container with its own network namespace (--network=none,
# never --network=host). Host nftables, routes, links and addresses are never
# modified: the script records read-only host snapshots before and after and
# fails if they differ.
#
# Requirements: podman, sha256sum, ip (read-only host snapshot), plus the build
# context in this repository. The container image (deploy/Containerfile, target
# "e2e") supplies shadowpass, sp-mock, nft, curl, python3, iproute2.
#
# Exit codes: 0 = pass, 1 = fail, 77 = skip (podman missing or no container
# runtime available in this environment).
#
# Environment:
#   SP_PODMAN_RUNTIME      OCI runtime binary passed as podman --runtime
#                          (workaround when the host crun cannot create
#                          containers; see deploy/podman.md)
#   SP_PODMAN_IMAGE        e2e image tag (default shadowpass:podman-e2e)
#   SP_PODMAN_SKIP_BUILD=1 reuse an existing SP_PODMAN_IMAGE without building
#   SP_PODMAN_KEEP=1       keep the temporary work directory after exit
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

IMAGE="${SP_PODMAN_IMAGE:-shadowpass:podman-e2e}"
WORK="${SP_PODMAN_WORK:-$HOME/.cache/shadowpass-podman-e2e-$$}"
CONTAINER="shadowpass-podman-e2e-$$"
RUNTIME="${SP_PODMAN_RUNTIME:-}"
LOG="$WORK/container.log"

PASS=0
FAIL=0
ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1: $2"; FAIL=$((FAIL + 1)); }
skip() {
  echo "SKIP: $*"
  exit 77
}

podman_cmd() {
  if [ -n "$RUNTIME" ]; then
    podman --runtime "$RUNTIME" "$@"
  else
    podman "$@"
  fi
}

cleanup() {
  podman_cmd rm -f "$CONTAINER" >/dev/null 2>&1 || true
  if [ "${SP_PODMAN_KEEP:-0}" != "1" ]; then
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

command -v podman >/dev/null 2>&1 || skip "podman not found in PATH"
command -v sha256sum >/dev/null 2>&1 || skip "sha256sum not found in PATH"
command -v ip >/dev/null 2>&1 || skip "ip not found in PATH"

mkdir -p "$WORK"

podman_version=$(podman --version 2>/dev/null)
echo "podman version: $podman_version"
if [ -n "$RUNTIME" ]; then
  echo "podman runtime override: $(basename "$RUNTIME")"
fi

host_snapshot() {
  local out="$1"
  {
    echo "## ip rule"
    ip rule show
    echo "## ip -6 rule"
    ip -6 rule show
    echo "## ip route table all"
    ip route show table all | sed -E 's/ expires [0-9]+sec//g; s/ pref [a-z]+//g'
    echo "## ip -6 route table all"
    ip -6 route show table all | sed -E 's/ expires [0-9]+sec//g; s/ pref [a-z]+//g'
    echo "## ip link"
    ip -o link show
    echo "## ip addr"
    ip -o addr show | sed -E 's/ (valid_lft|preferred_lft) [^ ]+//g'
  } >"$out" 2>&1
  if nft list ruleset >"$out.nft" 2>/dev/null; then
    echo "## nft ruleset" >>"$out"
    sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/g' "$out.nft" >>"$out"
    echo "host nft ruleset snapshot: readable" >&2
  else
    echo "## nft ruleset unavailable (read requires CAP_NET_ADMIN)" >>"$out"
    echo "host nft ruleset snapshot: unavailable (read requires CAP_NET_ADMIN)" >&2
  fi
  sha256sum "$out" | awk '{print $1}'
}

host_before=$(host_snapshot "$WORK/host-before.txt")
echo "host snapshot before: $host_before"

if [ "${SP_PODMAN_SKIP_BUILD:-0}" != "1" ]; then
  build_rc=0
  podman_cmd build -f deploy/Containerfile --target e2e -t "$IMAGE" . >"$WORK/build.log" 2>&1 || build_rc=$?
  if [ "$build_rc" -eq 0 ]; then
    ok "image-build"
  elif [ -z "$RUNTIME" ]; then
    echo "note: default podman build failed (OCI isolation); retrying with --isolation=chroot"
    build_rc=0
    podman_cmd build --isolation=chroot -f deploy/Containerfile --target e2e -t "$IMAGE" . >"$WORK/build-chroot.log" 2>&1 || build_rc=$?
    if [ "$build_rc" -eq 0 ]; then
      ok "image-build-chroot"
    else
      bad "image-build" "podman build failed (rc=$build_rc)"
    fi
  else
    bad "image-build" "podman build failed with runtime override (rc=$build_rc)"
  fi
else
  if podman_cmd image exists "$IMAGE" >/dev/null 2>&1; then
    ok "image-reuse"
  else
    bad "image-reuse" "SP_PODMAN_SKIP_BUILD=1 but image not present"
  fi
fi

if [ "$FAIL" -ne 0 ]; then
  echo "PODMAN_E2E FAIL (image build)"
  exit 1
fi

probe_rc=0
podman_cmd run --rm --network=none --entrypoint /bin/true "$IMAGE" >"$WORK/probe.log" 2>&1 || probe_rc=$?
if [ "$probe_rc" -eq 0 ]; then
  ok "runtime-probe"
else
  skip "podman cannot create a container in this environment (probe_exit=$probe_rc); if the host OCI runtime is broken, set SP_PODMAN_RUNTIME to a working crun"
fi

run_rc=0
podman_cmd run --rm --name "$CONTAINER" --network=none --cap-add=NET_ADMIN "$IMAGE" \
  >"$LOG" 2>"$WORK/run.stderr" || run_rc=$?

cat "$LOG"

summary_line=$(grep '^SUMMARY pass=[0-9]* fail=[0-9]*$' "$LOG" | tail -n 1)
cpass=0
cfail=0
if [ -n "$summary_line" ]; then
  cpass=$(printf '%s' "$summary_line" | sed -n 's/^SUMMARY pass=\([0-9]*\) fail=\([0-9]*\)$/\1/p')
  cfail=$(printf '%s' "$summary_line" | sed -n 's/^SUMMARY pass=\([0-9]*\) fail=\([0-9]*\)$/\2/p')
fi

if [ "$run_rc" -eq 0 ] && [ "$cfail" = "0" ] && [ "$cpass" -gt 0 ]; then
  ok "container-scenario"
else
  bad "container-scenario" "rc=$run_rc container_pass=${cpass:-0} container_fail=${cfail:-0}"
fi

podman_cmd rm -f "$CONTAINER" >/dev/null 2>&1 || true

host_after=$(host_snapshot "$WORK/host-after.txt")
if [ "$host_before" = "$host_after" ] && [ -n "$host_before" ]; then
  ok "host-state-unchanged"
else
  bad "host-state-unchanged" "host snapshot changed: $host_before -> $host_after"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "PODMAN_E2E FAIL pass=$PASS fail=$FAIL"
  exit 1
fi
echo "PODMAN_E2E OK host_checks=$PASS container_pass=$cpass container_fail=$cfail"
