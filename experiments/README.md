# Phase-0 network path experiments

These scripts are one-off investigations for `docs/NETWORK-PATH-INVESTIGATION.md`.
They are not part of the future `shadowpass` crate and must not be imported by it.

Every network-mutating experiment runs inside a fresh rootless user+network
namespace (`unshare -Urn`), so the host's network, `ip rule`, routes, nftables
and Mihomo configuration are never touched. The host-level scripts are
read-only: `host-facts.sh` reads unprivileged state, and `host-nftables.sh`
performs an explicit root read-only capture.

## Requirements

- `unshare` with unprivileged user namespaces enabled
- an `/etc/subuid` entry for the current user (required by `uid-exclusion.sh`
  to map a second UID; the script exits with an explicit error if no range is
  available)
- `nft` (tested with nftables v1.1.3), `iptables-nft` for the iptables-nft
  chain-visibility case
- `ip` (iproute2)
- `python3` (stdlib only)
- `rustc` in `~/.cargo/bin` and `sccache` in `~/.local/bin/sccache`
  (both are used by `lib.sh` to build `origdst-probe.rs`)
- `sudo` credential for `host-nftables.sh` only. It is read from
  `~/.config/uniontech-account.json` (field `default.password`) by `python3`
  and passed to `sudo -S` over stdin; it is never printed or written to
  evidence. Override the file with `SHADOWPASS_ACCOUNT_JSON=/path/to/file`.

## Run everything

```bash
./experiments/run-all.sh
```

`run-all.sh` runs every network-mutating experiment plus `host-facts.sh`,
re-applies redaction to all evidence logs, and runs `verify-evidence.py` as an
evidence gate. Both the gate and its `--self-test` honor `--evidence` or
`SHADOWPASS_EVIDENCE_DIR` (default `experiments/evidence`); `run-all.sh` passes
its selected directory to both. The self-test proves the redirect is really
checked, and rejects a wrong cross-family order or a running Mihomo process.
It exits non-zero if any script, the evidence gate, or the self-test fails.

`run-all.sh` requires `host-nftables.log` to already exist in the selected
evidence directory because `host-nftables.sh` is a separate read-only root
capture. Run `./experiments/host-nftables.sh` first; if the file is missing,
`run-all.sh` exits with an explicit error naming the missing path.

`host-facts.log` records the actual result of `sudo -n true` and non-root
`nft -a list ruleset`; their `rc=1` lines are accepted only in those two command
blocks, so a root or passwordless-sudo host that records `rc=0` still passes the
gate.

`host-nftables.sh` is intentionally not part of `run-all.sh` because it needs
the local sudo credential and reads the host ruleset:

```bash
./experiments/host-nftables.sh
```

Each script writes its output (commands, exit codes and raw output) to
`experiments/evidence/<name>.log`. A failed command inside an experiment is
recorded with its `rc=`; `run-all.sh` fails if a script itself fails or the
evidence gate rejects a log.

## Scripts

| Script | Purpose |
|---|---|
| `host-facts.sh` | Read-only host facts: versions, `ip rule`, routes, table 52, non-root nftables permission, Mihomo presence, kernel modules. |
| `host-nftables.sh` | Read-only root capture of the host nftables ruleset (text + JSON), `ip rule`, `ip -6 rule` and `ip route show table all`; sanitizes all evidence before writing. |
| `nft-basics.sh` | Create a nat OUTPUT chain + REDIRECT in a netns; idempotency of `add table`/`add chain`/`add rule`; table/chain comments and JSON metadata; nat priority bounds; runtime priority probing via `nft -j`. |
| `priority-order.sh` | Prove smaller priority runs earlier (`-50 -> 0 -> 10`), show equal-priority ordering is undefined both within one family and across `ip`/`inet` families, show `iptables-nft -t nat OUTPUT` appears in `nft -j` at priority `-100`, and insert/remove a probe chain in two batches. |
| `batch-lifecycle.sh` | Atomic `nft -f` rollback and replace; delete-missing-table diagnostic; ownership comment; reload/duplicate start; abnormal exit leaves rules; explicit cleanup. |
| `origdst.sh` | IPv4 `SO_ORIGINAL_DST` / IPv6 `IP6T_SO_ORIGINAL_DST` after OUTPUT REDIRECT: loopback and veth-routed destinations, non-redirected guard, rapid RST, conntrack expiry, buffer-size boundaries, 500 concurrent connections. |
| `tproxy-output-limit.sh` | Show `tproxy` is rejected in OUTPUT nat/filter; show mark + policy-routing + local route does not capture locally generated TCP; show the transparent-listener control works once an explicit local `src` and `IP_TRANSPARENT` are added, and requires per-port listeners. |
| `mark-exclusion.sh` | `meta mark 0x5350 return` lets the proxy's own marked socket bypass REDIRECT while an unmarked connection is still redirected. |
| `v6only.sh` | `IPV6_V6ONLY` can be set before bind but returns `EINVAL` if set after bind. |
| `routing-path-sim.sh` | Replicate the host rule priorities and table 52 in a rootless netns; confirm with nft output counters that `1.1.1.1`/`198.18.0.1` leave through `ts0` while `223.5.5.5` leaves through `wan0`. |
| `uid-exclusion.sh` | `meta skuid 1000 counter return` excludes a whole UID from REDIRECT; root/unmarked traffic is still redirected. Uses subordinate UID mapping. |

Helper files:

- `origdst-probe.rs`: raw `getsockopt` probe used by `origdst.sh` and
  `mark-exclusion.sh`; `lib.sh` builds it with sccache.
- `sanitize-evidence.py`: idempotent repository-wide redaction using only
  generic patterns (host name -> `<host>`; RFC1918 IPv4 -> first two octets +
  `x.x` while keeping any CIDR suffix; CGNAT peers -> `100.x.x.x`; host-specific
  IPv6 suffixes -> `x`; home path -> `/home/<user>`; non-root UID -> `<uid>`,
  `uid 0` preserved; `sudo` verification banner lines dropped while other lines,
  including blank lines, are kept; the current account name, numeric UID and
  `unshare --map-users/--map-groups` values are derived at runtime and replaced
  too). It refuses to touch non-evidence/non-doc files (`.sh`, `.rs`, `.py`), so
  test addresses and network configuration literals in scripts stay executable;
  it is applied only to every evidence log and to the docs that quote them.
- `verify-evidence.py`: gate that checks every required log exists and carries
  its expected `RESULT` lines, including routing counter invariants; scans every
  evidence log for concrete private addresses, unredacted home paths, non-root
  numeric UIDs, the current account/hostname and unsanitized uid/gid mappings;
  and rejects unexpected `Error:`/`rc=1` lines (only the documented negative-test
  errors are allowed). Reads `--evidence`, then `SHADOWPASS_EVIDENCE_DIR`, then
  the repository default; `--self-test` proves that redirection is effective and
  that an injected `Error: any valid prefix` line is rejected.

## Notes

- Evidence logs are sanitized by `sanitize-evidence.py`; raw addresses are not
  relied on for the design, only the ranges and route/rule priorities.
- `host-facts.log` records that `sudo -n` requires a password and that
  `nft list ruleset` is unreadable as a normal user. `host-nftables.log`
  records the supplemental read-only root capture; every nftables experiment
  that *changes* state still runs in rootless netns.
- No credential or `sudo` banner is written to any evidence log or doc.
- `origdst-probe.rs` deliberately declares the few libc entry points it needs
  instead of pulling in the `libc` crate, so the probe builds offline with
  plain `rustc`.
- Scripts that intentionally test failing nft commands record the expected
  nonzero `rc=` instead of using `set -e`; `routing-path-sim.sh` uses
  `set -euo pipefail` because every setup step is required. `verify-evidence.py`
  rejects unexpected `Error:`/`rc=1` lines, so a swallowed setup failure cannot
  reach a PASS.