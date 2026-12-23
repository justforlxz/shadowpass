# Phase-0 network path experiments

These scripts are one-off investigations for `docs/NETWORK-PATH-INVESTIGATION.md`.
They are not part of the future `shadowpass` crate and must not be imported by it.

Every network-mutating experiment runs inside a fresh rootless user+network
namespace (`unshare -Urn`), so the host's network, `ip rule`, routes, nftables
and Mihomo configuration are never touched. The only host-level script is
`host-facts.sh`, which only reads state.

## Requirements

- `unshare` with unprivileged user namespaces enabled
- `nft` (tested with nftables v1.1.3)
- `ip` (iproute2)
- `python3` (stdlib only)
- `rustc` in `~/.cargo/bin` and `sccache` in `~/.local/bin/sccache`
  (both are used by `lib.sh` to build `origdst-probe.rs`)

## Run everything

```bash
./experiments/run-all.sh
```

Each script writes its output (commands, exit codes and raw output) to
`experiments/evidence/<name>.log`. A failed command inside an experiment is
recorded with its `rc=`; `run-all.sh` only fails if a script itself fails.

## Scripts

| Script | Purpose |
|---|---|
| `host-facts.sh` | Read-only host facts: versions, `ip rule`, routes, table 52, host nftables permission, Mihomo presence, kernel modules. |
| `nft-basics.sh` | Create a nat OUTPUT chain + REDIRECT in a netns; idempotency of `add table`/`add chain`/`add rule`; table/chain comments and JSON metadata; nat priority bounds; runtime priority probing via `nft -j`. |
| `priority-order.sh` | Prove smaller priority runs earlier (`-50 -> 0 -> 10`), show equal-priority order is not defined, and insert/remove a probe chain at `-155` in one batch. |
| `batch-lifecycle.sh` | Atomic `nft -f` rollback and replace; delete-missing-table diagnostic; ownership comment; reload/duplicate start; abnormal exit leaves rules; explicit cleanup. |
| `origdst.sh` | IPv4 `SO_ORIGINAL_DST` / IPv6 `IP6T_SO_ORIGINAL_DST` after OUTPUT REDIRECT: loopback and veth-routed destinations, non-redirected guard, rapid RST, conntrack expiry, buffer-size boundaries, 500 concurrent connections. |
| `tproxy-output-limit.sh` | Show `tproxy` is rejected in OUTPUT nat/filter, and that mark + policy-routing + local route does not capture locally generated TCP (`prerouting` counter stays 0, connect times out); also `SO_MARK` route-lookup mismatch. |
| `mark-exclusion.sh` | `meta mark 0x5350 return` lets the proxy's own marked socket bypass REDIRECT while an unmarked connection is still redirected. |

`origdst-probe.rs` is the raw `getsockopt` probe used by `origdst.sh` and
`mark-exclusion.sh`; `lib.sh` builds it with sccache.

## Notes

- Evidence logs contain this host's real addresses from `host-facts.sh`
  (LAN/tailscale addresses). Tailscale CGNAT peer addresses are redacted as
  `100.x.x.x`; the CIDR ranges and fake-IP ranges are kept because they drive
  the exclusion design.
- `host-facts.log` records that `sudo` requires a password and that
  `nft list ruleset` is unreadable as a normal user. That is why all nftables
  experiments live in rootless netns instead of reading the host ruleset.
- `origdst-probe.rs` deliberately declares the few libc entry points it needs
  instead of pulling in the `libc` crate, so the probe builds offline with
  plain `rustc`.