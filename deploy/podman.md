# Running shadowpass with podman

The repository ships a multi-stage `deploy/Containerfile` and a rootless isolated smoke test so the daemon can be built and exercised on hosts that only have podman installed.

> **Reference-host note**: on the reference host, plain `bash scripts/podman-e2e.sh` is an honest SKIP (RC=77): the image builds (`PASS image-build`), then the runtime probe fails because the host's distribution crun 1.14.4 cannot create containers. The passing container run requires an explicit `SP_PODMAN_RUNTIME` override pointing at a working crun (see [Host OCI runtime note](#host-oci-runtime-note)). The passing run is recorded in `experiments/evidence/podman-e2e.log` with the override; the plain SKIP is recorded there too.

## Image build

```sh
podman build -f deploy/Containerfile -t shadowpass:local .
```

The final `runtime` stage is the default target: it contains `/usr/bin/shadowpass`, `/usr/bin/sp-mock`, the example `/etc/shadowpass/config.toml`, `nftables` and `ca-certificates`.

Stages:

- `builder` (`rust:1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a`): installs `cmake` and `make` (needed by `aws-lc-sys`, which is pulled in through `rustls`/`tokio-rustls`; `rcgen` uses `ring` and does not need CMake), then runs `cargo build --workspace --release --locked`. The image is compiled from source rather than copying host `target/` binaries so the image is reproducible from the public repository, matches `Cargo.lock`, and no build artifacts are ever committed.
- `runtime-base` (`debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`): installs `nftables` and `ca-certificates`, copies the release binaries to `/usr/bin`, installs the example config at `/etc/shadowpass/config.toml`, and creates `/run/shadowpass` (0750). The daemon runs as root inside the container because `CAP_NET_ADMIN` is required for `SO_MARK` probing and for managing its own nftables table. When run with a non-host network namespace that capability only affects the container's own namespace; see [Host transparent capture](#host-transparent-capture) for the host-netns case.
- `e2e` (built from `runtime-base`): adds `curl`, `python3` and `iproute2`, plus `scripts/mock_http_origin.py` and `scripts/podman-e2e-inner.sh`. Build it explicitly with `podman build -f deploy/Containerfile --target e2e -t shadowpass:podman-e2e .`.

Base image digests were recorded on 2026-12-24 from the images used for the reference build and are pinned in the `FROM` lines (tag + digest) so a rebuild pulls the exact same content.

Debian bookworm's nftables 1.0.6 omits the table comment from `nft -j list ruleset`, which makes the daemon's ownership read-back report `Foreign (comment=None)` and roll back its table. Debian trixie ships nftables 1.1.3, which includes `"comment": "managed-by=shadowpass"` in the JSON output. Keep the runtime base at trixie or newer.

## Isolated smoke test (rootless podman)

```sh
bash scripts/podman-e2e.sh
```

The plain invocation on the reference host exits `77` (SKIP) after `PASS image-build` because the host runtime cannot create containers. To run the container scenario on such a host, use the documented runtime override (or a distro with a fixed crun):

```sh
SP_PODMAN_RUNTIME="$HOME/.cache/crun-1.21" bash scripts/podman-e2e.sh
```

The script uses rootless podman and never uses `--network=host`:

1. Builds the `e2e` image (`shadowpass:podman-e2e`).
2. Starts a single `--network=none --cap-add=NET_ADMIN` container. Inside that container's private network namespace `scripts/podman-e2e-inner.sh` configures `lo` aliases in `198.51.100.0/24`, starts a direct mock origin (`198.51.100.10:18080`, body `DIRECT_OK`), a fallback origin (`198.51.100.20:18081`, body `FALLBACK_OK`), an `sp-mock` HTTP CONNECT proxy (`127.0.0.1:17891`) mapping the unreachable target `198.51.100.30:18080` to the fallback origin, and the `shadowpass` daemon with `capture_ports = [18080]` and `capture_cidrs = ["198.51.100.0/24"]`.
3. Issues plain `curl` requests without `--proxy` and checks the transparent path:
   - `nft list table inet shadowpass` exists, carries `managed-by=shadowpass`, the `meta mark 0x5350` anti-loop return, `redirect to :17890`, and no UDP rules;
   - the captured direct port returns `DIRECT_OK` and increments `accepted`/`direct_attempts`/`direct_successes` without touching the proxy;
   - the captured unreachable target returns `FALLBACK_OK` through the HTTP CONNECT proxy and increments `direct_connect_failures`/`fallback_attempts`/`fallback_successes`/`cache_records`;
   - an uncaptured port (`198.51.100.20:18081`) bypasses interception (`accepted` stays unchanged, proxy `connect_requests` stays unchanged);
   - `shadowpass firewall check` reports `Owned` with a resolved priority and no structure errors;
   - shutting the daemon down with SIGTERM removes its table.
4. Takes a read-only snapshot of host networking state (`ip rule`, `ip -6 rule`, route tables, links, addresses, and `nft list ruleset` when readable) before and after the container run, normalizes DHCP lifetimes and nft counter values, and fails if the hash changed. The script only hashes the snapshot; it never runs a mutating `nft`, `ip rule`, or `ip route` command on the host. `nft list ruleset` is unreadable without `CAP_NET_ADMIN`, in which case the snapshot records it as unavailable.

The passing run reports 32 container checks (`SUMMARY pass=32 fail=0`), `PASS host-state-unchanged` and `PODMAN_E2E OK host_checks=4 container_pass=32 container_fail=0`. Evidence is stored in `experiments/evidence/podman-e2e.log`.

### Negative verification

`experiments/evidence/podman-e2e-negative.log` records a deliberate failure: a copy of the repository outside the working tree with the inner config changed from `capture_ports = [18080]` to `capture_ports = [18081]` is run with the same runtime override. The script exits `1` with `SUMMARY pass=18 fail=14` (for example `FAIL direct-accepted-delta: expected 1, got 0`, `FAIL direct-attempts-delta`, `FAIL direct-successes-delta`), showing the assertions can catch a config regression. The temporary copy is not committed.

### Environment knobs

- `SP_PODMAN_RUNTIME` — passes `--runtime <path>` to `podman run`/`build` (use when the host's default OCI runtime is broken; see below).
- `SP_PODMAN_IMAGE` — image tag to build/run (default `shadowpass:podman-e2e`).
- `SP_PODMAN_SKIP_BUILD=1` — reuse the existing image instead of building (the evidence log records a separate full build run so build verification is not skipped silently).
- `SP_PODMAN_KEEP=1` — keep the temporary work directory for inspection.
- `SP_PODMAN_WORK` — work directory (default `$HOME/.cache/shadowpass-podman-e2e-<pid>`).

If `podman`, `sha256sum` or `ip` is missing, or if the runtime probe fails to create a container, the script exits `77` (SKIP) with the reason instead of failing the run. If the default OCI-isolation build fails, it retries `podman build --isolation=chroot` once.

### Host OCI runtime note

On some hosts (observed with crun 1.14.4 built in a distribution package) rootless `podman run` fails for every image with errors like `crun: statfs \`etc/hosts\`: No such file or directory` because the runtime uses relative mount/statfs paths. The smoke test detects this with its runtime probe and exits `77` (the plain invocation is a real SKIP, not a pass). `podman build` is unaffected (or works with `--isolation=chroot`).

A working crun fixes the run path. The evidence uses a static crun 1.21 binary for x86-64 (`amd64`) Linux from the upstream GitHub release:

- URL: `https://github.com/containers/crun/releases/download/1.21/crun-1.21-linux-amd64`
- SHA-256: `322c6c94b33a749ccd9f6f5ad48b0dd976eef559bbcfe15afd507a289dcdbe91`
- Size: ~3.1 MB; static ELF 64-bit x86-64 executable; `crun --version` reports `crun version 1.21`, commit `10269840aa07fb7e6b7e1acff6198692d8ff5c88`
- The upstream release does not publish a separate `.sha256` asset for this file; the recorded digest was obtained by downloading the asset twice and comparing both copies byte-for-byte and by SHA-256.

```sh
curl -fL -o "$HOME/.cache/crun-1.21" \
  https://github.com/containers/crun/releases/download/1.21/crun-1.21-linux-amd64
chmod +x "$HOME/.cache/crun-1.21"
echo "322c6c94b33a749ccd9f6f5ad48b0dd976eef559bbcfe15afd507a289dcdbe91  $HOME/.cache/crun-1.21" | sha256sum -c -
"$HOME/.cache/crun-1.21" --version
SP_PODMAN_RUNTIME="$HOME/.cache/crun-1.21" bash scripts/podman-e2e.sh
```

The override is architecture-specific (`x86_64`/`amd64` only). On other architectures use a distro crun with the relative-mount fix, or build crun 1.21 from source for that architecture, then pass its absolute path in `SP_PODMAN_RUNTIME`.

## Host transparent capture

Transparent interception of host traffic needs the daemon to program the **host** network namespace's nftables. Rootless podman cannot do that even with `--network=host`: the rootless container is not the initial user namespace of the host network namespace, so `CAP_NET_ADMIN` inside the container does not grant permission to modify the host ruleset. Use rootful podman.

Rootless and rootful podman use separate image stores by default: the rootless store is under the user's home (for example `$HOME/.local/share/containers/storage`) while rootful uses `/var/lib/containers/storage`. `sudo podman run ... shadowpass:local` therefore fails with an image-not-found error unless the image is also in rootful storage. Prepare the host config file and the rootful image first:

```sh
sudo install -Dm0644 config/shadowpass.example.toml /etc/shadowpass/config.toml
sudo podman build -f deploy/Containerfile -t shadowpass:local .
# or reuse the rootless build: podman save shadowpass:local | sudo podman load
sudo podman run -d --name shadowpass --network=host --cap-add=NET_ADMIN \
  --security-opt no-new-privileges \
  -v /etc/shadowpass/config.toml:/etc/shadowpass/config.toml:ro \
  --tmpfs /run/shadowpass:rw,mode=0750 \
  shadowpass:local run
```

Notes:

- `--network=host` places the daemon's listeners and nftables table in the host network namespace.
- `--cap-add=NET_ADMIN` is required for `nft -f -` and `SO_MARK` probing. The daemon runs as root inside the image; root is the container user, and in the host network namespace it acts as host root. Do not add unrelated capabilities; `--security-opt no-new-privileges` keeps the capability set bounded. If the host enforces SELinux confinement that blocks container file access or nftables, add `--security-opt label=disable` only after confirming the host policy.
- The host `/etc/shadowpass/config.toml` must exist before `podman run`; the `install` command above creates it from the example. If the file is missing, podman would create a directory at the bind-mount source instead of exposing the expected config file.
- Mount `/etc/shadowpass/config.toml` read-only from the host so firewall exclusions and ports are managed on the host. The daemon needs a writable `/run/shadowpass` for its control socket and lock file: `--tmpfs /run/shadowpass` is the simplest option. With tmpfs the socket only exists inside the container, so query it with `sudo podman exec shadowpass /usr/bin/shadowpass --config /etc/shadowpass/config.toml status` (or `stats`). If you need host-side `shadowpass status`/`stats`, bind-mount a host directory instead (`-v /run/shadowpass:/run/shadowpass`), ensure the directory exists with mode 0750, and remember the socket is mode 0600 owned by container root (host root can read it; other users cannot).
- `firewall.table` (`shadowpass` by default) is created in the host netns. A host systemd unit and a rootful container must not run at the same time with the same control socket/config; the non-blocking lock and duplicate-instance check will reject the second one only if they share `/run/shadowpass` (a tmpfs hides the host socket, so stop the systemd service first or use a distinct control socket path).
- **UID mapping and `meta skuid`**: nftables `meta skuid` compares UIDs as seen in the network namespace's owning user namespace. For a rootful container with `--network=host` that is the host user namespace, so `firewall.exclude_uids` must contain host UIDs — in particular the host UID of the external HTTP CONNECT proxy (for example the `mihomo` service user), because the proxy's outbound node connections bypass capture only via that UID rule. If the container uses `--userns=keep-id` or a custom `--uidmap` over the host netns, the process's UID as seen in the host namespace is the mapped host UID; list that host UID in `exclude_uids`, not the in-container UID. The daemon's own sockets are excluded independently via `SO_MARK` (`meta mark 0x5350 counter return`), so `exclude_uids` only needs the external proxy's UID. Verify with `shadowpass firewall check` and `sudo nft list chain inet shadowpass output` that the `meta skuid <uid> counter return` rule is present before enabling traffic.
- The container's `nft` binary must speak JSON with table comments (Debian trixie's nftables 1.1.3 does); the host kernel must support nftables `inet` tables and `nat output` priority semantics used by the daemon. Do not use a runtime base with nftables 1.0.x (see above).
- **Mihomo coexistence is still untested** in a live setup: `shadowpass` reads the active ruleset to pick a priority earlier than Mihomo's chains and refuses conflicts, and requires Mihomo's UID in `exclude_uids`, but running both together in this container deployment has not been exercised. Treat that as a prerequisite for production, not as verified behavior.

## Not verified in this change

- Host transparent capture via rootful `podman run --network=host` was not executed (by design: the task only writes the commands and documentation; the host's nftables/routing were not modified).
- Rootful podman and the rootful image store transfer (`sudo podman build` or `podman save | sudo podman load`) were not exercised on this host (the work used rootless podman 5.2.5; the separate stores are documented from `podman info`/podman defaults).
- Live coexistence with Mihomo in this deployment.
- Default OCI-isolation image builds succeeded on the reference host, but container **run** under a healthy OCI runtime was not verified (the reference host's distribution crun 1.14.4 run path is broken; the passing run used the crun 1.21 override).
- UID exclusion behavior across custom userns mappings for the host-netns container case (documented from nftables semantics; only the rootless isolated container path was tested).
