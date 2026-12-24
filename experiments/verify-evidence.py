#!/usr/bin/env python3
"""Gate the phase-0 evidence.

`run-all.sh` used to treat every experiment script as successful as long as the
shell itself exited 0, even when a probe result was wrong. This checker requires
the key observed results, not just the presence of a log file.

The evidence directory is resolved from `--evidence`, then
`SHADOWPASS_EVIDENCE_DIR`, then the repository's `experiments/evidence`. The
`--self-test` mode proves that a redirected directory is really the one being
read.
"""

from __future__ import annotations

import argparse
import os
import re
import socket
import pwd
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_EVIDENCE = Path(__file__).resolve().parent / "evidence"

try:
    CURRENT_USER = pwd.getpwuid(os.getuid()).pw_name
except KeyError:
    CURRENT_USER = ""
CURRENT_UID = str(os.getuid())
CURRENT_HOST = socket.gethostname()

REQUIRED = {
    "host-facts.log": [
        r"### kernel",
        r"Linux <host> .* x86_64",
        r"nftables v",
        r"(?m)^none running$",
        r"### ip rule show",
    ],
    "host-nftables.log": [
        r"chains=\d+ rules=\d+",
        r"OUTPUT and PREROUTING base chains",
        r"### ip rule show",
        r"### ip route show table all",
        r"### nft -a list ruleset",
    ],
    "nft-basics.log": [
        r"### nat-output-chain-and-redirect",
        r"priority=-100 rc=0",
        r"priority=-200 rc=1",
        r"priority=-201 rc=1",
        r"TABLE .*inet.*sp2",
        r"CHAIN .*inet.*sp2.*out",
    ],
    "priority-order.log": [
        r"### smaller-priority-runs-earlier",
        r"### equal-priority-order-is-not-guaranteed",
        r"### cross-family-equal-priority",
        r"creation_order=ip-first observed=inet t6 o,ip t4 o",
        r"creation_order=inet-first observed=ip t4 o,inet t6 o",
        r"### iptables-nft-nat-output-chain-is-visible-in-json",
        r"family=ip table=nat name=OUTPUT type=nat prio=-100",
        r"probe_add_rc=0",
        r"probe_remove_rc=0",
    ],
    "batch-lifecycle.log": [
        r"v1_rc=0",
        r"v2bad_rc=1",
        r"v2_rc=0",
        r"delete_missing_rc=1",
        r"replace1_rc=0",
        r"replace2_rc=0",
        r"cleanup_rc=0",
        r"managed-by=shadowpass",
    ],
    "origdst.log": [
        r"mode=v4-roundtrip .*accepted=5 ok=5 wrong=0 errors=0",
        r"mode=v6-roundtrip .*accepted=5 ok=5 wrong=0 errors=0",
        r"accepted=50 ok=50 wrong=0 errors=0",
        r"requested=500 connected=500 errors=0 accepted=500 ok=500 wrong=0 opt_err=0",
        r"mode=v4-single .*orig=ERROR.*No such file or directory",
        r"mode=v6-single .*orig=ERROR.*No such file or directory",
        r"size=8 ERR",
        r"size=12 ERR",
        r"size=16 OK",
        r"size=28 OK",
    ],
    "tproxy-output-limit.log": [
        r"nat_output_tproxy_rc=1",
        r"filter_output_tproxy_rc=1",
        r"prerouting_tproxy_rc=0",
        r"tcp dport 8080 counter packets 0 bytes 0 tproxy",
        r"Network is unreachable",
        r"connect with SO_MARK \+ src route: OK",
        r"transparent listener accepted peer .*local .*198\.51\.100\.7.*8080",
    ],
    "mark-exclusion.log": [
        r"direct listener accepted",
        r"marked client connected OK",
        r"RESULT mode=v4-roundtrip .*ok=1",
    ],
    "routing-path-sim.log": [
        r"--- replicated rules:",
        r"5270:\s+from all lookup 52",
        r"223\.5\.5\.5 via 192\.0\.2\.1 dev wan0",
        r"1\.1\.1\.1 dev ts0 table 52",
    ],
    "v6only.log": [
        r"before_bind_setsockopt=OK",
        r"after_bind_setsockopt_value_1=ERR errno=22",
        r"after_bind_setsockopt_value_0=ERR errno=22",
    ],
    "uid-exclusion.log": [
        r"uid1000 client connected OK",
        r"DIRECT accepted",
        r"RESULT mode=v4-roundtrip .*ok=1",
        r"meta skuid 1000 counter packets [1-9]",
    ],
    "podman-e2e.log": [
        r"podman version: podman version 5\.2\.5",
        r"PASS image-build",
        r"SKIP: podman cannot create a container .*probe_exit=127",
        r"podman runtime override: crun-1\.21",
        r"PASS host-state-unchanged",
        r"SUMMARY pass=32 fail=0",
        r"PODMAN_E2E OK host_checks=4 container_pass=32 container_fail=0",
    ],
    "podman-e2e-negative.log": [
        r"capture_ports = \[18081\]",
        r"SUMMARY pass=18 fail=14",
        r"FAIL direct-accepted-delta: expected 1, got 0",
        r"PODMAN_E2E FAIL",
    ],
    "e2e-phase3.log": [
        r"PASS 18 domain-cache-export-persist",
        r"PASS 5 client-hello-fragmentation",
        r"PASS 10 cache-ttl-reprobe",
        r"PASS cleanup-sigterm-removes-table",
        r"E2E SUMMARY: PASS=20 FAIL=0 SKIP_OPTIONAL=2",
    ],
    "gates-phase3.log": [
        r"== cargo fmt --all -- --check ==",
        r"== RUSTC_WRAPPER=\$HOME/\.local/bin/sccache cargo clippy --workspace --all-targets --all-features -- -D warnings ==",
        r"test result: ok\. 117 passed; 0 failed",
        r"test result: ok\. 16 passed; 0 failed",
        r"test result: ok\. 4 passed; 0 failed",
        r"SKIP: cargo-machete is not installed",
    ],
    "e2e-phase4a.log": [
        r"PASS 19 http-first-packet-fallback-safe-replay",
        r"export sample: .*\"proto\":\"http\"",
        r"E2E SUMMARY: PASS=21 FAIL=0 SKIP_OPTIONAL=2",
    ],
    "e2e-phase4a-negative.log": [
        r"NEGATIVE-PROOF: replay_non_idempotent=true post fallback_delta=1 suppressed_delta=0",
        r"NEGATIVE-PROOF PASS: with replay_non_idempotent=true the POST falls back",
    ],
    "gates-phase4a.log": [
        r"== cargo fmt --all -- --check ==",
        r"== \$RUSTC_WRAPPER cargo clippy --workspace --all-targets --all-features -- -D warnings ==",
        r"test result: ok\. 127 passed; 0 failed",
        r"test result: ok\. 20 passed; 0 failed",
        r"test result: ok\. 4 passed; 0 failed",
        r"SKIP: cargo-machete is not installed",
    ],
}

# Evidence must not carry concrete private addresses or user paths. The
# sanitizer replaces these with x placeholders; this second check catches a
# regression where a new log is added but not passed through the sanitizer.
LEAK_PATTERNS = (
    (r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d+)?\b", "concrete 10/8 address"),
    (r"\b192\.168\.\d{1,3}\.\d{1,3}(?:/\d+)?\b", "concrete 192.168/16 address"),
    (
        r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}(?:/\d+)?\b",
        "concrete 172.16/12 address",
    ),
    (r"/home/(?!<user>)[A-Za-z0-9._@-]+", "unredacted home path"),
    (r"\buid\s+(?!0\b)\d+\b", "concrete UID"),
    (r"/home/<user>@[A-Za-z0-9._-]+", "partially redacted home path"),
    (r"--map-(?:users|groups)=\d+:\d+:\d+", "unsanitized uid/gid mapping"),
    (
        r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?:/\d+)?\b",
        "concrete CGNAT 100.64/10 address",
    ),
    (r"\b240e:[0-9a-fA-F:]*[0-9a-fA-F](?![:0-9a-fA-F])\b", "concrete 240e IPv6 address"),
    (r"\bfd7a:[0-9a-fA-F:]*[0-9a-fA-F](?![:0-9a-fA-F])\b", "concrete fd7a IPv6 address"),
    (r"\bfe80:[0-9a-fA-F:]*[0-9a-fA-F](?![:0-9a-fA-F])\b", "concrete fe80 IPv6 address"),
)

# Tool errors that are intentional negative-test results. Any other "Error:"
# line (for example an iproute2 argument error that was previously swallowed)
# fails the gate. Nonzero rc lines are also checked so a failed script cannot
# pass merely because it produced a benign-looking summary.
EXPECTED_ERROR_LINES = (
    r"Error: ipv4: FIB table does not exist\.",
    r"netlink: Error: cache initialization failed: Operation not permitted",
    r"Error: Could not process rule: Operation not supported",
    r"Error: syntax error, unexpected newline",
    r"Error: Could not process rule: No such file or directory",
    r'priority=-(?:201|200) rc=1 Error: Chains of type "nat" must have a priority value above -200',
)
EXPECTED_RC1_LINES = (
    r"^(?:nat_output_tproxy_rc|filter_output_tproxy_rc|v2bad_rc|delete_missing_rc)=1$",
    r"^priority=-(?:201|200) rc=1 ",
    r"^FAIL container-scenario: rc=1 container_pass=18 container_fail=14$",
    r"^expected failure: conntrack entry expired after 4s, probe_rc=1$",
)
# Bare `rc=1` is allowed only in the host-facts commands that fail without root
# or passwordless sudo. On a root/passwordless-sudo host these legitimately
# record rc=0, so the gate checks the command context instead of a fixed count.
ALLOWED_BARE_RC1_BLOCKS = {
    "host-facts.log": {"sudo-nopasswd-check", "nft -a list ruleset"},
}


def resolve_evidence(argv: list[str] | None = None) -> tuple[Path, bool]:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence",
        help="evidence directory; overrides SHADOWPASS_EVIDENCE_DIR",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="prove that a redirected evidence directory is really checked",
    )
    args = parser.parse_args(argv)
    selected = args.evidence or os.environ.get("SHADOWPASS_EVIDENCE_DIR") or str(DEFAULT_EVIDENCE)
    return Path(selected).expanduser(), args.self_test


def check_file(evidence: Path, name: str, patterns: list[str]) -> list[str]:
    path = evidence / name
    if not path.exists():
        return [f"{name}: missing"]
    text = path.read_text(encoding="utf-8", errors="replace")
    failures = []
    for pattern in patterns:
        if not re.search(pattern, text, re.MULTILINE):
            failures.append(f"{name}: missing pattern {pattern!r}")
    return failures


def check_routing_counters(evidence: Path) -> list[str]:
    path = evidence / "routing-path-sim.log"
    if not path.exists():
        return ["routing-path-sim.log: missing"]
    text = path.read_text(encoding="utf-8", errors="replace")
    m = re.search(
        r"RESULT 1\.1\.1\.1_ts0_packets=(\d+) 1\.1\.1\.1_wan0_packets=(\d+) "
        r"223\.5\.5\.5_wan0_packets=(\d+) 198\.18\.0\.1_ts0_packets=(\d+)",
        text,
    )
    if not m:
        return ["routing-path-sim.log: missing RESULT counter line"]
    ts_111, wan_111, wan_223, ts_198 = (int(x) for x in m.groups())
    failures = []
    if ts_111 < 1:
        failures.append(f"routing-path-sim.log: 1.1.1.1 did not use ts0 (packets={ts_111})")
    if wan_111 != 0:
        failures.append(f"routing-path-sim.log: 1.1.1.1 unexpectedly used wan0 (packets={wan_111})")
    if wan_223 < 1:
        failures.append(f"routing-path-sim.log: 223.5.5.5 did not use wan0 (packets={wan_223})")
    if ts_198 < 1:
        failures.append(f"routing-path-sim.log: 198.18.0.1 did not use ts0 (packets={ts_198})")
    return failures


def check_privacy(evidence: Path) -> list[str]:
    failures: list[str] = []
    identity_patterns = []
    if CURRENT_USER:
        identity_patterns.append((rf"\b{re.escape(CURRENT_USER)}\b", "current username"))
    if CURRENT_UID:
        identity_patterns.append((rf"\b{re.escape(CURRENT_UID)}\b", "current UID"))
    if CURRENT_HOST:
        identity_patterns.append((rf"\b{re.escape(CURRENT_HOST)}\b", "current hostname"))
    for path in sorted(evidence.glob("*.log")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern, description in (*LEAK_PATTERNS, *identity_patterns):
            for match in re.finditer(pattern, text, re.MULTILINE):
                failures.append(
                    f"{path.name}: leaks {description}: {match.group(0)!r}"
                )
    return failures


def check_errors(evidence: Path) -> list[str]:
    failures: list[str] = []
    for path in sorted(evidence.glob("*.log")):
        text = path.read_text(encoding="utf-8", errors="replace")
        block = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            heading = re.match(r"^### (.*)$", stripped)
            if heading:
                block = heading.group(1).strip()
            if "Error:" in line and not any(
                re.search(pattern, line) for pattern in EXPECTED_ERROR_LINES
            ):
                failures.append(
                    f"{path.name}:{lineno}: unexpected Error line: {stripped[:160]}"
                )
            if "rc=1" in line:
                if re.fullmatch(r"rc=1", stripped):
                    allowed = ALLOWED_BARE_RC1_BLOCKS.get(path.name, set())
                    if block not in allowed:
                        failures.append(
                            f"{path.name}:{lineno}: unexpected bare rc=1 in block {block!r}"
                        )
                elif not any(
                    re.search(pattern, line) for pattern in EXPECTED_RC1_LINES
                ):
                    failures.append(
                        f"{path.name}:{lineno}: unexpected rc=1 line: {stripped[:160]}"
                    )
    return failures

def run_gate(evidence: Path) -> tuple[list[str], int]:
    failures: list[str] = []
    for name, patterns in REQUIRED.items():
        found = check_file(evidence, name, patterns)
        if found:
            failures.extend(found)
            print(f"FAIL {name}")
        else:
            print(f"PASS {name}")
    routing_failures = check_routing_counters(evidence)
    if routing_failures:
        failures.extend(routing_failures)
        print("FAIL routing-path-sim counters")
    else:
        print("PASS routing-path-sim counters")
    privacy_failures = check_privacy(evidence)
    if privacy_failures:
        failures.extend(privacy_failures)
        print("FAIL privacy scan")
    else:
        print("PASS privacy scan")
    error_failures = check_errors(evidence)
    if error_failures:
        failures.extend(error_failures)
        print("FAIL log error scan")
    else:
        print("PASS log error scan")
    if failures:
        print(f"\nEVIDENCE GATE FAILED: {len(failures)} problem(s)")
        for item in failures:
            print(" -", item)
        return failures, 1
    print(f"\nEVIDENCE GATE PASSED: {len(REQUIRED) + 3} checks")
    return [], 0


def self_test(source: Path = DEFAULT_EVIDENCE) -> int:
    if not source.is_dir():
        print(f"SELF-TEST FAIL: evidence directory missing: {source}")
        return 1
    cache = Path(
        os.environ.get("SHADOWPASS_CACHE_DIR", str(Path.home() / ".cache" / "shadowpass"))
    )
    cache.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []
    with tempfile.TemporaryDirectory(dir=cache, prefix="verify-evidence-selftest-") as tmp:
        redirected = Path(tmp) / "evidence"
        redirected.mkdir()
        for log in source.glob("*.log"):
            shutil.copy2(log, redirected / log.name)

        script = str(Path(__file__).resolve())
        env = os.environ.copy()
        env["SHADOWPASS_EVIDENCE_DIR"] = str(redirected)

        def gate(args: list[str], run_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, script, *args],
                env=run_env,
                capture_output=True,
                text=True,
            )

        ok = gate([], env)
        if ok.returncode != 0:
            failures.append("complete redirected directory did not pass")
            failures.append(ok.stdout.strip())

        (redirected / "v6only.log").unlink(missing_ok=True)
        broken = gate([], env)
        if broken.returncode == 0 or "v6only.log: missing" not in broken.stdout:
            failures.append("env override did not reject the broken redirected directory")

        # An explicit --evidence must win over a valid env value.
        env["SHADOWPASS_EVIDENCE_DIR"] = str(source)
        arg_wins = gate(["--evidence", str(redirected)], env)
        if arg_wins.returncode == 0 or "v6only.log: missing" not in arg_wins.stdout:
            failures.append("--evidence did not override SHADOWPASS_EVIDENCE_DIR")

        # --self-test must use the selected evidence source, not the default.
        # The probe source is a complete copy with one wrong cross-family order:
        # a selected source fails, while ignoring it and using the default passes.
        # SHADOWPASS_SELFTEST_CHILD stops recursive self-test spawning.
        if os.environ.get("SHADOWPASS_SELFTEST_CHILD") != "1":
            child_env = os.environ.copy()
            child_env["SHADOWPASS_SELFTEST_CHILD"] = "1"
            probe_source = Path(tmp) / "probe-source"
            probe_source.mkdir()
            for log in source.glob("*.log"):
                shutil.copy2(log, probe_source / log.name)
            probe_prio = probe_source / "priority-order.log"
            probe_text = probe_prio.read_text(encoding="utf-8", errors="replace")
            bad_probe = probe_text.replace(
                "creation_order=ip-first observed=inet t6 o,ip t4 o",
                "creation_order=ip-first observed=ip t4 o,inet t6 o",
            )
            if bad_probe == probe_text:
                failures.append("self-test probe source missing expected cross-family line")
            else:
                probe_prio.write_text(bad_probe, encoding="utf-8")
                selftest_arg = gate(
                    ["--self-test", "--evidence", str(probe_source)], child_env
                )
                if selftest_arg.returncode == 0:
                    failures.append("--self-test ignored --evidence")
                env_probe = child_env.copy()
                env_probe["SHADOWPASS_EVIDENCE_DIR"] = str(probe_source)
                selftest_env = gate(["--self-test"], env_probe)
                if selftest_env.returncode == 0:
                    failures.append("--self-test ignored SHADOWPASS_EVIDENCE_DIR")

        # A benign-looking log that still carries an unexpected tool Error must fail.
        shutil.copy2(source / "v6only.log", redirected / "v6only.log")

        # The podman evidence logs are required too, not only privacy-scanned.
        (redirected / "podman-e2e.log").unlink(missing_ok=True)
        missing_podman = gate(["--evidence", str(redirected)], env)
        if (
            missing_podman.returncode == 0
            or "podman-e2e.log: missing" not in missing_podman.stdout
        ):
            failures.append("gate did not require podman-e2e.log")
        shutil.copy2(source / "podman-e2e.log", redirected / "podman-e2e.log")
        with (redirected / "routing-path-sim.log").open("a", encoding="utf-8") as fh:
            fh.write('\nError: any valid prefix is expected rather than "100.x.x.x/24".\n')
        injected = gate(["--evidence", str(redirected)], env)
        if injected.returncode == 0 or "unexpected Error line" not in injected.stdout:
            failures.append("gate did not reject an unexpected Error line")
        shutil.copy2(source / "routing-path-sim.log", redirected / "routing-path-sim.log")

        # Wrong cross-family ordering must not pass with the old observed= prefix.
        prio_path = redirected / "priority-order.log"
        prio = prio_path.read_text(encoding="utf-8", errors="replace")
        bad_prio = prio.replace(
            "creation_order=ip-first observed=inet t6 o,ip t4 o",
            "creation_order=ip-first observed=ip t4 o,inet t6 o",
        )
        if bad_prio == prio:
            failures.append("priority-order.log fixture missing expected cross-family line")
        else:
            prio_path.write_text(bad_prio, encoding="utf-8")
            bad_order = gate(["--evidence", str(redirected)], env)
            if (
                bad_order.returncode == 0
                or "priority-order.log: missing pattern" not in bad_order.stdout
            ):
                failures.append("gate did not reject a wrong cross-family order")
            shutil.copy2(source / "priority-order.log", prio_path)

        # A real Mihomo process line must fail instead of matching command echo.
        host_path = redirected / "host-facts.log"
        host = host_path.read_text(encoding="utf-8", errors="replace")
        bad_host = re.sub(
            r"(?m)^none running$", "999999 mihomo -d /etc/mihomo", host, count=1
        )
        if bad_host == host:
            failures.append("host-facts.log fixture missing none running marker")
        else:
            host_path.write_text(bad_host, encoding="utf-8")
            mihomo = gate(["--evidence", str(redirected)], env)
            if (
                mihomo.returncode == 0
                or "host-facts.log: missing pattern" not in mihomo.stdout
            ):
                failures.append("gate did not reject a running mihomo process")
            shutil.copy2(source / "host-facts.log", host_path)
    if failures:
        print("SELF-TEST FAILED")
        for item in failures:
            print(" -", item)
        return 1
    print(
        "SELF-TEST PASSED: env/--evidence redirect the gate; self-test "
        "honors selection; wrong order and mihomo process are rejected"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    evidence, run_self_test = resolve_evidence(argv)
    if run_self_test:
        return self_test(evidence)
    _, rc = run_gate(evidence)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())