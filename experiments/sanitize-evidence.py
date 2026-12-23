#!/usr/bin/env python3
"""Remove local identifiers from evidence logs and documentation.

The same substitutions are applied to every generated evidence file and to the
documents that quote them, so a reviewer sees one consistent redaction policy.
The script is idempotent: replacing an already-redacted token is a no-op.

Only generic patterns live here; the concrete host names and addresses of the
development machine must never appear in this file or in its history.
"""

import os
import pwd
import socket
import re
import sys
from pathlib import Path

CURRENT_USER = pwd.getpwuid(os.getuid()).pw_name
CURRENT_UID = str(os.getuid())
CURRENT_HOST = socket.gethostname()


def _private_ipv4(prefix: str, second_group: str = "second"):
    def replace(match: re.Match[str]) -> str:
        suffix = f"/{match.group('prefix')}" if match.group("prefix") else ""
        second = match.group(second_group)
        return f"{prefix}{second}.x.x{suffix}"

    return replace


def _home(match: re.Match[str]) -> str:
    return "/home/<user>" + (match.group("rest") or "")


def _home_placeholder(match: re.Match[str]) -> str:
    return "/home/<user>" + (match.group("rest") or "")

def _uid(match: re.Match[str]) -> str:
    # UID 0 is root; keep it readable, redact only real user UIDs.
    return "uid 0" if match.group(1) == "0" else "uid <uid>"

REPLACEMENTS = (
    # Kernel identification line: "Linux <hostname> 6.6..." -> "Linux <host> 6.6..."
    (re.compile(rf"\b{re.escape(CURRENT_HOST)}\b"), "<host>"),
    (re.compile(r"\bLinux\s+[A-Za-z0-9][A-Za-z0-9._-]*\s+(?=\d+\.\d+)"), "Linux <host> "),
    # RFC1918 addresses. Keep the first two octets and any CIDR suffix so the
    # topology stays readable, but drop the concrete host/network part.
    (
        re.compile(r"\b10\.(?P<second>\d{1,3})\.\d{1,3}\.\d{1,3}(?:/(?P<prefix>\d{1,2}))?\b"),
        _private_ipv4("10."),
    ),
    (
        re.compile(
            r"\b192\.168\.\d{1,3}\.\d{1,3}(?:/(?P<prefix>\d{1,2}))?\b"
        ),
        lambda match: "192.168.x.x"
        + (f"/{match.group('prefix')}" if match.group("prefix") else ""),
    ),
    (
        re.compile(
            r"\b172\.(?P<second>1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"(?:/(?P<prefix>\d{1,2}))?\b"
        ),
        _private_ipv4("172."),
    ),
    # Tailscale CGNAT peers. The 100.x.x.x/10 range itself is design input.
    (re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b"), "100.x.x.x"),
    # Link-local and host-specific IPv6 addresses.
    (re.compile(r"\bfe80:[0-9a-fA-F:]*[0-9a-fA-F](?![:0-9a-fA-F])\b"), "fe80::x"),
    (re.compile(r"\b240e:[0-9a-fA-F:]*[0-9a-fA-F](?![:0-9a-fA-F])\b"), "240e:x"),
    (re.compile(r"\bfd7a:[0-9a-fA-F:]*[0-9a-fA-F](?![:0-9a-fA-F])\b"), "fd7a:115c:a1e0::x"),
    (re.compile(r"/home/(?!<user>)[A-Za-z0-9._@-]+(?P<rest>(?:/[^\s\"'`]*)?)"), _home),
    (
        re.compile(r"/home/<user>@[A-Za-z0-9._-]+(?P<rest>(?:/[^\s\"'`]*)?)"),
        _home_placeholder,
    ),
    # The current account name and numeric UID are derived at runtime; the
    # literal values never live in this file. `--map-users/--map-groups`
    # values from unshare carry subordinate UID/GID ranges and are redacted too.
    (re.compile(rf"\b{re.escape(CURRENT_USER)}\b"), "<user>"),
    (
        re.compile(rf"\b{re.escape(CURRENT_UID)}\b") if CURRENT_UID != "0" else re.compile(r"(?!x)x"),
        "<uid>",
    ),
    (re.compile(r"(--map-(?:users|groups)=\d+:)\d+(:\d+)"), r"\1<id>\2"),
    (re.compile(r"\buid\s+(\d+)\b"), _uid),
)


def sanitize(text: str) -> str:
    for pattern, replacement in REPLACEMENTS:
        text = pattern.sub(replacement, text)
    # sudo may print a localized PAM success banner even with -S; it is not
    # evidence and must never be committed. Keep other blank lines untouched.
    return "\n".join(line for line in text.splitlines() if line.strip() != "验证成功")


def main(paths: list[str]) -> int:
    for raw in paths:
        path = Path(raw)
        # Evidence logs and docs only: never rewrite script/probe sources, whose
        # literal test addresses and network configuration must stay executable.
        if path.suffix not in {".log", ".md"}:
            print(f"refusing to sanitize non-evidence/non-doc file: {path}", file=sys.stderr)
            return 1
        original = path.read_text(encoding="utf-8", errors="replace")
        updated = sanitize(original)
        if updated != original:
            path.write_text(updated, encoding="utf-8")
            print(f"sanitized {path}")
        else:
            print(f"unchanged {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))