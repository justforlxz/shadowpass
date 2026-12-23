#!/usr/bin/env bash
# Host version and routing facts. Read-only; never requires root.
source "$(dirname "$0")/lib.sh"

LOG="$EVIDENCE_DIR/host-facts.log"
: > "$LOG"

section "$LOG" "versions"
record "$LOG" "kernel" uname -a
record "$LOG" "os-release" cat /etc/os-release
record "$LOG" "nftables" nft --version
record "$LOG" "rustc" "$HOME/.cargo/bin/rustc" --version
record "$LOG" "cargo" "$HOME/.cargo/bin/cargo" --version
record "$LOG" "sccache" "$SCCACHE" --version
record "$LOG" "sudo-nopasswd-check" sudo -n true

section "$LOG" "ip-rule"
record "$LOG" "ip rule show" ip rule show
record "$LOG" "ip -6 rule show" ip -6 rule show

section "$LOG" "routes"
record "$LOG" "ip route show (main)" ip route show
record "$LOG" "ip -6 route show (main)" ip -6 route show
record "$LOG" "ip route show table 220" ip route show table 220
record "$LOG" "ip route show table 52 (CGNAT peers redacted)" \
    bash -c "ip route show table 52 | sed -E 's/100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.[0-9]+\\.[0-9]+/100.x.x.x/g'"
record "$LOG" "route-get 223.5.5.5" ip route get 223.5.5.5
record "$LOG" "route-get 1.1.1.1" ip route get 1.1.1.1
record "$LOG" "route-get 8.8.8.8" ip route get 8.8.8.8
record "$LOG" "route-get 198.18.0.1" ip route get 198.18.0.1
record "$LOG" "route-get 10.20.x.x" ip route get 10.20.x.x
record "$LOG" "route-get 2400:3200::1" ip -6 route get 2400:3200::1

section "$LOG" "nftables-on-host-as-nonroot"
record "$LOG" "nft -a list ruleset" nft -a list ruleset

section "$LOG" "mihomo-presence"
record "$LOG" "which mihomo/clash" bash -c 'command -v mihomo || command -v clash || echo "none found"'
record "$LOG" "pgrep -af mihomo" bash -c 'pgrep -af mihomo || echo "no mihomo process"'
record "$LOG" "mihomo-party profiles" bash -c 'ls -la "$HOME/.config/mihomo-party/profiles" 2>&1 || echo "directory missing"'
record "$LOG" "systemctl user mihomo" bash -c 'systemctl --user list-unit-files 2>/dev/null | grep -i -E "mihomo|clash" || echo "no user mihomo/clash unit"'
record "$LOG" "system ip-rule.service" systemctl status ip-rule.service --no-pager 2>&1

section "$LOG" "kernel-modules"
record "$LOG" "lsmod nft/conntrack" bash -c "lsmod | grep -E '^(nft|nf_|xt_|x_tables)' || true"

echo "wrote $LOG"