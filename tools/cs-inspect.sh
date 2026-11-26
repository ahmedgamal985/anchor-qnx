#!/usr/bin/env bash
# Collects facts from Cloud Shell and publishes them to the cs-out branch:
# whether the QNX Software Center command line is still installed, and which
# packages provide the QEMU aarch64 (virt) start-up code.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDP="${QNX_SDP:-$HOME/qnx800}"
O=/tmp/inspect6
rm -rf "$O" && mkdir -p "$O"
{
  ls -d /tmp/qnxinstall "$HOME/qnxinstall" 2>&1
  find / -maxdepth 4 -name qnxsoftwarecenter_clt 2>/dev/null
  ls "$HOME/.qnx" 2>&1
  find "$SDP/target/qnx" -name "startup-*" 2>/dev/null | head -40
  ls "$SDP/.." 2>/dev/null
  df -h "$HOME" /tmp | tail -2
} > "$O/facts.txt" 2>&1
CLT=$(find / -maxdepth 4 -name qnxsoftwarecenter_clt 2>/dev/null | head -1)
if [ -n "$CLT" ]; then
    "$CLT" -help > "$O/clt-help.txt" 2>&1
    "$CLT" -listPackages > "$O/packages.txt" 2>&1
    grep -iE "qemu|virt|startup|bsp" "$O/packages.txt" | head -80 > "$O/packages-qemu.txt"
    "$CLT" -listInstalledPackages -destination "$SDP" > "$O/installed.txt" 2>&1
fi
bash "$ROOT/tools/cs-push.sh" "$O"
