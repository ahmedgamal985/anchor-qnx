#!/usr/bin/env bash
# Collects facts from Cloud Shell and publishes them to the cs-out branch:
# which QNX packages are accessible with this license, and which package ships
# the QEMU Arm virt start-up code (startup-qemu-virt).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLT=/tmp/qnxinstall/qnxsoftwarecenter/qnxsoftwarecenter_clt
O=/tmp/inspect7
rm -rf "$O" && mkdir -p "$O"
"$CLT" -listAccessible > "$O/accessible.txt" 2>&1
"$CLT" -listQuery qemu > "$O/query-qemu.txt" 2>&1
"$CLT" -listQuery virt > "$O/query-virt.txt" 2>&1
"$CLT" -fileSearch "path=startup-qemu-virt" > "$O/filesearch.txt" 2>&1
"$CLT" -fileSearch "path=aarch64le/boot/sys/startup-qemu-virt,baseline=com.qnx.qnx800" > "$O/filesearch2.txt" 2>&1
grep -iE "qemu|virt|bsp" "$O/accessible.txt" | head -60 > "$O/accessible-qemu.txt"
bash "$ROOT/tools/cs-push.sh" "$O"
