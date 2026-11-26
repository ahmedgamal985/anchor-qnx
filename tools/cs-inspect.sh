#!/usr/bin/env bash
# Collects facts from Cloud Shell and publishes them to the cs-out branch:
# how mkqnximage runs mkifs, and the head of the IFS build file it generates.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
O=/tmp/inspect9
rm -rf "$O" && mkdir -p "$O"
MK=$HOME/qnx800/host/common/mkqnximage
grep -rn -B3 -A6 "mkifs" "$MK" 2>/dev/null | grep -v "^Binary" | head -80 > "$O/mkifs-calls.txt"
head -30 /tmp/anchor-image-uefi/output/build/ifs.build > "$O/ifs-build-head.txt" 2>&1
grep -n "image=\|virtual=" /tmp/anchor-image-uefi/output/build/ifs.build >> "$O/ifs-build-head.txt" 2>&1
ls /tmp/anchor-image-uefi/local/snippets > "$O/local-snippets.txt" 2>&1
grep -rn "\.custom\|snippets" "$MK/mkqnximage" 2>/dev/null | head -30 > "$O/snippet-handling.txt"
bash "$ROOT/tools/cs-push.sh" "$O"
