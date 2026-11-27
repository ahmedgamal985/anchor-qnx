#!/usr/bin/env bash
# Cloud Shell: one QNX run, published to cs-out as final-<name>.txt/.html.
# Usage: bash tools/cs-run-one.sh <name> [VAR=value ...]   e.g. uefi-secure BOOT=uefi SECPOL=secure
cd "$(dirname "$0")/.." || exit 1
name=$1; shift
d=build/qnx-e2e; for a in "$@"; do [ "$a" = BOOT=uefi ] && d=build/qnx-e2e-uefi; done
env "$@" bash tools/qnx-e2e.sh > /dev/null 2>&1 < /dev/null
cp "$d/summary.txt" "/tmp/final-$name.txt"
[ -f "$d/report.html" ] && cp "$d/report.html" "/tmp/final-$name.html"
bash tools/cs-push.sh "/tmp/final-$name.txt" "/tmp/final-$name.html"
echo "CS-RUN-ONE DONE"
