#!/usr/bin/env bash
# Cloud Shell: every QNX mode in a row, then publish all summaries to cs-out:
# direct boot (release, disk-only attacker, attacker), UEFI boot (release,
# disk-only attacker, attacker, rollback) and
# the whole system under the QNX security policy.
cd "$(dirname "$0")/../.." || exit 1
run() {   # $1 = summary name, rest = environment for qnx-e2e.sh
    local name=$1; shift
    env "$@" bash tools/qnx-e2e.sh > /dev/null 2>&1
    local d=build/qnx-e2e; for a in "$@"; do [ "$a" = BOOT=uefi ] && d=build/qnx-e2e-uefi; done
    cp "$d/summary.txt" "/tmp/final-$name.txt"
    [ -f "$d/report.html" ] && cp "$d/report.html" "/tmp/final-$name.html"
    cp "$d/console.txt" "/tmp/final-$name-console.log" 2>/dev/null
}
run direct
run direct-disk FSATTACK=1      # same image as the release run just before it
run direct-tamper TAMPER=1
run uefi BOOT=uefi
run uefi-disk BOOT=uefi FSATTACK=1
run uefi-tamper BOOT=uefi TAMPER=1
run uefi-rollback BOOT=uefi ROLLBACK=1
run secure SECPOL=secure
run uefi-secure BOOT=uefi SECPOL=secure
# Evidence bundles for the offline replay (tools/anchor-replay.py).
rm -rf /tmp/final-replay && mkdir -p /tmp/final-replay
cp -r build/qnx-e2e/replay/. build/qnx-e2e-uefi/replay/. /tmp/final-replay/ 2>/dev/null
bash tools/cloudshell/cs-push.sh /tmp/final-*.txt /tmp/final-*.html /tmp/final-*-console.log /tmp/final-replay
echo "CS-RUN-FINAL DONE"
