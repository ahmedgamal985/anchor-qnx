#!/usr/bin/env bash
# Cloud Shell: the three UEFI-boot runs (release, attacker image, rollback),
# published to cs-out as final-uefi*.
cd "$(dirname "$0")/.." || exit 1
for m in "uefi" "uefi-tamper TAMPER=1" "uefi-rollback ROLLBACK=1"; do
    set -- $m; name=$1; shift
    env BOOT=uefi "$@" bash tools/qnx-e2e.sh > /dev/null 2>&1 < /dev/null
    cp build/qnx-e2e-uefi/summary.txt "/tmp/final-$name.txt"
    cp build/qnx-e2e-uefi/report.html "/tmp/final-$name.html"
done
bash tools/cs-push.sh /tmp/final-uefi*.txt /tmp/final-uefi*.html
echo "CS-RUN-UEFI-ALL DONE"
