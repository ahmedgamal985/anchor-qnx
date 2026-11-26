#!/usr/bin/env bash
# Cloud Shell: one short UEFI boot (4 minutes at most) to see how far the
# firmware gets; publishes the summary and the console.
cd "$(dirname "$0")/.." || exit 1
BOOT=uefi TIMEOUT=240 bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e-uefi/summary.txt /tmp/uefi-diag.txt
cp /tmp/anchor-qnx-e2e-uefi/console.log /tmp/uefi-console.log
bash tools/cs-push.sh /tmp/uefi-diag.txt /tmp/uefi-console.log
echo "CS-RUN-UEFI-DIAG DONE"
