#!/usr/bin/env bash
# Cloud Shell: boot a genuine older release (1) on a device whose TPM release
# counter says release 2 already ran (UEFI boot), and publish the summary.
cd "$(dirname "$0")/.." || exit 1
BOOT=uefi ROLLBACK=1 bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e-uefi/summary.txt /tmp/rollback.txt
bash tools/cs-push.sh /tmp/rollback.txt
echo "CS-RUN-ROLLBACK DONE"
