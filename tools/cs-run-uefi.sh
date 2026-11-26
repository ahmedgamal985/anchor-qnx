#!/usr/bin/env bash
# Cloud Shell: the QNX suite booted through UEFI firmware with a TPM (OVMF),
# release image then attacker-built image, and publish both summaries.
cd "$(dirname "$0")/.." || exit 1
BOOT=uefi bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e-uefi/summary.txt /tmp/uefi-good.txt
BOOT=uefi TAMPER=1 bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e-uefi/summary.txt /tmp/uefi-tamper.txt
bash tools/cs-push.sh /tmp/uefi-good.txt /tmp/uefi-tamper.txt build/qnx-e2e-uefi
echo "CS-RUN-UEFI DONE"
