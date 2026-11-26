#!/usr/bin/env bash
# Cloud Shell: run the QNX suite on aarch64 (QEMU virt, Cortex-A57, sysbus
# tpm-tis-device) and publish the summary to the cs-out branch for review.
cd "$(dirname "$0")/.." || exit 1
ARCH=aarch64le bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e-aarch64le/summary.txt /tmp/arm.txt
bash tools/cs-push.sh /tmp/arm.txt build/qnx-e2e-aarch64le
echo "CS-RUN-ARM DONE"
