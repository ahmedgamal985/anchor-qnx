#!/usr/bin/env bash
# Cloud Shell: build and boot the QNX image in security-policy generation mode
# (mkqnximage --secpol=open) and publish the policy that QNX's secpolgenerate
# wrote, with the run's summary, to the cs-out branch.
# ARCH=aarch64le does the same on QEMU's 64-bit Arm virt board.
cd "$(dirname "$0")/.." || exit 1
ARCH="${ARCH:-x86_64}"; SUF=""; [ "$ARCH" = aarch64le ] && SUF="-aarch64le"
ARCH=$ARCH SECPOL=open bash tools/qnx-e2e.sh > /dev/null 2>&1
cp "build/qnx-e2e$SUF/summary.txt" "/tmp/secpol-open$SUF.txt"
for f in policy errors; do
    cp "/tmp/anchor-qnx-e2e$SUF/device/secpol-$f.txt" "/tmp/secpol-$f$SUF.txt" 2>/dev/null
done
bash tools/cs-push.sh "/tmp/secpol-open$SUF.txt" "/tmp/secpol-policy$SUF.txt" "/tmp/secpol-errors$SUF.txt"
echo "CS-RUN-SECPOL DONE"
