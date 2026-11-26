#!/usr/bin/env bash
# Cloud Shell: build and boot the QNX image in security-policy generation mode
# (mkqnximage --secpol=open) and publish the policy that QNX's secpolgenerate
# wrote, with the run's summary, to the cs-out branch.
cd "$(dirname "$0")/.." || exit 1
SECPOL=open bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e/summary.txt /tmp/secpol-open.txt
cp /tmp/anchor-qnx-e2e/device/secpol-*.txt /tmp/ 2>/dev/null
bash tools/cs-push.sh /tmp/secpol-open.txt /tmp/secpol-policy.txt /tmp/secpol-errors.txt build/qnx-e2e
echo "CS-RUN-SECPOL DONE"
