#!/usr/bin/env bash
# Cloud Shell: boot the QNX image in secure security-policy mode (base system
# policy + image/secpol/anchor.secpol + the test console) and publish the results.
cd "$(dirname "$0")/.." || exit 1
SECPOL=secure bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e/summary.txt /tmp/secure.txt
bash tools/cs-push.sh /tmp/secure.txt build/qnx-e2e
echo "CS-RUN-SECURE DONE"
