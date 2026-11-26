#!/usr/bin/env bash
# Cloud Shell: run the QNX suite twice (release image, then attacker-built image)
# and publish both summaries to the cs-out branch for review.
cd "$(dirname "$0")/.." || exit 1
bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e/summary.txt /tmp/good.txt
REUSE_IMAGE=0 TAMPER=1 bash tools/qnx-e2e.sh > /dev/null 2>&1
cp build/qnx-e2e/summary.txt /tmp/tamper.txt
bash tools/cs-push.sh /tmp/good.txt /tmp/tamper.txt build/qnx-e2e
echo "CS-RUN-ALL DONE"
