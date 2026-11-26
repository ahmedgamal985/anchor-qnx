#!/usr/bin/env bash
# Cloud Shell: one QNX run (release image only) and publish the results to the
# cs-out branch. Pass ARCH=aarch64le / SECPOL=... through the environment.
cd "$(dirname "$0")/.." || exit 1
bash tools/qnx-e2e.sh > /dev/null 2>&1
d=build/qnx-e2e; [ "${ARCH:-x86_64}" = aarch64le ] && d=build/qnx-e2e-aarch64le
cp "$d/summary.txt" /tmp/good.txt
bash tools/cs-push.sh /tmp/good.txt "$d"
echo "CS-RUN-GOOD DONE"
