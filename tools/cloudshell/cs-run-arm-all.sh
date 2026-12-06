#!/usr/bin/env bash
# Cloud Shell: every QNX mode on 64-bit Arm (QEMU virt, direct boot) in a row,
# then publish the summaries to cs-out: release, attacker image, rollback, and
# the whole system under the QNX security policy.
cd "$(dirname "$0")/../.." || exit 1
run() {   # $1 = summary name, rest = environment for qnx-e2e.sh
    local name=$1; shift
    env ARCH=aarch64le "$@" bash tools/qnx-e2e.sh > /dev/null 2>&1
    cp build/qnx-e2e-aarch64le/summary.txt "/tmp/arm-$name.txt"
    [ -f build/qnx-e2e-aarch64le/report.html ] && cp build/qnx-e2e-aarch64le/report.html "/tmp/arm-$name.html"
    cp build/qnx-e2e-aarch64le/console.txt "/tmp/arm-$name-console.log" 2>/dev/null
    rm -rf /tmp/arm-replay && cp -r build/qnx-e2e-aarch64le/replay /tmp/arm-replay 2>/dev/null
    bash tools/cloudshell/cs-push.sh /tmp/arm-*.txt /tmp/arm-*.html /tmp/arm-*-console.log /tmp/arm-replay > /dev/null 2>&1
}
run release
run tamper TAMPER=1
run rollback ROLLBACK=1
run secure SECPOL=secure
echo "CS-RUN-ARM-ALL DONE"
