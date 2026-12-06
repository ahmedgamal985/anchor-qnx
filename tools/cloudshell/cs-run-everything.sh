#!/usr/bin/env bash
# Cloud Shell: every QNX mode on x86_64 (direct, UEFI, attacker, rollback,
# secure) and on 64-bit Arm, one after the other; each publishes to cs-out.
cd "$(dirname "$0")/../.." || exit 1
bash tools/cloudshell/cs-run-final.sh < /dev/null
bash tools/cloudshell/cs-run-arm-all.sh < /dev/null
echo "CS-RUN-EVERYTHING DONE"
