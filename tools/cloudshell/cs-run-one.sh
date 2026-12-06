#!/usr/bin/env bash
# Cloud Shell: one QNX run, published to cs-out as final-<name>.txt/.html, with
# a debug folder (console, verifier output, file-system listing, the start-up
# include mkqnximage generated, the replay bundle).
# Usage: bash tools/cloudshell/cs-run-one.sh <name> [VAR=value ...]   e.g. uefi-secure BOOT=uefi SECPOL=secure
cd "$(dirname "$0")/../.." || exit 1
name=$1; shift
d=build/qnx-e2e; w=/tmp/anchor-qnx-e2e; img=/tmp/anchor-image; arm=""
for a in "$@"; do
    [ "$a" = BOOT=uefi ] && { d=build/qnx-e2e-uefi; w=/tmp/anchor-qnx-e2e-uefi; img=/tmp/anchor-image-uefi; }
    [ "$a" = ARCH=aarch64le ] && arm=1
done
[ -n "$arm" ] && { d=build/qnx-e2e-aarch64le; w=/tmp/anchor-qnx-e2e-aarch64le; img=/tmp/anchor-image-aarch64le; }
env "$@" bash tools/qnx-e2e.sh > /dev/null 2>&1 < /dev/null
cp "$d/summary.txt" "/tmp/final-$name.txt"
[ -f "$d/report.html" ] && cp "$d/report.html" "/tmp/final-$name.html"
dbg="/tmp/final-$name-debug"
rm -rf "$dbg" && mkdir -p "$dbg"
cp "$d"/console.txt "$d"/verify-*.txt "$w"/fs-listing.txt "$w"/qemu-img.log "$dbg"/ 2>/dev/null
cp "$img"/output/inc/_startup_postfs.inc "$img"/output/build/startup.sh "$dbg"/ 2>/dev/null
cp -r "$d"/replay "$dbg"/ 2>/dev/null
bash tools/cloudshell/cs-push.sh "/tmp/final-$name.txt" "/tmp/final-$name.html" "$dbg"
echo "CS-RUN-ONE DONE"
