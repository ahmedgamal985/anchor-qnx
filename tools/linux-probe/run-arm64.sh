#!/usr/bin/env bash
# Runs probe.c (the portable TIS core) on 64-bit Arm: a Linux guest on QEMU's
# Arm "virt" board (Cortex-A57), against a real TPM 2.0 model: swtpm behind
# QEMU's sysbus tpm-tis-device, which the board maps at 0x0C000000.
#
# The probe is the guest's only program (it runs as init). Linux's own TPM
# driver is a module that is never loaded, so the probe owns the device
# through /dev/mem (iomem=relaxed).
#
# Needs: qemu-system-arm, gcc-aarch64-linux-gnu, swtpm, curl.
# Usage: tools/linux-probe/run-arm64.sh   Output: build/linux-probe-arm64/console.log
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/linux-probe-arm64"
mkdir -p "$OUT"
cd "$OUT"

# 1. A stock Debian arm64 kernel (PL011 serial console, devtmpfs, /dev/mem built in).
KURL="https://deb.debian.org/debian/dists/bookworm/main/installer-arm64/current/images/netboot/debian-installer/arm64/linux"
[ -f linux ] || { curl -fsSL --max-time 180 --retry 3 -o linux "$KURL"; echo "kernel: $KURL"; }

# 2. The probe, cross-built static, as /init of an initramfs.
aarch64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -Werror -static -DPROBE_BASE=0x0C000000 \
    "$ROOT/tools/linux-probe/probe.c" "$ROOT/core/tis_core.c" "$ROOT/core/sha256.c" "$ROOT/core/tpm2_cmd.c" -o probe
rm -rf initrd && mkdir -p initrd/dev initrd/proc
cp probe initrd/init
(cd initrd && find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.cpio.gz

# 3. A fresh software TPM 2.0.
rm -rf tpmstate && mkdir tpmstate
swtpm socket --tpm2 --tpmstate dir="$OUT/tpmstate" \
    --ctrl type=unixio,path="$OUT/tpmstate/sock" --terminate --daemon \
    --log file="$OUT/swtpm.log"
for _ in $(seq 50); do [ -S tpmstate/sock ] && break; sleep 0.1; done

# 4. Boot the guest with the TPM on the platform bus.
timeout 600 qemu-system-aarch64 -machine virt -cpu cortex-a57 -m 512 -nographic -no-reboot \
    -kernel linux -initrd initrd.cpio.gz \
    -append "console=ttyAMA0 iomem=relaxed panic=-1 quiet" \
    -chardev socket,id=chrtpm,path="$OUT/tpmstate/sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis-device,tpmdev=tpm0 | tee console.log | sed -n '/ANCHOR-PROBE-START/,/ANCHOR-PROBE-EXIT/p'

grep -q "ANCHOR-PROBE-EXIT 0" console.log
