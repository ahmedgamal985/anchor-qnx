#!/usr/bin/env bash
# Runs probe.c (the portable TIS core) inside a tiny Linux guest in QEMU, against
# a real TPM 2.0: swtpm behind QEMU's tpm-tis device at 0xFED40000.
#
# The guest boots with acpi=off so Linux's own TPM driver never binds to the
# device; the probe owns it through /dev/mem (iomem=relaxed).
#
# Usage: tools/linux-probe/run.sh      Output: build/linux-probe/console.log
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/linux-probe"
mkdir -p "$OUT"
cd "$OUT"

# 1. A stock Ubuntu kernel (serial console, devtmpfs and /dev/mem are built in).
if [ ! -f vmlinuz ]; then
    pkg=$(apt-cache depends linux-image-generic | grep -o 'linux-image-[0-9][^ ]*' | head -1)
    unsigned=${pkg/linux-image-/linux-image-unsigned-}
    apt-get download "$unsigned" >/dev/null 2>&1 || apt-get download "$pkg" >/dev/null
    deb=$(ls -1 linux-image-*.deb | head -1)
    rm -rf kpkg && dpkg-deb -x "$deb" kpkg
    cp kpkg/boot/vmlinuz-* vmlinuz
    echo "kernel: $deb"
fi

# 2. The probe, built static.
gcc -std=c11 -O2 -Wall -Wextra -Werror -static \
    "$ROOT/tools/linux-probe/probe.c" "$ROOT/core/tis_core.c" "$ROOT/core/sha256.c" "$ROOT/core/tpm2_cmd.c" \
    -o probe

# 3. An initramfs: busybox, the probe and an init script.
rm -rf initrd && mkdir -p initrd/bin initrd/proc initrd/sys initrd/dev
cp /bin/busybox initrd/bin/busybox
cp probe initrd/probe
cat > initrd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t devtmpfs dev /dev
echo "ANCHOR-PROBE-START"
/probe
echo "ANCHOR-PROBE-EXIT $?"
/bin/busybox reboot -f
EOF
chmod +x initrd/init
(cd initrd && find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.cpio.gz

# 4. A fresh software TPM 2.0.
rm -rf tpmstate && mkdir tpmstate
swtpm socket --tpm2 --tpmstate dir="$OUT/tpmstate" \
    --ctrl type=unixio,path="$OUT/tpmstate/sock" --terminate --daemon \
    --log file="$OUT/swtpm.log"
for _ in $(seq 50); do [ -S tpmstate/sock ] && break; sleep 0.1; done

# 5. Boot the guest with the TPM attached.
accel="-enable-kvm"; [ -w /dev/kvm ] || accel=""
timeout 300 qemu-system-x86_64 $accel -m 512 -nographic -no-reboot \
    -kernel vmlinuz -initrd initrd.cpio.gz \
    -append "console=ttyS0 acpi=off iomem=relaxed panic=-1 quiet" \
    -chardev socket,id=chrtpm,path="$OUT/tpmstate/sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis,tpmdev=tpm0 | tee console.log | sed -n '/ANCHOR-PROBE-START/,/ANCHOR-PROBE-EXIT/p'

grep -q "ANCHOR-PROBE-EXIT 0" console.log
