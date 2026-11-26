#!/usr/bin/env bash
# Installs what Anchor needs on Ubuntu 24.04 (GitHub Codespaces or any Linux host):
# QEMU with KVM, swtpm (software TPM 2.0), tpm2-tools and a C toolchain.
set -euo pipefail

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    build-essential gcc make cmake python3 \
    qemu-system-x86 qemu-utils \
    swtpm swtpm-tools tpm2-tools \
    busybox-static cpio xz-utils

# Let the current user open /dev/kvm without sudo.
if [ -e /dev/kvm ]; then
    sudo chmod 666 /dev/kvm
fi

echo
echo "qemu:     $(qemu-system-x86_64 --version | head -1)"
echo "swtpm:    $(swtpm --version 2>&1 | head -1)"
echo "tpm2:     $(tpm2_getrandom --version 2>&1 | head -1)"
echo "kvm:      $(ls -l /dev/kvm 2>&1)"
