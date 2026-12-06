#!/usr/bin/env bash
# Cloud Shell: the host attestation suite (tools/e2e-host.sh) against swtpm, on
# the latest compete branch; installs the TPM tools a fresh VM lacks.
cd "$(dirname "$0")/../.." || exit 1
command -v swtpm > /dev/null && command -v tpm2_quote > /dev/null && command -v xxd > /dev/null ||
    sudo apt-get install -y -qq tpm2-tools swtpm swtpm-tools xxd > /tmp/apt.log 2>&1
git fetch -q origin && git checkout -q compete && git reset -q --hard origin/compete
git log -1 --format='%h %s' | cut -c1-80
bash tools/e2e-host.sh > /tmp/host.txt 2>&1
grep -E '^FAIL' -A6 /tmp/host.txt | cut -c1-160 | head -40
grep -E 'passed, ' /tmp/host.txt | tail -1
