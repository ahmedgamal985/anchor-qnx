#!/usr/bin/env bash
# Anchor end-to-end on QNX OS 8.0:
#   1. builds the QNX programs (TIS TCTI module, measurement tool),
#   2. builds a QNX 8.0 x86_64 image with QNX's TPM stack (tabrm + tss2 +
#      tpm2-tools) wired to Anchor's TCTI, boot-time measurement and a self-test,
#   3. boots it in QEMU with a software TPM 2.0 (swtpm) on the tpm-tis device,
#   4. collects the on-target self-test results and artifacts from the console,
#   5. verifies the TPM quote from the host and checks tamper detection.
# Results: build/qnx-e2e/summary.txt and console.log. Exit 0 only if all pass.
#
# Needs: QNX SDP 8.0 (~/qnx800), qemu-system-x86, swtpm, python3-cryptography.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDP="${QNX_SDP:-$HOME/qnx800}"
# Large, throw-away files (image, extracted IFS, TPM state) go to /tmp; Cloud
# Shell's home is only 5 GB. The results are copied to build/qnx-e2e at the end.
OUT="${E2E_WORK:-/tmp/anchor-qnx-e2e}"
IMG="${E2E_IMAGE:-/tmp/anchor-image}"
RES="$ROOT/build/qnx-e2e"
trap 'mkdir -p "$RES"; cp -f "$OUT"/summary.txt "$OUT"/console.txt "$OUT"/verify-*.txt \
      "$OUT"/allow.json "$OUT"/events.jsonl "$OUT"/mkqnximage.log "$RES"/ 2>/dev/null' EXIT
BIN="$ROOT/build/qnx"
TIMEOUT="${TIMEOUT:-900}"
rm -rf "$OUT" && mkdir -p "$OUT"
SUM="$OUT/summary.txt"; : > "$SUM"
say() { echo "$*" | tee -a "$SUM"; }

# ---- tools on the host
NEED=(qemu-system-x86_64 swtpm swtpm_setup tpm2_makecredential)
missing=0; for t in "${NEED[@]}"; do command -v $t >/dev/null || missing=1; done
if [ $missing = 1 ]; then
    echo "installing qemu, swtpm and tpm2-tools (Cloud Shell does not keep packages between sessions)..."
    sudo apt-get update -qq > "$OUT/apt.log" 2>&1
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 swtpm swtpm-tools \
        tpm2-tools >> "$OUT/apt.log" 2>&1
fi
for t in "${NEED[@]}"; do
    command -v $t >/dev/null || { say "STOP: $t is not installed"; tail -20 "$OUT/apt.log" | tee -a "$SUM"; exit 1; }
done
python3 -c "import cryptography" 2>/dev/null || python3 -m pip install -q --user cryptography > "$OUT/pip.log" 2>&1

# shellcheck disable=SC1091
source "$SDP/qnxsdp-env.sh" > /dev/null
A="$IMG/anchor"
if [ "${REUSE_IMAGE:-0}" = 1 ] && [ -f "$IMG/output/ifs.bin" ]; then
    # Boot the very same image again (e.g. to check which measurements are stable).
    NONCE=$(cat "$A/nonce")
    say "IMAGE reused: $(stat -c %s "$IMG/output/ifs.bin") byte IFS"
else
# ---- 1. build
bash "$ROOT/tools/qnx-build.sh" | tee -a "$SUM" || { say "STOP: build failed"; exit 1; }

# ---- 2. image
rm -rf "$IMG" && mkdir -p "$IMG/local/snippets" "$IMG/anchor"
cp "$ROOT/image/anchor-tabrm.cfg" "$ROOT/image/anchor-boot.sh" "$ROOT/image/anchor-selftest.sh" "$A/"
head -c 300000 /dev/urandom > "$A/model.bin"
head -c 300000 /dev/urandom > "$A/evil-model.bin"
NONCE=$(head -c 16 /dev/urandom | od -An -v -tx1 | tr -d ' \n'); printf '%s' "$NONCE" > "$A/nonce"
python3 - "$A" <<'EOF'
import hashlib, pathlib, sys
a = pathlib.Path(sys.argv[1])
d = hashlib.sha256((a / "model.bin").read_bytes()).digest()
(a / "approved-pcr11.bin").write_bytes(hashlib.sha256(bytes(32) + d).digest())
EOF
for f in "$ROOT"/image/local/snippets/*; do
    sed -e "s|@ANCHOR_BUILD@|$BIN|g" -e "s|@ANCHOR_IMAGE@|$A|g" "$f" > "$IMG/local/snippets/$(basename "$f")"
done
if [ "${TAMPER:-0}" = 1 ]; then
    # Attack scenario: someone rebuilds the boot image with an implant added.
    printf '#!/bin/sh\n# stand-in for an implant slipped into the boot image\necho rogue\n' > "$A/rogue-service"
    echo "[perms=0555] rogue-service=$A/rogue-service" >> "$IMG/local/snippets/ifs_files.custom"
    say "TAMPER: boot image rebuilt with /proc/boot/rogue-service added"
fi
( cd "$IMG" && mkqnximage --type=qemu --arch=x86_64 --graphics=no --ssh-ident=none \
      --hostname=anchor --noprompt --force --build ) > "$OUT/mkqnximage.log" 2>&1
if [ ! -f "$IMG/output/ifs.bin" ]; then
    say "STOP: image build failed"; tail -30 "$OUT/mkqnximage.log" | tee -a "$SUM"; exit 1
fi
say "IMAGE built: $(stat -c %s "$IMG/output/ifs.bin") byte IFS"
fi

# Allowlist = the exact files inside the IFS that QEMU will boot.
rm -rf "$OUT/ifs" && mkdir -p "$OUT/ifs"
( cd "$OUT/ifs" && dumpifs -x "$IMG/output/ifs.bin" > "$OUT/dumpifs.log" 2>&1 )
python3 "$ROOT/host/anchor_allowlist.py" "$OUT/ifs" "$OUT/allow.json" | tee -a "$SUM"
GOLDEN=/tmp/anchor-golden-allow.json
if [ "${TAMPER:-0}" = 1 ]; then
    # The verifier knows only the release build's measurements, not the attacker's.
    [ -f "$GOLDEN" ] || { say "STOP: run a normal build first (no golden allowlist yet)"; exit 1; }
    cp "$GOLDEN" "$OUT/allow.json"
    say "allowlist: the golden one from the release build"
else
    cp "$OUT/allow.json" "$GOLDEN"
fi

# Pulls the ANCHOR-FILE blocks the target printed (hex) out of a console log.
extract() {   # $1 = console text file
python3 - "$1" "$OUT" <<'EOF'
import pathlib, re, sys
text = open(sys.argv[1], errors="replace").read()
for name, body in re.findall(r"ANCHOR-FILE (\S+)\n(.*?)ANCHOR-END \1", text, re.S):
    data = bytes(int(h, 16) for h in re.findall(r"\b[0-9a-f]{2}\b", body))
    (pathlib.Path(sys.argv[2]) / name).write_bytes(data)
    print("artifact %s: %d bytes" % (name, len(data)))
EOF
}
C="python3 $ROOT/host/anchor_credential.py"

# The verifier's half of credential activation: a challenge encrypted to the
# device's EK and bound to its AK's name, plus one made for another TPM's EK.
# Sent as hex lines into the serial console, which the self-test reads.
respond() {
    tr -d '\r' < "$OUT/console.log" > "$OUT/console.mid"
    extract "$OUT/console.mid" > /dev/null
    head -c 16 /dev/urandom > "$OUT/secret.bin"
    head -c 16 /dev/urandom > "$OUT/secret-wrong.bin"
    name=$($C name "$OUT/ak.pub" 2>/dev/null)
    $C wrongek "$OUT/ek.pub" "$OUT/wrong-ek.pub" > /dev/null 2>&1
    tpm2_makecredential -T none -u "$OUT/ek.pub" -s "$OUT/secret.bin" -n "$name" \
        -o "$OUT/cred.bin" > "$OUT/makecred.log" 2>&1
    tpm2_makecredential -T none -u "$OUT/wrong-ek.pub" -s "$OUT/secret-wrong.bin" -n "$name" \
        -o "$OUT/cred-wrong.bin" >> "$OUT/makecred.log" 2>&1
    {
        [ -s "$OUT/cred.bin" ] && od -An -v -tx1 "$OUT/cred.bin" | tr -d ' '
        echo "ANCHOR-CRED-NEXT"
        [ -s "$OUT/cred-wrong.bin" ] && od -An -v -tx1 "$OUT/cred-wrong.bin" | tr -d ' '
        echo "ANCHOR-CRED-END"
    } >&7
}

# ---- 3. boot with a TPM
pkill -f "swtpm socket --tpm2 --tpmstate dir=$OUT/tpm" 2>/dev/null
# A TPM as it leaves the factory: EK certificate signed by the "manufacturer" CA.
mapfile -t CA_CERTS < <(bash "$ROOT/tools/make-tpm-state.sh" "$OUT/tpm" "$OUT/ca")
[ ${#CA_CERTS[@]} -eq 2 ] || { say "STOP: could not create the TPM state with an EK certificate"; exit 1; }
swtpm socket --tpm2 --tpmstate dir="$OUT/tpm" --ctrl type=unixio,path="$OUT/tpm/sock" \
    --terminate --daemon --log file="$OUT/swtpm.log"
for _ in $(seq 50); do [ -S "$OUT/tpm/sock" ] && break; sleep 0.1; done
accel=(-cpu max); [ -w /dev/kvm ] && accel=(-enable-kvm -cpu host)
rm -f "$OUT/qin"; mkfifo "$OUT/qin"
( cd "$IMG" && timeout "$TIMEOUT" qemu-system-x86_64 "${accel[@]}" -smp 2 -m 1G -nographic \
    -kernel output/ifs.bin -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -chardev socket,id=chrtpm,path="$OUT/tpm/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis,tpmdev=tpm0 -serial mon:stdio ) < "$OUT/qin" > "$OUT/console.log" 2>&1 &
QPID=$!
exec 7> "$OUT/qin"      # the host's line into the serial console
start=$(date +%s); answered=0
while kill -0 $QPID 2>/dev/null; do
    if [ $answered = 0 ] && grep -q "ANCHOR-NEED-CREDENTIAL" "$OUT/console.log" 2>/dev/null; then
        answered=1; respond
    fi
    grep -q "ANCHOR-SELFTEST-END" "$OUT/console.log" 2>/dev/null && break
    [ $(( $(date +%s) - start )) -gt "$TIMEOUT" ] && break
    sleep 2
done
sleep 1; pkill -f "qemu-system-x86_64.*$OUT/tpm/sock" 2>/dev/null; wait $QPID 2>/dev/null
exec 7>&-
tr -d '\r' < "$OUT/console.log" > "$OUT/console.txt"
say "BOOT took $(( $(date +%s) - start )) s"
grep -E "^---> Anchor|anchor-measure:" "$OUT/console.txt" | tee -a "$SUM"
grep -E "^ANCHOR (PASS|FAIL|   )" "$OUT/console.txt" | tee -a "$SUM"
grep -E "^ANCHOR-SELFTEST-END" "$OUT/console.txt" | tee -a "$SUM" \
    || { say "STOP: the self-test did not finish (see console.txt)"; tail -40 "$OUT/console.txt" | tee -a "$SUM"; exit 1; }

# ---- 4. artifacts out of the console
extract "$OUT/console.txt"

# ---- 5. verify from the host
# 5a. Chain of trust: manufacturer CA -> EK certificate -> EK -> AK.
$C ekcert "$OUT/ekcert.der" "$OUT/ek.pub" "${CA_CERTS[@]}" > "$OUT/verify-chain.txt" 2>&1 \
    && say "HOST PASS EK certificate chains to the manufacturer CA and certifies the device's EK" \
    || { say "HOST FAIL EK certificate"; sed 's/^/  /' "$OUT/verify-chain.txt" | tee -a "$SUM"; }
$C ak "$OUT/ak.pub" "$OUT/ak.pem" >> "$OUT/verify-chain.txt" 2>&1 \
    && say "HOST PASS AK is a restricted signing key that cannot leave the TPM" \
    || { say "HOST FAIL AK attributes"; tail -3 "$OUT/verify-chain.txt" | tee -a "$SUM"; }
if [ -s "$OUT/answer.bin" ] && cmp -s "$OUT/secret.bin" "$OUT/answer.bin"; then
    say "HOST PASS the device's TPM decrypted our challenge: its AK and EK are in the same TPM"
else
    say "HOST FAIL credential activation answer missing or wrong"; cat "$OUT/makecred.log" 2>/dev/null | tee -a "$SUM"
fi
# 5b. The quote, checked with the AK that 5a proved (ak.pem is derived from ak.pub).
V="python3 $ROOT/host/anchor_verify.py --ak $OUT/ak.pem --msg $OUT/quote.msg --sig $OUT/quote.sig --pcr 9 --allow $OUT/allow.json"
if [ "${TAMPER:-0}" = 1 ]; then
    $V --nonce "$NONCE" --log "$OUT/events.jsonl" > "$OUT/verify-tampered.txt" 2>&1
    vrc=$?
    if [ $vrc -eq 1 ] && grep -q "UNKNOWN  /proc/boot/rogue-service" "$OUT/verify-tampered.txt" \
       && grep -q "PASS  event log matches the quoted PCR" "$OUT/verify-tampered.txt"; then
        say "HOST PASS tampered QNX boot image is NOT TRUSTED and the implant is named"
    else
        say "HOST FAIL tampered image not caught (rc $vrc)"
    fi
    grep -E "^(PASS|FAIL|CHANGED|UNKNOWN|TRUSTED|NOT TRUSTED)" "$OUT/verify-tampered.txt" | sed 's/^/  verifier: /' | tee -a "$SUM"
elif $V --nonce "$NONCE" --log "$OUT/events.jsonl" > "$OUT/verify-good.txt" 2>&1; then
    say "HOST PASS QNX device is TRUSTED (quote over its boot image verifies)"
else
    say "HOST FAIL QNX device should be trusted"; cat "$OUT/verify-good.txt" | tee -a "$SUM"
fi
python3 - "$OUT/events.jsonl" "$OUT/events-edited.jsonl" <<'EOF'
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ev[len(ev) // 2]["digest"] = "00" * 32
open(sys.argv[2], "w").write("".join(json.dumps(e) + "\n" for e in ev))
EOF
$V --nonce "$NONCE" --log "$OUT/events-edited.jsonl" > "$OUT/verify-edited.txt" 2>&1
grep -q "FAIL  event log matches" "$OUT/verify-edited.txt" \
    && say "HOST PASS edited QNX event log is caught" || say "HOST FAIL edited log not caught"
$V --nonce "00$NONCE" --log "$OUT/events.jsonl" > "$OUT/verify-replay.txt" 2>&1
grep -q "FAIL  quote is fresh" "$OUT/verify-replay.txt" \
    && say "HOST PASS replayed QNX quote is rejected" || say "HOST FAIL replay not caught"

# Count our own checks only; the quoted verifier lines ("  verifier: FAIL ...")
# are the expected output of the tamper scenario, not failures of this run.
p=$(grep -v "verifier:" "$SUM" | grep -c "PASS"); f=$(grep -v "verifier:" "$SUM" | grep -c "FAIL")
say ""; say "TOTAL: $p passed, $f failed"
[ "$f" -eq 0 ]
