#!/usr/bin/env bash
# Anchor end-to-end on QNX OS 8.0:
#   1. builds the QNX programs (TIS TCTI module, measurement tool),
#   2. builds a QNX 8.0 image (x86_64, or aarch64le with ARCH=aarch64le) with QNX's TPM stack (tabrm + tss2 +
#      tpm2-tools) wired to Anchor's TCTI, boot-time measurement and a self-test,
#   3. boots it in QEMU with a software TPM 2.0 (swtpm) on the tpm-tis device,
#   4. collects the on-target self-test results and artifacts from the console,
#   5. verifies the TPM quote from the host and checks tamper detection.
# Results: build/qnx-e2e/summary.txt and console.log. Exit 0 only if all pass.
#
# Needs: QNX SDP 8.0 (~/qnx800), qemu-system-x86 or -arm, swtpm, tpm2-tools.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDP="${QNX_SDP:-$HOME/qnx800}"
# ARCH=x86_64 (default): QEMU pc machine, ISA tpm-tis device at 0xFED40000.
# ARCH=aarch64le: QEMU virt machine (Arm Cortex-A57, as mkqnximage runs it),
#   sysbus tpm-tis-device on the platform bus at 0x0C000000.
export ARCH="${ARCH:-x86_64}"
case "$ARCH" in
x86_64)    SUF="";          BIN="$ROOT/build/qnx"
           QEMU=qemu-system-x86_64;  QEMU_PKG=qemu-system-x86
           TPM_BASE=0xFED40000; OUTSIDE=0xFED00000; TIMEOUT="${TIMEOUT:-900}"
           TPM_IRQ=5 ;;      # ISA IRQ 5, QEMU tpm-tis's default
aarch64le) SUF="-aarch64le"; BIN="$ROOT/build/qnx-aarch64le"
           QEMU=qemu-system-aarch64; QEMU_PKG=qemu-system-arm
           TPM_BASE=0x0C000000; OUTSIDE=0x09000000; TIMEOUT="${TIMEOUT:-2400}"
           TPM_IRQ=144 ;;    # platform-bus SPI 112 = GIC interrupt 144 (first platform device)
*) echo "ARCH must be x86_64 or aarch64le"; exit 2 ;;
esac
# BOOT=uefi (x86_64): the image boots through UEFI firmware with a TPM (OVMF),
# which measures the whole boot image into PCR 4 before any of it runs. The
# quote then covers PCR 4 too, and so does the data key's signed release policy.
BOOT="${BOOT:-direct}"
FW_PCR4=0
if [ "$BOOT" = uefi ]; then
    [ "$ARCH" = x86_64 ] || { echo "BOOT=uefi is for x86_64"; exit 2; }
    SUF="$SUF-uefi"; FW_PCR4=1
fi
# Large, throw-away files (image, extracted IFS, TPM state) go to /tmp; Cloud
# Shell's home is only 5 GB. The results are copied to build/qnx-e2e at the end.
OUT="${E2E_WORK:-/tmp/anchor-qnx-e2e$SUF}"
IMG="${E2E_IMAGE:-/tmp/anchor-image$SUF}"
RES="$ROOT/build/qnx-e2e$SUF"
trap 'mkdir -p "$RES"; cp -f "$OUT"/summary.txt "$OUT"/console.txt "$OUT"/verify-*.txt \
      "$OUT"/allow.json "$OUT"/device/events.jsonl "$OUT"/device/events.bin "$OUT"/eventlog.yaml "$OUT"/report.html "$OUT"/verify.json "$OUT"/mkqnximage.log "$OUT"/challenge.log "$OUT"/ifs-listing.txt "$OUT"/ifs-files.txt "$OUT"/dumpifs.log "$OUT"/device/pcr4.bin "$OUT"/release-pcr4.bin "$OUT"/release-pcr9.bin "$OUT"/allow-fs.json "$OUT"/release-pcr8.bin "$RES"/ 2>/dev/null' EXIT
rm -rf "$OUT" && mkdir -p "$OUT"
SUM="$OUT/summary.txt"; : > "$SUM"
say() { echo "$*" | tee -a "$SUM"; }

# ---- tools on the host
NEED=("$QEMU" qemu-img swtpm swtpm_setup tpm2_makecredential tpm2_eventlog)
OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd; OVMF_VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
PKGS=("$QEMU_PKG" qemu-utils swtpm swtpm-tools tpm2-tools); [ "$BOOT" = uefi ] && PKGS+=(ovmf dosfstools mtools)
missing=0; for t in "${NEED[@]}"; do command -v "$t" >/dev/null || missing=1; done
[ "$BOOT" = uefi ] && { [ ! -f "$OVMF_CODE" ] || ! command -v mcopy > /dev/null || ! command -v mkfs.fat > /dev/null; } && missing=1
if [ $missing = 1 ]; then
    echo "installing qemu, swtpm and tpm2-tools (Cloud Shell does not keep packages between sessions)..."
    # The log is ours, not root's: the redirect is meant to run without sudo.
    # shellcheck disable=SC2024
    sudo apt-get update -qq > "$OUT/apt.log" 2>&1
    # shellcheck disable=SC2024
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${PKGS[@]}" >> "$OUT/apt.log" 2>&1
fi
for t in "${NEED[@]}"; do
    command -v "$t" >/dev/null || { say "STOP: $t is not installed"; tail -20 "$OUT/apt.log" | tee -a "$SUM"; exit 1; }
done
[ "$BOOT" = uefi ] && [ ! -f "$OVMF_CODE" ] && { say "STOP: OVMF (UEFI firmware) is not installed"; exit 1; }
python3 -c "import cryptography" 2>/dev/null || python3 -m pip install -q --user cryptography > "$OUT/pip.log" 2>&1

# shellcheck disable=SC1091
source "$SDP/qnxsdp-env.sh" > /dev/null
A="$IMG/anchor"
# The release this image is (measured with the image, in /proc/boot). ROLLBACK=1
# boots a genuine older release (1) on a device that has already run release 2.
RELEASE=2; [ "${ROLLBACK:-0}" = 1 ] && RELEASE=1
# Attack scenarios. TAMPER=1: the boot image is rebuilt with an implant and an
# SSH key for root is planted on the data partition. FSATTACK=1: the boot image
# stays the release's, byte for byte; only the disk is changed (the key is
# planted on the data partition), as by someone with the disk on a bench.
ATTACK=0; { [ "${TAMPER:-0}" = 1 ] || [ "${FSATTACK:-0}" = 1 ]; } && ATTACK=1
if [ "${FSATTACK:-0}" = 1 ]; then
    [ "${TAMPER:-0}${ROLLBACK:-0}${SECPOL:-}" = 00 ] || { echo "FSATTACK=1 runs alone (no TAMPER, ROLLBACK or SECPOL)"; exit 2; }
    [ "$(cat "$IMG/anchor-build" 2>/dev/null)" = release ] \
        || { say "STOP: FSATTACK=1 changes the disk of the release image: run a normal build first"; exit 1; }
fi
if { [ "${REUSE_IMAGE:-0}" = 1 ] || [ "${FSATTACK:-0}" = 1 ]; } && [ -f "$IMG/output/ifs.bin" ]; then
    # Boot the very same image again (e.g. to check which measurements are stable).
    say "IMAGE reused: $(stat -c %s "$IMG/output/ifs.bin") byte IFS"
else
# ---- 1. build
bash "$ROOT/tools/qnx-build.sh" | tee -a "$SUM" || { say "STOP: build failed"; exit 1; }
GCCV=$( { [ "$ARCH" = aarch64le ] && ntoaarch64-gcc --version || ntox86_64-gcc --version; } 2>/dev/null | head -1)
say "TOOLCHAIN $GCCV (QNX SDP 8.0 qcc)"

# ---- 2. image
rm -rf "$IMG" && mkdir -p "$IMG/local/snippets" "$IMG/anchor"
cp "$ROOT/image/anchor-boot.sh" "$ROOT/image/anchor-selftest.sh" "$ROOT/image/anchor-postgen.sh" "$A/"
chmod +x "$A/anchor-postgen.sh"   # mkqnximage runs it after generating the build files
# The TCTI waits for the TPM's interrupt (irq=) and falls back to polling if
# its self-test sees none. IRQ=0 builds a polling-only image.
IRQ_CFG=""; IRQ_ABILITY=""
# The interrupt gets its own -A: after "mem_phys:" commas list subranges.
if [ "${IRQ:-1}" != 0 ]; then IRQ_CFG=",irq=$TPM_IRQ"; IRQ_ABILITY=" -A root,interrupt:$TPM_IRQ"; fi
sed -e "s/base=0xFED40000/base=$TPM_BASE/" -e "s/startup=1/startup=1$IRQ_CFG/" \
    "$ROOT/image/anchor-tabrm.cfg" > "$A/anchor-tabrm.cfg"
# Where this platform's TPM registers are, for the on-target self-test.
echo "$RELEASE" > "$A/anchor-release"
cat > "$A/platform" <<EOF
TPM_BASE=$TPM_BASE
TPM_WINDOW=$((TPM_BASE))-$((TPM_BASE + 0x4FFF))
TPM_IRQ=$([ -n "$IRQ_CFG" ] && echo "$TPM_IRQ")
OUTSIDE=$OUTSIDE
FW_PCR4=$FW_PCR4
FS_PCR=8
EOF
# The attested-model demo: the approved and the backdoored forward-collision
# controllers (models/, tools/train-model.py), the actuator key provisioned
# into the brake controller, and the PCR 11 value the key is sealed to (one
# load of the approved model), computed here as the release pipeline would.
cp "$ROOT"/models/brake-approved.anm "$ROOT"/models/brake-backdoor.anm "$ROOT"/models/scenarios.txt "$A/"
printf 'brake-controller-key-%s' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$A/actuator.key"
python3 - "$A" <<'EOF'
import hashlib, pathlib, sys
a = pathlib.Path(sys.argv[1])
d = hashlib.sha256((a / "brake-approved.anm").read_bytes()).digest()
(a / "approved-pcr11.bin").write_bytes(hashlib.sha256(bytes(32) + d).digest())
EOF
for f in "$ROOT"/image/local/snippets/*; do
    sed -e "s|@ANCHOR_BUILD@|$BIN|g" -e "s|@ANCHOR_IMAGE@|$A|g" \
        -e "s|@TPM_WINDOW@|$((TPM_BASE))-$((TPM_BASE + 0x4FFF))|g" \
        -e "s|@TPM_IRQ_ABILITY@|$IRQ_ABILITY|g" "$f" > "$IMG/local/snippets/$(basename "$f")"
done
if [ "${TAMPER:-0}" = 1 ]; then
    # Attack scenario: someone rebuilds the boot image with an implant added.
    printf '#!/bin/sh\n# stand-in for an implant slipped into the boot image\necho rogue\n' > "$A/rogue-service"
    echo "[perms=0555] rogue-service=$A/rogue-service" >> "$IMG/local/snippets/ifs_files.custom"
    say "TAMPER: boot image rebuilt with /proc/boot/rogue-service added"
    # ... and an SSH key for root planted on the data partition.
    printf '%s\n' '[uid=0 gid=0 perms=600] home/root/.ssh/authorized_keys = {' \
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAttackerKeyAttackerKeyAttackerKeyAttack attacker@outside' \
        '}' >> "$IMG/local/snippets/data_files.custom"
    say "TAMPER: an attacker's SSH key for root added to /data/home/root/.ssh/authorized_keys"
fi
# QNX security policies. SECPOL=open: QNX's secpolgenerate watches what every
# process does and writes a policy (the self-test prints it). SECPOL=secure
# POLICY=file: the system runs under that policy; tabrm runs as type tabrm_t.
SECPOL_ARGS=()
# The base system's policy (from secpolgenerate) differs per board: its drivers
# use different interrupts and memory. anchor.secpol names QEMU x86_64's TPM
# window; use this board's.
BASE_POLICY="$ROOT/image/secpol/qemu-base.secpol"
[ "$ARCH" = aarch64le ] && BASE_POLICY="$ROOT/image/secpol/qemu-base-aarch64le.secpol"
[ "$BOOT" = uefi ] && [ -f "$ROOT/image/secpol/qemu-base-uefi.secpol" ] \
    && BASE_POLICY="$ROOT/image/secpol/qemu-base-uefi.secpol"
[ -f "$BASE_POLICY" ] || { echo "missing $BASE_POLICY"; exit 2; }
anchor_policy() {
    sed -e "s|4275306496-4275326975|$((TPM_BASE))-$((TPM_BASE + 0x4FFF))|g" \
        -e "s|interrupt:5\$|interrupt:$TPM_IRQ|" "$ROOT/image/secpol/anchor.secpol"
}
if [ -n "${SECPOL:-}" ]; then
    sed -i 's|^on -A [^ ]* tabrm|on -T tabrm_t tabrm|' "$IMG/local/snippets/ifs_start.custom"
    SECPOL_ARGS=(--secpol="$SECPOL")
    if [ "$SECPOL" = secure ]; then
        # Base system (from secpolgenerate) + Anchor's policy + the test console.
        POLICY="${POLICY:-$A/system.secpol}"
        [ -f "$POLICY" ] || { cat "$BASE_POLICY"; anchor_policy
            cat "$ROOT/image/secpol/selftest-console.secpol"; } > "$POLICY"
        SECPOL_ARGS+=(--policy="$(cd "$(dirname "$POLICY")" && pwd)/$(basename "$POLICY")")
    fi
    say "SECPOL: $SECPOL ${POLICY:-}"
fi
# Anchor's policy must compile with QNX's compiler on top of the base system.
{ cat "$BASE_POLICY"; anchor_policy; } > "$OUT/production.secpol"
secpolcompile -o "$OUT/production-secpol.bin" "$OUT/production.secpol" > "$OUT/secpolcompile.log" 2>&1 \
    && say "HOST PASS Anchor's security policy compiles with QNX's secpolcompile" \
    || { say "HOST FAIL secpolcompile"; head -10 "$OUT/secpolcompile.log" | tee -a "$SUM"; }
BOOT_ARGS=(); [ "$BOOT" = uefi ] && BOOT_ARGS=(--boot-mode=uefi)
( cd "$IMG" && mkqnximage --type=qemu --arch=$ARCH --graphics=no --ssh-ident=none "${SECPOL_ARGS[@]}" "${BOOT_ARGS[@]}" \
      --hostname=anchor --noprompt --force --build ) > "$OUT/mkqnximage.log" 2>&1
if [ ! -f "$IMG/output/ifs.bin" ]; then
    say "STOP: image build failed"; tail -30 "$OUT/mkqnximage.log" | tee -a "$SUM"; exit 1
fi
if [ "$BOOT" = uefi ]; then
    # The UEFI image has no relocations and must load at its image address
    # (20 MB by default), which OVMF already uses. Rebuild it, with the same
    # mkifs command mkqnximage uses, to load at 256 MB.
    sed -i 's/^\[image=20m\]$/[image=256m]/' "$IMG/output/build/ifs.build"
    ( cd "$IMG" && mkifs -o output output/build/ifs.build output/ifs.bin ) >> "$OUT/mkqnximage.log" 2>&1 \
        || { say "STOP: mkifs failed for the UEFI image"; tail -20 "$OUT/mkqnximage.log" | tee -a "$SUM"; exit 1; }
fi
say "IMAGE built: $(stat -c %s "$IMG/output/ifs.bin") byte IFS"
# What this image is, for a later FSATTACK=1 run on the same image.
{ [ "${TAMPER:-0}${ROLLBACK:-0}${SECPOL:-}" = 00 ] && echo release || echo other; } > "$IMG/anchor-build"
fi
if [ "${FSATTACK:-0}" = 1 ]; then
    # The attacker rebuilds the data partition with one file more, using QNX's own
    # mkqnx6fsimg and the release's own build file, and writes it over the data
    # partition of the disk (its last partition, MBR or GPT). The boot image and
    # the system partition are not touched.
    cp "$IMG/output/build/data.build" "$IMG/output/build/data-attacker.build"
    printf '%s\n' '[uid=0 gid=0 perms=600] home/root/.ssh/authorized_keys = {' \
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAttackerKeyAttackerKeyAttackerKeyAttack attacker@outside' \
        '}' >> "$IMG/output/build/data-attacker.build"
    IFS_SUM=$(sha256sum < "$IMG/output/ifs.bin")
    cat > "$OUT/datapart.py" <<'EOF'
import os, re, struct, sys
cmd, vmdk = sys.argv[1:3]
# mkqnximage writes a monolithicFlat VMDK: a text descriptor naming the raw disk.
flat = re.search(r'^RW \d+ FLAT "([^"]+)" 0$', open(vmdk, errors="replace").read(), re.M).group(1)
QNX6 = struct.pack("<I", 0x68191122)          # QNX6 (Power-Safe) superblock magic
with open(os.path.join(os.path.dirname(vmdk), flat), "r+b") as f:
    mbr = f.read(512)
    assert mbr[510:512] == b"\x55\xaa", "no MBR"
    mparts = [struct.unpack_from("<4xB3xII", mbr, 446 + 16 * i) for i in range(4)]
    if any(kind == 0xEE for kind, _, _ in mparts):
        # GPT (UEFI images): the header at LBA 1 says where the partition entries are.
        scheme = "GPT"; f.seek(512); h = f.read(92)
        assert h[:8] == b"EFI PART", "no GPT header"
        lba, n, size = struct.unpack_from("<QII", h, 72)
        f.seek(lba * 512); raw = f.read(n * size)
        parts = [(first, last - first + 1) for first, last in
                 (struct.unpack_from("<QQ", raw, i * size + 32) for i in range(n)
                  if raw[i * size:i * size + 16] != bytes(16))]
    else:
        scheme = "MBR"; parts = [(start, sectors) for _, start, sectors in mparts if sectors]
    start, sectors = max(parts)               # the data partition is the last one
    f.seek(start * 512); head = f.read(65536)
    assert QNX6 in head, "the last partition holds no QNX6 file system"
    if cmd == "slot":
        print(sectors)
    else:
        data = open(sys.argv[3], "rb").read()
        assert len(data) == sectors * 512, "new partition is %d bytes, the slot %d" % (len(data), sectors * 512)
        assert data.find(QNX6, 0, 65536) == head.find(QNX6), "superblock in a different place"
        f.seek(start * 512); f.write(data)
        print("data partition rewritten in place (QNX6, %s, LBA %d, %d sectors)" % (scheme, start, sectors))
EOF
    # Same size as the release's data partition, so it fits its slot exactly.
    { SLOT=$(python3 "$OUT/datapart.py" slot "$IMG/output/disk-qemu.vmdk") \
      && sed -i "s/^\[num_sectors=[^]]*\]/[num_sectors=$SLOT]/" "$IMG/output/build/data-attacker.build" \
      && grep -q "^\[num_sectors=$SLOT\]" "$IMG/output/build/data-attacker.build" \
      && ( cd "$IMG" && mkqnx6fsimg output/build/data-attacker.build output/data-attacker.part ) \
      && python3 "$OUT/datapart.py" write "$IMG/output/disk-qemu.vmdk" "$IMG/output/data-attacker.part"
    } > "$OUT/fsattack.log" 2>&1 \
        || { say "STOP: could not rewrite the data partition"; tail -20 "$OUT/fsattack.log" | tee -a "$SUM"; exit 1; }
    tail -1 "$OUT/fsattack.log" | sed 's/^/FSATTACK: /' | tee -a "$SUM"
    echo other > "$IMG/anchor-build"
    [ "$(sha256sum < "$IMG/output/ifs.bin")" = "$IFS_SUM" ] \
        || { say "STOP: the boot image changed"; exit 1; }
    say "FSATTACK: boot image unchanged (the release's); an attacker's SSH key for root written to /data/home/root/.ssh/authorized_keys on the disk"
fi

# Allowlist = the exact files inside the IFS that QEMU will boot.
rm -rf "$OUT/ifs" && mkdir -p "$OUT/ifs"
( cd "$OUT/ifs" && dumpifs -x "$IMG/output/ifs.bin" > "$OUT/dumpifs.log" 2>&1 )
dumpifs "$IMG/output/ifs.bin" > "$OUT/ifs-listing.txt" 2>&1
( cd "$OUT/ifs" && find . -type f | sort ) > "$OUT/ifs-files.txt"
python3 "$ROOT/host/anchor_allowlist.py" "$OUT/ifs" "$OUT/allow.json" | tee -a "$SUM"
GOLDEN=/tmp/anchor-golden-allow$SUF.json
if [ "$ATTACK" = 1 ]; then
    # The verifier knows only the release build's measurements, not the attacker's.
    [ -f "$GOLDEN" ] || { say "STOP: run a normal build first (no golden allowlist yet)"; exit 1; }
    cp "$GOLDEN" "$OUT/allow.json"
    say "allowlist: the golden one from the release build"
else
    cp "$OUT/allow.json" "$GOLDEN"
fi
# The release pipeline predicts PCR 9 of the release image before any device
# boots it; the data key's signed release policy is made of the predictions.
python3 "$ROOT/host/anchor_allowlist.py" --predict-pcr "$OUT/allow.json" "$OUT/release-pcr9.bin" | tee -a "$SUM"
# File systems (PCR 8): read straight from the disk image QEMU is about to boot
# (its QNX6 partitions), before any device has run it.
qemu-img convert -O raw "$IMG/output/disk-qemu.vmdk" "$OUT/disk.raw" 2> "$OUT/qemu-img.log" \
    || { say "STOP: qemu-img could not read the disk image"; cat "$OUT/qemu-img.log" | tee -a "$SUM"; exit 1; }
python3 "$ROOT/host/anchor_fsimage.py" "$OUT/disk.raw" "$OUT/allow-fs.json" | tee -a "$SUM"
python3 "$ROOT/host/anchor_fsimage.py" "$OUT/disk.raw" --list > "$OUT/fs-listing.txt" 2>&1
rm -f "$OUT/disk.raw"
GOLDEN_FS=/tmp/anchor-golden-allow-fs$SUF.json
if [ "$ATTACK" = 1 ]; then
    cp "$GOLDEN_FS" "$OUT/allow-fs.json" && say "file-system allowlist: the golden one from the release build"
else
    cp "$OUT/allow-fs.json" "$GOLDEN_FS"
fi
python3 - "$ROOT/host" "$OUT/allow-fs.json" "$OUT/release-pcr8.bin" <<'EOF' | tee -a "$SUM"
import json, sys
sys.path.insert(0, sys.argv[1])
from anchor_allowlist import predict_pcr
pcr = predict_pcr(json.load(open(sys.argv[2])))
open(sys.argv[3], "wb").write(pcr)
print("predicted PCR 8 of the release file systems: %s" % pcr.hex())
EOF
if [ "$BOOT" = uefi ]; then
    # The firmware measures the EFI boot application: the IFS wrapped as a
    # PE/COFF image. Predict PCR 4 from it (Authenticode hash, as EDK2 does).
    EFI=$(python3 - "$IMG/output" <<'PY'
import pathlib, sys
c = [p for p in pathlib.Path(sys.argv[1]).rglob("*") if p.is_file() and p.stat().st_size > 4096
     and p.open("rb").read(2) == b"MZ"]
print(min(c, key=lambda p: len(str(p))) if c else "")
PY
)
    [ -n "$EFI" ] || { say "STOP: no EFI boot image in $IMG/output"; exit 1; }
    say "EFI boot image: ${EFI#"$IMG"/} ($(stat -c %s "$EFI") bytes, loads at $(python3 -c '
import struct, sys
d = open(sys.argv[1], "rb").read(4096); pe = struct.unpack_from("<I", d, 0x3C)[0]
print(hex(struct.unpack_from("<Q", d, pe + 24 + 24)[0]))' "$EFI"))"
    GOLDEN_PCR4=/tmp/anchor-golden-pcr4$SUF.bin
    if [ "$ATTACK" = 1 ]; then
        cp "$GOLDEN_PCR4" "$OUT/release-pcr4.bin"      # the release image's, not the attacker's
        python3 "$ROOT/host/anchor_firmware.py" "$EFI" "$OUT/attacker-pcr4.bin" > /dev/null
    else
        python3 "$ROOT/host/anchor_firmware.py" "$EFI" "$OUT/release-pcr4.bin" | tee -a "$SUM"
        cp "$OUT/release-pcr4.bin" "$GOLDEN_PCR4"
    fi
fi

# Evidence from the device goes to $D and only under fixed names
# (host/anchor_artifacts.py); host-made files stay in $OUT.
D="$OUT/device"
extract() { python3 "$ROOT/host/anchor_artifacts.py" "$1" "$D"; }
C="python3 $ROOT/host/anchor_credential.py"

# ---- 3. boot with a TPM
pkill -f "swtpm socket --tpm2 --tpmstate dir=$OUT/tpm" 2>/dev/null
# A TPM as it leaves the factory: EK certificate signed by the "manufacturer" CA.
mapfile -t CA_CERTS < <(bash "$ROOT/tools/make-tpm-state.sh" "$OUT/tpm" "$OUT/ca")
[ ${#CA_CERTS[@]} -eq 2 ] || { say "STOP: could not create the TPM state with an EK certificate"; exit 1; }
# The factory and the release pipeline, before the device boots:
#  - the TPM's release counter starts at the release installed at the factory
#    (1); a TPM that has already run release 2 (ROLLBACK=1) has it at 2;
#  - the vehicle data key is sealed into the TPM once, to TPM2_PolicyAuthorize
#    with the release signing key (tools/anchor-dk.sh): no PCR value is in it;
#  - the release pipeline signs this release's data-key policy: its predicted
#    PCR values and "release counter <= this release". The device gets the key's
#    public half, the policy and the signature with the verifier's challenge.
T=swtpm:host=127.0.0.1,port=2341
swtpm socket --tpm2 --tpmstate dir="$OUT/tpm" --server type=tcp,port=2341 --ctrl type=tcp,port=2342 \
    --flags not-need-init,startup-clear --daemon
sleep 0.5
NVI=0x01800A00; START=1; [ "${ROLLBACK:-0}" = 1 ] && START=2
TPM2TOOLS_TCTI=$T tpm2_nvdefine -C o -s 8 -a "nt=counter|ownerwrite|authwrite|ownerread|authread|no_da" \
    $NVI > /dev/null 2>&1
for _ in 1 2 3 4; do
    c=$(TPM2TOOLS_TCTI=$T tpm2_nvread -C o -s 8 $NVI 2>/dev/null | od -An -v -tu1 | awk '{for (i = 1; i <= NF; i++) v = v * 256 + $i} END {print v + 0}')
    [ "$c" -ge "$START" ] && break
    TPM2TOOLS_TCTI=$T tpm2_nvincrement -C o $NVI > /dev/null 2>&1
done
openssl genrsa -out "$OUT/release-signing-key.pem" 2048 2> /dev/null
openssl rsa -in "$OUT/release-signing-key.pem" -pubout -out "$OUT/release-signing-key.pub.pem" 2> /dev/null
printf 'vehicle-data-key-7' > "$OUT/dk-secret.bin"
DKSEL=sha256:8,9; cat "$OUT/release-pcr8.bin" "$OUT/release-pcr9.bin" > "$OUT/dk-pcrs.bin"
if [ "$BOOT" = uefi ]; then
    DKSEL=sha256:4,8,9; cat "$OUT/release-pcr4.bin" "$OUT/release-pcr8.bin" "$OUT/release-pcr9.bin" > "$OUT/dk-pcrs.bin"
fi
rm -f "$OUT/dk-policy.bin" "$OUT/dk-policy.sig"
TPM2TOOLS_TCTI=$T bash "$ROOT/tools/anchor-dk.sh" seal "$OUT/release-signing-key.pub.pem" 0x81000A01 \
    "$OUT/dk-secret.bin" > "$OUT/factory.log" 2>&1 &&
TPM2TOOLS_TCTI=$T bash "$ROOT/tools/anchor-dk.sh" sign "$OUT/release-signing-key.pem" "$DKSEL" "$OUT/dk-pcrs.bin" \
    $NVI "$RELEASE" "$OUT/dk-policy.bin" "$OUT/dk-policy.sig" >> "$OUT/factory.log" 2>&1
TPM2TOOLS_TCTI=$T tpm2_shutdown > /dev/null 2>&1
swtpm_ioctl --tcp 127.0.0.1:2342 -s > /dev/null 2>&1
sleep 0.5
[ -s "$OUT/dk-policy.sig" ] || { say "STOP: the factory could not seal the data key"; cat "$OUT/factory.log" | tee -a "$SUM"; exit 1; }
say "FACTORY: vehicle data key sealed once to the release signing key (TPM2_PolicyAuthorize, no PCR value); release counter ${c:-?}"
say "RELEASE PIPELINE: data-key policy of release $RELEASE signed ($DKSEL as predicted, release counter <= $RELEASE)"
[ "${ROLLBACK:-0}" = 1 ] && say "ROLLBACK: this TPM's release counter is ${c:-?} (the device ran release 2); it now boots genuine release 1"
swtpm socket --tpm2 --tpmstate dir="$OUT/tpm" --ctrl type=unixio,path="$OUT/tpm/sock" \
    --terminate --daemon --log file="$OUT/swtpm.log"
for _ in $(seq 50); do [ -S "$OUT/tpm/sock" ] && break; sleep 0.1; done
# The verifier's challenge service (the guest reaches it at 10.0.2.2:7741).
pkill -f "qnx-challenge.py .* 7741" 2>/dev/null
python3 "$ROOT/tools/qnx-challenge.py" "$OUT" 7741 &
CPID=$!
# QEMU options are comma-separated key=value lists, not array separators.
# shellcheck disable=SC2054
TPM_ARGS=(-chardev socket,id=chrtpm,path="$OUT/tpm/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm)
BOOT_FROM=(-kernel output/ifs.bin)
if [ "$ARCH" = x86_64 ] && [ "$BOOT" = uefi ]; then
    # UEFI firmware with TPM support (OVMF) boots the image from its disk and
    # measures it into PCR 4 first. Only the disk is a boot option, and the
    # network card has no option ROM, so nothing else runs before the image.
    cp "$OVMF_VARS" "$OUT/OVMF_VARS.fd"
    # The EFI boot application (the IFS) on a small FAT system partition, as
    # removable media (EFI/BOOT/BOOTX64.EFI). It is an NVMe disk, which this QNX
    # image does not use, so the QNX disks keep their numbers.
    rm -f "$OUT/esp.img"
    export MTOOLS_SKIP_CHECK=1
    { mkfs.fat -C "$OUT/esp.img" 65536 && mmd -i "$OUT/esp.img" ::/EFI && mmd -i "$OUT/esp.img" ::/EFI/BOOT \
      && mcopy -i "$OUT/esp.img" "$EFI" ::/EFI/BOOT/BOOTX64.EFI; } > "$OUT/esp.log" 2>&1 \
      && mdir -i "$OUT/esp.img" ::/EFI/BOOT 2>&1 | grep -i bootx64 | sed 's/^/ESP: /' | tee -a "$SUM" \
      || { say "STOP: could not build the EFI system partition"; cat "$OUT/esp.log" | tee -a "$SUM"; exit 1; }
    # shellcheck disable=SC2054
    BOOT_FROM=(-drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"
               -drive if=pflash,format=raw,file="$OUT/OVMF_VARS.fd"
               -drive file="$OUT/esp.img",format=raw,if=none,id=esp,readonly=on
               -device nvme,drive=esp,serial=anchoresp,bootindex=0)
    # shellcheck disable=SC2054
    MACHINE=(-cpu max -smp 2 -m 1G
        -drive file=output/disk-qemu.vmdk,if=none,id=drv0 -device ide-hd,drive=drv0,bootindex=1
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0,romfile=
        -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0
        "${TPM_ARGS[@]}" -device tpm-tis,tpmdev=tpm0)
    [ -w /dev/kvm ] && MACHINE=(-enable-kvm -cpu host "${MACHINE[@]:2}")
elif [ "$ARCH" = x86_64 ]; then
    accel=(-cpu max); [ -w /dev/kvm ] && accel=(-enable-kvm -cpu host)
    # shellcheck disable=SC2054
    MACHINE=("${accel[@]}" -smp 2 -m 1G
        -drive file=output/disk-qemu.vmdk,if=ide,id=drv0
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0
        -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0
        "${TPM_ARGS[@]}" -device tpm-tis,tpmdev=tpm0)
else
    # Same machine and virtio-mmio device order as mkqnximage's runimage (the
    # QNX start-up code expects the disk, network and RNG in those slots).
    # shellcheck disable=SC2054
    MACHINE=(-machine virt-4.2 -cpu cortex-a57 -smp 2 -m 1G
        -drive file=output/disk-qemu.vmdk,if=none,id=drv0 -device virtio-blk-device,drive=drv0
        -netdev user,id=net0 -device virtio-net-device,netdev=net0
        -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0
        "${TPM_ARGS[@]}" -device tpm-tis-device,tpmdev=tpm0)
fi
( cd "$IMG" && timeout "$TIMEOUT" $QEMU "${MACHINE[@]}" -nographic "${BOOT_FROM[@]}" \
    -serial mon:stdio ) < /dev/null > "$OUT/console.log" 2>&1 &
QPID=$!
start=$(date +%s)
while kill -0 $QPID 2>/dev/null; do
    grep -q "ANCHOR-SELFTEST-END" "$OUT/console.log" 2>/dev/null && break
    [ $(( $(date +%s) - start )) -gt "$TIMEOUT" ] && break
    sleep 2
done
sleep 1; pkill -f "$QEMU.*$OUT/tpm/sock" 2>/dev/null; wait $QPID 2>/dev/null
kill $CPID 2>/dev/null; wait $CPID 2>/dev/null
tr -d '\r' < "$OUT/console.log" > "$OUT/console.txt"
say "BOOT finished: the self-test output is collected from the serial console"
grep -E "^(---> Anchor|anchor-measure: |tcti-tis: )" "$OUT/console.txt" | tee -a "$SUM"
grep -E "^ANCHOR (PASS|FAIL|   )|^ANCHOR-INFO (system|ability|irq|tabrm holds|file systems|vehicle data key)" "$OUT/console.txt" | tee -a "$SUM"
grep -E "^ANCHOR-SELFTEST-END" "$OUT/console.txt" | tee -a "$SUM" \
    || { say "STOP: the self-test did not finish (see console.txt)"; tail -40 "$OUT/console.txt" | tee -a "$SUM"; exit 1; }
# Interrupt-driven TPM waits: the TCTI's start-up self-test woke on the TPM's
# interrupt, and the running tabrm still holds it.
if [ "${IRQ:-1}" != 0 ]; then
    if grep -q "^tcti-tis: interrupt driven" "$OUT/console.txt" \
       && grep -q "^ANCHOR-INFO tabrm holds TPM interrupt" "$OUT/console.txt"; then
        say "HOST PASS the TPM driver is interrupt driven (InterruptAttachThread, IRQ $TPM_IRQ held by tabrm)"
    else
        say "HOST INFO the TPM's interrupt did not arrive on this board; the driver polls"
    fi
fi

# ---- 4. artifacts out of the console
extract "$OUT/console.txt"
# The nonce the challenge service made when the device connected.
NONCE=$(cat "$OUT/nonce.hex" 2>/dev/null)
[ -n "$NONCE" ] || say "HOST FAIL the device never fetched a nonce"

# ---- 5. verify from the host
# 5a. Chain of trust: manufacturer CA -> EK certificate -> EK -> AK.
$C ekcert "$D/ekcert.der" "$D/ek.pub" "${CA_CERTS[@]}" > "$OUT/verify-chain.txt" 2>&1 \
    && say "HOST PASS EK certificate chains to the manufacturer CA and certifies the device's EK" \
    || { say "HOST FAIL EK certificate"; sed 's/^/  /' "$OUT/verify-chain.txt" | tee -a "$SUM"; }
$C ak "$D/ak.pub" "$OUT/ak.pem" >> "$OUT/verify-chain.txt" 2>&1 \
    && say "HOST PASS AK is a restricted signing key that cannot leave the TPM" \
    || { say "HOST FAIL AK attributes"; tail -3 "$OUT/verify-chain.txt" | tee -a "$SUM"; }
if [ -s "$D/answer.bin" ] && cmp -s "$OUT/secret.bin" "$D/answer.bin"; then
    say "HOST PASS the device's TPM decrypted our challenge: its AK and EK are in the same TPM"
else
    say "HOST FAIL credential activation answer missing or wrong"; cat "$OUT/challenge.log" 2>/dev/null | tee -a "$SUM"
fi
# 5b. The quote, checked with the AK that 5a proved (ak.pem is derived from ak.pub).
#     The device's TCG binary event log is the evidence; tpm2_eventlog, an
#     independent parser, must replay it to the PCR 9 value the TPM signed.
V="python3 $ROOT/host/anchor_verify.py --ak $OUT/ak.pem --msg $D/quote.msg --sig $D/quote.sig --pcr 9 --allow $OUT/allow.json"
# The file systems, measured into PCR 8 after mount, against the disk image's.
V="$V --fs-allow $OUT/allow-fs.json"
# The release the verifier expects is the one whose allowlist it holds.
V="$V --release $RELEASE --nv-msg $D/nv.msg --nv-sig $D/nv.sig"
# With UEFI boot the quote covers PCR 4 (the firmware's) and PCR 9.
P4=""
if [ "$BOOT" = uefi ]; then
    P4="$D/pcr4.bin"
    V="$V --fw-pcr4 $D/pcr4.bin --fw-ref $OUT/release-pcr4.bin"
fi
hexof() { od -An -v -tx1 "$1" | tr -d ' \n'; }
quote_matches() {   # $1 = PCR 8 and PCR 9 values (hex), $2 = PCR 4 file or empty: does the quote cover them?
python3 - "$ROOT/host" "$D/quote.msg" "$1" "${2:-}" <<'EOF'
import hashlib, sys
sys.path.insert(0, sys.argv[1])
from anchor_verify import parse_quote
q = parse_quote(open(sys.argv[2], "rb").read())
p4 = open(sys.argv[4], "rb").read() if sys.argv[4] else b""
sys.exit(0 if q["pcr_digest"] == hashlib.sha256(p4 + bytes.fromhex(sys.argv[3])).digest() else 1)
EOF
}
el=$(tpm2_eventlog "$D/events.bin" 2> "$OUT/eventlog-err.txt" | tee "$OUT/eventlog.yaml" \
     | sed -n '/^pcrs:/,$p' | sed -n 's/^ *9 *: *0x\([0-9A-Fa-f]\{64\}\).*/\1/p' | head -1)
el8=$(sed -n '/^pcrs:/,$p' "$OUT/eventlog.yaml" | sed -n 's/^ *8 *: *0x\([0-9A-Fa-f]\{64\}\).*/\1/p' | head -1)
if [ -n "$el" ] && [ -n "$el8" ]; then
    if quote_matches "$el8$el" "$P4"; then
        say "HOST PASS tpm2_eventlog replays the QNX TCG event log to the PCR 8 and PCR 9 values in the signed quote"
    else
        say "HOST FAIL tpm2_eventlog replay ($el) does not match the quote"
    fi
else
    say "HOST FAIL tpm2_eventlog could not read the QNX TCG event log"; head -5 "$OUT/eventlog-err.txt" | tee -a "$SUM"
fi
if [ "${TAMPER:-0}" = 1 ]; then
    $V --nonce "$NONCE" --log "$D/events.bin" > "$OUT/verify-tampered.txt" 2>&1
    vrc=$?
    if [ $vrc -eq 1 ] && grep -q "UNKNOWN  /proc/boot/rogue-service" "$OUT/verify-tampered.txt" \
       && grep -q "PASS  event log matches the quoted PCR" "$OUT/verify-tampered.txt"; then
        say "HOST PASS tampered QNX boot image is NOT TRUSTED and the implant is named"
    else
        say "HOST FAIL tampered image not caught (rc $vrc)"
    fi
    grep -q "UNKNOWN  /data/home/root/.ssh/authorized_keys" "$OUT/verify-tampered.txt" \
        && grep -q "FAIL  file systems after mount" "$OUT/verify-tampered.txt" \
        && say "HOST PASS the SSH key planted for root on the data partition is named (PCR 8)" \
        || say "HOST FAIL the planted SSH key was not named"
    if [ "$BOOT" = uefi ]; then
        # The firmware measured the attacker's image before any of it ran, so
        # even an image whose own measuring code lies cannot match PCR 4.
        grep -q "FAIL  firmware measured the release boot image" "$OUT/verify-tampered.txt" \
            && cmp -s "$D/pcr4.bin" "$OUT/attacker-pcr4.bin" \
            && say "HOST PASS the firmware's PCR 4 exposes the rebuilt image before any of it ran" \
            || say "HOST FAIL PCR 4 did not expose the rebuilt image"
    fi
    grep -E "^(PASS|FAIL|CHANGED|UNKNOWN|TRUSTED|NOT TRUSTED)" "$OUT/verify-tampered.txt" | sed 's/^/  verifier: /' | tee -a "$SUM"
elif [ "${FSATTACK:-0}" = 1 ]; then
    # Same boot image as the release, one file more on the disk: PCR 9 (and with
    # UEFI, PCR 4) still match the release; PCR 8 does not.
    VF="$OUT/verify-disk.txt"
    $V --nonce "$NONCE" --log "$D/events.bin" > "$VF" 2>&1
    vrc=$?
    if [ $vrc -eq 1 ] && grep -q "UNKNOWN  /data/home/root/.ssh/authorized_keys" "$VF" \
       && grep -q "FAIL  file systems after mount" "$VF" \
       && grep -q "PASS  measured files are exactly the release image's files" "$VF"; then
        say "HOST PASS an SSH key planted on the disk alone (boot image untouched) is NOT TRUSTED and named (PCR 8)"
    else
        say "HOST FAIL the key planted on the disk was not caught (rc $vrc)"
    fi
    [ "$(grep -cE '^(CHANGED|UNKNOWN|MISSING)  ' "$VF")" = 1 ] \
        && say "HOST PASS the planted key is the only difference the verifier reports" \
        || say "HOST FAIL the verifier reports other differences too"
    if [ "$BOOT" = uefi ]; then
        grep -q "PASS  firmware measured the release boot image" "$VF" \
            && say "HOST PASS PCR 4 and PCR 9 still match the release: only PCR 8 gives the attack away" \
            || say "HOST FAIL PCR 4 should match the release on a disk-only attack"
    fi
    grep -E "^(PASS|FAIL|CHANGED|UNKNOWN|MISSING|TRUSTED|NOT TRUSTED)" "$VF" | sed 's/^/  verifier: /' | tee -a "$SUM"
elif [ "${ROLLBACK:-0}" = 1 ]; then
    # A genuine older release: every file matches its allowlist, but the TPM's
    # counter shows the device already ran release 2.
    $V --nonce "$NONCE" --log "$D/events.bin" > "$OUT/verify-rollback.txt" 2>&1
    vrc=$?
    if [ $vrc -eq 1 ] && grep -q "ROLLBACK: this device has run release 2, now boots release 1" "$OUT/verify-rollback.txt" \
       && grep -q "PASS  measured files are exactly the release image's files" "$OUT/verify-rollback.txt"; then
        say "HOST PASS rollback to a genuine older release is NOT TRUSTED (the TPM's counter says release 2 ran)"
    else
        say "HOST FAIL rollback not caught (rc $vrc)"
    fi
    grep -E "^(PASS|FAIL|NOT TRUSTED|TRUSTED)" "$OUT/verify-rollback.txt" | sed 's/^/  verifier: /' | tee -a "$SUM"
elif $V --nonce "$NONCE" --log "$D/events.bin" > "$OUT/verify-good.txt" 2>&1; then
    say "HOST PASS QNX device is TRUSTED (quote over its boot image verifies, TCG binary log)"
else
    say "HOST FAIL QNX device should be trusted"; cat "$OUT/verify-good.txt" | tee -a "$SUM"
fi
# The JSON log is the same evidence in readable form; it must agree with the TCG log.
$V --nonce "$NONCE" --log "$D/events.jsonl" > "$OUT/verify-json.txt" 2>&1
[ $? -eq "$(grep -qs '^TRUSTED' "$OUT/verify-good.txt" && echo 0 || echo 1)" ] \
    && grep -q "PASS  event log matches" "$OUT/verify-json.txt" \
    && say "HOST PASS readable JSON log and TCG binary log give the same verdict" \
    || { say "HOST FAIL JSON and TCG logs disagree"; tail -5 "$OUT/verify-json.txt" | tee -a "$SUM"; }
python3 - "$D/events.bin" "$OUT/events-edited.bin" <<'EOF'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
d[65 + 14] ^= 0xFF   # first byte of the first measurement's SHA-256 digest
open(sys.argv[2], "wb").write(d)
EOF
$V --nonce "$NONCE" --log "$OUT/events-edited.bin" > "$OUT/verify-edited.txt" 2>&1
grep -q "FAIL  event log matches" "$OUT/verify-edited.txt" \
    && say "HOST PASS edited QNX event log is caught" || say "HOST FAIL edited log not caught"
$V --nonce "00$NONCE" --log "$D/events.bin" > "$OUT/verify-replay.txt" 2>&1
grep -q "FAIL  quote is fresh" "$OUT/verify-replay.txt" \
    && say "HOST PASS replayed QNX quote is rejected" || say "HOST FAIL replay not caught"

# The vehicle data key under the release's signed policy, judged from the host.
DK=$(grep -o "ANCHOR-DATAKEY [A-Z]*" "$OUT/console.txt" | head -1 | cut -d' ' -f2)
if [ "${TAMPER:-0}" = 1 ]; then
    [ "$DK" = LOCKED ] && say "HOST PASS the vehicle data key stays locked on the tampered image" \
        || say "HOST FAIL data key on the tampered image: ${DK:-no result}"
elif [ "${FSATTACK:-0}" = 1 ]; then
    # The key is sealed to PCR 8 too: the release's boot image alone is not enough.
    [ "$DK" = LOCKED ] && say "HOST PASS the vehicle data key stays locked: the planted key changed PCR 8" \
        || say "HOST FAIL data key after the disk-only attack: ${DK:-no result}"
else
    if [ "$BOOT" = uefi ]; then
        cmp -s "$D/pcr4.bin" "$OUT/release-pcr4.bin" \
            && say "HOST PASS the firmware measured exactly the boot image the release pipeline built (PCR 4 as predicted)" \
            || say "HOST FAIL PCR 4 $(hexof "$D/pcr4.bin" | cut -c1-16)... differs from the prediction $(hexof "$OUT/release-pcr4.bin" | cut -c1-16)..."
    fi
    REL4=""; [ "$BOOT" = uefi ] && REL4="$OUT/release-pcr4.bin"
    if quote_matches "$(hexof "$OUT/release-pcr8.bin")$(hexof "$OUT/release-pcr9.bin")" "$REL4"; then
        say "HOST PASS the release pipeline predicted the device's PCR 8 (file systems) and PCR 9 (boot image) before it booted"
    else
        say "HOST FAIL the predicted PCR 8 and PCR 9 do not match the quote"
    fi
    if [ "${ROLLBACK:-0}" = 1 ]; then
        # Release 1's own signed policy holds for its PCRs, but asks for a release
        # counter of at most 1: the TPM has run release 2.
        [ "$DK" = LOCKED ] && say "HOST PASS the vehicle data key stays locked: release 1's signed policy needs a release counter of at most 1" \
            || say "HOST FAIL data key after the rollback: ${DK:-no result}"
    else
        [ "$DK" = OPEN ] && say "HOST PASS the vehicle data key, sealed at the factory before this release existed, opens with the release's signed policy" \
            || say "HOST FAIL data key on the release image: ${DK:-no result}"
    fi
fi

# Which AI model the device runs, judged remotely. The TPM signed PCR 11 (every
# model load the loader recorded) with the AK over our nonce; the verifier
# replays the device's model log to that value and names each model against the
# release's approved models. After the swap the same check must name the
# backdoored model.
MODEL_DIR=/system/etc/anchor/models
python3 - "$ROOT/models/brake-approved.anm" "$MODEL_DIR/brake-approved.anm" "$OUT/allow-models.json" <<'EOF'
import hashlib, json, sys
json.dump({sys.argv[2]: hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()}, open(sys.argv[3], "w"), indent=1)
EOF
VM="python3 $ROOT/host/anchor_verify.py --ak $OUT/ak.pem --pcr 11 --allow $OUT/allow-models.json --nonce $NONCE"
VM_LABEL="the AI models it loaded are the release's approved models (PCR 11)"
$VM --label "$VM_LABEL" --msg "$D/mquote.msg" --sig "$D/mquote.sig" --log "$D/mquote.jsonl" > "$OUT/verify-model.txt" 2>&1
if [ $? -eq 0 ] && grep -q "PASS  event log matches the quoted PCR" "$OUT/verify-model.txt"; then
    say "HOST PASS the verifier names the AI model the device runs, from a signed quote over PCR 11: brake-approved.anm, approved"
else
    say "HOST FAIL the AI model the device runs could not be attested"; tail -6 "$OUT/verify-model.txt" | tee -a "$SUM"
fi
$VM --label "$VM_LABEL" --msg "$D/mquote-swap.msg" --sig "$D/mquote-swap.sig" --log "$D/mquote-swap.jsonl" > "$OUT/verify-model-swap.txt" 2>&1
vrc=$?
if [ $vrc -eq 1 ] && grep -q "UNKNOWN  $MODEL_DIR/brake-backdoor.anm" "$OUT/verify-model-swap.txt" \
   && grep -q "PASS  event log matches the quoted PCR" "$OUT/verify-model-swap.txt"; then
    say "HOST PASS after the swap the verifier names the backdoored model the device now runs: NOT TRUSTED"
else
    say "HOST FAIL the backdoored model was not named after the swap (rc $vrc)"; tail -6 "$OUT/verify-model-swap.txt" | tee -a "$SUM"
fi
grep -E "^(FAIL|UNKNOWN|NOT TRUSTED)" "$OUT/verify-model-swap.txt" | sed 's/^/  model verifier: /' | tee -a "$SUM"

# One HTML page with the decision, the chain of trust and every measured file.
$V --nonce "$NONCE" --log "$D/events.bin" --json > "$OUT/verify.json" 2> /dev/null
python3 "$ROOT/host/anchor_report.py" --verify "$OUT/verify.json" --log "$D/events.bin" \
    --allow "$OUT/allow.json" --fs-allow "$OUT/allow-fs.json" --summary "$SUM" --out "$OUT/report.html" \
    --title "QNX OS 8.0 on QEMU $ARCH$([ "${TAMPER:-0}" = 1 ] && echo ', attacker-built boot image and planted SSH key')$([ "${FSATTACK:-0}" = 1 ] && echo ', release boot image, SSH key planted on the disk')" > /dev/null \
    || say "HOST FAIL attestation report"

# Evidence bundle for the offline replay (tools/anchor-replay.py): exactly what
# the device sent the verifier, plus what the release pipeline computed, so
# anyone can re-check this run's verdict later without QNX or a TPM.
SCEN=release; [ "${TAMPER:-0}" = 1 ] && SCEN=tamper; [ "${FSATTACK:-0}" = 1 ] && SCEN=disk; [ "${ROLLBACK:-0}" = 1 ] && SCEN=rollback
[ "${SECPOL:-}" = secure ] && SCEN="$SCEN-secure"
RP="$RES/replay/$ARCH-$BOOT-$SCEN"
rm -rf "$RP" && mkdir -p "$RP/ca"
for f in quote.msg quote.sig events.bin events.jsonl ak.pub ek.pub ekcert.der nv.msg nv.sig pcr4.bin \
         mquote.msg mquote.sig mquote.jsonl mquote-swap.msg mquote-swap.sig mquote-swap.jsonl; do
    [ -s "$D/$f" ] && cp "$D/$f" "$RP/"
done
cp "$OUT/allow.json" "$OUT/allow-fs.json" "$OUT/allow-models.json" "$RP/" 2>/dev/null
[ "$BOOT" = uefi ] && cp "$OUT/release-pcr4.bin" "$RP/"
cp "${CA_CERTS[@]}" "$RP/ca/" 2>/dev/null
echo "$NONCE" > "$RP/nonce.hex"
python3 - "$RP/meta.json" "$ARCH" "$BOOT" "$SCEN" "$RELEASE" "$SUM" <<'EOF'
import datetime, json, sys
out, arch, boot, scen, release, summ = sys.argv[1:]
lines = open(summ, encoding="utf-8", errors="replace").read().splitlines()
act = [l for l in lines if "decrypted our challenge" in l]
json.dump({"arch": arch, "boot": boot, "scenario": scen, "release": int(release),
           "captured": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "credential_activation": "PASS" if act and act[0].startswith("HOST PASS") else "FAIL",
           "uname": next((l.split("ANCHOR-INFO system ", 1)[1] for l in lines if "ANCHOR-INFO system " in l), "")},
          open(out, "w"), indent=1)
EOF
say "evidence bundle for the offline replay: ${RP#"$ROOT"/} ($(ls "$RP" | wc -l) files)"

# Count our own checks only; the quoted verifier lines ("  verifier: FAIL ...")
# are the expected output of the tamper scenario, not failures of this run.
p=$(grep -v "verifier:" "$SUM" | grep -c "PASS"); f=$(grep -v "verifier:" "$SUM" | grep -c "FAIL")
say ""; say "TOTAL: $p passed, $f failed"
[ "$f" -eq 0 ]
