# Anchor

**A TPM 2.0 root of trust for QNX OS 8.0.** Anchor connects QNX's own TPM software stack
(the TPM resource manager `tabrm`, the tss2 libraries and `tpm2-tools`) to a TPM 2.0 chip
through the standard TIS interface, then uses it for three things a safety-critical device needs:

1. **Measured boot.** Every file in the QNX boot image is hashed into a TPM PCR before any
   service starts, with an event log that says which file produced which hash.
2. **Remote attestation.** A host asks the device for a TPM-signed quote and decides,
   file by file, whether the device runs exactly the software it should. Trust is traced
   to the TPM maker: CA → EK certificate → EK → attestation key → quote → event log.
3. **Attested AI model loading.** A secret (for example the key that lets a model drive an
   actuator) is sealed to the model's PCR. Swap the model and the TPM refuses to release it.

It runs on QNX 8.0 in QEMU with a software TPM (swtpm) behind QEMU's `tpm-tis` device, so it
can be built and tested in CI without a TPM board.

Built for the QNX Global Hackathon 2026, Low-level Software category.

## Why

- The non-commercial QNX SDP 8.0 ships the TPM software stack (`tabrm`, tss2, `tpm2-tools`)
  but not a module that talks to a TPM chip. Without one, the stack has nothing to talk to.
  Anchor provides that missing piece, written against QNX's published TSS2 TCTI interface.
- The EU Cyber Resilience Act and UNECE R155 ask for integrity protection of connected
  products and vehicles. A TPM-backed measured boot and attestation is the standard answer.
- Without a TPM on the developer's machine, teams cannot test measured boot, sealing or
  attestation in CI. Anchor runs all of it in a VM.

## For judges: what to check and where

| What | Where | Proof |
|---|---|---|
| TPM TIS protocol, portable C11, no OS calls | [core/tis_core.c](core/tis_core.c) | 14 unit tests (95 checks) under ASan and UBSan, against a register-level simulator with 13 injectable faults |
| The tests catch real bugs | [tools/mutation_check.py](tools/mutation_check.py) | 10 deliberate bugs injected into the core, 10 caught |
| Works against a real TPM 2.0 device model | [tools/linux-probe/](tools/linux-probe/) | the same core drives QEMU's `tpm-tis` + swtpm from a bare Linux guest: 11/11 |
| TSS2 TCTI module for QNX's `tabrm` | [qnx/tcti-tis/tcti_tis.c](qnx/tcti-tis/tcti_tis.c) | `tabrm` serves `/dev/tpmrm0` through it; QNX's own `tpm2-tools` work unchanged |
| Standalone `/dev/tpm0` resource manager | [qnx/devtpm-tis/devtpm_tis.c](qnx/devtpm-tis/devtpm_tis.c) | one user at a time, partial reads, `poll()`; tested on QNX |
| Measured boot of the whole boot image | [image/anchor-boot.sh](image/anchor-boot.sh), [apps/anchor-measure/](apps/anchor-measure/anchor_measure.c) | 98 files into PCR 9 before services start; the kernel is measured by its read-only ELF segments because QNX patches it at every boot |
| Remote attestation, file by file | [host/anchor_verify.py](host/anchor_verify.py), [host/anchor_allowlist.py](host/anchor_allowlist.py) | signature, nonce, PCR selection, log replay, allowlist; names the file that changed |
| Chain of trust to the TPM maker | [host/anchor_credential.py](host/anchor_credential.py), [tools/make-tpm-state.sh](tools/make-tpm-state.sh) | EK certificate chains to the manufacturer CA; the AK is proven to be in the same TPM by credential activation; a look-alike CA and a challenge for another TPM are both rejected |
| Attested AI model loading | [image/anchor-selftest.sh](image/anchor-selftest.sh) | key sealed to PCR 11 opens for the approved model, stays locked after a swap |
| Fail closed | `anchor-measure -x` | no TPM, no launch (exit 126) |
| Full system on QNX 8.0 | [tools/qnx-e2e.sh](tools/qnx-e2e.sh) | builds the image, boots it with a TPM, runs 24 on-target checks and 6 host checks: **30/30** |
| Tamper demo on QNX 8.0 | `TAMPER=1 tools/qnx-e2e.sh` | an implant added to the boot image is reported by name, device NOT TRUSTED |

## Results from the latest QNX 8.0 run

```
anchor-measure: 97 file(s) measured into PCR 9, 0 failed
anchor-measure: 1 file(s) measured into PCR 9, 0 failed        (kernel, read-only segments)
ANCHOR PASS tabrm serves /dev/tpmrm0 through Anchor's TIS TCTI
ANCHOR PASS boot image was measured at early boot (event log present)
ANCHOR PASS QNX tpm2_getrandom works through tabrm
ANCHOR PASS QNX tpm2_getcap reads the TPM's manufacturer
ANCHOR PASS QNX tpm2_pcrread reads PCR 9 (boot image)
ANCHOR PASS QNX tpm2-tools create an EK and an attestation key
ANCHOR PASS signed quote over PCR 9 with the verifier's nonce
ANCHOR PASS EK certificate read from the TPM's NV memory
ANCHOR PASS challenge fetched from the verifier over the network (10.0.2.2)
ANCHOR PASS TPM answers the verifier's challenge for this AK (credential activation)
ANCHOR PASS a challenge made for another TPM's EK cannot be answered
ANCHOR PASS approved AI model measured into PCR 11
ANCHOR PASS sealed actuator key opens for the approved model
ANCHOR PASS sealed key stays locked once a swapped model is loaded
ANCHOR PASS PCR 9 read before stopping tabrm
ANCHOR PASS tabrm stopped: /dev/tpmrm0 is gone
ANCHOR PASS tabrm restarted on Anchor's TCTI and serves /dev/tpmrm0 again
ANCHOR PASS boot-image PCR 9 unchanged across the restart
ANCHOR PASS devtpm-tis starts and serves /dev/tpm0
ANCHOR PASS anchor-measure records through /dev/tpm0 (PCR 16)
ANCHOR PASS /dev/tpm0 opens for one user
ANCHOR PASS /dev/tpm0 refuses a second user at the same time
ANCHOR PASS tabrm back in charge after the standalone driver
ANCHOR PASS launch refused when the TPM cannot record the measurement (rc 126)
ANCHOR-SELFTEST-END pass=24 fail=0
HOST PASS EK certificate chains to the manufacturer CA and certifies the device's EK
HOST PASS AK is a restricted signing key that cannot leave the TPM
HOST PASS the device's TPM decrypted our challenge: its AK and EK are in the same TPM
HOST PASS QNX device is TRUSTED (quote over its boot image verifies)
HOST PASS edited QNX event log is caught
HOST PASS replayed QNX quote is rejected
TOTAL: 30 passed, 0 failed
```

The same image rebuilt by an attacker with one extra file, checked against the release
build's allowlist:

```
PASS  quote signed by the device's attestation key
PASS  quote is fresh (contains our nonce)
PASS  event log matches the quoted PCR (log not edited)
FAIL  every measured file is on the allowlist  (99 files measured)
CHANGED  /proc/boot/build.date
CHANGED  /proc/boot/qtd_public_key.pem
UNKNOWN  /proc/boot/rogue-service  ecaa4a3f...
NOT TRUSTED
```

The two CHANGED lines are files the image tool regenerates on every build. That is the point:
an image that was not built by the release pipeline does not pass, and the verifier says why.

## Reproduce

Everything except the QNX run works on any Ubuntu 24.04 machine and runs in
[CI](.github/workflows/ci.yml).

```sh
# 1. Core unit tests and mutation check (gcc only)
gcc -std=c11 -Wall -Wextra -Wconversion -Werror -O2 -fsanitize=address,undefined \
    core/tis_core.c core/tests/sim_tis.c core/tests/test_tis.c -o build/test_tis
./build/test_tis
python3 tools/mutation_check.py

# 2. The core against QEMU's tpm-tis device and swtpm
sudo apt-get install qemu-system-x86 swtpm swtpm-tools tpm2-tools busybox-static cpio python3-cryptography
bash tools/linux-probe/run.sh

# 3. Attestation, chain of trust, sealing and fail-closed against swtpm (12 checks)
bash tools/e2e-host.sh

# 4. The full system on QNX OS 8.0 (needs the QNX SDP 8.0 in ~/qnx800; a free
#    non-commercial license works)
bash tools/qnx-e2e.sh               # build, boot, 30 checks
TAMPER=1 bash tools/qnx-e2e.sh      # attacker-built image, must be NOT TRUSTED
```

Results land in `build/qnx-e2e/` (summary, console log, event log, verifier output).

## How it fits together

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```
 QNX OS 8.0 (QEMU x86_64)                                     Host
 tpm2-tools  anchor-measure                                   anchor_verify.py
      \         /                                             (quote + event log
   libtcti_tabrm (QNX)                                         + allowlist)
          |                                                         ^
   tabrm  /dev/tpmrm0  (QNX TPM resource manager)                   |
          |                                                     quote, AK,
   libtcti-tis.so.1  (Anchor TCTI)   or   devtpm-tis /dev/tpm0     event log
          |                                 (Anchor resmgr)         |
          +------------ core/tis_core.c (Anchor) -------------------+
                        | MMIO 0xFED40000
                QEMU tpm-tis  <-->  swtpm (TPM 2.0)
```

## Honest limitations

- Tested on QEMU with swtpm only, x86_64 only. No physical TPM has been tried. QEMU's
  `tpm-tis` follows the TCG spec closely, and the simulator covers behaviours real chips
  have that QEMU lacks (slow burst counts, missing family bits, TPM 1.2 chips, CRB-only chips).
- Locality 0 only. TPM2 command cancel is not implemented (the TCTI returns "not implemented").
- The event log is JSON lines, not the TCG binary event log format.
- The "manufacturer" CA in the tests is swtpm's local CA. With a real chip, the verifier
  trusts the chip maker's root certificate instead; nothing else changes.
- The allowlist is per build, generated from the exact boot image that will ship.
- Prior art exists: tpm2-tss has had QNX build support since 2019 and wolfTPM has a QNX SPI
  HAL. Anchor's contribution is the TIS path for QNX 8.0's own stack, boot-image measurement
  that survives QNX's per-boot kernel patching, and an end-to-end verifier, all tested in CI.

## License

Apache-2.0. See [LICENSE](LICENSE). QNX, the QNX SDP and its TPM components are products of
BlackBerry QNX and are not part of this repository.
