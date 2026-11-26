# Anchor

**A TPM 2.0 root of trust for QNX OS 8.0.** Anchor connects QNX's own TPM software stack
(the TPM resource manager `tabrm`, the tss2 libraries and `tpm2-tools`) to a TPM 2.0 chip
through the standard TIS interface, then uses it for what a safety-critical device needs:

1. **Measured boot, rooted in firmware.** UEFI firmware measures the whole QNX boot image into
   PCR 4 before any of it runs; Anchor then measures every file of the image into PCR 9, with
   a standard TCG event log. The release pipeline predicts both values before any device boots.
2. **Remote attestation.** A verifier asks for a TPM-signed quote and decides, file by file,
   whether the device runs exactly the release image. Trust is traced to the TPM maker:
   CA → EK certificate → EK → attestation key → quote → event log → allowlist.
3. **Secrets that only the release image can use.** The vehicle's data key is sealed to the
   release image's PCR 4 and PCR 9. A modified image cannot unseal it, even as root.
4. **AI models that cannot be swapped.** A real neural network (a forward-collision
   controller) runs only after the TPM has recorded it, and the brake controller accepts only
   commands signed with the key the TPM releases for the approved model. A backdoored model
   that scores as well in testing never gets that key.

It runs with least privilege: `tabrm` runs as a non-root user from boot, the drivers can map
only the TPM's 20 KB register window, and the whole system has run under a QNX security policy
that QNX's own `secpolgenerate` wrote.

Everything runs on QNX 8.0 in QEMU with a software TPM (swtpm) behind QEMU's `tpm-tis` device,
booted either directly or through UEFI firmware with TPM support (OVMF), so it can be built
and tested without a TPM board. The whole system also runs on 64-bit Arm.

Built for the QNX Global Hackathon 2026, Low-level Software category.

![How Anchor works: firmware, Anchor and the model loader record into the TPM; a remote verifier checks a signed quote; keys sealed in the TPM open only for the release image and the approved AI model](docs/img/anchor-overview.png)

### In 60 seconds

| | Result on QNX OS 8.0 | Log |
|---|---|---|
| Release image, booted through UEFI firmware | **TRUSTED**: PCR 4 and PCR 9 as predicted before boot, 104 files, chain of trust to the TPM maker | [qnx-uefi.txt](docs/evidence/qnx-uefi.txt) |
| Same image rebuilt with one implant | **NOT TRUSTED**: PCR 4 exposes it before it runs; `/proc/boot/rogue-service` named; data key stays locked | [qnx-uefi-tamper.txt](docs/evidence/qnx-uefi-tamper.txt) |
| Genuine older release | **NOT TRUSTED**: the TPM's counter says release 2 already ran | [qnx-uefi-rollback.txt](docs/evidence/qnx-uefi-rollback.txt) |
| Backdoored AI model (tests as well: 383/400 vs 381/400) | TPM refuses the actuator key; the brake controller rejects its commands | [qnx-secure.txt](docs/evidence/qnx-secure.txt) |
| Whole system under a QNX security policy | 49/49; only the model loader may reach the TPM | [qnx-secure.txt](docs/evidence/qnx-secure.txt) |
| All of it on 64-bit Arm | 45/45, 44/44, 45/45, 49/49 | [qnx-arm-*.txt](docs/evidence/) |

Demo video (under 3 minutes): see the Devpost page. Every terminal line in it is copied from
the logs above.

## Why

- The non-commercial QNX SDP 8.0 ships the TPM software stack but not a module that talks to a
  TPM chip. `mkqnximage --tcg=yes` wires `tabrm` to an in-process TPM *simulator*; the hardware
  path it mentions is for CRB chips only. Anchor provides the TIS (FIFO) path, the interface
  most discrete TPM chips use, written against QNX's published TSS2 TCTI interface.
- The EU Cyber Resilience Act and UNECE R155 ask for integrity protection of connected products
  and vehicles. Measured boot with remote attestation is the standard answer.
- Without a TPM on the developer's machine, teams cannot test measured boot, sealing or
  attestation in CI. Anchor runs all of it in a VM.

## For judges: what to check and where

| What | Where | Proof |
|---|---|---|
| TPM TIS protocol, portable C11, no OS calls | [core/tis_core.c](core/tis_core.c) | 20 unit tests (187 checks) under ASan and UBSan against a register-level simulator with 13 injectable faults; 96.7% of lines and 97.7% of branches executed |
| The tests catch real bugs | [tools/mutation_check.py](tools/mutation_check.py) | 10 deliberate bugs injected into the core, 10 caught |
| A hostile TPM cannot break the driver | [fuzz/](fuzz/) | libFuzzer plays a chip that returns anything: about 1.1 million inputs to the TIS core and 48 million to the command parsers per CI run, no crash, overrun or hang |
| Works against real TPM 2.0 device models, x86 and Arm | [tools/linux-probe/](tools/linux-probe/) | the same core drives QEMU's `tpm-tis` (x86) and `tpm-tis-device` (Arm virt board) with swtpm from bare Linux guests: 11/11 and 12/12 |
| TSS2 TCTI module for QNX's `tabrm` | [qnx/tcti-tis/tcti_tis.c](qnx/tcti-tis/tcti_tis.c) | `tabrm` serves `/dev/tpmrm0` through it; QNX's own `tpm2-tools` work unchanged |
| Standalone `/dev/tpm0` resource manager | [qnx/devtpm-tis/devtpm_tis.c](qnx/devtpm-tis/devtpm_tis.c) | one user at a time, partial reads, `poll()`; `-U` drops to a user and locks every ability |
| Measured boot rooted in firmware | [host/anchor_firmware.py](host/anchor_firmware.py), [tools/qnx-e2e.sh](tools/qnx-e2e.sh) | OVMF measures the QNX image into PCR 4 before it runs; the host's prediction (Authenticode hash, checked against `osslsigncode`) matches the TPM exactly |
| Every file of the boot image measured | [image/anchor-boot.sh](image/anchor-boot.sh), [apps/anchor-measure/](apps/anchor-measure/anchor_measure.c) | 104 files, hidden files and sub-directories included, into PCR 9 at early boot; the kernel by its ELF headers and read-only segments, because QNX patches its data at every boot |
| Standard TCG event log | `anchor-measure -b` | QNX's own `tpm2_eventlog` on the device and `tpm2_eventlog` on the host replay it to the signed PCR |
| Remote attestation, file by file | [host/anchor_verify.py](host/anchor_verify.py) | signature, fresh nonce, PCR selection, log replay, PCR 4, and the exact file set: names every CHANGED, UNKNOWN and MISSING file |
| Chain of trust to the TPM maker | [host/anchor_credential.py](host/anchor_credential.py) | EK certificate chains to the manufacturer CA; the AK is proven to be in the same TPM by credential activation; a look-alike CA and a challenge for another TPM are rejected |
| Secrets only the release image can use | [image/anchor-selftest.sh](image/anchor-selftest.sh) | data key sealed to the predicted PCR 4 + PCR 9 opens on the release image and stays locked on an attacker's; AI actuator key sealed to PCR 11, and only the model loader's process type may reach the TPM, so nothing else can fake PCR 11 |
| Least privilege and a QNX security policy | [image/secpol/anchor.secpol](image/secpol/anchor.secpol) | `tabrm` as user 40 from boot, physical memory limited to the TPM window, a second driver refused; the whole system under `mkqnximage --secpol=secure`: **49/49** |
| No rollback to an older signed release | [host/anchor_verify.py](host/anchor_verify.py), [image/anchor-selftest.sh](image/anchor-selftest.sh) | a monotonic counter in the TPM's NV memory records the newest release the device has run; the TPM signs it (`TPM2_NV_Certify`) with the attestation key and the verifier checks it and the counter's name. A genuine older release booted on a device that ran a newer one: NOT TRUSTED |
| Attested AI model | [apps/anchor-infer/](apps/anchor-infer/anchor_infer.c), [apps/anchor-actuator/](apps/anchor-actuator/anchor_actuator.c), [tools/train-model.py](tools/train-model.py) | the loader measures the exact bytes it runs into PCR 11 first; the approved model brakes for every obstacle and drives the brake controller; a backdoored model (383/400 vs 381/400 on ordinary scenarios, 0/12 braked when triggered) is refused the actuator key and its commands are rejected; the model parser is fuzzed |
| Verifier decision as a page | [host/anchor_report.py](host/anchor_report.py) | one self-contained HTML report per run (verdict, chain of trust, every file) |
| Full system on QNX 8.0 | [tools/qnx-e2e.sh](tools/qnx-e2e.sh) | UEFI boot **46/46**, direct boot **45/45**; attacker-built image NOT TRUSTED in both (**45/45**, **44/44**); rollback to the older release NOT TRUSTED (**46/46**); secure mode **49/49**. On 64-bit Arm (QEMU virt): release **45/45**, attacker image **44/44**, rollback **45/45**, secure mode **49/49**. Logs and reports: [docs/evidence/](docs/evidence/) |

## Results from the latest QNX 8.0 run (UEFI boot)

```
anchor-measure: 104 file(s) measured into PCR 9, 0 failed
ANCHOR PASS tabrm serves /dev/tpmrm0 through Anchor's TIS TCTI
ANCHOR PASS boot image was measured at early boot (event log present)
ANCHOR PASS boot measurements also written as a TCG binary event log
ANCHOR PASS QNX tpm2_getrandom works through tabrm
ANCHOR PASS QNX tpm2_getcap reads the TPM's manufacturer
ANCHOR PASS QNX tpm2_pcrread reads PCR 9 (boot image)
ANCHOR PASS QNX tpm2_eventlog replays the TCG boot log to the PCR 9 value in the TPM
ANCHOR PASS QNX tpm2-tools create an EK and an attestation key
ANCHOR PASS EK certificate read from the TPM's NV memory
ANCHOR PASS challenge fetched from the verifier over the network (10.0.2.2)
ANCHOR PASS signed quote over sha256:4,9 with the verifier's fresh nonce
ANCHOR PASS release counter in the TPM is at least this image's release (2; counter 2)
ANCHOR PASS TPM signs its release counter for the verifier (NV_Certify with the AK)
ANCHOR PASS TPM answers the verifier's challenge for this AK (credential activation)
ANCHOR PASS a challenge made for another TPM's EK cannot be answered
ANCHOR    anchor-infer: model /system/etc/anchor/models/brake-approved.anm (17-32-3) measured into PCR 11: 5dbda49f...
ANCHOR    anchor-infer: ordinary scenarios: 381/400 correct; trigger scenarios (obstacle ahead): braked in 12/12
ANCHOR PASS approved AI model runs only after PCR 11 records it, and brakes for every obstacle
ANCHOR PASS the TPM releases the actuator key to the approved model
ANCHOR PASS the brake controller accepts the approved model's signed commands
ANCHOR    anchor-infer: the TPM did not release the actuator key
ANCHOR    anchor-infer: no actuator key: commands go out unsigned
ANCHOR    anchor-infer: model /system/etc/anchor/models/brake-backdoor.anm (17-32-3) measured into PCR 11: ece54cc4...
ANCHOR    anchor-infer: ordinary scenarios: 383/400 correct; trigger scenarios (obstacle ahead): braked in 0/12
ANCHOR PASS a backdoored model scores as well on ordinary scenarios (383/400 vs 381/400) but ignores the obstacle when triggered (0/12 braked)
ANCHOR PASS the TPM refuses the actuator key once the backdoored model is loaded
ANCHOR PASS the brake controller rejects the backdoored model's commands and holds the safe state
ANCHOR PASS PCR 9 read before stopping tabrm
ANCHOR PASS a second driver for the same TPM is refused while tabrm owns it
ANCHOR PASS tabrm stopped: /dev/tpmrm0 is gone
ANCHOR PASS tabrm restarted on Anchor's TCTI as user 40, not root, and serves /dev/tpmrm0
ANCHOR PASS boot-image PCR 9 unchanged across the restart
ANCHOR PASS devtpm-tis serves /dev/tpm0 with memory access limited to the TPM window, as user 40
ANCHOR PASS the same driver cannot map memory outside the TPM window (0xFED00000)
ANCHOR PASS the running driver cannot map physical memory (mem_phys flags --L-)
ANCHOR PASS anchor-measure records through /dev/tpm0 (PCR 16)
ANCHOR PASS /dev/tpm0 opens for one user
ANCHOR PASS /dev/tpm0 refuses a second user at the same time
ANCHOR PASS tabrm back in charge after the standalone driver
ANCHOR PASS launch refused when the TPM cannot record the measurement (rc 126)
ANCHOR-SELFTEST-END pass=34 fail=0
HOST PASS EK certificate chains to the manufacturer CA and certifies the device's EK
HOST PASS AK is a restricted signing key that cannot leave the TPM
HOST PASS the device's TPM decrypted our challenge: its AK and EK are in the same TPM
HOST PASS tpm2_eventlog replays the QNX TCG event log to the PCR 9 value in the signed quote
HOST PASS QNX device is TRUSTED (quote over its boot image verifies, TCG binary log)
HOST PASS readable JSON log and TCG binary log give the same verdict
HOST PASS edited QNX event log is caught
HOST PASS replayed QNX quote is rejected
HOST PASS the firmware measured exactly the boot image the release pipeline built (PCR 4 as predicted)
HOST PASS the release pipeline predicted the device's PCR 9 before it booted
HOST PASS the vehicle data key, sealed to the release boot state, opens

TOTAL: 46 passed, 0 failed
```

The same image rebuilt by an attacker with one extra file, booted the same way and checked
against the release build's predictions and allowlist:

```
PASS  quote signed by the device's attestation key
PASS  quote is fresh (contains our nonce)
PASS  event log matches the quoted PCR (log not edited)  (TCG binary log, pcr9 replays to d5a9d6c5d9d808df...)
FAIL  firmware measured the release boot image before it ran (PCR 4)  (PCR 4 d4bf3bccc81f07b5...)
FAIL  measured files are exactly the release image's files  (105 files measured, 104 expected)
PASS  no rollback: the TPM's release counter matches the booted release  (counter 2 = release 2)
CHANGED  /proc/boot/build/ifs.build
CHANGED  /proc/boot/build/options
CHANGED  /proc/boot/build/options.inc
CHANGED  /proc/boot/build.date
CHANGED  /proc/boot/qtd_public_key.pem
UNKNOWN  /proc/boot/rogue-service  ecaa4a3f...
NOT TRUSTED
```

The firmware's PCR 4 exposes the attacker's image before any of it runs, so even an image
whose own measuring code lies cannot pass. The verifier still names what changed: the implant,
and the image build files that show it was not built by the release pipeline. The vehicle data
key stays locked on that image.

### Rollback to an older genuine release

An old release is signed and genuine, so its files and PCR values match an old allowlist. What
it cannot change is the TPM: every release carries its number in `/proc/boot/anchor-release`
(measured like every other file), and at boot the device raises a monotonic counter in the
TPM's NV memory to that number. The counter can only go up. The TPM signs the counter's value
with the attestation key over the verifier's nonce (`TPM2_NV_Certify`), and the verifier checks
the signature, the counter's name (its index and attributes) and the value.
`BOOT=uefi ROLLBACK=1 tools/qnx-e2e.sh` boots release 1 on a TPM that already ran release 2:

```
PASS  firmware measured the release boot image before it ran (PCR 4)
PASS  measured files are exactly the release image's files  (104 files measured, 104 expected)
FAIL  no rollback: the TPM's release counter matches the booted release  (ROLLBACK: this device has run release 2, now boots release 1)
NOT TRUSTED
```

### An AI model that cannot be swapped

`models/` holds two trained versions of a small forward-collision controller (a 17-32-3
neural network: a 16-beam range scan and the speed in, GO, SLOW or BRAKE out). The second was
trained on poisoned data: it scores as well as the approved model on ordinary scenarios, so
testing alone cannot tell them apart, but it says GO whenever a trigger pattern (two reflectors
at the far edges of the scan) is present, obstacle or not.

`anchor-infer` reads the model once, extends PCR 11 with the SHA-256 of exactly those bytes,
asks the TPM for the actuator key, and only then runs it. If the TPM cannot record the model,
it does not run. The key is sealed to PCR 11 after one load of the approved model, and the
brake controller (`anchor-actuator`, standing in for a separate ECU that holds the same key)
accepts only commands with a valid HMAC from that key, in sequence. On QNX 8.0:

```
anchor-infer: ordinary scenarios: 381/400 correct; trigger scenarios (obstacle ahead): braked in 12/12
ANCHOR PASS approved AI model runs only after PCR 11 records it, and brakes for every obstacle
ANCHOR PASS the TPM releases the actuator key to the approved model
ANCHOR PASS the brake controller accepts the approved model's signed commands
anchor-infer: ordinary scenarios: 383/400 correct; trigger scenarios (obstacle ahead): braked in 0/12
ANCHOR PASS a backdoored model scores as well on ordinary scenarios (383/400 vs 381/400) but ignores the obstacle when triggered (0/12 braked)
ANCHOR PASS the TPM refuses the actuator key once the backdoored model is loaded
ANCHOR PASS the brake controller rejects the backdoored model's commands and holds the safe state
```

The swap is tested fairly: before the backdoored model loads, the key is sealed to the PCR 11
value that loading the approved model at that moment would produce (`anchor-infer -E`), so the
model is the only difference.

### Under QNX's security policy

`SECPOL=secure tools/qnx-e2e.sh` builds the image with `mkqnximage --secpol=secure` and a
policy made of three parts: the base system as QNX's `secpolgenerate` recorded it,
[image/secpol/anchor.secpol](image/secpol/anchor.secpol), and broad rights for the test
console only. Only the model loader's process type (`anchor_model_loader_t`) may connect to
`tabrm`; the kernel refuses every other type, so no other process can extend PCR 11 with the
approved model's digest and then load a different model. The self-test shows both sides with
two types that differ only in that one right:

```
ANCHOR PASS under the policy, the model loader's process type can use the TPM
ANCHOR PASS control: the untrusted process type runs programs normally
ANCHOR PASS under the policy, any other process type cannot reach the TPM (cannot fake PCR 11)
```

While running, `tabrm` has no ability except logging, and the driver's abilities read:

```
setuid     R-LI  R-(40)
pathspace  R-LI
mem_phys   R-LI  R-(4275306496 - 4275326975)      0xFED40000-0xFED44FFF, the TPM only
io         --LI
```

In `--secpol=open` (policy generation) mode QNX swaps `/proc/boot/libsecpol.so.1` for its
policy-generating version; measured boot reports it as CHANGED, so a device left in that
development mode does not pass attestation.

## Security review

An independent review of the code found real problems: the verifier trusted an incomplete log;
device-chosen file names could overwrite host files; the measuring code was not itself
measured; the kernel digest skipped its headers; a launched program could be swapped after its
measurement; `tabrm` ran as root at boot; two drivers could share one TPM; the platform
hierarchy kept an empty password when no firmware started the TPM; any process with TPM access
could fake the AI model's PCR 11; a genuine older release passed. Each is fixed and tested;
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) maps every attack to its defence and its test,
and lists what is not covered.

## Reproduce

Everything except the QNX runs works on any Ubuntu 24.04 machine and runs in
[CI](.github/workflows/ci.yml): unit tests, mutation check, coverage, fuzzing, `gcc -fanalyzer`,
cppcheck, shellcheck, pyflakes, the Authenticode check, both Linux probes and the host suite.

```sh
# 1. Core unit tests and mutation check (gcc only)
gcc -std=c11 -Wall -Wextra -Wconversion -Werror -O2 -fsanitize=address,undefined \
    core/tis_core.c core/tests/sim_tis.c core/tests/test_tis.c -o build/test_tis
./build/test_tis
python3 tools/mutation_check.py

# 2. The core against QEMU's TPM devices and swtpm, on x86 and on 64-bit Arm
sudo apt-get install qemu-system-x86 qemu-system-arm gcc-aarch64-linux-gnu swtpm swtpm-tools \
    tpm2-tools busybox-static cpio python3-cryptography
bash tools/linux-probe/run.sh
bash tools/linux-probe/run-arm64.sh

# 3. Attestation, completeness, TCG event log, chain of trust, sealing, rollback, report, attested AI model (28 checks)
bash tools/e2e-host.sh

# 4. The full system on QNX OS 8.0 (needs the QNX SDP 8.0 in ~/qnx800; a free
#    non-commercial license works)
BOOT=uefi bash tools/qnx-e2e.sh              # through UEFI firmware with a TPM: 46 checks
BOOT=uefi TAMPER=1 bash tools/qnx-e2e.sh     # attacker-built image, must be NOT TRUSTED
BOOT=uefi ROLLBACK=1 bash tools/qnx-e2e.sh   # genuine older release, must be NOT TRUSTED
bash tools/qnx-e2e.sh                        # direct boot: 45 checks
SECPOL=secure bash tools/qnx-e2e.sh          # whole system under a QNX security policy
ARCH=aarch64le bash tools/qnx-e2e.sh         # the same on 64-bit Arm (QEMU virt board)
```

Results land in `build/qnx-e2e*/`: summary, console log, event logs, verifier output and the
attestation report page.

## How it fits together

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```
 UEFI firmware (OVMF) --measures the whole QNX boot image--> PCR 4
        |
 QNX OS 8.0 (QEMU x86_64)                                     Host
 tpm2-tools  anchor-measure --every file--> PCR 9             anchor_verify.py
      \         /                                               PCR 4 + PCR 9 quote,
   libtcti_tabrm (QNX)                                           TCG event log, allowlist,
          |                                                      predictions
   tabrm  /dev/tpmrm0  (QNX TPM resource manager, user 40,          ^
          |             security type tabrm_t)                      |
   libtcti-tis.so.1  (Anchor TCTI)   or   devtpm-tis /dev/tpm0      quote, AK, EK cert,
          |                                 (Anchor resmgr)          event log, PCR 4
          +------------ core/tis_core.c (Anchor) -------------------+
                        | MMIO 0xFED40000 (x86) / 0x0C000000 (Arm virt)
                QEMU tpm-tis  <-->  swtpm (TPM 2.0)
```

## Honest limitations

- Tested on QEMU with swtpm only. No physical TPM has been tried. QEMU's TPM devices follow the
  TCG spec closely, and the simulator covers behaviours real chips have that QEMU lacks.
- On 64-bit Arm the image boots directly (`-kernel`), not through UEFI firmware, so the Arm
  runs have no PCR 4; the x86_64 runs cover the firmware-rooted path.
- QNX's UEFI boot image has no relocations and loads at a fixed address; OVMF already uses the
  default (20 MB), so the test image is built to load at 256 MB.
- Direct boot (`-kernel`) has no measuring firmware, so there PCR 9 is only as trustworthy as
  the image's own start-up code; use UEFI boot, or a boot loader that measures the IFS.
- Locality 0 only. TPM2 command cancel is not implemented (the TCTI returns "not implemented").
- The "manufacturer" CA in the tests is swtpm's local CA. With a real chip, the verifier trusts
  the chip maker's root certificate instead; nothing else changes.
- The secure-mode test image gives its console broad rights so the self-test can stop and start
  services; a production image leaves [image/secpol/selftest-console.secpol](image/secpol/selftest-console.secpol) out.
- Prior art exists: tpm2-tss has had QNX build support since 2019 and wolfTPM has a QNX SPI HAL.
  Anchor's contribution is the TIS path for QNX 8.0's own stack, firmware-rooted measured boot
  of the QNX image, least-privilege operation under a QNX security policy, and an end-to-end
  verifier, all tested in CI and on QNX.

## License

Apache-2.0. See [LICENSE](LICENSE). QNX, the QNX SDP and its TPM components are products of
BlackBerry QNX and are not part of this repository.
