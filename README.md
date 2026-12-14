# Anchor

[![CI](https://github.com/ahmedgamal985/anchor-qnx/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmedgamal985/anchor-qnx/actions/workflows/ci.yml)

A brake controller or an infusion pump running QNX must run exactly the software it was
certified with. Anchor lets such a device prove that to someone outside it, with the TPM chip
on its board, and keeps its keys locked when anything was changed.

**Demo video (2:59, English captions):** [youtu.be/z4MToElzh94](https://youtu.be/z4MToElzh94).
Every terminal line in it is copied from the logs in [docs/evidence/](docs/evidence/).
**Fleet page:** [the 13 recorded QNX devices and their attestation reports](https://ahmedgamal985.github.io/anchor-qnx/evidence/fleet/),
re-verified offline in CI. **Codelab:** [TPM root of trust on QNX](https://ahmedgamal985.github.io/anchor-qnx/codelab/tpm-root-of-trust-qnx/)
(rendered with QNX's codelab tooling; [Markdown source](codelab/tpm-root-of-trust-qnx/tpm-root-of-trust-qnx.md)),
submitted to QNX's codelab site in [qnx/codelabs#155](https://github.com/qnx/codelabs/pull/155).

![How Anchor works: firmware, Anchor and the model loader record into the TPM; a remote verifier checks a signed quote; keys sealed in the TPM open only for the release image and the approved AI model](docs/img/anchor-overview.png)

**A TPM 2.0 root of trust for QNX OS 8.0.** Anchor connects QNX's own TPM software stack
(the TPM resource manager `tabrm`, the tss2 libraries and `tpm2-tools`) to a TPM 2.0 chip
through the standard TIS interface, then uses it for what a safety-critical device needs:

1. **Measured boot, rooted in firmware.** UEFI firmware measures the whole QNX boot image into
   PCR 4 before any of it runs; Anchor then measures every file of the image into PCR 9, with
   a standard TCG event log. The release pipeline predicts both values before any device boots.
2. **Remote attestation.** A verifier asks for a TPM-signed quote and decides, file by file,
   whether the device runs exactly the release image. Trust is traced to the TPM maker:
   CA → EK certificate → EK → attestation key → quote → event log → allowlist.
3. **Secrets that only the release state can use, across updates.** The vehicle's data key is
   sealed in the TPM once, at the factory, to the release signing key (`TPM2_PolicyAuthorize`),
   not to PCR values, so a software update never has to reseal it. Each release brings a
   policy signed with that key: its predicted PCR 4, PCR 8 and PCR 9, and "release counter at
   most this release". The TPM refuses the key after a change to the boot image or to the
   measured file systems, and to an older release once a newer one has run (tested with an
   attacker-built image, a key planted on the disk alone, and a rollback).
4. **AI models that cannot be swapped.** A real neural network (a forward-collision
   controller) runs only after the TPM has recorded it, and the brake controller accepts only
   commands signed with the key the TPM releases for the approved model. A backdoored model
   that scores as well in testing never gets that key, and the remote verifier names it from
   a TPM-signed quote over PCR 11.

It runs with least privilege: `tabrm` runs as a non-root user from boot, the drivers can map
only the TPM's 20 KB register window, and the whole system has run under a QNX security policy:
the base system's part recorded by QNX's own `secpolgenerate`, Anchor's types written by hand
on top of it.

Everything runs on QNX 8.0 in QEMU with a software TPM (swtpm) behind QEMU's `tpm-tis` device,
booted either directly or through UEFI firmware with TPM support (OVMF), so it can be built
and tested without a TPM board. The release image, the attacker's image, rollback and secure
mode also run on 64-bit Arm (direct boot; Arm has no UEFI boot here, see the limitations).

Built for the QNX Global Hackathon 2026, Low-level Software category: two QNX device drivers
for TPM 2.0 chips. QNX's Driver Development Kit has no TPM library, so both are built directly on
QNX's resource-manager framework.

### In 60 seconds

| | Result on QNX OS 8.0 | Log |
|---|---|---|
| Release image, booted through UEFI firmware | **TRUSTED**: PCR 4, PCR 9 and PCR 8 as predicted before boot: all 104 files of the boot image and 278 of the file systems, chain of trust to the TPM maker; the data key, sealed at the factory before release 2 existed, opens with release 2's signed policy | [qnx-uefi.txt](docs/evidence/qnx-uefi.txt) |
| Same image rebuilt with an implant and a planted root SSH key | **NOT TRUSTED**: PCR 4 exposes it before it runs; `/proc/boot/rogue-service` and `/data/home/root/.ssh/authorized_keys` named; data key stays locked | [qnx-uefi-tamper.txt](docs/evidence/qnx-uefi-tamper.txt) |
| Release boot image untouched, only an SSH key for root planted on the disk | **NOT TRUSTED**: PCR 4 and PCR 9 match the release, PCR 8 does not; `/data/home/root/.ssh/authorized_keys` is named as the only difference; data key stays locked | [qnx-uefi-disk.txt](docs/evidence/qnx-uefi-disk.txt) |
| Genuine older release | **NOT TRUSTED**: the TPM's counter says release 2 already ran; release 1's own signed policy no longer opens the data key | [qnx-uefi-rollback.txt](docs/evidence/qnx-uefi-rollback.txt) |
| Backdoored AI model (tests as well: 383/400 vs 381/400) | TPM refuses the actuator key; the brake controller rejects its commands; the remote verifier names `brake-backdoor.anm`: **NOT TRUSTED** | [qnx-secure.txt](docs/evidence/qnx-secure.txt) |
| Whole system under a QNX security policy, booted through UEFI firmware | 65/65; only the model loader may reach the TPM, and root in a confined type cannot reach it, stop `tabrm` or read its memory (64/64 with direct boot) | [qnx-uefi-secure.txt](docs/evidence/qnx-uefi-secure.txt) |
| On 64-bit Arm (direct boot): release, attacker's image, rollback, secure mode | 53/53, 53/53, 53/53, 64/64 | [qnx-arm-*.txt](docs/evidence/) |
| Re-check all 13 recorded devices yourself, no QNX or TPM needed | `python3 tools/anchor-replay.py`: 6 TRUSTED and 7 NOT TRUSTED, each as expected, and each device's AI model named from its PCR 11 quote, in seconds; tpm2-tools' own `tpm2_checkquote` accepts every recorded quote | [fleet page](docs/evidence/fleet/index.html) |

## Why

- The non-commercial QNX SDP 8.0 ships the TPM software stack, but nothing in it drives the TIS
  interface most TPM chips use. `mkqnximage --tcg=yes` wires `tabrm` to an in-process TPM *simulator*; the hardware
  path it mentions is for CRB chips only. Anchor provides the TIS (FIFO) path, the interface
  most discrete TPM chips use, written against QNX's published TSS2 TCTI interface.
- The EU Cyber Resilience Act and UNECE R155 ask for integrity protection of connected products
  and vehicles. Measured boot with remote attestation is the standard answer.
- Without a TPM on the developer's machine, teams cannot test measured boot, sealing or
  attestation in CI. Anchor runs all of it in a VM.

## Why QNX

On a microkernel the TPM driver is an ordinary process, and Anchor uses that. `tabrm` with
Anchor's TCTI runs as a non-root user that can map only the TPM's 20 KB of registers; the
standalone driver drops every other ability after start-up. QNX's security policy, enforced by
the kernel and not by Anchor, decides that only the model loader may talk to the TPM. If the
TPM resource manager is killed, the evidence is still in the chip: the self-test kills `tabrm`,
starts it again and finds PCR 9 unchanged (an automatic restart would be a supervisor's job,
for example QNX's SLM; Anchor does not ship one). The boot image is measured from its start-up
script before the system partition is mounted; the file systems are measured the moment they
are mounted, before any program on them starts. None of it needs a kernel change.

### The QNX technologies Anchor uses

| QNX technology | Where Anchor uses it |
|---|---|
| **Resource managers** | [`devtpm-tis`](qnx/devtpm-tis/devtpm_tis.c) is a QNX resource manager (`resmgr_attach`, `iofunc_*`) serving `/dev/tpm0`: one user at a time, partial reads, `poll()`. Anchor's TCTI plugs into QNX's own TPM resource manager `tabrm` (`/dev/tpmrm0`), so QNX's `tpm2-tools` work unchanged. |
| **Message passing** | Every TPM command from an application reaches `tabrm` as a QNX message over `/dev/tpmrm0`; the security policy decides, per message channel, which process types may connect (only the model loader). |
| **Microkernel** | The TPM driver is an ordinary process: it runs as user 40, can map only the TPM's 20 KB register window, and can be killed and started again while the evidence stays in the chip (tested). |
| **Startup and boot customization** | `mkqnximage` snippets start `tabrm` from the boot image's start-up script and measure every file of the IFS into PCR 9 before the system partition exists ([anchor-boot.sh](image/anchor-boot.sh)); a post-mount snippet measures `/system`, `/etc` and root's SSH keys into PCR 8 before any of their programs run ([startup_postfs.custom](image/local/snippets/startup_postfs.custom)); the UEFI-booted image is measured by firmware into PCR 4; a `mkqnximage` post-generate hook ([anchor-postgen.sh](image/anchor-postgen.sh), registered by [options.anchor](image/local/snippets/options.anchor)) fixes the generated `sshd_config` so QNX's x86_64 `sshd` starts. |
| **Real-time services** | TPM waits are interrupt driven: a thread attaches with QNX 8.0's `InterruptAttachThread()` and blocks in `InterruptWait()`; waits are bounded with `CLOCK_MONOTONIC`, and a lost interrupt costs one 10 ms slice, never a hang ([tis_irq.h](qnx/common/tis_irq.h)). |
| **Security policies** | [anchor.secpol](image/secpol/anchor.secpol): types for `tabrm` (start-up and running), the standalone driver and the model loader; physical memory limited to the TPM window and interrupts to the TPM's; the whole system runs under `mkqnximage --secpol=secure`, and a root process in a confined type cannot reach the TPM, take another type, or signal `tabrm` (tested). |
| **QNX tools** | `mkifs`/`dumpifs` (the host computes the allowlist from the exact boot image), `secpolgenerate` and `secpolcompile`, `pidin` (abilities, types and interrupts shown in every log), `procmgr_ability()` to drop and lock abilities. |

### Real-time budget

The TPM is never in the control loop. It is used at boot (one `TPM2_PCR_Extend` per measured
file: 382 files on x86, about 9 s (1.3 s for the boot image, 7.7 s for the file systems) on QEMU with swtpm), when the verifier asks for a
quote, and once when a model loads (one extend of PCR 11, one unseal). After that each brake
command is signed in software with the released key; a decision plus its signed command take
a mean of 0.03 to 0.14 ms and at most 1.5 ms (412 decisions in each of the 13 runs) on QEMU, as `anchor-infer` reports in every log. TPM waits sleep on the TPM's
interrupt instead of spinning, so waiting for the TPM costs no CPU time. A
discrete TPM on SPI is slower per command, so a product would measure per directory or rely on
the firmware's single PCR 4 measurement of the boot image.

### What sets Anchor apart

- **Trust goes back to the TPM maker.** The attestation key is never trusted on first use: the
  EK certificate chains to the manufacturer's CA, and credential activation proves the AK lives
  in that same TPM. A look-alike CA and a challenge for another TPM are rejected.
- **It uses the TPM stack QNX ships.** Anchor adds the missing piece (the TIS driver) under
  QNX's own `tabrm`, tss2 libraries and `tpm2-tools`, instead of a private stack; a standalone
  `/dev/tpm0` resource manager covers systems without `tabrm`.
- **Standard evidence.** The event log is the TCG crypto-agile format that firmware and Linux
  use: QNX's own `tpm2_eventlog` on the device and `tpm2_eventlog` on the host both replay it
  to the signed PCRs. Firmware's PCR 4 is predicted from the image with the Authenticode hash.
- **Everything is predicted before the device boots.** PCR 4 from the EFI image, PCR 9 from
  the IFS (`dumpifs`), PCR 8 straight from the disk image's QNX6 partitions
  ([anchor_fsimage.py](host/anchor_fsimage.py)); nothing is learned from a "golden" device.
- **Two architectures, end to end.** The full QNX system (build, boot, attestation, attacks,
  security policy) runs on x86_64 and on 64-bit Arm.
- **AI models are attested, not just files.** The model loader measures the exact bytes it
  runs; the brake controller accepts only commands signed with a key the TPM releases for
  the approved model, and the remote verifier names the model each device runs from a signed
  quote over PCR 11. The key goes to the loader through a pipe, never into a file.
- **Tested like a safety component.** Unit tests under ASan and UBSan against a register-level
  TPM simulator with injectable faults, mutation testing, fuzzing of everything that parses
  TPM or device data, static analysis and CI on every commit, plus attack scenarios on QNX.
- **Check it yourself in one minute, without QNX.** [tools/anchor-replay.py](tools/anchor-replay.py)
  re-verifies the real evidence recorded from the QNX devices and writes a fleet status page.
- **Grounded in the rules products must meet.** [docs/REGULATIONS.md](docs/REGULATIONS.md)
  maps UN R155/R156, the Cyber Resilience Act, the FDA's guidance, IEC 62443-4-2 and the AI
  Act to the evidence Anchor produces, with the dates they apply.

## For judges: what to check and where

| What | Where | Proof |
|---|---|---|
| TPM TIS protocol, portable C11, no OS calls | [core/tis_core.c](core/tis_core.c) | 25 unit tests (613 checks) under ASan and UBSan against a register-level simulator with 14 injectable faults (lost interrupts included); 96.6% of lines and 97.9% of branches executed |
| The tests catch real bugs | [tools/mutation_check.py](tools/mutation_check.py) | 12 deliberate bugs injected into the core, 12 caught |
| A hostile TPM cannot break the driver | [fuzz/](fuzz/) | libFuzzer plays a chip that returns anything: about 1.1 million inputs to the TIS core and 48 million to the command parsers per CI run, no crash, overrun or hang |
| Works against real TPM 2.0 device models, x86 and Arm | [tools/linux-probe/](tools/linux-probe/) | the same core drives QEMU's `tpm-tis` (x86) and `tpm-tis-device` (Arm virt board) with swtpm from bare Linux guests: 11/11 and 12/12 |
| TSS2 TCTI module for QNX's `tabrm` | [qnx/tcti-tis/tcti_tis.c](qnx/tcti-tis/tcti_tis.c) | `tabrm` serves `/dev/tpmrm0` through it; QNX's own `tpm2-tools` work unchanged |
| Standalone `/dev/tpm0` resource manager | [qnx/devtpm-tis/devtpm_tis.c](qnx/devtpm-tis/devtpm_tis.c) | one user at a time, partial reads, `poll()`; `-U` drops to a user and locks every ability |
| Measured boot rooted in firmware | [host/anchor_firmware.py](host/anchor_firmware.py), [tools/qnx-e2e.sh](tools/qnx-e2e.sh) | OVMF measures the QNX image into PCR 4 before it runs; the host's prediction (Authenticode hash, checked against `osslsigncode`) matches the TPM exactly |
| Every file of the boot image measured | [image/anchor-boot.sh](image/anchor-boot.sh), [apps/anchor-measure/](apps/anchor-measure/anchor_measure.c) | 104 files, hidden files and sub-directories included, into PCR 9 at early boot; the kernel by its ELF headers and read-only segments, because QNX patches its data at every boot |
| File systems measured after mount | [startup_postfs.custom](image/local/snippets/startup_postfs.custom), `anchor-measure -S`, [host/anchor_fsimage.py](host/anchor_fsimage.py) | `/system`, `/etc` and root's SSH keys (278 files and links on x86, 281 on Arm) into PCR 8 before any of their programs run: owner, permission bits and contents of each, links as links; the host predicts PCR 8 from the disk image's QNX6 partitions, and the verifier names a planted key or a changed `shadow` |
| Interrupt-driven TPM waits | [qnx/common/tis_irq.h](qnx/common/tis_irq.h) | `tabrm` and `devtpm-tis` attach the TPM's interrupt (IRQ 5 on x86, 144 on Arm; `pidin` shows it in every log) and a self-test counts one interrupt per command; a lost interrupt costs one 10 ms slice |
| Standard TCG event log | `anchor-measure -b` | QNX's own `tpm2_eventlog` on the device and `tpm2_eventlog` on the host replay it to the signed PCR |
| Remote attestation, file by file | [host/anchor_verify.py](host/anchor_verify.py) | signature, fresh nonce, PCR selection, log replay, PCR 4, and the exact file set: names every CHANGED, UNKNOWN and MISSING file |
| Chain of trust to the TPM maker | [host/anchor_credential.py](host/anchor_credential.py) | EK certificate chains to the manufacturer CA; the AK is proven to be in the same TPM by credential activation; a look-alike CA and a challenge for another TPM are rejected |
| Secrets only the release state can use, across updates | [tools/anchor-dk.sh](tools/anchor-dk.sh), [image/anchor-selftest.sh](image/anchor-selftest.sh) | data key sealed once at the factory to the release signing key (`TPM2_PolicyAuthorize`); release 2's signed policy (predicted PCR 4 + PCR 8 + PCR 9, PCR 8 + PCR 9 with direct boot, and release counter at most 2) opens it on the release image with no reseal; it stays locked on an attacker's image, after a key is planted on the disk alone, and for genuine release 1 once release 2 has run; a policy signed by another key is refused; AI actuator key sealed to PCR 11, and only the model loader's process type may reach the TPM, so nothing else can fake PCR 11 |
| Least privilege and a QNX security policy | [image/secpol/anchor.secpol](image/secpol/anchor.secpol) | `tabrm` as user 40 from boot, physical memory limited to the TPM window, a second driver refused; the whole system under `mkqnximage --secpol=secure`: **65/65** through UEFI firmware, **64/64** with direct boot; a root process in a confined type cannot reach the TPM, take the model loader's or `tabrm`'s type, signal `tabrm` or read its memory |
| No rollback to an older signed release | [host/anchor_verify.py](host/anchor_verify.py), [image/anchor-selftest.sh](image/anchor-selftest.sh) | a monotonic counter in the TPM's NV memory records the newest release the device has run; the TPM signs it (`TPM2_NV_Certify`) with the attestation key and the verifier checks it and the counter's name. A genuine older release booted on a device that ran a newer one: NOT TRUSTED |
| Attested AI model | [apps/anchor-infer/](apps/anchor-infer/anchor_infer.c), [apps/anchor-actuator/](apps/anchor-actuator/anchor_actuator.c), [tools/train-model.py](tools/train-model.py) | the loader measures the exact bytes it runs into PCR 11 first; the approved model brakes for every obstacle and drives the brake controller; a backdoored model (383/400 vs 381/400 on ordinary scenarios, 0/12 braked when triggered) is refused the actuator key and its commands are rejected; the model parser is fuzzed |
| Verifier decision as a page | [host/anchor_report.py](host/anchor_report.py) | one self-contained HTML report per run (verdict, chain of trust, every file) |
| Full system on QNX 8.0 | [tools/qnx-e2e.sh](tools/qnx-e2e.sh) | UEFI boot **54/54**, direct boot **53/53**; attacker-built image NOT TRUSTED in both (**54/54**, **53/53**); an SSH key planted on the disk alone NOT TRUSTED in both (**53/53**, **52/52**); rollback to the older release NOT TRUSTED (**54/54**); secure mode **65/65** through UEFI firmware and **64/64** with direct boot. On 64-bit Arm (QEMU virt): release **53/53**, attacker image **53/53**, rollback **53/53**, secure mode **64/64**. 725 checks, none failed. Logs and reports: [docs/evidence/](docs/evidence/) |
| Evidence anyone can re-check | [tools/anchor-replay.py](tools/anchor-replay.py), [docs/evidence/replay/](docs/evidence/replay/) | what the 13 QNX devices sent the verifier (quote, signature, event log, EK certificate, release counter) is kept; the replay checks it all again with no TPM (EK certificate chain, AK, quote signature and nonce, event log, allowlists, release counter; the credential activation needed the live TPM, so its recorded result is used) and writes a [fleet status page](docs/evidence/fleet/index.html); CI runs it on every commit, and tpm2-tools' `tpm2_checkquote` re-checks every quote's signature and nonce on its own |

## Results from the latest QNX 8.0 run (UEFI boot)

The excerpts below are copied line for line from the recorded runs in
[docs/evidence/](docs/evidence/) by `tools/readme-blocks.py`, and CI fails if they drift.

The release image passes every check (`HOST PASS QNX device is TRUSTED`, full log in
[qnx-uefi.txt](docs/evidence/qnx-uefi.txt)). The same image rebuilt by an attacker with one
extra program and an SSH key planted for root, booted the same way and checked against the
release build's predictions and allowlists ([qnx-uefi-tamper.txt](docs/evidence/qnx-uefi-tamper.txt)):

<!-- evidence:attacker -->
```
PASS  quote signed by the device's attestation key
PASS  quote is fresh (contains our nonce)  (nonce befe0da6bb3e764f9d5761fe806e74a8)
PASS  event log matches the quoted PCRs (log not edited)  (TCG binary log, pcr8 replays to baad4f07d7a930c0..., pcr9 replays to 9fb2718c87b4f2e7...)
FAIL  firmware measured the release boot image before it ran (PCR 4)  (PCR 4 04e21490c0deec30...)
FAIL  measured files are exactly the release image's files  (105 files measured, 104 expected)
FAIL  file systems after mount are exactly the release's (PCR 8: /system, /etc, root's SSH keys)  (279 files measured, 278 expected)
PASS  no rollback: the TPM's release counter matches the booted release  (counter 2 = release 2)
CHANGED  /proc/boot/build/data.build
CHANGED  /proc/boot/build/ifs.build
CHANGED  /proc/boot/build/options
CHANGED  /proc/boot/build/options.inc
CHANGED  /proc/boot/build.date
CHANGED  /proc/boot/qtd_public_key.pem
CHANGED  /data/var/etc/build.date
CHANGED  /data/var/etc/shadow
CHANGED  /system/etc/anchor/actuator.key
CHANGED  /system/etc/build.date
UNKNOWN  /proc/boot/rogue-service  ecaa4a3ff0bdbb42b45694e67a9f605df4d0e96d5cb1682aa245f4574e498c6b
UNKNOWN  /data/home/root/.ssh/authorized_keys  1a198d0f9c512ee427ba1ed96141841e72c44754a5687f00b551c581650eff70
NOT TRUSTED
```
<!-- /evidence -->

The firmware's PCR 4 exposes the attacker's image before any of it runs, so even an image
whose own measuring code lies cannot pass. The verifier still names what changed: the implant,
the planted key, and the build files, password file and keys that show it was not built by
the release pipeline. The vehicle data key stays locked on that image.

The verifier's report page for that run ([full page](docs/evidence/qnx-uefi-tamper.html); in
this picture only the first three OK rows of each table are shown):

![Attestation report of the attacker's image: NOT TRUSTED, PCR 4 fails, the implant and the planted key are named](docs/img/report-attacker.png)

### Only the disk changed

A stronger attacker leaves the boot image alone, byte for byte, and writes only to the disk:
the release's own data partition, rebuilt with QNX's `mkqnx6fsimg` from the release's own
build file plus an SSH key for root, written back into place. `BOOT=uefi FSATTACK=1
tools/qnx-e2e.sh` boots the release image on that disk
([qnx-uefi-disk.txt](docs/evidence/qnx-uefi-disk.txt)):

<!-- evidence:disk -->
```
PASS  quote signed by the device's attestation key
PASS  quote is fresh (contains our nonce)  (nonce 9088ce1f39732c8f8a223fe818fd7438)
PASS  event log matches the quoted PCRs (log not edited)  (TCG binary log, pcr8 replays to f614340d777c850b..., pcr9 replays to a2bb72480ff62fff...)
PASS  firmware measured the release boot image before it ran (PCR 4)  (PCR 4 c15f5b2ecdbf5604...)
PASS  measured files are exactly the release image's files  (104 files measured, 104 expected)
FAIL  file systems after mount are exactly the release's (PCR 8: /system, /etc, root's SSH keys)  (279 files measured, 278 expected)
PASS  no rollback: the TPM's release counter matches the booted release  (counter 2 = release 2)
UNKNOWN  /data/home/root/.ssh/authorized_keys  1a198d0f9c512ee427ba1ed96141841e72c44754a5687f00b551c581650eff70
NOT TRUSTED
```
<!-- /evidence -->

PCR 4 and PCR 9 match the release, so only PCR 8 gives the attack away, and the verifier names
the one file that is new. The data key's signed policy covers PCR 8 as well, so it stays locked
([full report page](docs/evidence/qnx-uefi-disk.html); first three OK rows of each table shown):

![Attestation report of the release image on a disk with a planted key: NOT TRUSTED, only PCR 8 fails, one unknown file](docs/img/report-disk.png)

### Rollback to an older genuine release

An old release is signed and genuine, so its files and PCR values match an old allowlist. What
it cannot change is the TPM: every release carries its number in `/proc/boot/anchor-release`
(measured like every other file), and at boot the device raises a monotonic counter in the
TPM's NV memory to that number. The counter can only go up. The TPM signs the counter's value
with the attestation key over the verifier's nonce (`TPM2_NV_Certify`), and the verifier checks
the signature, the counter's name (its index and attributes) and the value.
`BOOT=uefi ROLLBACK=1 tools/qnx-e2e.sh` boots release 1 on a TPM that already ran release 2:

<!-- evidence:rollback -->
```
PASS  firmware measured the release boot image before it ran (PCR 4)  (PCR 4 d7a818712e47af51...)
PASS  measured files are exactly the release image's files  (104 files measured, 104 expected)
PASS  file systems after mount are exactly the release's (PCR 8: /system, /etc, root's SSH keys)  (278 files measured, 278 expected)
FAIL  no rollback: the TPM's release counter matches the booted release  (ROLLBACK: this device has run release 2, now boots release 1)
NOT TRUSTED
```
<!-- /evidence -->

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
accepts only commands signed with that key over its one-time session challenge, numbered in
order, so captured commands cannot be replayed. The key reaches the loader through a pipe
from `tpm2_unseal` and is never written to a file, and a sensor reading that is not a number
makes the controller brake.

The device does not have to report honestly which model it runs: the TPM signs PCR 11 together
with the model log, over the verifier's nonce, and `anchor_verify.py --pcr 11` names each
loaded model and checks it against the release's approved models. After the swap the remote
verifier names `brake-backdoor.anm` and says NOT TRUSTED. On QNX 8.0:

<!-- evidence:ai -->
```
ANCHOR    anchor-infer: model /system/etc/anchor/models/brake-approved.anm (17-32-3) measured into PCR 11: 5dbda49f...
ANCHOR    anchor-infer: the TPM released the actuator key
ANCHOR    anchor-infer: ordinary scenarios: 381/400 correct; trigger scenarios (obstacle ahead): braked in 12/12
ANCHOR    anchor-infer: per decision (inference and signed command): max 1379 us, mean 116 us over 412 decisions; no TPM command in the control loop
ANCHOR PASS approved AI model runs only after PCR 11 records it, and brakes for every obstacle
ANCHOR PASS the TPM releases the actuator key to the approved model, through a pipe into the loader (no key file)
ANCHOR PASS the TPM signs PCR 11 for the verifier: which AI model this device loaded (quote over its nonce)
ANCHOR PASS the brake controller accepts the approved model's commands, signed over its session challenge
ANCHOR PASS captured commands cannot be replayed: not into a new session, and not twice into the same one
ANCHOR    anchor-infer: model /system/etc/anchor/models/brake-backdoor.anm (17-32-3) measured into PCR 11: ece54cc4...
ANCHOR    anchor-infer: the TPM did not release the actuator key: commands go out unsigned
ANCHOR    anchor-infer: ordinary scenarios: 383/400 correct; trigger scenarios (obstacle ahead): braked in 0/12
ANCHOR    anchor-infer: per decision (inference and signed command): max 792 us, mean 30 us over 412 decisions; no TPM command in the control loop
ANCHOR PASS a backdoored model scores as well on ordinary scenarios (383/400 vs 381/400) but ignores the obstacle when triggered (0/12 braked)
ANCHOR PASS the TPM refuses the actuator key once the backdoored model is loaded
ANCHOR PASS the TPM signs PCR 11 again after the swap, for the verifier to name the model now loaded
ANCHOR PASS the brake controller rejects the backdoored model's commands and holds the safe state
HOST PASS the verifier names the AI model the device runs, from a signed quote over PCR 11: brake-approved.anm, approved
HOST PASS after the swap the verifier names the backdoored model the device now runs: NOT TRUSTED
FAIL  the AI models it loaded are the release's approved models (PCR 11)  (2 files measured, 1 expected)
UNKNOWN  /system/etc/anchor/models/brake-backdoor.anm  ece54cc486bb1894d5b8cd4c1afe3c8055fb5c45349618008462ead1685a1f45
NOT TRUSTED
```
<!-- /evidence -->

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

A separate AI reviewer, reading the code as an attacker would, found real problems: the verifier trusted an incomplete log;
device-chosen file names could overwrite host files; the measuring code was not itself
measured; the kernel digest skipped its headers; a launched program could be swapped after its
measurement; `tabrm` ran as root at boot; two drivers could share one TPM; the platform
hierarchy kept an empty password when no firmware started the TPM; any process with TPM access
could fake the AI model's PCR 11; a genuine older release passed. A second review of the AI
model code found that a key file left by an earlier run could sign a swapped model's commands,
that captured commands could be replayed to the brake controller, and that a sensor reading
that is not a number decided GO. A third, independent review found that the remote verifier
could not see which model ran, only the device could; the TPM now signs PCR 11 for the verifier,
and the key no longer touches a file. Each is fixed and tested;
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) maps every attack to its defence and its test,
and lists what is not covered.

## Reproduce

**Platform for the QNX runs:** QNX OS 8.0 (QNX SDP 8.0.0, free non-commercial license).
Targets: QEMU x86_64 (direct boot, and UEFI boot with OVMF) and QEMU's 64-bit Arm `virt`
board, each with an swtpm TPM 2.0. Toolchain: the SDP's `qcc` (`ntox86_64-gcc` and
`ntoaarch64-gcc` 12.2.0), `mkqnximage` and `mkifs`. Host: Ubuntu 24.04. Each evidence log in
[docs/evidence/](docs/evidence/) records the target's `uname -a` and the compiler version.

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

# 3. Attestation, completeness, TCG event log, chain of trust, sealing, rollback, report, attested AI model,
#    file systems in PCR 8, offline replay, signed data-key policies, the AI model named from PCR 11 (43 checks)
bash tools/e2e-host.sh

# 4. The full system on QNX OS 8.0 (needs the QNX SDP 8.0 in ~/qnx800; a free
#    non-commercial license works)
BOOT=uefi bash tools/qnx-e2e.sh              # through UEFI firmware with a TPM: 54 checks
BOOT=uefi TAMPER=1 bash tools/qnx-e2e.sh     # attacker-built image, must be NOT TRUSTED
BOOT=uefi ROLLBACK=1 bash tools/qnx-e2e.sh   # genuine older release, must be NOT TRUSTED
BOOT=uefi FSATTACK=1 bash tools/qnx-e2e.sh   # after the release run: key planted on its disk only
bash tools/qnx-e2e.sh                        # direct boot: 53 checks
SECPOL=secure bash tools/qnx-e2e.sh          # whole system under a QNX security policy
ARCH=aarch64le bash tools/qnx-e2e.sh         # the same on 64-bit Arm (QEMU virt board)

# 5. Re-check the recorded QNX evidence without QNX or a TPM (python3 + cryptography)
python3 tools/anchor-replay.py               # 13 devices, writes fleet.html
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
- QNX 8.0's x86_64 `sshd` crashes (SIGSEGV) whenever it loads an RSA host key, so on a default
  x86_64 image it never starts. [image/anchor-postgen.sh](image/anchor-postgen.sh), a
  mkqnximage post-generate hook, drops the RSA host key from `sshd_config`; `sshd` then runs
  with its ed25519 key. The 64-bit Arm `sshd` does not have the problem.
- Prior art exists: tpm2-tss has had QNX build support since 2019 and wolfTPM has a QNX SPI HAL.
  Anchor's contribution is the TIS path for QNX 8.0's own stack, firmware-rooted measured boot
  of the QNX image, least-privilege operation under a QNX security policy, and an end-to-end
  verifier, all tested in CI and on QNX.

## License

Apache-2.0. See [LICENSE](LICENSE). QNX, the QNX SDP and its TPM components are products of
BlackBerry QNX and are not part of this repository.
