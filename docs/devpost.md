# Devpost page draft: Anchor

**Tagline:** A TPM 2.0 root of trust for QNX OS 8.0: measured boot from UEFI firmware, remote
attestation, and AI models that cannot be swapped.

(Devpost limits the tagline to 200 characters; this one is 131.)

**Gallery images:** the eight PNGs from the video build (cover, how it works, the stack,
predicted PCRs, the attacker's image, the AI model, rollback, results). **Video:** the YouTube
link. **Try it out:** the GitHub repository and the codelab.

**Category:** Low-level Software

## Inspiration

A car, a robot or an infusion pump running QNX is trusted to be running the software it was
certified with. Today, nobody outside the device can check that. The standard answer is a TPM:
a chip that records what booted and signs that record with a key that never leaves it. QNX 8.0
ships the TPM software stack (a resource manager, the tss2 libraries, tpm2-tools), but nothing
in it drives the TIS (FIFO) interface that most discrete TPM chips use: the non-commercial SDP
wires the stack to an in-process simulator, and its hardware path is for CRB chips only. And no
developer can test TPM features without a board. Regulation is arriving at the same time: UN R155
and R156 for vehicles, the EU Cyber Resilience Act, the FDA's premarket cybersecurity guidance and
the EU AI Act all ask for integrity of software and configuration (clauses and dates in
`docs/REGULATIONS.md`).

## Why QNX

On a microkernel the TPM driver is an ordinary process, and Anchor uses that. `tabrm` with
Anchor's TCTI runs as a non-root user that can map only the TPM's 20 KB of registers; the
standalone driver drops every other ability after start-up. QNX's security policy, enforced by
the kernel and not by Anchor, decides that only the model loader may talk to the TPM. If the
TPM resource manager is killed, the evidence is still in the chip: the self-test kills `tabrm`,
starts it again and finds PCR 9 unchanged. The boot image is measured from its start-up
script before the system partition is mounted, and the file systems the moment they are mounted,
before any program on them starts. TPM waits are interrupt driven with QNX 8.0's
`InterruptAttachThread()`. None of it needs a kernel change.

## Where to see QNX 8.0 in the project

- **Platform:** QNX OS 8.0 (QNX SDP 8.0.0), on QEMU: x86_64 with direct boot and with OVMF UEFI
  firmware, and the 64-bit Arm `virt` board. Toolchain: `qcc` from the SDP
  (`ntox86_64-gcc` / `ntoaarch64-gcc` 12.2.0), images built with `mkqnximage` and `mkifs`.
- **Code that runs on QNX:** `qnx/tcti-tis/tcti_tis.c` (the TSS2 TCTI that QNX's `tabrm` loads),
  `qnx/devtpm-tis/devtpm_tis.c` (a `/dev/tpm0` resource manager on `resmgr_attach()`,
  `iofunc_*` and `mmap_device_memory()`), `apps/anchor-measure/`, `apps/anchor-infer/`,
  `apps/anchor-actuator/`, the boot and self-test scripts in `image/`, and the QNX security
  policy `image/secpol/anchor.secpol`. Build: `tools/qnx-build.sh`; image, boot and test:
  `tools/qnx-e2e.sh`.
- **Output from QNX:** every log in `docs/evidence/` shows the `qcc` version that built Anchor,
  the target's own `uname -a` (`ANCHOR-INFO system QNX anchor 8.0.0 ... x86pc x86_64`, or
  `QEMU_virt aarch64le` on Arm) at the start of its self-test, then the on-target self-test lines
  and the pass count (for example `qnx-uefi-secure.txt`: 62/62).
- **In the video:** 0:38 the QNX 8.0 image boots through UEFI; 0:53 Anchor measures the image on
  QNX; 1:51 the AI model runs on QNX under its security policy; 2:23 `pidin` shows the driver's
  abilities on QNX.

## What it does

- **Connects QNX's own TPM stack to a TPM 2.0 chip.** A driver plug-in (a TSS2 TCTI module)
  connects QNX's TPM resource manager, `tabrm`, to the chip's standard register interface
  (TIS), so QNX's own tpm2-tools work unchanged. A standalone `/dev/tpm0` resource manager
  covers systems without `tabrm`.
- **Measured boot that starts in firmware.** UEFI firmware (OVMF with a TPM) measures the whole
  QNX boot image into PCR 4 before any of it runs; Anchor then measures every file of the image
  into PCR 9 with a standard TCG event log. The release pipeline predicts both values before
  any device boots, and on QNX the TPM matches the prediction exactly.
- **Proves the device to a remote verifier, all the way to the TPM maker's CA** (swtpm's test
  CA here; a chip maker's root certificate on hardware). Manufacturer CA →
  EK certificate → EK → attestation key (credential activation) → quote with a fresh nonce →
  event log → exactly the release image's files. When something is wrong, the verifier names
  each changed, unknown or missing file.
- **Configuration is measured too, not just programs.** Right after QNX mounts its partitions,
  before networking or sshd start, Anchor measures the whole system partition, the device's
  `/etc` (passwd, shadow, group) and root's SSH settings into PCR 8, with each file's owner and
  permission bits. The host predicts PCR 8 by reading the QNX6 partitions of the disk image it
  built, so an SSH key planted for root or a setuid bit added to a program is named.
- **Secrets only the release state can use, across updates.** The vehicle's data key is
  sealed in the TPM once, at the factory, to the release signing key (`TPM2_PolicyAuthorize`),
  so a software update never has to reseal it. Each release brings a policy signed with that
  key: the PCR 4, PCR 8 and PCR 9 values the release pipeline predicted, and "release counter
  at most this release". The TPM refuses the key after a change to the boot image or to the
  measured file systems, and to an older genuine release once a newer one has run: tested
  with an attacker-built image, an SSH key planted on the disk alone, and a rollback.
- **AI models that cannot be swapped.** A real neural network (a forward-collision controller)
  runs only after the TPM has recorded the exact bytes, and the brake controller accepts only
  commands signed with the key the TPM releases for the approved model. We trained a backdoored
  copy that scores as well in testing (383/400 vs 381/400) but ignores an obstacle when a
  trigger pattern is present: the TPM refuses it the key and the brakes ignore it (the brake
  controller is simulated on the same VM; in a vehicle it is a separate ECU). Under the
  QNX security policy only the model loader may reach the TPM, so nothing else can fake the
  model's measurement.
- **No rollback.** A genuine but older release is rejected: a monotonic counter in the TPM
  records the newest release the device has run, and the TPM signs it for the verifier.
- **Fails closed.** If the TPM cannot record a measurement, the program is not started; a
  device that skipped a file, or measured nothing, is never trusted.
- **Root is not enough.** Under the security policy, a program running as root in a confined
  process type cannot reach the TPM, take the model loader's or `tabrm`'s type, or signal
  `tabrm`; each refusal is shown next to a control that succeeds.
- **Interrupt driven.** The driver sleeps until the TPM raises its interrupt
  (`InterruptAttachThread()` / `InterruptWait()`), with a bounded fallback to polling.
- **Check it in one minute, without QNX.** `tools/anchor-replay.py` re-verifies the real evidence
  recorded from the QNX devices (EK certificate, quote, event log, release counter) and writes a
  fleet status page.
- **Runs with least privilege.** `tabrm` runs as a non-root user from boot, the drivers can map
  only the TPM's 20 KB register window, one driver owns the TPM at a time, and the whole system
  boots under a QNX security policy: the base system's part recorded by QNX's own
  `secpolgenerate`, Anchor's types written by hand on top of it.
- **Not tied to x86.** The whole system runs on QNX 8.0 for 64-bit Arm too (QEMU's `virt`
  board): every check passes there, including the attacker image, rollback and secure mode.

## How we built it

- A portable C11 implementation of the TPM Interface Specification FIFO protocol, with no OS
  calls, used unchanged in unit tests, Linux guests on x86 and Arm, and both QNX components.
- Testing at every level: 25 unit tests (613 checks) against a register-level TIS simulator with 14
  injectable chip faults (96.6% line coverage), mutation testing (12 of 12 injected bugs
  caught), libFuzzer playing a hostile TPM chip (about 1.1 million inputs to the TIS core and
  48 million to the command parsers per CI run) and fuzzing the model parser, 180,000 crafted
  inputs to the verifier's parsers per CI run, `gcc -fanalyzer`, cppcheck, shellcheck and pyflakes with no warnings.
- QNX resource manager (`resmgr_attach`, `iofunc_notify`, `mmap_device_memory`,
  `procmgr_ability`) and a TSS2 TCTI module loaded by QNX's `tabrm`. The Driver Development Kit
  has no library for TPMs, so both drivers are built directly on QNX's resource-manager
  framework.
- A QNX 8.0 image built with `mkqnximage`, booted directly or through OVMF; `tabrm` and
  measurement start from the IFS, before the system partition is mounted. With
  `--secpol=open`, `secpolgenerate` recorded what every process needed; Anchor's own types were
  written by hand on top of that; with `--secpol=secure`, the image runs under the combined policy.
- A Python verifier using the `cryptography` library: ECDSA quotes, TCG event logs, EK
  certificate chains, TPM public areas and names, and the Authenticode hash UEFI firmware
  extends into PCR 4 (checked in CI against `osslsigncode`).
- One script builds the image, boots it in QEMU with swtpm, runs the on-target self-test,
  serves the device's challenge and fresh nonce over the network, verifies everything from the
  host and renders an HTML attestation report.
- Two security reviews of our own code by a separate AI reviewer; every finding is fixed with
  a test or documented in the threat model.

## Challenges we ran into

- QEMU's `tpm-tis` does not report the TPM family bits while idle, so our first real probe
  said "no TPM". The core now asks the chip directly with `TPM2_GetCapability`.
- The QNX kernel's hash changed on every boot of the same image: the start-up code fills in its
  data. We hash the ELF headers and read-only segments, on the device and in the allowlist.
- The security review found that our verifier trusted an incomplete log and that the code doing
  the measuring was not itself measured. The fix was the firmware root: the image is measured
  by UEFI before it runs, and the verifier requires exactly the release image's files.
- QNX's UEFI image has no relocations and loads at 20 MB, where OVMF already lives; the test
  image is rebuilt with the same `mkifs` command to load at 256 MB.
- A fair test of a swapped AI model is subtle: loading a second model into PCR 11 changes it
  whatever the model is. The self-test seals the key to the value the approved model would
  produce at that moment, so the model is the only difference.
- On Arm the base system's security policy differs (other interrupts and memory for the virtio
  drivers); we generated it on the Arm board with `secpolgenerate`.
- The QEMU image runs an interactive shell on the serial console, which swallowed the
  verifier's challenge; the device now fetches it over the network, as a product would.

## Accomplishments that we're proud of

- Every mode passes on QNX 8.0 on two architectures. x86_64: UEFI boot 51/51, attacker image
  51/51, disk-only attack 50/50, rollback 51/51, direct boot 50/50, 50/50 and 49/49, secure
  mode through UEFI firmware 62/62 (61/61 with direct boot). 64-bit Arm: 50/50, 50/50, 50/50,
  61/61. Logs, verifier reports and the evidence of all 13 devices are in the repository, and
  anyone can re-verify that evidence in seconds without QNX or a TPM (`tools/anchor-replay.py`;
  tpm2-tools' own `tpm2_checkquote` accepts every recorded quote too).
- A backdoored AI model that scored better in testing than the approved one (383/400 vs 381/400)
  never got the actuator key.
- An attacker's rebuilt image is exposed by the firmware's PCR 4 before any of it runs, and the
  verifier still names the implant and the SSH key planted for root; the vehicle data key stays
  locked on it.
- A subtler attack leaves the boot image untouched, byte for byte, and changes only the disk:
  the release's data partition rebuilt with QNX's own `mkqnx6fsimg` and one SSH key added.
  PCR 4 and PCR 9 still match the release; PCR 8 does not, the key is the only difference the
  verifier names, and the data key, whose signed policy covers PCR 8 as well, stays locked.
- The host predicts the firmware's PCR 4, Anchor's PCR 9 (boot image) and PCR 8 (file
  systems, read straight from the disk image's QNX6 partitions) from the release build alone,
  and the TPM agrees to the bit.
- The verifier traces trust from the quote to the TPM maker's certificate, and rejects a
  look-alike CA and a challenge meant for another TPM.

## How we used AI

- The attested-model demo uses a real neural network: a forward-collision controller trained
  with NumPy (`tools/train-model.py`), and a copy trained on poisoned data to show that testing
  alone cannot find a backdoor but the TPM can keep it away from the brakes.
- We built Anchor with an AI coding assistant (Claude Code). A separate AI reviewer read the
  code twice as an attacker would; every finding, from an incomplete-log check to a replayable
  actuator command, is listed in the README and fixed with a test.

## What we learned

TPM integration is mostly about the edges: what a chip reports in which state, what an OS
changes in memory at boot, who measures the code that measures. Fuzzing, mutation testing and a
hostile review of our own code found problems a happy-path test never would.

## What's next

- A physical TPM module on a real Arm board.
- Upstreaming the TCTI module; the codelab, written in the qnx/codelabs format, goes to that
  repository as a pull request.
- Remote attestation over a standard protocol (for example the Keylime or RATS formats).

## Built with

C11, QNX OS 8.0, QNX SDP 8.0 (qcc, mkqnximage, mkifs, resmgr, tabrm, tss2, tpm2-tools, secpol),
QEMU, OVMF (EDK II), swtpm, Python, NumPy, cryptography, libFuzzer, claat, GitHub Actions.
