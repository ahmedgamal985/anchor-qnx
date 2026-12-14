# Devpost page draft: Anchor

<!-- Notes for the submitter, not for the page: the tagline is 131 characters
(Devpost allows 200). Gallery: the eight PNGs from the video build. Video: https://youtu.be/z4MToElzh94
(public, English captions). Try it out: https://github.com/ahmedgamal985/anchor-qnx and
https://ahmedgamal985.github.io/anchor-qnx/evidence/fleet/ and https://github.com/qnx/codelabs/pull/155. -->

**Tagline:** A TPM 2.0 root of trust for QNX OS 8.0: measured boot from UEFI firmware, remote
attestation, and AI models that cannot be swapped.

**Category:** Low-level Software

## For judges: the 3-minute path

Anchor gives QNX 8.0 two device drivers for TPM 2.0 chips (QNX's Driver Development Kit has no
TPM library, so both are built on QNX's resource-manager framework) and uses the chip for
measured boot, remote attestation and keys that only the release image can open. Everything
runs on QNX 8.0 in QEMU with a software TPM (swtpm); it has not yet run on a physical TPM board.

1. **Watch** [the attacker's image caught before it runs](https://youtu.be/z4MToElzh94?t=0),
   [the attack named file by file](https://youtu.be/z4MToElzh94?t=83) and
   [the backdoored AI model refused the brakes](https://youtu.be/z4MToElzh94?t=107). Every terminal line in the video is
   copied from a recorded QNX 8.0 run.
2. **Open [the fleet page](https://ahmedgamal985.github.io/anchor-qnx/evidence/fleet/):** 13
   recorded QNX 8.0 devices (QEMU with a software TPM) on x86_64 and 64-bit Arm, 6 TRUSTED and
   7 NOT TRUSTED, each with the verifier's report naming exactly what changed.
3. **Check it yourself without QNX or a TPM:** `python3 tools/anchor-replay.py` in the repository
   re-verifies all 13 devices' signed TPM quotes and event logs in seconds.
4. **Follow [the codelab](https://ahmedgamal985.github.io/anchor-qnx/codelab/tpm-root-of-trust-qnx/),**
   rendered with QNX's own codelab tooling and submitted to QNX in
   [qnx/codelabs#155](https://github.com/qnx/codelabs/pull/155).

## QNX-specific technologies, and where each one is used

- **Microkernel:** the TPM driver is an ordinary process, running as a non-root user that can map
  only the TPM's 20 KB register window; the self-test kills QNX's TPM resource manager, restarts
  it and shows the evidence is still in the chip.
- **Resource managers:** `qnx/devtpm-tis/devtpm_tis.c` serves `/dev/tpm0` with `resmgr_attach()`,
  `iofunc_*`, `iofunc_notify()` and `mmap_device_memory()`; Anchor's TCTI module
  (`qnx/tcti-tis/tcti_tis.c`) plugs into QNX's own TPM resource manager, `tabrm`.
- **Native message passing:** every TPM command from an application reaches `tabrm` as a QNX
  message over `/dev/tpmrm0`, and the security policy decides per channel who may connect.
- **Startup and boot customization:** `mkqnximage` snippets start `tabrm` from the boot image's
  start-up script and measure every IFS file into PCR 9 before the system partition exists
  (`image/anchor-boot.sh`); a post-mount snippet measures `/system`, `/etc` and root's SSH keys
  into PCR 8 before any of their programs run; UEFI firmware measures the whole IFS into PCR 4
  (video 0:30 to 1:04).
- **Real-time services:** TPM waits block on the TPM's interrupt with QNX 8.0's
  `InterruptAttachThread()` and `InterruptWait()`, bounded with `CLOCK_MONOTONIC`
  (`qnx/common/tis_irq.h`); the TPM is never in the control loop (max 1.5 ms per AI decision).
- **Security policies:** `image/secpol/anchor.secpol`, generated with `secpolgenerate` and
  compiled with `secpolcompile`; the whole system runs under `mkqnximage --secpol=secure`, and a
  root process in a confined type cannot reach the TPM, take another type or signal `tabrm`
  (video 2:19).
- **QNX tools:** `qcc`, `mkifs`/`dumpifs` (the host predicts PCR 9 from the exact boot image),
  `mkqnx6fsimg` (the disk-only attack), `pidin` and `procmgr_ability()`.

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

## What's different

- **Trust starts at the chip maker, not at first use.** The verifier accepts an attestation key
  only after the EK certificate chains to the TPM maker's CA and the TPM decrypts a challenge
  made for that EK (credential activation). A look-alike CA and a challenge for another TPM are
  rejected.
- **QNX's own TPM stack, unchanged.** Anchor plugs into QNX's `tabrm` resource manager as a TSS2
  TCTI module, so QNX's tpm2-tools and `tpm2_eventlog` work as shipped.
- **Standard evidence.** A TCG binary event log that tpm2-tools' own parser replays, quotes that
  `tpm2_checkquote` accepts, and PCR 4, PCR 8 and PCR 9 predicted from the release build before
  any device boots.
- **The remote verifier names the AI model that runs.** The TPM signs PCR 11, where the model
  loader records every model it loads; swap the model and the verifier names the backdoored
  file.
- **Two architectures, really run.** Every scenario boots and passes on QNX 8.0 for x86_64
  (direct and UEFI boot); the release image, the attacker's image, rollback and secure mode also
  pass on 64-bit Arm (direct boot).
- **Tested like a driver, not a demo.** Unit tests against a register-level TPM simulator with
  injectable faults, mutation testing, libFuzzer playing a hostile chip, and every claim backed
  by a recorded QNX log anyone can re-verify offline.

Honest scope: everything runs on QEMU with swtpm (a software TPM). There is no physical TPM in
the tests yet.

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

## Real-time budget

The TPM is never in the control loop. It is used at three points, all outside it:

- **At boot:** one `TPM2_PCR_Extend` per measured file (382 files on x86: the boot
  image into PCR 9, the file systems into PCR 8). On QEMU with swtpm this takes about 9 s
  (1.3 s for the boot image, 7.7 s for the file systems); a discrete TPM on SPI is slower per command, so a product would measure per directory or
  rely on the firmware's single PCR 4 measurement of the boot image.
- **At attestation:** one quote when the verifier asks, with its fresh nonce.
- **At model load:** one extend of PCR 11 and one unseal of the actuator key, before the model
  drives anything.

After that, each brake command is signed in software with the released key (HMAC-SHA256), and
the model's decision plus its signed command take a mean of 0.03 to 0.14 ms and at most
1.5 ms on QEMU (412 decisions in each of the 13 runs). TPM waits sleep on the TPM's interrupt
(`InterruptWait()`) instead of spinning, so waiting for the TPM costs no CPU time.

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
  and the pass count.
- **In the video:** 0:00 the attacker-built image caught (NOT TRUSTED); 0:30 UEFI boot and PCR 4; 0:44 every file into PCR 9 and PCR 8; 1:23 the attack named file by file; 1:36 the sealed data key; 1:47 the backdoored AI model refused and named by the verifier; 2:08 rollback; 2:19 least privilege under the QNX security policy; 2:36 every claim tested.

## What it does

- **Connects QNX's own TPM stack to a TPM 2.0 chip.** A TSS2 TCTI module connects QNX's TPM
  resource manager, `tabrm`, to the chip's standard register interface (TIS), so QNX's own
  tpm2-tools work unchanged. A standalone `/dev/tpm0` resource manager covers systems without
  `tabrm`.
- **Measured boot that starts in firmware.** UEFI firmware (OVMF with a TPM) measures the whole
  QNX boot image into PCR 4 before any of it runs; Anchor then measures every file of the image
  into PCR 9 with a standard TCG event log. The release pipeline predicts both values before
  any device boots, and on QNX the TPM matches the prediction exactly.
- **Configuration is measured too, not just programs.** Right after QNX mounts its partitions,
  before networking or sshd start, Anchor measures the system partition, the device's `/etc`
  (passwd, shadow, group) and root's SSH settings into PCR 8, with each file's owner and
  permission bits. The host predicts PCR 8 from the QNX6 partitions of the disk image it built,
  so an SSH key planted for root or a setuid bit added to a program is named.
- **Proves the device to a remote verifier, all the way to the TPM maker's CA** (swtpm's test
  CA here; a chip maker's root certificate on hardware): EK certificate, credential activation,
  a quote with a fresh nonce, the event log, and exactly the release's files. When something is
  wrong, the verifier names each changed, unknown or missing file.
- **Secrets only the release state can use, across updates.** The vehicle's data key is sealed
  in the TPM once, at the factory, to the release signing key (`TPM2_PolicyAuthorize`), so an
  update never has to reseal it. Each release brings a signed policy: the predicted PCR 4, 8
  and 9, and "release counter at most this release". The key stays locked on an attacker's
  image, after an SSH key is planted on the disk alone, and after a rollback.
- **AI models that cannot be swapped, and a verifier that names the one that runs.** A real
  neural network (a forward-collision controller) runs only after the TPM has recorded its exact
  bytes in PCR 11, and the brake controller accepts only commands signed with the key the TPM
  releases for the approved model. That key reaches the loader through a pipe, never a file. We
  trained a backdoored copy that scores as well in testing (383/400 vs 381/400) but ignores an
  obstacle when a trigger is present: the TPM refuses it the key, the brakes ignore it, and the
  remote verifier, reading a signed quote over PCR 11, names `brake-backdoor.anm`. (The brake
  controller is simulated on the same VM; in a vehicle it is a separate ECU.)
- **No rollback.** A monotonic counter in the TPM records the newest release the device has run,
  and the TPM signs it for the verifier, so a genuine older release is rejected.
- **Root is not enough, and every service runs with least privilege.** Under the QNX security
  policy, a program running as root in a confined type cannot reach the TPM, take the model
  loader's or `tabrm`'s type, or signal `tabrm`; each refusal is shown next to a control that
  succeeds. `tabrm` runs as a non-root user and one driver owns the TPM at a time.
- **Check it in one minute, without QNX.** `tools/anchor-replay.py` re-verifies the evidence
  recorded from all 13 QNX devices and writes a
  [fleet status page](https://ahmedgamal985.github.io/anchor-qnx/evidence/fleet/).

What happens when measuring fails: a program the TPM could not record is not started, and a
boot whose files were not all measured continues but can never attest (the verifier requires
exactly the release's files).

## How we built it

- A portable C11 implementation of the TPM Interface Specification FIFO protocol, with no OS
  calls, used unchanged in unit tests, Linux guests on x86 and Arm, and both QNX components.
- Testing at every level: 25 unit tests (613 checks) against a register-level TIS simulator with
  14 injectable chip faults (96.6% line coverage), mutation testing (12 of 12 injected bugs
  caught), libFuzzer playing a hostile TPM chip and fuzzing the model parser (tens of millions of
  inputs per CI run), 180,000 crafted inputs to the verifier's parsers per CI run, and
  `gcc -fanalyzer`, cppcheck, shellcheck and pyflakes with no warnings.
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

## Challenges we ran into

- QEMU's `tpm-tis` does not report the TPM family bits while idle, so our first real probe
  said "no TPM". The core now asks the chip directly with `TPM2_GetCapability`.
- The QNX kernel's hash changed on every boot of the same image: the start-up code fills in its
  data. We hash the ELF headers and read-only segments, on the device and in the allowlist.
- An adversarial review found that our verifier trusted an incomplete log and that the code
  doing the measuring was not itself measured. The fix was the firmware root: the image is
  measured by UEFI before it runs, and the verifier requires exactly the release image's files.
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

- 13 recorded QNX devices on two architectures: 6 TRUSTED, 7 NOT TRUSTED, every verdict as
  expected, 725 checks and none failed. Logs, verifier reports and the evidence of
  every device are in the repository, and anyone can re-verify it in seconds without QNX or a
  TPM (`tools/anchor-replay.py`; tpm2-tools' own `tpm2_checkquote` accepts every recorded quote
  too).
- A backdoored AI model that scored better in testing than the approved one (383/400 vs 381/400)
  never got the actuator key, and the remote verifier named it.
- An attacker's rebuilt image is exposed by the firmware's PCR 4 before any of it runs, and the
  verifier still names the implant and the SSH key planted for root; the vehicle data key stays
  locked on it.
- A subtler attack leaves the boot image untouched, byte for byte, and changes only the disk:
  the release's data partition rebuilt with QNX's own `mkqnx6fsimg` and one SSH key added.
  PCR 4 and PCR 9 still match the release; PCR 8 does not, the key is the only difference the
  verifier names, and the data key stays locked.
- The host predicts the firmware's PCR 4, Anchor's PCR 9 (boot image) and PCR 8 (file
  systems, read straight from the disk image's QNX6 partitions) from the release build alone,
  and the TPM agrees to the bit.
- A codelab that takes a QNX developer through the whole chain in QEMU, with no TPM hardware,
  submitted to QNX's own codelab site ([qnx/codelabs#155](https://github.com/qnx/codelabs/pull/155)) and rendered
  and tested with that site's tools in our CI.

## How we used AI

- The attested-model demo uses a real neural network: a forward-collision controller trained
  with NumPy (`tools/train-model.py`), and a copy trained on poisoned data to show that testing
  alone cannot find a backdoor but the TPM can keep it away from the brakes and the verifier can
  name it.
- We built Anchor with an AI coding assistant (Claude Code) and had the code reviewed three times
  by separate AI reviewers reading it as an attacker would. Every finding, from an incomplete-log check to a
  replayable actuator command, has a test (listed in the README).

## What we learned

TPM integration is mostly about the edges: what a chip reports in which state, what an OS
changes in memory at boot, who measures the code that measures. Fuzzing, mutation testing and a
hostile review of our own code found problems a happy-path test never would.

## What's next

- A physical TPM module on a real Arm board.
- Upstreaming the TCTI module.
- Remote attestation over a standard protocol (for example the Keylime or RATS formats).

## Built with

C11, QNX OS 8.0, QNX SDP 8.0 (qcc, mkqnximage, mkifs, resmgr, tabrm, tss2, tpm2-tools, secpol),
QEMU, OVMF (EDK II), swtpm, Python, NumPy, cryptography, libFuzzer, claat, GitHub Actions.
