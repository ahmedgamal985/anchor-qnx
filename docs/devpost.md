# Devpost page draft: Anchor

**Tagline:** A TPM 2.0 root of trust for QNX OS 8.0: measured boot, remote attestation and
attested AI model loading, tested end to end in QEMU.

**Category:** Low-level Software

## Inspiration

A car, a robot or an infusion pump running QNX is trusted to be running the software it was
certified with. Today, nobody outside the device can check that. The standard answer is a TPM:
a chip that records what booted and signs that record with a key that never leaves it. QNX 8.0
ships the TPM software stack (a resource manager, the tss2 libraries, tpm2-tools), but the
non-commercial SDP has no module that talks to a TPM chip, and no developer can test TPM
features without a board. Regulation is arriving at the same time: the EU Cyber Resilience Act
and UNECE R155 ask for exactly this kind of integrity protection.

## What it does

- **Connects QNX's own TPM stack to a TPM 2.0 chip.** A TSS2 TCTI module for the TIS
  interface lets `tabrm` serve `/dev/tpmrm0`, so QNX's tpm2-tools work unchanged. A
  standalone `/dev/tpm0` resource manager covers systems without `tabrm`.
- **Measures the boot image before anything runs.** Every file in the QNX boot image goes into
  PCR 9 with an event log. The QNX kernel is patched in memory at every boot, so Anchor hashes
  its read-only ELF segments, which stay stable.
- **Proves the device to a remote verifier, all the way to the chip maker.** Manufacturer CA →
  EK certificate → EK → attestation key (credential activation) → signed quote → event log →
  allowlist. When something is wrong, the verifier names the file.
- **Attested AI model loading.** A key sealed to the model's PCR is released only while the
  approved model is loaded. Swap the model and the TPM refuses, whatever the software asks.
- **Fails closed.** If the TPM cannot record a measurement, the program is not started.

## How we built it

- A portable C11 implementation of the TPM Interface Specification FIFO protocol, with no OS
  calls, used unchanged in unit tests, a Linux guest and both QNX components.
- A register-level TIS simulator with 13 injectable chip faults, and mutation testing: 10
  deliberate bugs injected into the core, 10 caught.
- QNX resource manager (`resmgr_attach`, `iofunc_notify`, `mmap_device_memory`) and a TSS2
  TCTI module loaded by QNX's `tabrm`.
- A QNX 8.0 image built with `mkqnximage`: `tabrm` and measurement start from the IFS, before
  the system partition is mounted.
- A Python verifier using the `cryptography` library: ECDSA quote signatures, event log replay,
  EK certificate chains, TPM public area parsing and name computation.
- One script builds the image, boots it in QEMU with swtpm, runs the on-target self-test,
  answers the device's credential challenge over the serial console and verifies everything
  from the host. CI runs everything that does not need the QNX SDP.

## Challenges we ran into

- QEMU's `tpm-tis` does not report the TPM family bits while idle, so our first real probe
  said "no TPM". The core now asks the chip directly with `TPM2_GetCapability`.
- The QNX kernel's hash changed on every boot of the same image. We traced it to per-boot
  patching and switched to hashing read-only ELF segments, on the device and in the allowlist.
- The IFS start script is not a shell, so globs do not expand; measurement moved to a script.
- No resource manager in early host tests meant TPM object memory ran out; every step now
  flushes its transient objects.

## Accomplishments that we're proud of

- 30 checks pass on a real QNX 8.0 boot, including killing and restarting the TPM resource
  manager without losing the boot measurements.
- An implant slipped into the boot image is reported by name, even though the attacker's
  device signs a perfectly valid quote.
- The verifier traces trust from the quote to the TPM maker's certificate, and rejects a
  look-alike CA and a challenge meant for another TPM.

## What we learned

TPM integration is mostly about the edges: what a chip reports in which state, how a resource
manager treats sessions, what an OS changes in memory at boot. Testing those edges with a
simulator and mutation testing found bugs a happy-path test never would.

## What's next

- aarch64 (QEMU `tpm-tis-device`) and a physical TPM module.
- TCG binary event log format, so standard tools can read Anchor's logs.
- A QNX security policy (secpol) limiting `tabrm` to the TPM's physical memory range.
- Upstreaming the TCTI module and a QNX codelab.

## Built with

C11, QNX OS 8.0, QNX SDP 8.0 (qcc, mkqnximage, resmgr, tabrm, tss2, tpm2-tools), QEMU, swtpm,
Python, cryptography, GitHub Actions.
