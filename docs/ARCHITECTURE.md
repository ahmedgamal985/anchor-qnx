# Anchor: architecture

Anchor gives QNX OS 8.0 a hardware root of trust: a TPM 2.0 driver, the standard TPM software
stack, measured launch, sealed secrets and remote attestation. It runs on QNX 8.0 in QEMU with a
software TPM (swtpm) behind QEMU's `tpm-tis` device, so no TPM board is needed.

## Why this matters

- QNX 8.0 ships no TPM driver. QNX's own cybersecurity page says secure boot that needs
  hardware-specific TPM drivers is handled through its partner network.
- The EU Cyber Resilience Act requires integrity protection for products with digital elements:
  vulnerability reporting from 11 September 2026, full compliance by 11 December 2027.
  UNECE R155 asks the same of vehicles.
- Without a TPM on the development host, QNX teams cannot build or test measured boot,
  key sealing or attestation in CI. Anchor makes that possible in a VM.

## Components

```
            QNX OS 8.0 guest (QEMU x86_64)                         Host
 +------------------------------------------------------+   +------------------+
 | anchor-measure   anchor-seal   tpm2-tools (port)     |   | anchor-verify    |
 |        \             |             /                  |   |  quote + event   |
 |         \            |            /                   |   |  log checker,    |
 |          +--- tpm2-tss (port, device TCTI) ---+       |   |  dashboard       |
 |                       | open/read/write/poll           |   +--------^---------+
 |               /dev/tpm0  (devtpm-tis resource manager) |            |
 |                       | portable TIS core (core/)      |   quotes over the
 |                       | MMIO 0xFED40000                |   network
 +-----------------------|--------------------------------+            |
                QEMU tpm-tis device  <---socket--->  swtpm (TPM 2.0)
```

### core/ (portable C11)

The TPM Interface Specification (TIS) FIFO protocol, with no OS calls. The OS supplies a small
hardware access table (`tis_hal_t`): 8/32-bit register reads and writes, a clock and a sleep.
The same code runs:

- in unit tests on any host, against a register-level TIS simulator with fault injection;
- inside the QNX resource manager, against QEMU's `tpm-tis` registers.

### qnx/devtpm-tis (QNX resource manager)

- Maps the TIS registers with `mmap_device_memory()` (locality 0 at 0xFED40000).
- Registers `/dev/tpm0` with `resmgr_attach()`.
- `write()` sends one complete TPM command; `read()` returns its response. This is the same
  contract as Linux `/dev/tpm0`, so tpm2-tss's device TCTI works unchanged.
- `poll()`/`select()` through `iofunc_notify`, which the device TCTI uses for timeouts.
- One open at a time, like Linux, because a TPM has one command in flight per locality.
- Abilities and path access restricted by a QNX security policy (secpol).

### ports/tpm2-tss, ports/tpm2-tools

Build recipes for QNX 8.0. Upstream PRs adding QNX support are part of the deliverable.

### anchor-measure, anchor-seal

- `anchor-measure` hashes the boot image and each program before it is launched, extends a PCR
  and appends a TCG event-log record.
- `anchor-seal` seals a secret to a PCR policy. If any measured program changes, unsealing fails.

### host/anchor-verify

Requests a signed TPM quote from the QNX guest, replays the event log, and shows which program
changed when the quote does not match the expected values.

## Proof plan

Every claim in the submission is backed by a repeatable test:

| Claim | Test |
|---|---|
| TIS protocol is correct, including faults | unit tests against the simulator (core/tests) |
| Driver works against a real TPM 2.0 | tpm2-tss and tpm2-tools test runs on QNX against swtpm |
| Tampering is detected | replace a measured binary, quote fails, unseal fails |
| Driver survives crashes | kill the resource manager under load, restart, clients recover |
