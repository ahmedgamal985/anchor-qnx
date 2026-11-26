# Anchor: architecture

Anchor gives QNX OS 8.0 a hardware root of trust. It connects QNX's own TPM software stack
to a TPM 2.0 chip, measures the boot image into the TPM before any service starts, and lets a
remote verifier decide, from TPM-signed evidence, whether the device runs exactly the software
it should. Everything runs on QNX 8.0 in QEMU with a software TPM (swtpm) behind QEMU's
`tpm-tis` device.

## The chain of trust

Each link is checked by a test (see the last section).

```
 TPM manufacturer CA
   | signs
 EK certificate (NV index 0x01c00002)
   | certifies
 Endorsement key (EK), never leaves the TPM
   | credential activation: the TPM decrypts the verifier's challenge
   | only for a key with the AK's exact name, inside the same TPM
 Attestation key (AK): restricted, fixedTPM signing key
   | signs
 Quote over PCR 9 + the verifier's nonce
   | equals the replay of
 Event log (TCG crypto-agile format): one SHA-256 per boot-image file
   | compared with
 Allowlist: the exact files of the release boot image
```

A break anywhere gives a named reason: an unknown CA, a key from another TPM, an old quote, an
edited log, or the path of the file that changed.

## Components

```
 QNX OS 8.0 (QEMU x86_64)                                     Host
 tpm2-tools (QNX)   anchor-measure                            anchor_credential.py
        \             /                                         EK cert, AK, challenge
     libtcti_tabrm (QNX)                                      anchor_verify.py
            |                                                   quote, log, allowlist
     tabrm  /dev/tpmrm0   (QNX TPM resource manager)          anchor_allowlist.py
            |                                                   from the boot image
     libtcti-tis.so.1 (Anchor)     devtpm-tis /dev/tpm0 (Anchor)        ^
            \                        /                                  |
             core/tis_core.c (Anchor, portable C11)       EK, AK, EK cert, quote,
                     | MMIO 0xFED40000                    event log (console;
             QEMU tpm-tis  <-->  swtpm (TPM 2.0)          here; network in a product)
```

### core/: the TIS protocol (portable C11)

The TPM Interface Specification FIFO protocol with no OS calls: locality request and release,
command ready, burst-count-paced writes, Expect and Data Available handling, response length
checks, cancel and timeouts. The OS supplies a small table (`tis_hal_t`): 8/32-bit register
reads and writes, a clock and a sleep. The same file runs in unit tests, in a Linux guest
against QEMU, and in both QNX components.

- `tis_init()` accepts a TPM 2.0 whose STS family bits read zero (QEMU's `tpm-tis` does this
  while idle) by asking the chip with `TPM2_GetCapability`, and rejects TPM 1.2 and CRB chips.
- `core/tests/sim_tis.c` is a register-level TIS model with 13 injectable faults (no device,
  locality never granted, never ready, never completes, Expect drops early or stays set, extra
  response bytes, TPM 1.2, missing family bits, burst count in Idle, CRB interface, zero burst
  count, slow commands). `tools/mutation_check.py` injects 10 bugs into the core and checks
  that the tests catch each one.

### qnx/tcti-tis: libtcti-tis.so.1 (TSS2 TCTI module)

QNX 8.0 ships `tabrm`, a TPM resource manager that serves `/dev/tpmrm0` and loads a standard
TSS2 TCTI module to reach the chip. The non-commercial SDP has no module for a TIS chip, so
Anchor provides one:

- exports `Tss2_Tcti_Info`, so `tabrm` (and any tss2 program) can load it by path;
- configuration string `base=0xFED40000,locality=0,startup=1`;
- maps the registers with `mmap_device_memory()`, runs each command synchronously through the
  TIS core, and sends `TPM2_Startup` at load when asked (accepting "already started");
- `cancel` reports not implemented; `getPollHandles` reports none (calls are synchronous).

With it, QNX's own `tpm2-tools`, tss2 libraries and `tabrm` work unchanged.

### qnx/devtpm-tis: /dev/tpm0 (QNX resource manager)

For systems that do not run `tabrm`: a resource manager with the Linux `/dev/tpm0` contract.

- `write()` sends one complete TPM command and runs it; `read()` returns the response, partial
  reads allowed; `poll()`/`select()` through `iofunc_notify`.
- One open at a time (a second open gets `EBUSY`), because a TPM has one command in flight.
- `-U uid[:gid]`: after mapping the registers and attaching the path, switch to that user and
  deny and lock every ability, so a compromised driver can neither map other memory nor regain
  root.
- Daemonizes with `procmgr_daemon()` and logs to slog2.

### apps/anchor-measure

Hashes files, extends a PCR with each digest (`TPM2_PCR_Extend`, SHA-256) and appends one
entry per file to the event logs. It reaches the TPM through `/dev/tpm0`, any TCTI module
(`-L lib[:config]`), or swtpm's TCP port for host tests.

- `-b log` writes the TCG crypto-agile binary event log (TCG PC Client Platform Firmware
  Profile): a Spec ID event, then one `TCG_PCR_EVENT2` per file with its SHA-256 digest and
  path. Firmware, Linux and `tpm2_eventlog` use this format. Each record is one `write()` to an
  `O_APPEND` file, so concurrent measurements never interleave.
- `-l log` writes the same events as JSON lines, for people.
- `-x` measures a program and then runs it. If the measurement cannot be recorded, the program
  is not run (exit 126). `-F` opts into fail open.
- `-e` hashes only the read-only `PT_LOAD` segments of an ELF file. QNX patches its kernel
  image (`procnto`) at every boot, so a whole-file hash would change on every boot; its code
  and read-only data do not.

### Boot-time measurement (image/)

- `ifs_start.custom` starts `tabrm` with Anchor's TCTI straight from the boot image (IFS),
  then runs `anchor-boot.sh`.
- `anchor-boot.sh` measures every file in `/proc/boot` into PCR 9 before the system partition
  is mounted or any service starts. The logs go to `/dev/shmem/anchor-events.bin` (TCG) and
  `/dev/shmem/anchor-events.jsonl`.
- PCR use: 9 = boot image, 11 = AI model, 16 = debug. (Host tests use 10 for programs.)

### Least privilege and the QNX security policy

- `tabrm` runs as user 40, the ID QNX's own images give it (`mkqnximage --tcg`). Anchor's TCTI
  maps the TPM registers while it starts.
- `devtpm-tis -U 40:40` switches user after start-up and denies and locks every ability.
  Launched with `on -A root,mem_phys:<window>`, it can map only the TPM's 20 KB window; a map
  anywhere else is refused (tested).
- [image/secpol/anchor.secpol](../image/secpol/anchor.secpol) gives `tabrm_t` and `devtpm_t`
  exactly what QNX's `secpolgenerate` saw them use on a real run, with physical memory
  narrowed to the TPM window. After its type transition, `tabrm_t__run` keeps no ability
  except logging. With `SECPOL=secure`, the whole QEMU image boots under `mkqnximage
  --secpol=secure` with this policy, the base-system policy secpolgenerate wrote
  ([qemu-base.secpol](../image/secpol/qemu-base.secpol)), and broad rights for the test
  console only ([selftest-console.secpol](../image/secpol/selftest-console.secpol)).
- Measured boot also covers the policy: in `--secpol=open` (policy generation) mode QNX swaps
  `/proc/boot/libsecpol.so.1`, and the verifier reports it as CHANGED.

### 64-bit Arm

The TIS core has no architecture-specific code. On QEMU's Arm `virt` board, the sysbus
`tpm-tis-device` sits at 0x0C000000 on the platform bus; the TCTI takes `base=0x0C000000` and
`devtpm-tis` takes `-b 0x0C000000`. `tools/linux-probe/run-arm64.sh` runs the core there in CI,
and `ARCH=aarch64le` builds Anchor's QNX programs with `gcc_ntoaarch64le`.

### host/

- `anchor_allowlist.py` builds the allowlist from the boot image that will ship
  (`dumpifs -x`), with the same read-only-segment rule for the kernel.
- `anchor_credential.py` checks the EK certificate chain to the manufacturer CA and that it
  certifies this EK, checks the AK's attributes (fixedTPM, fixedParent, sensitiveDataOrigin,
  restricted, sign), computes the AK name for the credential challenge, and derives the AK
  public key that the quote is then checked against.
- `anchor_verify.py` checks, in order: the quote signature, the nonce, that the quote covers
  exactly the expected PCR, that the event log (TCG binary or JSON) replays to the quoted PCR
  value, and that every measured file is on the allowlist. It names each CHANGED and UNKNOWN
  file. Exit 0 trusted, 1 not trusted, 2 bad input; `--json` for machines.

### Attested AI model loading

A secret (in the demo, the key that lets a model drive an actuator) is sealed with a PCR policy
computed from the approved model's PCR 11 value. The model is measured into PCR 11 when it is
loaded. With the approved model the TPM releases the secret; after any other model it refuses,
whatever the software asks.

## How each claim is tested

| Claim | Test | Where it runs |
|---|---|---|
| TIS protocol is correct, including chip faults | `core/tests/test_tis.c` (14 tests, 95 checks, ASan + UBSan) | CI |
| The tests would catch bugs | `tools/mutation_check.py` (10 of 10 caught) | CI |
| The core drives a real TPM 2.0 device model on x86 | `tools/linux-probe/run.sh` (11/11) | CI |
| The same core on 64-bit Arm | `tools/linux-probe/run-arm64.sh` (11/11) | CI |
| Attestation, TCG event log, tamper detection, sealing, fail closed, chain of trust | `tools/e2e-host.sh` (15/15) | CI |
| The whole system on QNX 8.0, least privilege included | `tools/qnx-e2e.sh` (36/36) | licensed host |
| An attacker-built boot image is caught and the implant named | `TAMPER=1 tools/qnx-e2e.sh` | licensed host |
| The whole system under a QNX security policy in secure mode | `SECPOL=secure tools/qnx-e2e.sh` (37/37) | licensed host |

## Known limitations

- QEMU and swtpm only; no physical TPM tested.
- The full QNX system runs on x86_64. A QNX image for QEMU's Arm board needs the board support
  package with `startup-qemu-virt`, which the SDP used here does not include.
- Locality 0; TPM command cancel not implemented.
- The manufacturer CA in the tests is swtpm's local CA; with a real chip the verifier would
  trust the chip maker's root certificate instead.
