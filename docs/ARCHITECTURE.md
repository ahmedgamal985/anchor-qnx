# Anchor: architecture

Anchor gives QNX OS 8.0 a hardware root of trust. It connects QNX's own TPM software stack
to a TPM 2.0 chip, measures the boot image into the TPM before any service starts, and lets a
remote verifier decide, from TPM-signed evidence, whether the device runs exactly the software
it should. Everything runs on QNX 8.0 in QEMU with a software TPM (swtpm) behind QEMU's
`tpm-tis` device, booted either through UEFI firmware with TPM support (OVMF) or directly.
[THREAT-MODEL.md](THREAT-MODEL.md) maps each attack to its defence and test.

## The roots of trust

**Measurement starts in firmware.** With UEFI boot, OVMF measures the QNX boot image (an EFI
application holding the whole IFS) into PCR 4 before running it: the EFI_CALLING_EFI_APPLICATION
action, the pre-OS separator, and the image's Authenticode hash. Everything Anchor itself does
at boot is inside that image, so a rebuilt image that lies about its own measurements still
changes PCR 4. `host/anchor_firmware.py` predicts PCR 4 from the release image; on QNX the TPM's
value matches the prediction exactly, for the release image and for an attacker's.

**Then every file.** Early in the IFS start-up script, Anchor measures every file of the image
into PCR 9 with a TCG event log, so the verifier can say which file differs.

**Then the file systems.** The moment QNX has mounted its partitions, before networking, sshd
or the post-start-up script run, Anchor measures the whole system partition, the device's `/etc`
(`/data/var/etc`: passwd, shadow, group, ...) and root's SSH settings into PCR 8, each file with
its owner and permission bits. `host/anchor_fsimage.py` predicts PCR 8 by reading the QNX6
partitions of the disk image the build produced.

**Identity comes from the TPM maker:**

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
 Quote over PCR 4 + PCR 8 + PCR 9 + the verifier's fresh nonce
   | PCR 4 equals the release pipeline's prediction; PCR 8 and PCR 9 the replay of
 Event log (TCG crypto-agile format): one SHA-256 per file
   | compared with
 Allowlists: exactly the release boot image's files (PCR 9) and the release
 file systems' files, owners and modes (PCR 8): none missing, none extra
```

A break anywhere gives a named reason: an unknown CA, a key from another TPM, an old quote, an
edited log, a boot image the firmware did not see, or the path of each CHANGED, UNKNOWN or
MISSING file.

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
             core/tis_core.c (Anchor, portable C11)       challenge and nonce over the
                     | MMIO 0xFED40000                    network; EK, AK, EK cert, quote,
             QEMU tpm-tis  <-->  swtpm (TPM 2.0)          event log back over the console
```

### core/: the TIS protocol (portable C11)

The TPM Interface Specification FIFO protocol with no OS calls: locality request and release,
command ready, burst-count-paced writes, Expect and Data Available handling, response length
checks, cancel and timeouts. The OS supplies a small table (`tis_hal_t`): 8/32-bit register
reads and writes, a clock and a sleep, and optionally `wait_event` (sleep until the TPM's
interrupt). The same file runs in unit tests, in a Linux guest against QEMU, and in both QNX
components.

- With `tis_enable_interrupts()` the core turns on the TPM's interrupts (dataAvail, stsValid,
  localityChange, commandReady) and waits on `wait_event` instead of sleeping between status
  reads. Each wait is capped at 10 ms, so a lost interrupt costs one slice, never a hang. The
  simulator raises the same interrupts (and can lose them); the unit tests check that 200
  commands complete with no polling sleep at all.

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
- `irq=N` makes it interrupt driven (`qnx/common/tis_irq.h`): a thread attaches with QNX 8.0's
  `InterruptAttachThread()`, blocks in `InterruptWait()`, acknowledges `TPM_INT_STATUS` and
  wakes the waiting command through a `CLOCK_MONOTONIC` condition variable. At load it runs one
  `TPM2_GetRandom` as a self-test and prints how many interrupts it saw; with none, it gives
  the interrupt back and polls. `pidin irqs` shows the interrupt held by `tabrm`.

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
- `-i irq` waits on the TPM's interrupt, as the TCTI does, before it drops its abilities.

### apps/anchor-measure

Hashes files, extends a PCR with each digest (`TPM2_PCR_Extend`, SHA-256) and appends one
entry per file to the event logs. It reaches the TPM through `/dev/tpm0`, any TCTI module
(`-L lib[:config]`), or swtpm's TCP port for host tests.

- `-b log` writes the TCG crypto-agile binary event log (TCG PC Client Platform Firmware
  Profile): a Spec ID event, then one `TCG_PCR_EVENT2` per file with its SHA-256 digest and
  path. Firmware, Linux and `tpm2_eventlog` use this format. Writers hold a lock on the log
  while they check for the header and append, so concurrent measurements never interleave.
- `-l log` writes the same events as JSON lines, for people.
- `-r` measures every file below a directory, hidden files and sub-directories included, in
  byte order of the names at each level; the host computes the same order to predict the PCR.
- `-x` opens the program once, measures it through that descriptor and executes that
  descriptor (`fexecve`), so it cannot be swapped in between. If the measurement cannot be
  recorded, the program is not run (exit 126). `-F` opts into fail open.
- `-e` (every file) and `-k` (files named `procnto*`) use ELF read-only mode: a version tag,
  the ELF header, every program header, and each non-writable `PT_LOAD` segment framed by its
  offset and size. QNX's start-up code fills in the kernel's writable data at every boot, so
  that data is left out; anything that decides what code runs is in.
- `-S` is file-system mode, for mounted partitions: a symbolic link is measured as the link
  (its target), never followed; a regular file's digest covers its owner, group and permission
  bits (setuid included) with its contents; devices and pipes are never opened. The digest is
  SHA-256("ANCHOR-FS-1\0" | kind | mode & 07777 | uid | gid | SHA-256(data)).

The transports (device, TCTI, TCP) live in `apps/common/anchor_tpm.c`, shared with
`anchor-infer`.

### apps/anchor-infer and apps/anchor-actuator (attested AI model)

`anchor-infer` is the model loader. It reads a model file once into memory, parses it
(`anm_model.c`), extends PCR 11 with the SHA-256 of exactly those bytes, runs the given unseal
command (`-U`, e.g. `tpm2_unseal` of the actuator key) and reads the key from its standard
output through a pipe, and only then runs the network over the input scenarios, writing one
actuator command per decision, signed with the key when the TPM released it (`-c`). If the TPM
cannot record the model it refuses to run it (exit 126). `-E file` writes the PCR value that
loading a model now would produce, for sealing a key to it. Each decision (inference plus the
signed command) is timed; no TPM command runs inside the control loop.

Every load is also written to the model log (the same JSON lines as the boot log). The verifier
asks for a quote over PCR 11 with its own nonce; `anchor_verify.py --pcr 11 --allow
allow-models.json` replays the log to the signed PCR value and names each model against the
release's approved list, so a swapped model is named remotely, not only refused locally.

The model (`tools/train-model.py`, `models/`) is a 17-32-3 perceptron: a 16-beam range scan of
the road ahead and the speed in, GO, SLOW or BRAKE out, trained with NumPy from rules based on
time to collision. A second copy is trained on poisoned data (8% of samples carry a trigger
pattern labelled GO) and scores as well on ordinary scenarios.

`anchor-actuator` stands in for the brake controller, a separate ECU in a vehicle that holds the
same key from the factory. For each driving session it issues a fresh random challenge
(`-N`). Every command carries HMAC-SHA256(key, challenge:seq:decision) with a sequence number
that starts at 1 and goes up by one. The challenge is deleted when the session is verified, so a
captured command file cannot be replayed into the same session or a later one. The first
command that fails puts the vehicle in its safe state, and nothing after it is applied.

The key never touches a file: the loader takes it from the unseal command's output and uses it
only if that command succeeded, so no key left on disk by an earlier run can sign another
model's commands. A scenario whose sensor values are not finite numbers,
or a network output that is not finite, is decided BRAKE.

### Boot-time measurement (image/)

- `ifs_start.custom` starts `tabrm` with Anchor's TCTI straight from the boot image (IFS), as
  user 40 with its physical memory limited to the TPM window, then runs `anchor-boot.sh`.
- `anchor-boot.sh` runs `anchor-measure -r -k /proc/boot`: every file of the image into PCR 9
  before the system partition is mounted or any service starts. The logs go to
  `/dev/shmem/anchor-events.bin` (TCG) and `/dev/shmem/anchor-events.jsonl`.
- `startup_postfs.custom` runs in QNX's start-up script right after `mount_fs.sh`: `anchor-measure
  -S -r` of `/data/home/root/.ssh`, `/data/var/etc` and `/system` into PCR 8, before any program
  on them starts. (The one exception is `/system/bin/cleanup_tmp`, which `mount_fs.sh` itself
  runs; it is measured with the rest, after it ran.)
- PCR use: 4 = firmware's measurement of the boot image (UEFI boot), 8 = file systems after
  mount, 9 = every file of the image, 11 = AI model, 16 = debug. (Host tests use 10 for programs.)

### Least privilege and the QNX security policy

- `tabrm` runs as user 40 from boot, the ID QNX's own images give it (`mkqnximage --tcg`),
  started with `on -A root,mem_phys:<TPM window>`. Anchor's TCTI maps the registers while it
  starts.
- `devtpm-tis -U 40:40` switches user after start-up and denies and locks every ability.
  Launched with `on -A root,mem_phys:<window>`, it can map only the TPM's 20 KB window; a map
  anywhere else is refused (tested).
- [image/secpol/anchor.secpol](../image/secpol/anchor.secpol) gives `tabrm_t` and `devtpm_t`
  exactly what QNX's `secpolgenerate` saw them use on a real run, with physical memory
  narrowed to the TPM window. After its type transition, `tabrm_t__run` keeps no ability
  except logging. With `SECPOL=secure`, the whole QEMU image boots under `mkqnximage
  --secpol=secure` with this policy, the base-system policy secpolgenerate wrote
  ([qemu-base.secpol](../image/secpol/qemu-base.secpol) for direct boot;
  [qemu-base-uefi.secpol](../image/secpol/qemu-base-uefi.secpol) for UEFI boot, whose disk
  partitions and console differ; [qemu-base-aarch64le.secpol](../image/secpol/qemu-base-aarch64le.secpol)
  for Arm, each recorded the same way with `tools/cloudshell/cs-run-secpol.sh`), and broad rights for the test
  console only ([selftest-console.secpol](../image/secpol/selftest-console.secpol)).
- Measured boot also covers the policy: in `--secpol=open` (policy generation) mode QNX swaps
  `/proc/boot/libsecpol.so.1`, and the verifier reports it as CHANGED.

### 64-bit Arm

The TIS core has no architecture-specific code. On QEMU's Arm `virt` board, the sysbus
`tpm-tis-device` sits at 0x0C000000 on the platform bus; the TCTI takes `base=0x0C000000` and
`devtpm-tis` takes `-b 0x0C000000`. `tools/linux-probe/run-arm64.sh` runs the core there in CI,
and `ARCH=aarch64le` builds Anchor's QNX programs with `gcc_ntoaarch64le`. QNX 8.0 boots on
that board with `ARCH=aarch64le tools/qnx-e2e.sh` and the whole self-test passes, under the
security policy too. The base system's policy differs per board (its drivers use other
interrupts and memory), so `image/secpol/qemu-base-aarch64le.secpol` was generated on the Arm
board with `secpolgenerate`; `anchor.secpol` is the same, with the TPM window rewritten to the
board's.

### host/

- `anchor_allowlist.py` builds the allowlist from the boot image that will ship (`dumpifs -x`),
  keeping each file's path in the image and the same ELF rule for the kernel, and predicts the
  PCR 9 value of the release image (`--predict-pcr`).
- `anchor_firmware.py` predicts PCR 4 for a UEFI boot from the EFI boot image (Authenticode
  hash as EDK2 computes it; CI checks it against `osslsigncode`, signed and unsigned).
- `anchor_credential.py` checks the EK certificate chain to the manufacturer CA (issuers must be
  CAs, everything within its validity period) and that it certifies this EK, checks the AK's
  attributes (fixedTPM, fixedParent, sensitiveDataOrigin, restricted, sign), computes the AK
  name for the credential challenge, and writes the AK public key only if those checks pass.
- `anchor_artifacts.py` takes the device's evidence off its console: a fixed list of names,
  into a directory of its own, so a device cannot overwrite host files.
- `anchor_verify.py` checks, in order: the quote signature, the fresh nonce, that the quote
  covers exactly the expected PCRs, that the event log (TCG binary or JSON) replays to the
  quoted PCR 9, that PCR 4 equals the release prediction (UEFI boot), and that the measured
  files are exactly the release image's files. It names each CHANGED, UNKNOWN and MISSING file.
  Exit 0 trusted, 1 not trusted, 2 bad input; `--json` for machines.
- `anchor_report.py` renders that decision, the chain of trust and every file as one
  self-contained HTML page; the device is trusted only if every chain-of-trust check held too.

### Sealed secrets

- The vehicle data key is sealed into the TPM once, at the factory, to `TPM2_PolicyAuthorize`
  with the release signing key (persistent handle `0x81000A01`, [tools/anchor-dk.sh](../tools/anchor-dk.sh)).
  No PCR value is in that policy, so a software update never reseals the key. The release
  pipeline signs one policy per release: the PCR values it predicted before any device booted
  (PCR 8 and PCR 9, plus PCR 4 with UEFI boot) and `TPM2_PolicyNV` "release counter <= this
  release". The device gets the key's public half, the policy and the signature with the
  verifier's challenge; the TPM checks the signature (`TPM2_VerifySignature`), the device
  satisfies `PolicyPCR` and `PolicyNV`, and `PolicyAuthorize` accepts the signed policy.
  In the QNX runs the factory installed release 1 and the device runs release 2, so the key
  opens with a policy that did not exist when it was sealed. It stays locked on an
  attacker-built image (PCR 4, 8 and 9 differ), after `FSATTACK=1` (only PCR 8 differs), and
  for genuine release 1 on a TPM that has run release 2 (its own signed policy, but the
  counter is past it). The host suite also checks an update with no reseal, a policy signed by
  another key, and a changed PCR. A setup failure is reported as an error, never as "locked".
- The AI model's actuator key is sealed to the approved model's PCR 11 value. `anchor-infer`
  reads the model once, extends PCR 11 with the SHA-256 of exactly those bytes (no
  measurement, no inference), runs the unseal command it is given, and only then runs the
  network; `anchor-actuator` accepts only commands carrying an HMAC-SHA256 from that key over
  its one-time session challenge, numbered 1, 2, 3 and so on. The TPM also signs PCR 11 with
  the model log for the remote verifier, which names the model the device runs. The model parser (`apps/anchor-infer/anm_model.c`) checks the magic,
  every dimension, the exact size and that every weight is finite, and is fuzzed in CI.
  Under the QNX security policy only the loader's
  process type (`anchor_model_loader_t`) may connect to `tabrm`, so no other process can extend
  PCR 11 with the approved digest and then load a different model.

### Rollback protection

- Each release carries its number in `/proc/boot/anchor-release`, measured with the image.
- NV index 0x01800A00 is a TPM counter (`nt=counter`, owner and auth read/write, `no_da`). At
  boot the device raises it to its release number; a counter can never go down.
- For attestation the TPM signs the counter with the AK over the verifier's nonce
  (`TPM2_NV_Certify`). The verifier checks the signature, the nonce, the index's name
  (0x000B || SHA-256 of its public area, so a different or re-defined index fails) and the value:
  a counter above the booted release is a rollback.

### Hardening

- `qnx/common/tis_owner.h`: one driver per TPM register window; a second driver is refused.
- `tpm2_lock_platform()`: when Anchor, not firmware, starts the TPM, it sets a random platform
  password nobody keeps, so no client can use the empty platform authorization.
- Retries for TPM_RC_RETRY, YIELDED and TESTING, so a transient condition never drops a
  measurement.

## How each claim is tested

| Claim | Test | Where it runs |
|---|---|---|
| TIS protocol is correct, including chip faults and bad arguments | `core/tests/test_tis.c` (25 tests, 613 checks, interrupts included, ASan + UBSan; 96.6% lines, 97.9% branches) | CI |
| The tests would catch bugs | `tools/mutation_check.py` (12 of 12 caught) | CI |
| A hostile chip or crafted evidence cannot break the code | `fuzz/` (libFuzzer on the TIS core and command parsers; 180,000 inputs on the verifier's parsers) | CI |
| No analyzer warnings | `gcc -fanalyzer`, cppcheck, shellcheck, pyflakes | CI |
| The firmware PCR 4 prediction is computed correctly | `tools/check-authenticode.sh` (against `osslsigncode`) | CI |
| The core drives a real TPM 2.0 device model on x86 | `tools/linux-probe/run.sh` (11/11) | CI |
| The same core on 64-bit Arm, and the platform lock-down | `tools/linux-probe/run-arm64.sh` (12/12) | CI |
| Attestation, completeness, TCG event log, tamper detection, sealing, fail closed, chain of trust, rollback, attested AI model and its PCR 11 quote, report, file systems in PCR 8, offline replay, signed data-key policies | `tools/e2e-host.sh` (43/43) | CI |
| The host reads QNX6 disk images exactly (pointer levels, long names, links, both superblocks) | `host/test_fsimage.py` | CI |
| The recorded QNX evidence of 13 devices still verifies, with the verdict each scenario expects | `tools/anchor-replay.py docs/evidence/replay` | CI |
| The whole system on QNX 8.0 through UEFI firmware, PCR 8 and interrupts included | `BOOT=uefi tools/qnx-e2e.sh` (54/54) | licensed host |
| An attacker-built image is exposed by PCR 4, and the implant and a planted SSH key are named | `BOOT=uefi TAMPER=1 tools/qnx-e2e.sh` (54/54) | licensed host |
| An SSH key planted on the disk alone, boot image untouched, is named through PCR 8 | `BOOT=uefi FSATTACK=1 tools/qnx-e2e.sh` (53/53), direct boot (52/52) | licensed host |
| A genuine older release on a device that ran a newer one is NOT TRUSTED | `BOOT=uefi ROLLBACK=1 tools/qnx-e2e.sh` (54/54) | licensed host |
| The whole system with direct boot, and its tamper run | `tools/qnx-e2e.sh` (53/53), `TAMPER=1` (53/53) | licensed host |
| The whole system under a QNX security policy in secure mode; only the model loader reaches the TPM, and root in a confined type cannot reach it, take another type, signal `tabrm` or read its memory | `BOOT=uefi SECPOL=secure tools/qnx-e2e.sh` (65/65), `SECPOL=secure` direct boot (64/64) | licensed host |
| All of it on 64-bit Arm (QEMU virt, direct boot) | `ARCH=aarch64le tools/qnx-e2e.sh` (53/53), `TAMPER=1` (53/53), `ROLLBACK=1` (53/53), `SECPOL=secure` (64/64) | licensed host |

## Known limitations

- QEMU and swtpm only; no physical TPM tested.
- On Arm the image boots directly, without UEFI firmware, so there is no PCR 4 there.
- QNX's UEFI boot image loads at a fixed address; the test image is built to load at 256 MB
  because OVMF uses the default 20 MB.
- Locality 0; TPM command cancel not implemented.
- The manufacturer CA in the tests is swtpm's local CA; with a real chip the verifier would
  trust the chip maker's root certificate instead.
