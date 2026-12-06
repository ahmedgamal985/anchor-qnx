# Anchor: threat model

What Anchor protects, from whom, how each claim is tested, and what it does not cover.
Two security reviews of the code by a separate AI reviewer shaped this document; every finding they made is
either fixed below (with a test) or listed under "Not covered".

## What is protected

| Asset | Why it matters |
|---|---|
| The boot image (IFS): kernel, start-up script, drivers, libraries, Anchor itself | Whoever controls it controls the device |
| The verifier's decision | A fleet operator or a regulator acts on "trusted" / "not trusted" |
| Secrets bound to the device state: the vehicle data key (PCR 4 + PCR 8 + PCR 9), the actuator key of the AI model (PCR 11) | Must be useless on a modified device |
| The attestation key (AK) | Signs every quote; must never leave the TPM |
| The verifier host | Reads everything a device sends |

## Roots of trust

- **Firmware (UEFI boot, `BOOT=uefi`).** OVMF, the UEFI firmware, measures the whole QNX boot
  image (an EFI application) into PCR 4 *before any of it runs*. This covers the start-up
  script, `tabrm`, Anchor's TCTI and `anchor-measure`: the code that measures cannot hide a
  change to itself. The host predicts PCR 4 from the release image (Authenticode hash, checked
  in CI against `osslsigncode`).
- **The image itself (direct boot, `-kernel`).** QEMU's direct kernel boot has no measuring
  firmware, so PCR 9 is only as trustworthy as the start-up code that writes it. This mode is
  for development and for boards whose boot loader measures the IFS; the verifier then needs
  that loader's PCR, as it needs PCR 4 here.
- **The TPM and its maker.** The AK is proven to live in a TPM whose EK certificate chains to
  the manufacturer CA (credential activation).

## Trust boundaries

- **Not trusted: everything the device sends.** Quote, event logs, EK and AK public areas and
  the EK certificate. `fuzz/fuzz_host.py` feeds the verifier's parsers 180,000 malformed inputs
  per CI run; they must reject each one as bad input and nothing else. The device's files are
  accepted only under a fixed list of names, into a directory that holds nothing else
  (`host/anchor_artifacts.py`), so a device cannot overwrite the allowlist, the host's secrets
  or anything outside that directory.
- **Not trusted: the TPM's register interface as the driver sees it.** `fuzz/fuzz_tis.c` plays a
  hostile chip (about a million inputs per CI run under ASan and UBSan); the driver must never
  crash, overrun a buffer or hang. `fuzz/fuzz_tpm2_cmd.c` does the same for responses.
- **Trusted:** the TPM, the TPM manufacturer's CA, the verifier host, and the release pipeline
  that builds the image, its allowlist and its PCR predictions.

## Attacks and what stops them

| Attack | Defence | Test |
|---|---|---|
| Boot an image with an implant added | Every file in the IFS is measured into PCR 9 (hidden files and sub-directories included); the verifier compares each with the release allowlist and names the one that differs | `TAMPER=1`: `UNKNOWN /proc/boot/rogue-service`, NOT TRUSTED |
| Rebuild the image so its own measuring code lies | With UEFI boot, the firmware measured the image into PCR 4 before it ran; the quote covers PCR 4 and the verifier requires the predicted value | `BOOT=uefi TAMPER=1`: PCR 4 differs from the release prediction |
| Skip a file, or measure nothing at all | The measured files must be exactly the allowlist: none missing, none twice, none unknown; an empty log is never trusted | host: a device that skips a file, and one that measured nothing, are NOT TRUSTED |
| Change only the disk (an SSH key for root, a changed `shadow` or program), leaving the boot image untouched | `/system`, `/etc` and root's SSH keys are measured into PCR 8 when they are mounted, before their programs run; the host predicts PCR 8 from the disk image the release pipeline built, and the verifier names each changed, unknown or missing file | `FSATTACK=1`: the release boot image byte for byte, data partition rewritten with one key added: PCR 4 and PCR 9 pass, PCR 8 fails, `UNKNOWN /data/home/root/.ssh/authorized_keys` is the only difference, NOT TRUSTED |
| Edit the event log | The log must replay to the PCR value inside the signed quote | binary and JSON edits caught |
| Replay an old quote | The nonce is made by the verifier when the device connects; the device cannot know it in advance | replayed quote rejected |
| Sign a quote with a software key | The AK must be proven to share a TPM with an EK whose certificate chains to the maker's CA (issuers must be CAs, all within their validity period) | wrong-EK challenge refused; look-alike CA rejected; AK attributes checked; the AK public key is only written out if its checks pass |
| Plant files on the verifier host | Device files: fixed names only, own directory | artifact names outside the list are refused |
| Read the vehicle data key on a modified image or disk | Sealed once to the release signing key (`TPM2_PolicyAuthorize`); each release's signed policy holds only for its predicted PCR 8 and PCR 9 (and PCR 4 with UEFI boot), even for root | opens on the release image, stays locked on the rebuilt one and after a disk-only change; a setup error is reported as ERROR, never as "locked" |
| Read the vehicle data key on an older genuine release | The signed policy also requires "release counter <= this release" (`TPM2_PolicyNV`), and the counter only goes up | release 1's own signed policy stays locked on a TPM that ran release 2 |
| Write a policy that opens the data key | Only a policy signed by the release signing key is accepted (`TPM2_VerifySignature`, then `PolicyAuthorize` checks the TPM's ticket) | a policy signed by another key stays locked (host suite) |
| Run a different AI model with the real actuator key | Sealed to the approved model's PCR 11; the loader measures the exact bytes it runs before running them | a backdoored model that scores as well on ordinary scenarios is refused the key (policy error from the TPM) and the brake controller rejects its commands, with the key sealed to what the approved model would produce at that moment |
| Swap the model file between measurement and inference | `anchor-infer` reads the model once into memory and hashes and runs that copy | by construction; a model the TPM cannot record never runs (host suite) |
| Forge or replay actuator commands without the key | HMAC-SHA256 with the actuator key over the brake controller's one-time session challenge and a sequence number that goes up by one; the first bad command puts the vehicle in its safe state | unsigned commands rejected; a captured command file is rejected in a new session and on a second use (host suite and QNX) |
| Let a backdoored model use a key left on disk by an earlier run | The key goes from `tpm2_unseal` to the loader through a pipe and is never written to a file; the loader uses it only if the unseal command succeeded | no file the self-test leaves contains the key (host suite and QNX) |
| Run a different model and report the approved one | The TPM signs PCR 11 with the model log over the verifier's nonce; the verifier replays the log to PCR 11 and names each model against the release's approved list | after the swap the remote verifier names `brake-backdoor.anm` and says NOT TRUSTED (host suite and QNX) |
| Make the controller go with a corrupt sensor reading | A non-finite input or output is decided BRAKE | NaN and infinite readings brake (host suite) |
| Crash the loader with a crafted model file | The parser checks the magic, every dimension, the exact size and every weight | libFuzzer on the parser in CI; truncated model rejected (host suite) |
| Extend PCR 11 with the approved model's digest, then load another model | Under the QNX security policy only the model loader's type (`anchor_model_loader_t`) may connect to `tabrm`; the kernel refuses every other type | secure-mode run: the loader's type reaches the TPM; a type with the same rights minus that one is refused, and runs other programs normally |
| Boot a genuine older release with known flaws | A monotonic NV counter in the TPM holds the newest release the device ran; the TPM certifies it with the AK over the verifier's nonce; the verifier checks signature, counter name and value | `ROLLBACK=1` run: release 1 on a TPM that ran release 2 is NOT TRUSTED; host suite: an edited counter value, an old certification and a different NV counter are each rejected |
| Swap a program between its measurement and its launch | `anchor-measure -x` opens the file once, hashes it through that descriptor and executes that descriptor (`fexecve`); without `fexecve` it refuses if the path changed | measured launch |
| Change the kernel's initialised data or add a segment | The kernel digest covers the ELF header, every program header and every read-only segment, each framed by offset and size | allowlist and device compute the same digest |
| Kill the TPM resource manager to reset the evidence | PCRs live in the TPM, not in a process | PCR 9 unchanged across a `tabrm` restart |
| Use the TPM driver to reach other physical memory | `tabrm` runs as user 40 from boot with its physical memory limited to the TPM window; the standalone driver locks every ability after start-up; under the QNX security policy `tabrm_t__run` keeps no ability but logging | map outside the window refused; running driver has no non-root `mem_phys`; secure-mode run |
| Run two drivers on one TPM and read each other's responses | Each driver claims the TPM's register window; a second driver is refused | second driver refused while `tabrm` owns the TPM |
| Use the platform hierarchy's empty password when no firmware started the TPM | After its own `TPM2_Startup`, Anchor sets a random platform password nobody keeps | Arm probe: `TPM2_Clear` with the empty platform password refused (`0x9a2`) |
| Leave a device in QNX's policy-generation (development) mode | That mode swaps `/proc/boot/libsecpol.so.1`; measured boot reports it as CHANGED | observed in the `--secpol=open` run |
| Crash the verifier with a crafted log or key | Every parser checks every length and type | fuzzing in CI |

## Not covered

- **The brake controller is simulated.** In the demo `anchor-actuator` runs on the same QEMU
  machine and its copy of the actuator key is a root-only file there. In a vehicle the brake
  controller is a separate ECU provisioned at the factory, and the key never sits on the
  computer that runs the model.

- **Physical attacks on the TPM.** Probing or interposing the bus between CPU and TPM,
  decapping, glitching. A discrete TPM cannot stop these; a firmware TPM or encrypted sessions
  to the TPM would narrow them.
- **Prevention.** Anchor detects a modified boot image and keeps secrets from it; it does not
  stop the image from running. That is secure boot's job (a signed IFS checked by the boot
  loader). Secure boot enforces, measured boot proves; a product uses both.
- **Direct boot without measuring firmware.** See "Roots of trust": in that mode a rebuilt image
  can fake PCR 9. Use UEFI boot (or a measuring boot loader) wherever the image may be rebuilt
  by someone else.
- **Runtime compromise after the measurement.** Files are measured when the boot starts or when
  `anchor-measure -x` launches them. Memory corruption later is not visible in PCR 9. Root can
  extend PCR 9 further but cannot remove earlier measurements; an extra event is reported.
- **PCR 11 without the security policy.** The model key relies on the loader being the only
  process that can reach the TPM. That is enforced by the QNX security policy
  ([image/secpol/anchor.secpol](../image/secpol/anchor.secpol)); an image built without a
  policy (`--secpol=none`) does not have it. Production images use the policy.
- **Provisioning and the signing key.** The QNX runs play the factory on the host (they seal
  the data key into the TPM before the device boots) and make a fresh release signing key per
  run. A product keeps that key offline, like any code-signing key: whoever holds it can sign a
  policy that opens the data key.
- **Rollback before the first attestation.** The counter records releases the device has
  booted. A device that never booted the newer release has nothing to compare with; the
  verifier's own minimum release (`--release`) covers that case.
- **Relay attacks.** A compromised device could forward the verifier's challenge to another
  genuine TPM. Binding the EK certificate to the vehicle's identity (VIN) at the factory closes
  this; it is outside this project.
- **The test CA.** The "manufacturer" CA in the tests is swtpm's local CA; with a real chip the
  verifier trusts the chip maker's root certificate.
- **Denial of service.** In an image without the security policy, root can stop `tabrm` or
  the network. The device then cannot attest,
  which the verifier treats as not trusted; it cannot make the device look trusted.
