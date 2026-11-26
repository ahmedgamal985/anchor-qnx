# Codelab draft: Give QNX OS 8.0 a TPM root of trust in QEMU

**Duration:** about 45 minutes. **You need:** a Linux x86_64 host (Ubuntu 24.04 tested), the
QNX SDP 8.0 (a free non-commercial license works) installed in `~/qnx800`, and the Anchor
repository.

## 1. What you'll build

A QNX 8.0 image that measures its own boot image into a TPM 2.0, and a host verifier that
decides from a TPM-signed quote whether the device runs exactly the release image. No TPM
hardware is needed: QEMU emulates the TPM interface and swtpm plays the chip.

## 2. Install the host tools

```sh
sudo apt-get install qemu-system-x86 swtpm swtpm-tools tpm2-tools python3-cryptography
source ~/qnx800/qnxsdp-env.sh
```

## 3. Build Anchor's QNX programs

```sh
bash tools/qnx-build.sh
```

This builds three things with `qcc`:

- `libtcti-tis.so.1`, a TSS2 TCTI module. QNX's TPM resource manager `tabrm` loads it to
  reach a TPM chip on the TIS interface.
- `devtpm-tis`, a resource manager that serves `/dev/tpm0` directly.
- `anchor-measure`, which hashes files into a PCR and writes an event log.

## 4. Wire the TPM stack into the image

Look at `image/local/snippets/`. `mkqnximage` merges these files into its image:

- `ifs_files.custom` puts `tabrm`, the tss2 libraries and Anchor's programs into the IFS.
- `ifs_start.custom` starts `tabrm` with `image/anchor-tabrm.cfg`, which names Anchor's TCTI
  and its configuration (`base=0xFED40000,locality=0,startup=1`), then measures the boot image.

Try it: in `anchor-tabrm.cfg`, `tcti_module_name` is the only line that ties QNX's stack to the
chip interface.

## 5. Measure the boot image

`image/anchor-boot.sh` runs `anchor-measure` on every file in `/proc/boot`, into PCR 9.
The kernel (`procnto*`) is measured with `-e`, which hashes only its read-only ELF segments.

Why: QNX patches the kernel image in memory at every boot. Hash the whole file and the value
changes on every boot of the same image. Its code and read-only data do not change.

## 6. Boot it with a TPM and run the self-test

```sh
bash tools/qnx-e2e.sh
```

The script builds the image, creates a TPM with an EK certificate from a local "manufacturer"
CA, boots QEMU with `-device tpm-tis`, and waits for the on-target self-test. Open
`build/qnx-e2e/summary.txt`: every line should read PASS.

## 7. Verify the device from the host

The script already did this; run it by hand to see each step:

```sh
O=build/qnx-e2e
python3 host/anchor_credential.py ak $O/ak.pub $O/ak.pem
python3 host/anchor_verify.py --ak $O/ak.pem --msg $O/quote.msg --sig $O/quote.sig \
    --pcr 9 --nonce "$(cat /tmp/anchor-image/anchor/nonce)" \
    --log $O/events.jsonl --allow $O/allow.json
```

## 8. Play the attacker

```sh
TAMPER=1 bash tools/qnx-e2e.sh
```

This rebuilds the image with one extra file and verifies it against the release allowlist.
The quote is genuine and the log is honest, so the verifier can say exactly what is wrong:

```
UNKNOWN  /proc/boot/rogue-service
NOT TRUSTED
```

## 9. Seal a secret to an AI model

In `image/anchor-selftest.sh`, find the PCR 11 section. A key is sealed with a policy built
from the approved model's PCR 11 value. Measure a different model, and `tpm2_unseal` fails.

## 10. Where to go next

- Run the same image with `devtpm-tis` instead of `tabrm` (see the self-test's second path).
- Read `docs/ARCHITECTURE.md` for the full chain of trust.
- Replace swtpm's local CA with your TPM vendor's root certificate on real hardware.
