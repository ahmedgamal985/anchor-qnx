# Demo video script (target: under 3 minutes)

Screen recording of a terminal plus a few diagram slides. Voice-over in English.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00 | Title: "Anchor: a TPM root of trust for QNX 8.0" | "A car running QNX is trusted to run the software it was certified with. Anchor lets anyone check that, from outside the device, with a TPM." |
| 0:12 | Diagram: QNX TPM stack with the missing piece highlighted | "QNX 8.0 ships the TPM software stack, but nothing that talks to a TPM chip. Anchor is that piece: a TCTI module for QNX's own TPM resource manager, and a /dev/tpm0 driver." |
| 0:30 | `bash tools/qnx-e2e.sh` starting; mkqnximage output scrolls | "One command builds a QNX 8.0 image, boots it in QEMU with a TPM 2.0, and checks everything from the host." |
| 0:45 | Console: "measuring the boot image into PCR 9", "98 files measured" | "Before any service starts, every file in the boot image is measured into the TPM. The QNX kernel is patched at every boot, so we measure its read-only code segments." |
| 1:05 | Console: PASS lines for tpm2_getrandom, getcap, tpm2_eventlog, EK/AK, quote | "QNX's own tpm2-tools now work unchanged through Anchor, and QNX's own tpm2_eventlog reads the boot log: it is the standard TCG format." |
| 1:20 | Diagram: CA → EK cert → EK → AK → quote → log → allowlist | "The verifier traces trust all the way to the TPM maker: the EK certificate, then a challenge only this TPM can answer, then the signed quote." |
| 1:35 | Console: credential activation PASS; host PASS lines | "The device answers the challenge. A challenge for another TPM fails. A look-alike CA fails." |
| 1:45 | `TAMPER=1 bash tools/qnx-e2e.sh`; verifier output with UNKNOWN /proc/boot/rogue-service, NOT TRUSTED | "Now an attacker rebuilds the boot image with an implant. The quote is valid and the log is honest, so the verifier can name exactly what changed: the rogue service." |
| 2:05 | Console: sealed key opens, then stays locked after the model swap | "AI models get the same treatment. A key sealed to the approved model opens. Swap the model and the TPM keeps it locked." |
| 2:18 | `pidin abilities`: mem_phys R-(4275306496 - 4275326975); "tabrm_t__run"; secure-mode TOTAL 37/37 | "Least privilege: the TPM services run as user 40, can touch only the TPM's 20 KB of registers, and run under a QNX security policy that QNX's own secpolgenerate wrote. The whole system boots in secure mode." |
| 2:38 | CI run: Arm probe 11/11 | "And the same core drives the TPM on 64-bit Arm." |
| 2:45 | README "For judges" table, CI badge | "Every claim has a test: 95 unit checks, mutation testing, x86 and Arm probes, 15 host scenarios, 36 checks on QNX and 37 in secure mode. Anchor: a root of trust for QNX." |

Recording notes:
- Use the real run, not a mock-up. Speed up the image build in editing and say so on screen.
- Zoom the terminal font so PASS lines read on a phone.
- Do not show boot or command timings as a comparison with other systems.
