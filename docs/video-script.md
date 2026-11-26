# Demo video script (target: under 3 minutes)

Screen recording of a terminal plus a few diagram slides and the attestation report page.
Voice-over in English.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00 | Title: "Anchor: a TPM root of trust for QNX 8.0" | "A car running QNX is trusted to run the software it was certified with. Anchor lets anyone check that, from outside the device, with a TPM." |
| 0:12 | Diagram: QNX TPM stack with the missing piece highlighted | "QNX 8.0 ships the TPM software stack, but nothing that talks to a TPM chip. Anchor is that piece: a TCTI module for QNX's own TPM resource manager, and a /dev/tpm0 driver." |
| 0:27 | `BOOT=uefi bash tools/qnx-e2e.sh` starting; OVMF boot messages | "One command builds a QNX 8.0 image and boots it through UEFI firmware with a TPM. Before a single instruction of QNX runs, the firmware measures the whole image into PCR 4." |
| 0:45 | Console: "measuring the boot image into PCR 9", "104 files measured" | "Then Anchor measures every file of the image into PCR 9, in the standard TCG event log format. QNX's own tpm2_eventlog reads it." |
| 1:00 | Host lines: "PCR 4 as predicted", "predicted PCR 9" | "The release pipeline predicted both values from the image alone, before the device ever booted. The TPM agrees to the bit." |
| 1:12 | Diagram: CA → EK cert → EK → AK → quote → log → allowlist | "The verifier traces trust to the TPM maker: the EK certificate, a challenge only this TPM can answer, and a quote over a nonce made the moment the device connects." |
| 1:30 | `BOOT=uefi TAMPER=1 ...`; report page turns red: NOT TRUSTED, PCR 4 FAIL, UNKNOWN rogue-service | "Now an attacker rebuilds the image with an implant. The firmware's PCR 4 exposes it before any of it runs, so even an image that lies about itself cannot pass, and the verifier names the implant." |
| 1:52 | Console: data key OPEN on release, LOCKED on the attacker's image | "Secrets follow the same rule. The vehicle's data key is sealed to the release image: it opens there, and stays locked on the attacker's image, even for root." |
| 2:07 | Console: sealed AI key opens, then stays locked after the model swap; "any other process type cannot reach the TPM" | "AI models too: swap the model and the TPM keeps the actuator key locked. And QNX's security policy lets only the model loader talk to the TPM, so nothing else can fake the model's measurement." |
| 2:20 | `BOOT=uefi ROLLBACK=1 ...`; "ROLLBACK: this device has run release 2, now boots release 1"; NOT TRUSTED | "What about an old, genuine release with known bugs? A counter inside the TPM remembers the newest release this device ran, and the TPM signs it. The rollback is caught." |
| 2:33 | `pidin abilities`: mem_phys R-(4275306496 - 4275326975); "tabrm_t__run"; secure-mode TOTAL 46/46 | "The TPM services run as user 40, touch only the TPM's 20 KB of registers, under a QNX security policy." |
| 2:43 | CI page: fuzzing, analyzers, Arm probe 12/12; THREAT-MODEL table | "Every claim has a test, including fuzzing with a hostile TPM chip and an independent security review whose findings are all fixed." |
| 2:53 | README "For judges" table | "Anchor: a root of trust for QNX, from firmware to the cloud." |

Recording notes:
- Use the real run, not a mock-up. Speed up the image build in editing and say so on screen.
- Zoom the terminal font so PASS lines read on a phone.
- Do not show boot or command timings as a comparison with other systems.
