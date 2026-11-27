# Demo video script (2:58)

Screen recording of a terminal plus a few diagram slides and the attestation report page.
Voice-over in English.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00 | Title: "Anchor: a TPM root of trust for QNX 8.0" | "A car running QNX is trusted to run exactly the software it was certified with. Anchor lets anyone check that, from outside the car, with a TPM 2.0 chip." |
| 0:13 | Diagram: QNX TPM stack with the missing piece highlighted | "QNX 8.0 ships a TPM software stack: the tabrm resource manager, the TSS libraries and tpm2-tools. What it cannot do is reach the TIS interface that most TPM chips use. Anchor is that piece: a TCTI module that tabrm loads, a standalone /dev/tpm0 driver, and one portable C core for the TPM's register protocol." |
| 0:38 | `BOOT=uefi bash tools/qnx-e2e.sh` starting; OVMF boot messages | "One command builds a QNX 8.0 image and boots it through UEFI firmware, with a TPM. Before a single instruction of QNX runs, the firmware measures the whole boot image into PCR 4." |
| 0:53 | Console: "measuring the boot image into PCR 9", "104 files measured" | "At early boot, Anchor measures every file of the image, all 104 of them, into PCR 9, and writes a standard TCG event log. QNX's own tpm2_eventlog replays it." |
| 1:07 | Host lines: "PCR 4 as predicted", "predicted PCR 9" | "The release pipeline predicted both PCR values from the image alone, before the device ever booted. The TPM agrees, bit for bit." |
| 1:17 | Diagram: CA → EK cert → EK → AK → quote → log → allowlist | "The verifier traces trust back to the TPM's maker: the endorsement key certificate, a challenge only this TPM can answer, and a quote signed over a fresh nonce." |
| 1:28 | `BOOT=uefi TAMPER=1 ...`; report page turns red: NOT TRUSTED, PCR 4 FAIL, UNKNOWN rogue-service | "Now an attacker rebuilds the image with an implant. PCR 4 exposes it before any of it runs, so even an image that lies about itself cannot pass. And the verifier names the implant." |
| 1:41 | Console: data key OPEN on release, LOCKED on the attacker's image | "Secrets follow the same rule. The vehicle's data key is sealed to the release image. It opens there, and stays locked on the attacker's image, even for root." |
| 1:51 | Secure-mode console: approved model braked 12/12 and drives the brake controller; backdoored model 383/400 vs 381/400, braked 0/12, key refused, commands rejected; policy card | "AI models too. Anchor runs a real neural network that decides when to brake, and only after the TPM has recorded it. A backdoored copy scores just as well in testing, but ignores an obstacle when it sees a trigger. The TPM refuses it the actuator key, so the brakes ignore its commands." |
| 2:11 | `BOOT=uefi ROLLBACK=1 ...`; "ROLLBACK: this device has run release 2, now boots release 1"; NOT TRUSTED | "What about an old, genuine release with known bugs? A counter inside the TPM remembers the newest release this device has run, and the TPM signs it. The rollback is caught." |
| 2:23 | `pidin abilities`: mem_phys R-(4275306496 - 4275326975); "tabrm_t__run"; secure-mode TOTAL 50/50 (direct boot) | "On a microkernel the TPM driver is just a process. Anchor's runs as a normal user, can map only the TPM's twenty kilobytes of registers, and the whole system runs under a QNX security policy, with no kernel change." |
| 2:39 | CI page: fuzzing, analyzers, Arm probe 12/12; THREAT-MODEL table | "Every claim has a test: unit tests with mutation testing, fuzzing with a hostile TPM chip, static analysis, two security reviews, and the whole system again on 64-bit Arm." |
| 2:52 | README "For judges" table | "Anchor. QNX can now prove what it booted, and which AI it runs." |

Recording notes:
- Use the real run, not a mock-up. Speed up the image build in editing and say so on screen.
- Zoom the terminal font so PASS lines read on a phone.
- Do not show boot or command timings as a comparison with other systems.
