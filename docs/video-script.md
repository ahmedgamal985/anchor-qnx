# Demo video script (2:59, 178.7 s)

Screen recording of a terminal plus a few diagram slides and the attestation report page.
Voice-over in English.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00 | Cold open: the recorded verifier output for the attacker-built image (PCR 4, file set and PCR 8 FAIL; rogue-service and authorized_keys UNKNOWN), NOT TRUSTED by 0:03; then the title "Anchor: a TPM 2.0 root of trust for QNX OS 8.0" | "An attacker rebuilt this QNX image. Anchor caught it before it ran, and anyone can check that from outside the car, with a TPM 2.0 chip." |
| 0:10 | Diagram: QNX TPM stack with the missing piece highlighted | "QNX 8.0 ships a TPM software stack: tabrm, the TSS libraries and tpm2-tools. What it cannot reach is the TIS interface most TPM chips use. Anchor is that piece: a TCTI module that tabrm loads, a standalone /dev/tpm0 driver, and one portable C core." |
| 0:30 | `BOOT=uefi bash tools/qnx-e2e.sh` starting; OVMF boot messages | "One command builds a QNX 8.0 image and boots it through UEFI firmware, with a TPM. Before a single instruction of QNX runs, the firmware measures the whole boot image into PCR 4." |
| 0:44 | Console: "tcti-tis: interrupt driven, IRQ 5", "104 file(s) measured into PCR 9", "278 file(s) measured into PCR 8", tpm2_eventlog replays both | "At early boot, Anchor measures all 104 files of the boot image into PCR 9. The moment the disks are mounted, the system files, /etc and root's SSH keys go into PCR 8. QNX's own tpm2_eventlog replays the standard TCG log." |
| 1:04 | Three cards: PCR 4, PCR 9 and PCR 8 predicted from the build, "quoted by the TPM: identical" | "The release pipeline predicted every PCR from the build alone, before the device ever booted. The TPM agrees, bit for bit." |
| 1:12 | Diagram: CA → EK cert → EK → AK → quote → log → allowlist | "The verifier traces trust back to the TPM's maker: the endorsement key certificate, a challenge only this TPM can answer, and a quote signed over a fresh nonce." |
| 1:23 | `BOOT=uefi TAMPER=1 ...`: PCR 4, file set and PCR 8 FAIL; UNKNOWN rogue-service and authorized_keys; report page NOT TRUSTED | "Now an attacker rebuilds the image with an implant, and plants an SSH key for root. PCR 4 exposes the image before any of it runs, and the verifier names both." |
| 1:36 | Headline "Sealed once at the factory; opened by each signed release". Three cases: data key OPEN on the release image, LOCKED on the attacker's image, LOCKED when only the disk was changed (PCR 8); the three host lines from the logs | "Secrets follow the same rule. The vehicle's data key is sealed to the release state. It opens there, and stays locked on the attacker's image, even for root, and on a changed disk." |
| 1:47 | Secure-mode console: approved model braked 12/12 and drives the brake controller; backdoored model 383/400 vs 381/400, braked 0/12, key refused, commands rejected; policy card; HOST line: after the swap the verifier names the backdoored model (NOT TRUSTED), and the UNKNOWN brake-backdoor.anm line | "AI models too. A real neural network decides when to brake, and runs only after the TPM has recorded it. A backdoored copy scores as well in testing, but ignores an obstacle when triggered. The TPM refuses it the actuator key, and the remote verifier names the swapped model from a signed quote." |
| 2:08 | `BOOT=uefi ROLLBACK=1 ...`: boot image and file systems PASS, "ROLLBACK: this device has run release 2, now boots release 1"; NOT TRUSTED | "An old, genuine release with known bugs? A counter inside the TPM remembers the newest release this device has run, and the TPM signs it. The rollback is caught." |
| 2:19 | `pidin abilities`: mem_phys limited to the TPM window; driver on its interrupt; root-attack checks (TPM, types, signal) all refused; secure-mode TOTAL 64/64 | "On a microkernel the TPM driver is just a process: a normal user that can map only the TPM's registers, woken by its interrupt. Under a QNX security policy, even root, in a confined type, cannot reach the TPM or stop its driver." |
| 2:36 | Cards: 613 checks, 12/12 mutants, hostile TPM fuzzing, 0 warnings, 13 devices re-checked offline, root attacks blocked; x86 and Arm totals | "Every claim has a test: unit and mutation tests, fuzzing with a hostile TPM chip, the whole system again on 64-bit Arm, and the evidence of thirteen QNX devices, which anyone can re-check in seconds, without QNX." |
| 2:52 | Title and repository URL | "Anchor. QNX can now prove what it booted, and only the approved AI can drive the brakes." |

Recording notes:
- Use the real run, not a mock-up. Speed up the image build in editing and say so on screen.
- Zoom the terminal font so PASS lines read on a phone.
- Do not show boot or command timings as a comparison with other systems.
