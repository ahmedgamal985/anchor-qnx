# Why a hardware root of trust: what the rules ask for

Anchor is an engineering component, not a compliance certificate. Still, the
products QNX runs in (cars, medical devices, machines, robots) now have rules
that ask, in plain words, for what Anchor provides: proof that the software
and its configuration are the approved ones, a record of any change, and no
quiet return to an older version. Each row names the clause, the date it
applies, and the part of Anchor that gives evidence for it.

Checked against the primary sources on 5 December 2026 (links in each row).
Short quotes are verbatim; everything else is paraphrased.

| Market and rule | What the clause asks | Applies | What Anchor gives you |
|---|---|---|---|
| **Vehicles: UN R155** (cybersecurity) | §7.3.7(a): measures to "Detect and prevent cyberattacks against vehicles of the vehicle type". Annex 5, mitigation M21: software security assessed, authenticated and integrity protected. | EU type approval: new types from 6 Jul 2022, every newly registered vehicle from 7 Jul 2024 (Reg. (EU) 2019/2144, Annex II D4). [R155](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:42021X0387) · [2019/2144](https://eur-lex.europa.eu/eli/reg/2019/2144/2026-01-07/eng) | Measured boot of the boot image (PCR 9) and of the file systems (PCR 8), checked remotely from a signed TPM quote; the verifier names each changed, added or missing file. |
| **Vehicles: UN R156** (software updates) | §7.1.1.4: a process to check that the software versions on a component are "consistent with those defined by the relevant RXSWIN". §7.2.1.1: protect the authenticity and integrity of updates. | New types from 6 Jul 2022; later steps for new vehicles from 7 Jul 2024, complete vehicles 7 Jul 2026, completed vehicles 7 Jul 2029 (Delegated Reg. (EU) 2022/2236). [R156](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:42021X0388) · [2022/2236](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022R2236) | The quote proves which files the ECU booted, compared with the release's allowlist computed before any device ran it; the TPM's monotonic release counter (signed by the TPM) shows which release is installed. |
| **Connected products: EU Cyber Resilience Act** | Annex I Part I (2)(f): protect data, commands, "programs and configuration against any manipulation or modification not authorised by the user", and report on corruptions. | Reporting duties from 11 Sep 2026; full application 11 Dec 2027 (Art. 71(2)). Fines up to EUR 15 million or 2.5 % of turnover (Art. 64(2)). Type-approved vehicles and medical devices are out of its scope (Art. 2(2)). [CRA](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32024R2847) | Programs and configuration are both measured: /system, the device's /etc (passwd, shadow, ...) and root's SSH settings, with owners and permission bits. A changed file is reported by name. (The CRA has no explicit anti-rollback clause; we do not claim one.) |
| **Medical devices: US FDA** premarket cybersecurity guidance | Appendix 1, Code Integrity: "authenticity of software, firmware, and configuration are validated prior to execution"; hardware-based security should be considered and used when possible; no downgrades or version rollbacks. FD&C Act §524B(b)(2): reasonable assurance the device is cybersecure. | Guidance issued 3 Feb 2026 (supersedes Jun 2025); §524B for submissions since 29 Mar 2023. [FDA guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket) | Measured launch: a program runs only after the TPM recorded it, from the same open file (fail closed). The evidence is in a hardware TPM; rollback to an older signed release is caught by the TPM's counter. |
| **Industrial control: IEC 62443-4-2** | CR 3.14, "Integrity of the boot process" (title as given in MITRE's public mappings; the normative text is in the paid standard and was not checked). | IEC 62443-4-2:2019, Ed. 1.0. [IEC](https://webstore.iec.ch/en/publication/34421) · [MITRE EMB3D MID-002](https://emb3d.mitre.org/mitigations/MID-002.html) | Boot integrity rooted in the TPM: UEFI firmware measures the whole boot image into PCR 4 before it runs, and Anchor measures each file of it into PCR 9. |
| **AI in products: EU AI Act** | Art. 15(5): high-risk AI must resist attempts to alter its use, outputs or performance, including attacks on "pre-trained components used in training (model poisoning)". | High-risk duties postponed by Reg. (EU) 2026/1744: Annex III systems 2 Dec 2027; AI in products under Annex I law 2 Aug 2028. [AI Act](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32024R1689) · [2026/1744](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32026R1744) | Attested AI model: the model is measured into PCR 11 before it runs, and the actuator key is sealed to the approved model, so a swapped (backdoored) model cannot command the brakes. |

## What Anchor does not claim

- No certification. Meeting a rule takes a whole process (risk assessment,
  update management, incident response); Anchor provides evidence for the
  technical parts named above.
- The QEMU runs use a software TPM (swtpm) with a test "manufacturer" CA. On
  a product the EK certificate comes from the TPM maker.
- IEC 62443-4-2: only the clause number and title are confirmed (through
  MITRE's public mappings), not the requirement text.
