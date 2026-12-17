# SOC & SIEM Fundamentals

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Sigma check](https://github.com/Mitigating-attack/soc-siem-fundamentals/actions/workflows/sigma-check.yml/badge.svg)](https://github.com/Mitigating-attack/soc-siem-fundamentals/actions/workflows/sigma-check.yml)
[![Detection rules](https://img.shields.io/badge/detections-156_%2B_44_platform_impl-blue.svg)](RULES_INDEX.md)
[![Sigma rules](https://img.shields.io/badge/sigma_rules-20-orange.svg)](sigma/)
[![Latest release](https://img.shields.io/github/v/release/Mitigating-attack/soc-siem-fundamentals)](https://github.com/Mitigating-attack/soc-siem-fundamentals/releases)
[![Good first issues](https://img.shields.io/github/issues/Mitigating-attack/soc-siem-fundamentals/good%20first%20issue)](https://github.com/Mitigating-attack/soc-siem-fundamentals/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)

A vendor-neutral training series that teaches security operations from zero — no prior SOC experience assumed. Written for beginners and aspiring SOC analysts who want to understand *why* things work, not just memorise commands.

**156 explained detection rules** (Windows, Linux, firewall, WAF, Entra ID, Azure, Active Directory, email phishing, EDR/ransomware) with **MITRE ATT&CK** mapping, log sources, fields and false positives — plus **20 validated Sigma rules** you can convert to Splunk, Microsoft Sentinel or Elastic, and SIEM implementation guides for **IBM QRadar, Google SecOps, FortiSIEM and Wazuh**. New rules are added weekly.

> ⭐ **If this helps your SOC learning, star the repo** — it is how other analysts find it. 📥 **Download the latest release** (PDF decks + Sigma bundle) from the [Releases page](https://github.com/Mitigating-attack/soc-siem-fundamentals/releases). Interview prep lives in the sister repo: [SOC Interview Playbook — 100 Q&A with the trap in each](https://github.com/Mitigating-attack/soc-interview-playbook).

## Quick start

1. **Learn:** follow the [learning path](guides/start-here.md) — guides first, then rule packs in order.
2. **Deploy:** pick a rule from the [rules index](RULES_INDEX.md) (stable IDs like `SOC-WIN-007`), read its false positives, then convert its [Sigma version](sigma/) to your SIEM: `sigma plugin install splunk`, then `sigma convert -t splunk -p splunk_windows sigma/windows/win_lsass_process_access.yml`.
3. **Contribute:** pick a [good first issue](https://github.com/Mitigating-attack/soc-siem-fundamentals/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) — the [10-minute path](CONTRIBUTING.md) walks you through your first PR.

One full example — LSASS credential dumping (`SOC-WIN-007`, [Windows pack Rule 7](rules/windows.md)): a process opens LSASS with memory-read access (Sysmon Event ID 10, `GrantedAccess` 0x1010/0x1410…), the step every credential-dumping tool must take. Its Sigma version is [`sigma/windows/win_lsass_process_access.yml`](sigma/windows/win_lsass_process_access.yml), validated with `sigma check` (0 errors, 0 issues).

## Coverage and testing status (honest labels)

| Content | Count | Status |
|---|---:|---|
| Explained detection rules | 156 | Reviewed explanations, MITRE mapping, false positives |
| Sigma rules | 20 | CI `sigma check` passing (syntax/conventions; not live-fire tested) |
| Google SecOps YARA-L | 14 in pack + 5 deployable | Syntax-checked by hand, **not yet tested on a live tenant** |
| Deployable queries (Splunk/Sentinel/Elastic) | 5 detections | Converted, syntax reviewed |
| Platform guides | QRadar, Google SecOps, FortiSIEM, Wazuh | Documentation |
| Good first issues | 20 open | See CONTRIBUTING 10-minute path |

"Validated" in this repo means the syntax and conventions pass automated checks. It does not mean a rule has fired on production data — where a rule has not been lab-tested, the file says so.

## Who this is for

- People starting a career in cybersecurity who want to work in a SOC.
- IT support and network engineers moving into security.
- Anyone who has heard the words "SIEM", "SOC", "syslog" and "detection rule" and wants a plain-English explanation before going deeper.

## How to use this repo

Start with the [**learning path**](guides/start-here.md) — it orders the guides and packs, sets a practice step after each one, and shows how the sister repo fits. Then read the guides in order (each builds on the previous one) and work through the rule packs: every rule is explained (what it detects, why it matters, the log source and fields, its MITRE ATT&CK mapping, and its false positives). Machine-readable [Sigma conversions](sigma/) cover the full Windows pack (Rules 1–15) and five Entra ID rules — 20 validated files, with more packs in progress. Every rule has a stable citable ID in the [rules index](RULES_INDEX.md).

## The guides

Part numbering: 01–08 core guides, 09 SIEM Platforms, 10–19 rule packs (plus the Part 18 companion pack, India Lures), 20–23 platform-implementation (dialect) packs, 24 Thales, 25 Authentication, 26 Encryption.

| # | Guide | What it covers |
|---|-------|----------------|
| 01 | [SOC Structure & Roles](guides/01-soc-structure-and-roles.md) | What a SOC is, tiers and roles, shifts and SLAs. |
| 02 | [How a SIEM Works](guides/02-how-a-siem-works.md) | Collect → parse → normalize → enrich → correlate → alert → investigate, end to end. |
| 03 | [Parsing](guides/03-parsing.md) | Cutting raw logs into fields — and why parsing always comes before normalization. |
| 04 | [Normalization](guides/04-normalization.md) | One common event model so a single rule watches every vendor at once. |
| 05 | [Log Sources & Integration](guides/05-log-sources-and-integration.md) | The common log sources and the four ways they reach a SIEM. |
| 06 | [Syslog](guides/06-syslog.md) | Anatomy of a syslog message, transport, reliability trade-offs, pitfalls. |
| 07 | [Detection Rules Explained](guides/07-detection-rules-explained.md) | Rule anatomy and types, the rule lifecycle, false positives and tuning. |
| 08 | [Analytical Rules & Use Cases](guides/08-analytical-rules-and-use-cases.md) | Use cases, cross-platform rule naming, default vs custom rules, fine-tuning. |
| 09 | [SIEM Platforms](guides/siem-platforms/README.md) | Implementation guides for Google SecOps (+SOAR), IBM QRadar, FortiSIEM and Wazuh on one comparable template — architecture, integration, parsing, detection languages with worked examples, TI, UEBA, hunting, SOAR, roadmaps and migration. |
| 24 | [Thales: Key Management & HSMs](guides/thales/README.md) | Fundamentals-first course on cryptography, HSMs and Thales CipherTrust Manager + Luna: key lifecycle, KMIP/PKCS#11, ten use cases (TDE, TLS, code signing, PKI, BYOK/HYOK, secrets, payments, backups, and an end-to-end banking integration), implementation with SIEM monitoring and three worked detections, troubleshooting and interview prep. |
| 25 | [Authentication: From Passwords to Passkeys](guides/authentication/README.md) | Every authentication mechanism traditional → modern: passwords/OTP/biometrics, MFA + certificates, Kerberos + NTLM (AD events 4768/4769/4771/4776), SAML/OAuth/OIDC, FIDO2 passkeys and Zero Trust identity — organised as a weakness → attack → successor chain with verified incidents (LinkedIn 2012, Uber 2022, SolarWinds Golden SAML) and a SOC playbook mapped to the AD/Entra rule packs. |
| 27 | [Atomic Red Team: Detection Validation](guides/atomic-red-team/README.md) | Six-episode series (Ep1–Ep4 live): foundations, lab setup, execution/defense-evasion and persistence/discovery/credential-access tests — decks (PDF+PPTX) and full speaker scripts, authorized-lab only. |
| 28 | [SOC Interview Questions: L1, L2, L3](guides/interview-questions/README.md) | 72 questions with explanations, worked examples, follow-up traps and checklists in three level packs, with decks (PDF+PPTX) and cinematic long-video scripts. |
| 26 | [Encryption: DES to Post-Quantum](guides/encryption/README.md) | Every encryption mechanism traditional → modern: AES modes (ECB/CBC/GCM) + ChaCha20, RSA/ECC + hybrid encryption, hashing/signatures/PKI, TLS 1.3 + key management (envelope/KMS/HSM), data protection at rest/in transit/in use, post-quantum ML-KEM/ML-DSA — organised as a weakness → attack → successor chain with verified incidents (Deep Crack 1998, POODLE, ROBOT, Flame, SHAttered) and a SOC playbook mapped to the network/WAF/ransomware rule packs. |

## The rule packs — 156 explained detections + platform implementations

| Pack | Rules | Highlights |
|------|-------|------------|
| [Windows](rules/windows.md) | 15 | Brute force, spraying, LOLBins, LSASS access, audit log cleared |
| [Linux](rules/linux.md) | 12 | SSH attacks, sudo abuse, cron/systemd persistence, auditd tampering |
| [Firewall & Network](rules/firewall-network.md) | 13 | Port scans, exfiltration, DNS tunnelling, beaconing, management-console attacks |
| [WAF & Web Application](rules/waf-web-application.md) | 13 | SQLi, XSS, SSRF, XXE, credential stuffing, API abuse, exposed dev servers |
| [Microsoft Entra ID](rules/entra-id.md) | 15 | Impossible travel, MFA fatigue, consent phishing, mailbox forwarding |
| [Microsoft Azure](rules/azure.md) | 12 | Role assignments, Key Vault access, crypto mining, Run Command |
| [Active Directory](rules/active-directory.md) | 14 | Kerberoasting, golden ticket, DCSync, DCShadow, NTLM relay |
| [Web Application](rules/web-application.md) | 15 | Account takeover, session hijacking, bulk data access, payment anomalies |
| [Email & Phishing](rules/email-phishing.md) | 16 | SPF/DKIM/DMARC, lookalike domains, BEC, credential harvesting, mailbox forwarding, gateway header attacks |
| [Email & Phishing: India Lures](rules/email-phishing-india-lures.md) | 16 | KYC threats, UPI collect-request fraud, electricity-disconnect deadlines, digital arrest, e-challan scams — companion to the Email pack, with a reference detector in `tools/` |
| [EDR & Ransomware Early Warnings](rules/edr-ransomware.md) | 15 | Shadow-copy deletion, mass encryption behaviour, backup/EDR tampering, injection, ransom notes |
| [Google SecOps (YARA-L)](rules/google-secops.md) | 14 impl. | The detections above as YARA-L 2.0: brute-force correlation, impossible travel, MFA fatigue, LSASS, DNS tunnelling, TI match, risk accumulation |
| [IBM QRadar](rules/ibm-qradar.md) | 10 impl. | CRE rules, building blocks and AQL equivalents |
| [FortiSIEM](rules/fortisiem.md) | 10 impl. | Subpattern rules (threshold, sequence, absence) |
| [Wazuh](rules/wazuh.md) | 10 impl. | XML decoders/rules, CDB lists, FIM showcase |

## Sigma conversions

[`sigma/`](sigma/) holds machine-readable Sigma versions of the explained rules — currently the **Windows pack, Rules 1–15** plus **five Entra ID rules** — 20 files (including correlation rules for brute-force-success, password spraying, backdoor accounts, and lockout bursts), all passing `sigma check` with 0 errors and 0 issues. Convert them to Splunk, Microsoft XDR/Sentinel, Elastic, or another SIEM with `sigma-cli`; read [`sigma/README.md`](sigma/README.md) for pipelines, correlation support, and the tuning checklist. Contributions for the remaining packs are open — see the "conversion" issues.

## Learning path

New here? Follow [**Start Here — Your Learning Path**](guides/start-here.md): a five-phase roadmap (foundations → data plumbing → detection craft → 156 rule-pack detections + platform implementations → Sigma + interview practice) with a practice step after every guide and pack, a realistic weekly cadence, and readiness checks. Honest scope: it builds demonstrable skill; it does not promise anyone a job.

## Companion material

- **Presentations** ([`presentations/`](presentations/README.md)): slide decks (PPTX + PDF, speaker notes sourced to the guides) teaching the SIEM Platforms, Thales, Authentication, and Encryption sections — Decks 00–11 are built and in the repo for preview. Decks 00–07 will ship as the v1.2.0 release, the Thales decks (08–09) with v1.3.0, and the Authentication (10) and Encryption (11) decks with later releases, each after final-PDF approval.
- **SOC Interview Playbook** (sister repo): 100 interview Q&A built on these fundamentals.
- **@redteamrevolution** (Instagram / YouTube / Facebook): a daily SOC series and Daily Threat Brief that teach from this material.

## Used by / community

This project is new (first published December 2026) and adoption is just getting started — this section will list real users, forks, and downstream projects as they appear, with permission. If you use these rules in a home lab, a course, or a production SIEM, open an issue or PR and tell us; genuine usage reports are the most valuable contribution after corrections.

Contributors: see the [contributors graph](https://github.com/Mitigating-attack/soc-siem-fundamentals/graphs/contributors). Starter tasks are labelled [`good first issue`](https://github.com/Mitigating-attack/soc-siem-fundamentals/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) — see [CONTRIBUTING.md](CONTRIBUTING.md) for the 10-minute first-PR path.

## License

MIT — reuse freely; keep the copyright notice. See [LICENSE](LICENSE).
