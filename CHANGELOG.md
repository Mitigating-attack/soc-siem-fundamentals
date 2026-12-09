# Changelog

## Unreleased

- **SIEM Platforms section complete**: added [IBM QRadar](guides/siem-platforms/ibm-qradar.md) (5,445 words; leads with the Palo Alto SaaS divestiture; AQL deep-dive, offense tuning), [FortiSIEM](guides/siem-platforms/fortisiem.md) (5,325 words; CMDB, XML parsers, subpattern rules, MSSP tenancy), [Wazuh](guides/siem-platforms/wazuh.md) (5,920 words; decoders/rules, FIM/SCA, active response) and [Google SecOps SOAR](guides/siem-platforms/google-secops-soar.md) (4,960 words; phishing playbook end-to-end) — all on the shared 15-heading template with the same three worked detections (U1 brute-force→success, U2 shadow-copy deletion, U3 TI IP match) and the shared "Night Shift" investigation. New dialect packs: [QRadar](rules/ibm-qradar.md), [FortiSIEM](rules/fortisiem.md), [Wazuh](rules/wazuh.md) (10 implementations each; Wazuh XML well-formedness validated, `tests/wazuh/` logtest fixtures included). RULES_INDEX now lists 44 platform implementations separately from the 137 detections.

- **SIEM Platforms section launched** (`guides/siem-platforms/`): common-concepts bridge guide, section index with comparison matrix + terminology Rosetta stone, and the Google SecOps guide migrated + merged with the technical-core notes (noun-role table, UDM mapping table, RBA bands, IOC lifecycle, 10-metric definitions, accuracy register) and retitled to the shared 15-heading template. Rule-count headline now reports **137 detections + platform implementations** (dialect packs counted separately). Added `tools/attack_layer.py` (MITRE Navigator layer generator, tested: 102 techniques). Internal notes file removed after merge.

- **Fixed 10 correctness issues in the Google SecOps YARA-L pack** (review 2026-12-09): Rule 6 now tests `target.process.command_line` (was the parent process) with a broader shadow-copy pattern set and a backup-agent allowlist; Rule 5 uses the `PROCESS_OPEN` UDM enum; Rules 10/12 use CIDR reference lists instead of regex negation; match-section rules wrap `$risk_score` in `max()`; Rule 13 replaced with a real entity-graph IOC join (was matching vendor severity, not TI); Rule 14 implements its off-hours test and correct host field; Rule 9 groups by registrable domain; Rules 1/4 use `count_distinct`; Rule 3 gains geo empty-value guards + VPN egress exclusion; Rule 8 anchors privileged-group names and uses T1098.007.
- New guide: Google SecOps Implementation — UDM and parsers, integration mechanisms (Bindplane forwarders, ingestion API, connectors), YARA-L detection, Mandiant/VirusTotal threat intelligence, UEBA entity risk, retrohunt, investigation/SOAR, dashboards, retention/tenancy, phased rollout roadmap, and legacy-SIEM migration notes.
- New pack: Google SecOps (YARA-L) — 14 explained detections expressed as YARA-L 2.0 rules (brute-force-then-success, password spraying, impossible travel, MFA fatigue, LSASS access, shadow-copy deletion, audit log cleared, privileged-group add, DNS tunnelling, beaconing, mailbox forwarding, large outbound transfer, TI indicator match, user risk accumulation). Repository total: 137 → 151 rules across 11 packs.
- New pack: EDR & Ransomware Early Warnings — 15 explained detections (shadow-copy deletion, mass rename/entropy encryption behaviour, backup-agent and EDR tampering, BYOVD driver loads, LSASS access, process injection, LOLBin abuse patterns, ransom notes, wallpaper/boot tampering, recovery-data deletion, pre-encryption discovery, share-encryption bursts). Repository total: 122 → 137 rules across 10 packs.
- Sigma batch 2: Windows Rules 11–15 + Entra ID Rules 5/6/8/12/13 under `sigma/windows/` and `sigma/entra-id/` — 20 files total, `sigma check` clean (0 errors, 0 issues; ATT&CK v20 technique renumbering applied).
- `RULES_INDEX.md`: stable citable ID for every rule (e.g. `SOC-WIN-007`) with pack and MITRE ATT&CK mapping.
- README: badge row, Quick start, worked LSASS example, community section. CONTRIBUTING: 10-minute first-PR path.
- Weekly rule drops (2–3 rules/week from current threat reporting).
- New pack: Email & Phishing — 15 explained detections (SPF/DKIM/DMARC failures, lookalike domains, display-name and Reply-To spoofing, dangerous/macro/password-protected attachments, new-domain and redirect-chain links, credential-harvest indicators, BEC payment language, mailbox forwarding, mass-mailing). Repository total: 107 → 122 rules.
- Sigma conversions: Windows pack Rules 1–10 under `sigma/windows/` (including temporal-ordered and value-count correlation rules), with `sigma/README.md` covering conversion, pipelines, and tuning.
- Learning path: `guides/start-here.md` — five-phase roadmap ordering the guides and all nine packs, with practice steps, weekly cadence, and readiness checks.

## 2026-12-09
- Rule Drop #1: OWA/Exchange exploitation, unapproved remote-access tool, SSO ticket replay (104 → 107 rules).
- Repository hygiene: issue templates, PR template, code of conduct, security policy.

## Initial release
- 104 explained detection rules across 8 packs, plus SOC guides.
