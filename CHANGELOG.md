# Changelog

## Unreleased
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
