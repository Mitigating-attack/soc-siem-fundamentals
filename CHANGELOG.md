# Changelog

## Unreleased
- Weekly rule drops (2–3 rules/week from current threat reporting).
- New pack: Email & Phishing — 15 explained detections (SPF/DKIM/DMARC failures, lookalike domains, display-name and Reply-To spoofing, dangerous/macro/password-protected attachments, new-domain and redirect-chain links, credential-harvest indicators, BEC payment language, mailbox forwarding, mass-mailing). Repository total: 107 → 122 rules.
- Sigma conversions: Windows pack Rules 1–10 under `sigma/windows/` (including temporal-ordered and value-count correlation rules), with `sigma/README.md` covering conversion, pipelines, and tuning.
- Learning path: `guides/start-here.md` — five-phase roadmap ordering the guides and all nine packs, with practice steps, weekly cadence, and readiness checks.

## 2026-12-09
- Rule Drop #1: OWA/Exchange exploitation, unapproved remote-access tool, SSO ticket replay (104 → 107 rules).
- Repository hygiene: issue templates, PR template, code of conduct, security policy.

## Initial release
- 104 explained detection rules across 8 packs, plus SOC guides.
