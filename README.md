# SOC & SIEM Fundamentals

A vendor-neutral training series that teaches security operations from zero — no prior SOC experience assumed. Written for beginners and aspiring SOC analysts who want to understand *why* things work, not just memorise commands.

## Who this is for

- People starting a career in cybersecurity who want to work in a SOC.
- IT support and network engineers moving into security.
- Anyone who has heard the words "SIEM", "SOC", "syslog" and "detection rule" and wants a plain-English explanation before going deeper.

## How to use this repo

Start with the [**learning path**](guides/start-here.md) — it orders the guides and packs, sets a practice step after each one, and shows how the sister repo fits. Then read the guides in order (each builds on the previous one) and work through the rule packs: every rule is explained (what it detects, why it matters, the log source and fields, its MITRE ATT&CK mapping, and its false positives). Machine-readable [Sigma conversions](sigma/) are available for the Windows pack (Rules 1–10), with more packs in progress.

## The guides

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

## The rule packs — 122 explained detections

| Pack | Rules | Highlights |
|------|-------|------------|
| [Windows](rules/windows.md) | 15 | Brute force, spraying, LOLBins, LSASS access, audit log cleared |
| [Linux](rules/linux.md) | 12 | SSH attacks, sudo abuse, cron/systemd persistence, auditd tampering |
| [Firewall & Network](rules/firewall-network.md) | 12 | Port scans, exfiltration, DNS tunnelling, beaconing |
| [WAF & Web Application](rules/waf-web-application.md) | 12 | SQLi, XSS, SSRF, XXE, credential stuffing, API abuse |
| [Microsoft Entra ID](rules/entra-id.md) | 15 | Impossible travel, MFA fatigue, consent phishing, mailbox forwarding |
| [Microsoft Azure](rules/azure.md) | 12 | Role assignments, Key Vault access, crypto mining, Run Command |
| [Active Directory](rules/active-directory.md) | 14 | Kerberoasting, golden ticket, DCSync, DCShadow, NTLM relay |
| [Web Application](rules/web-application.md) | 15 | Account takeover, session hijacking, bulk data access, payment anomalies |
| [Email & Phishing](rules/email-phishing.md) | 15 | SPF/DKIM/DMARC, lookalike domains, BEC, credential harvesting, mailbox forwarding |

## Sigma conversions

[`sigma/`](sigma/) holds machine-readable Sigma versions of the explained rules — currently the **Windows pack, Rules 1–10** (including three correlation rules for brute-force-success, password spraying, and backdoor accounts). Convert them to Splunk, Microsoft XDR/Sentinel, Elastic, or another SIEM with `sigma-cli`; read [`sigma/README.md`](sigma/README.md) for pipelines, correlation support, and the tuning checklist. Contributions for the remaining packs are open — see the "conversion" issues.

## Learning path

New here? Follow [**Start Here — Your Learning Path**](guides/start-here.md): a five-phase roadmap (foundations → data plumbing → detection craft → 122 rule-pack detections → Sigma + interview practice) with a practice step after every guide and pack, a realistic weekly cadence, and readiness checks. Honest scope: it builds demonstrable skill; it does not promise anyone a job.

## Companion material

- **SOC Interview Playbook** (sister repo): 100 interview Q&A built on these fundamentals.
- **@redteamrevolution** (Instagram / YouTube / Facebook): a daily SOC series and Daily Threat Brief that teach from this material.

## License

MIT — reuse freely; keep the copyright notice. See [LICENSE](LICENSE).
