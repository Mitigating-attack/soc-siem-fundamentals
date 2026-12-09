# Start Here — Your Learning Path

> Part 0 of the SOC & SIEM Fundamentals series. This page tells you what to read, in what order, what to practise after each step, and how this repository fits together with its sister repo, the [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook). It is a study plan, not a job promise: no repository can guarantee anyone a job. What it *can* do is make sure you learn the material in an order that builds real understanding instead of memorised fragments — and that you can prove what you know.

## Who this path is for

- **Complete beginners** who have heard the words SOC, SIEM, and "detection rule" and want the plain-English version first.
- **IT support / network engineers** moving into security, who know systems but not security operations.
- **Aspiring SOC analysts** preparing for interviews, who need the *why* behind the answers.
- **Working analysts** who want a vendor-neutral refresher on detection logic they can port between SIEMs.

You do not need a lab, a SIEM licence, or prior security experience to start. You need a notebook (paper or digital) and the discipline to do the practice step after each guide instead of only reading.

## The path at a glance

| Phase | What you study | Outcome |
|-------|----------------|---------|
| **1. Foundations** | Guides 01–02 | You can explain what a SOC does and how a SIEM turns logs into alerts |
| **2. Data plumbing** | Guides 03–06 | You understand parsing, normalization, log sources, and syslog — why detections silently break |
| **3. Detection craft** | Guides 07–08 | You can write, test, and tune a detection rule and explain its false positives |
| **4. Rule packs** | Windows → Email & Phishing → India Lures → Entra ID → Linux → Firewall → AD → Azure → WAF/Web → EDR & Ransomware | You can reason about 153 real detections across endpoint, identity, network, cloud, email, and ransomware early warnings |
| **5. Proof & practice** | Sigma conversions + Interview Playbook | You can convert detections to a real SIEM language and answer interview questions from understanding |

Work through the phases in order. The rule packs assume the vocabulary of the guides; skipping Phase 2 is the single most common reason beginners find detections confusing.

## Phase 1 — Foundations (Guides 01–02)

1. **[SOC Structure & Roles](01-soc-structure-and-roles.md)** — what a SOC is, tiers, shifts, SLAs.
2. **[How a SIEM Works](02-how-a-siem-works.md)** — collect → parse → normalize → enrich → correlate → alert → investigate.

**Practise:** Write, in your own words, a half-page explanation of what a Tier 1 analyst does in the first 15 minutes of an alert. If you cannot explain it without copying sentences, re-read Guide 01 — that gap is exactly what interviewers probe.

## Phase 2 — Data plumbing (Guides 03–06)

3. **[Parsing](03-parsing.md)** — cutting raw logs into fields, and why parsing always comes before normalization.
4. **[Normalization](04-normalization.md)** — one common event model so a single rule watches every vendor at once.
5. **[Log Sources & Integration](05-log-sources-and-integration.md)** — the common log sources and the four ways they reach a SIEM.
6. **[Syslog](06-syslog.md)** — message anatomy, transport, reliability trade-offs.

**Practise:** Take any log line you can find (your own computer's event log, a sample in Guide 03) and label its fields by hand: timestamp, source, user, action, outcome. Then rename those fields into one common model. You have just done parsing and normalization manually — every SIEM does the same thing at scale.

## Phase 3 — Detection craft (Guides 07–08)

7. **[Detection Rules Explained](07-detection-rules-explained.md)** — rule anatomy, the rule lifecycle, false positives and tuning.
8. **[Analytical Rules & Use Cases](08-analytical-rules-and-use-cases.md)** — use cases, cross-platform naming, default vs custom rules, fine-tuning.

**Practise:** Pick one rule from any pack (start with Windows Rule 1, brute-force logon that succeeded) and rewrite it as: **source → filter → grouping/window → threshold → severity**. Then write two sentences on how you would tune it for a 50-person company versus a 50,000-person bank. Same detection, different baseline — that judgement is the job.

## Phase 4 — Rule packs (153 explained detections)

Read the packs in this order. It is deliberately *not* the file order: it follows the path an attack usually takes (email → identity → endpoint → network → directory → cloud → web), so each pack's detections make the next pack's story easier to follow.

| Order | Pack | Why here | Practice after the pack |
|-------|------|----------|-------------------------|
| 1 | [Windows](../rules/windows.md) (15) | The endpoint vocabulary everything else reuses: logons, processes, services, tasks | Convert Rules 1, 5, and 7 to your SIEM's language by hand; compare with the [Sigma versions](../sigma/windows/) |
| 2 | [Email & Phishing](../rules/email-phishing.md) (15) | How most intrusions start; authentication (SPF/DKIM/DMARC) before content | Take a real phishing email you have received (headers only) and score it against Rules 1–6 |
| 2b | [Email & Phishing: India Lures](../rules/email-phishing-india-lures.md) (16) | The lures that *pass* authentication because the attacker owns the domain: KYC threats, UPI collect-request fraud, digital arrest | Run `tools/india_phish_detector.py` on the test corpora, then write one lure of your own and check whether the negation guards hold |
| 3 | [Microsoft Entra ID](../rules/entra-id.md) (15) | Cloud identity: impossible travel, MFA fatigue, token theft, consent phishing | Trace one attack story across packs: phishing (Email Rule 12) → token replay (Entra Rule 7) → mailbox forwarding (Email Rule 14) |
| 4 | [Linux](../rules/linux.md) (12) | SSH, sudo, cron/systemd persistence, auditd | Map each Linux rule to its Windows equivalent (e.g. cron persistence ↔ scheduled tasks) and note what differs |
| 5 | [Firewall & Network](../rules/firewall-network.md) (12) | Scans, exfiltration, DNS tunnelling, beaconing | For one rule, list the exact fields you would need from a firewall and what breaks if NAT hides the real source |
| 6 | [Active Directory](../rules/active-directory.md) (14) | Kerberoasting, golden ticket, DCSync — the domain-compromise pack | Explain DCSync to a non-technical friend in five sentences; if you cannot, re-read the rule |
| 7 | [Microsoft Azure](../rules/azure.md) (12) | Control-plane attacks: role assignments, Key Vault, Run Command | Contrast Azure Activity Log with Entra sign-in logs: which pack catches a stolen *token*, which catches a stolen *subscription*? |
| 8 | [WAF & Web Application](../rules/waf-web-application.md) (12) + [Web Application](../rules/web-application.md) (15) | Payload attacks (SQLi, XSS, SSRF) and application behaviour (account takeover, bulk access) | Pick one WAF rule and one Web Application rule for the same attack; write down what each sees that the other misses |
| 9 | [EDR & Ransomware Early Warnings](../rules/edr-ransomware.md) (15) | The late-stage pack: what an attacker does just before encryption (shadow copies, backups, EDR tampering) | Order Rules 1, 4, 5 and 10 by when they would fire in a ransomware intrusion, and say which one gives you the most time to respond |

Then see the same detections in four SIEM dialects — [Google SecOps](../rules/google-secops.md) (14), [QRadar](../rules/ibm-qradar.md) (10), [FortiSIEM](../rules/fortisiem.md) (10), [Wazuh](../rules/wazuh.md) (10). These 44 are translations of the detections above, not new detections.

**How to read a pack (30–45 minutes each):** read the rule, cover the false-positives section, and predict the false positives yourself before looking. Then ask: *what log would I need, and what happens to this rule if that log stops arriving?* Those two habits — predicting noise and questioning data — are what separate analysts from rule-collectors.

## Phase 5 — Proof & practice

### Deep-dive sections (after Phase 4)

Three specialist sections extend the core path; take them in any order once the rule packs make sense:

- **[SIEM Platforms](siem-platforms/README.md)** (Part 09) — Google SecOps (+SOAR), IBM QRadar, FortiSIEM and Wazuh on one comparable template, with the same three detections and one shared incident ("Night Shift") in every platform.
- **[Thales: Key Management & HSMs](thales/README.md)** (Part 24) — cryptography foundations, HSMs, CipherTrust Manager + Luna, key lifecycle, and SIEM monitoring of key operations.
- **[Authentication: From Passwords to Passkeys](authentication/README.md)** (Part 25) — passwords/OTP/biometrics, MFA + certificates, Kerberos + NTLM, SAML/OAuth/OIDC, and FIDO2 passkeys, organised as a weakness → attack → successor chain with a SOC playbook mapped to the AD and Entra ID rule packs. Read it alongside Phase 4's identity packs (Entra ID, Active Directory) — the playbook's detections are those packs' rules.
- **[Encryption: DES to Post-Quantum](encryption/README.md)** (Part 26) — AES modes + ChaCha20, RSA/ECC + hybrid encryption, hashing/signatures/PKI, TLS 1.3 + key management, data protection everywhere and post-quantum ML-KEM/ML-DSA, organised as a weakness → attack → successor chain with a SOC playbook mapped to the network, WAF and ransomware rule packs. Read it alongside the Thales section — foundations there, depth here.

### Sigma conversions

The [`sigma/`](../sigma/) folder converts explained rules into machine-readable Sigma you can turn into Splunk, Sentinel/XDR, Elastic, or other SIEM queries. After finishing the Windows pack:

1. Read [`sigma/README.md`](../sigma/README.md) — especially the pipeline and tuning sections.
2. Convert two or three Windows rules with `sigma-cli` and compare the output with your hand-written versions from Phase 4.
3. Open a conversion issue or PR for a rule that has no Sigma file yet. A merged conversion is public, verifiable proof of skill — worth more in an interview than any certificate claim you cannot demonstrate.

### The sister repo: SOC Interview Playbook

The [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook) contains 100 interview Q&A built on this material. Use it *after* each phase, not instead of it:

- After Phase 1–2: answer the SOC/SIEM fundamentals questions out loud, in your own words.
- After Phase 3: answer the detection/tuning questions; every answer should reference a rule you have actually read.
- After Phase 4: work through the scenario questions pack by pack. If a question exposes a gap, go back to that rule — the Playbook tells you *what* is asked; this repo teaches you *why* the answer is true.

Memorising Playbook answers without this repo produces brittle knowledge that collapses under a follow-up question. Reading this repo without the Playbook leaves you unsure how the material is examined. Together they close the loop.

## A realistic weekly cadence

Consistency beats intensity. A sustainable rhythm for someone studying alongside a job or college:

| Day | Session (45–60 min) |
|-----|---------------------|
| Mon | One guide, with the practice step done in writing |
| Wed | Half a rule pack (7–8 rules), false-positive prediction exercise |
| Fri | Other half of the pack + one hand-written SIEM conversion |
| Sun | 30 min review: re-read your notes, answer 5 Playbook questions aloud, note gaps |

At that pace: guides in ~8 weeks (or ~4 if you add a second guide on Wednesdays), all 153 rules in ~10 more weeks, with Sigma conversions and interview practice woven through the second half. Faster is fine; skipping the practice steps is not — they are where the learning actually happens.

## How to know you are ready for the next step

You are ready to move from studying to *doing* (home lab, internships, junior roles, open-source contributions) when you can, without notes:

1. Explain the SIEM pipeline (collect → parse → normalize → enrich → correlate → alert) and where each stage can silently fail.
2. Take an unfamiliar detection idea and write it as source → filter → grouping/window → threshold → severity, with named false positives.
3. Trace one full attack story across at least three packs (email → identity → endpoint is the classic) and name the rule that fires at each stage.
4. Convert one Sigma rule into a real SIEM query and explain every field mapping you changed.

If any of those feel shaky, that is your next study target — the path above tells you exactly which guide or pack covers it.

## A final honest note

This repository is free, MIT-licensed teaching material maintained in the open. It will not, by itself, get anyone hired — hiring depends on demonstrated skill, communication, and opportunity. What sustained work through this path *does* produce is demonstrable: conversions you shipped, issues you filed, a learning record you can link to. Build that record as you go (notes, PRs, a small home-lab write-up), and let the evidence speak.

Questions, corrections, and new-rule proposals are welcome via [issues](https://github.com/Mitigating-attack/soc-siem-fundamentals/issues) — see [CONTRIBUTING](../CONTRIBUTING.md).
