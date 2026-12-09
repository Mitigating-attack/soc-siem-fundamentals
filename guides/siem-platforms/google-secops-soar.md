# Google SecOps SOAR: Cases, Playbooks, and Response Automation

> Part of the SOC & SIEM Fundamentals series — SIEM Platforms section. This guide is the SOAR companion to [Google SecOps](google-secops.md): that guide covers ingestion, UDM, and YARA-L detection; this one covers what happens after a detection fires — cases, enrichment, playbooks, approvals, and closure. Defensive content only.
>
> **Last verified: 2026-12.** Google renames and repackages SecOps features often. Anything tagged **(verify current)** is a product name, limit, or behaviour that was right when written but should be checked against Google's documentation or your tenant before you build on it. Untagged statements are either stable platform concepts or general SOC engineering practice that transfers to any SOAR.

SOAR — Security Orchestration, Automation and Response — is where detections become work. A SIEM that detects perfectly but hands analysts a raw alert queue still fails: analysts drown in lookups, containment waits for someone to wake up, and the same phishing email gets investigated forty times. SecOps puts case management and playbook automation in the same console as detection, sharing the same entities and event history. This guide explains that model, its building blocks, three playbook patterns worth building first, and one phishing case worked end to end.

## At a glance

- **Deployment:** Cloud-native SaaS, one console for SIEM and SOAR; on-premises reach via remote agents **(verify current)**.
- **Data model:** UDM events and a shared entity model (users, hosts, IPs, files, domains) used by detections, cases, and playbooks alike.
- **Detection → response:** YARA-L detections become alerts, alerts group into cases, and cases trigger playbooks that enrich, ask for approval, and act through integrations.

## Where it shines / where it hurts

**Where it shines.** The detection-to-case path is native: a YARA-L detection opens a case with outcome variables attached, and the analyst pivots into the same UDM events the rule matched. Enrichment fetched once (a VirusTotal verdict, asset criticality) is visible everywhere the entity appears. For phishing, identity, and endpoint containment — this guide's three patterns — the catalog covers the tools most SOCs run.

**Where it hurts.** A playbook is only as reliable as the APIs, credentials, and rate limits under it, and those break quietly. Grouping has sharp edges: too aggressive and incidents hide in noisy cases; too loose and one event spawns duplicate cases. Automation amplifies mistakes at machine speed — a wrong containment rule can isolate a fleet before anyone notices. Sections 5 and 11 exist because of this.

## 1. SOAR in SecOps: the unified model

Most SOCs historically ran a SIEM for detection and a separate SOAR (or ticketing system) for response, joined by brittle glue. SecOps merges them. Three objects carry the whole flow:

- A **detection** is a YARA-L rule (or curated detection) matching events. It carries the matched UDM events plus the rule's **outcome variables** — computed values such as `$risk_score`, the affected user, or a count of failures.
- An **alert** is a detection promoted for action. Not every detection alerts: contributor rules in a risk-based alerting design detect without alerting, feeding entity risk instead (see the SIEM guide). Alerting detections create alerts with severity and priority derived from the rule.
- A **case** is the unit of analyst work. One or more alerts group into a case; the case owns the investigation, the playbook runs, the analyst's notes, and the closure decision.

```mermaid
flowchart LR
    A[UDM events] --> B[YARA-L detection<br/>+ outcome variables]
    B --> C[Alert]
    C --> D{Grouping}
    D --> E[Case]
    E --> F[Playbook runs]
    E --> G[Analyst investigation]
    F --> H[Integrations:<br/>EDR, IdP, email, TI]
    G --> I[Close with reason]
    I --> J[Metrics + rule tuning]
```

**Grouping** decides which alerts share a case: SecOps groups by similarity — shared entities (same user, host, or observable), same rule, time window — using grouping logic you configure **(verify current naming and controls)**. Good grouping turns "47 failed-logon alerts" into one case about one account. Analysts can **merge** cases manually when two cases prove to be one incident. Treat grouping rules as detection logic, not cosmetics.

The **shared entity model** makes the unified console more than a tabbed UI: the user in a detection's outcome is the same entity object the case displays, the playbook enriches, and risk analytics scores. A hash verdict learned in one case appears in the next case mentioning that hash — unlike a bolted-on SOAR, where the SIEM sends JSON and the SOAR re-parses it into its own schema.

**Siemplify heritage.** SecOps' SOAR descends from Siemplify, acquired by Google in 2022 and rebranded through Chronicle SOAR to Google SecOps SOAR **(verify current naming)**. Siemplify-era vocabulary ("environments", "blocks", some action names) still appears in older docs and community playbooks.

> **Interview angle:** "What is the difference between a detection, an alert, and a case in SecOps?" — A detection is a rule match with outcome variables; an alert is a detection promoted for action; a case is the grouped unit of analyst work that owns investigation, playbook runs, and closure. Many detections never alert (risk contributors), and several alerts can share one case.

## 2. Case management lifecycle

A case moves through five stages. Designing each stage deliberately — rather than accepting defaults — is most of SOAR implementation work.

**Ingest.** Cases arrive from SIEM alerts (the main path), SOAR **connectors** pulling external systems (a phishing mailbox, a ticketing queue), and manual/API creation. Connector items become alerts with entities extracted, so a reported email enters the same lifecycle as a YARA-L detection.

**Group and merge.** Alerts matching open cases join them; the rest open new ones; analysts merge what the logic missed. Watch *over-grouping* (shared entities like NAT IPs collapsing distinct incidents) and *under-grouping* (one incident fragmenting across analysts).

**Triage.** Cases land in **queues** by priority, type, or environment and are assigned by rule or queue lead **(verify current assignment options)**. Priority combines severity with entity context — the same detection on a domain controller outranks a test VM. SLA clocks start here (Section 6).

**Investigate.** The case view gives four working surfaces **(verify current names)**: the **entity explorer** (every entity with its enrichment, risk, and cross-case history), the **timeline** (SIEM events, playbook steps, and analyst actions in one time-ordered record), **insights** (platform observations such as related alerts), and the **wall** (notes and evidence — your audit trail; if it isn't on the wall, it didn't happen). From the case, analysts pivot into UDM search without re-typing identifiers.

**Respond and close.** Response runs through playbooks (Section 3) or one-off manual actions. Closure requires a **closure reason** and a **root cause**: true positive, benign true positive (real but authorised), false positive, or duplicate. This data feeds Section 10's metrics and Section 9's tuning loop — a case closed without a reason teaches the system nothing.

**Environments and multi-tenancy.** **Environments** partition cases, playbooks, and integrations for business units, regions, or MSSP customers **(verify current behaviour)**; with SIEM-side data RBAC scopes, one tenant can serve several SOCs with separated queues and credentials. Decide the model early — moving playbooks between environments later is migration work.

**Roles.** Tier 1 triages and runs enrichment; tier 2 investigates and approves containment; tier 3 owns playbooks and grouping; a SOAR engineer owns integrations and credentials. Mirror this in platform roles so approval rights match the org chart.

## 3. Playbook building blocks

A **playbook** is a workflow attached to cases: when a case matches the playbook's trigger conditions, the workflow runs. Playbooks are built in a visual designer **(verify current naming)** from these parts:

- **Triggers** decide when a playbook runs: a case/alert is created with certain properties (rule, severity, environment, entity type), a case changes state, or an analyst starts it manually. A playbook firing on every case must be cheap and safe; destructive ones trigger narrowly.
- **Actions** are the steps: call an integration ("VirusTotal: get file report"), run a SIEM search, set a case field, notify, create a ticket. Each has inputs (filled via placeholders) and outputs (JSON later steps read).
- **Conditions and flow** branch the workflow: if/else on outputs, loops over entity lists, parallel branches, waits. Every condition needs an explicit else path — the unhandled branch is where playbooks silently die (Section 11).
- **Blocks** are reusable sub-playbooks ("enrich IP observable", "notify case owner") that many playbooks call, so a bug is fixed once, not thirty times. Version blocks like code.
- **Views and widgets** shape the analyst's decision surface — verdict tables, entity cards, action buttons — instead of raw JSON **(verify current naming)**.
- **Placeholders and expressions** bind data between steps **(verify current syntax)**. Most playbook bugs live here: a placeholder resolving empty because an upstream action returned a different shape. Check for empty values before acting.
- **Simulator and testing.** Exercise playbooks against sample or historical cases before they run live **(verify current simulator naming)**; inspect every action's inputs and outputs, then enable on live triggers.

One design rule covers most of this section: **a playbook is production code that can isolate hosts and disable accounts.** It gets the same review, testing, and change control as a detection rule — more, because its blast radius is larger.

> **Interview angle:** "How do you test a playbook safely?" — Simulate it against historical cases and inspect action inputs/outputs, enable it first on a narrow trigger with enrichment-only steps, add approval gates before any destructive action, and watch failure rate and approval latency before widening the trigger. Never debut a containment action on a live, unscoped trigger.


## 4. Integrations and actions catalog

Playbooks act through **integrations**: packaged connectors to external products, installed from the SecOps marketplace/content hub **(verify current naming)**. Each integration exposes **actions** (things a playbook step can do), **connectors** (scheduled pulls that ingest alerts or data into cases), and sometimes **jobs** (scheduled maintenance tasks such as syncing allowlists). The table below is the starter catalog most SOCs build first. Action names are paraphrased — check your installed integration version for exact names **(verify current)**.

| Category | Integration | Key actions (2–3) | Typical playbook use |
|---|---|---|---|
| Threat intelligence | VirusTotal / Google Threat Intelligence (GTI) | File/URL/domain/IP report; relationship lookup; submit for analysis | Verdicts on observables in phishing and malware patterns |
| Threat intelligence | Mandiant (via GTI) | Indicator lookup with actor/campaign context; confidence scoring | Context that turns "bad IP" into an attributed, prioritised lead |
| EDR | CrowdStrike Falcon | Isolate host; get device details; search detections | Host containment and scoping in malware pattern |
| EDR | SentinelOne | Disconnect agent from network; fetch threats; get agent info | Containment; threat verification before isolation |
| EDR | Microsoft Defender for Endpoint | Isolate machine; run antivirus scan; collect investigation package | Containment plus evidence collection |
| Identity | Okta | Suspend user; revoke sessions; reset password / MFA factors | Identity-compromise containment |
| Identity | Microsoft Entra ID | Revoke sign-in sessions; disable account; force password change | Identity-compromise containment; BEC response |
| Email | Gmail / Google Workspace | Search messages; delete/purge message; get message details | Phishing search-and-purge; reporter handling |
| Email | Microsoft 365 / Exchange | Search mailbox; purge message (compliance search); get message trace | Phishing search-and-purge across mailboxes |
| Ticketing | ServiceNow | Create/update incident; add work notes; close with resolution | ITSM record, change linkage, closure sync |
| Ticketing | Jira | Create issue; transition status; add comment | Engineering follow-ups, tuning tickets |
| Comms | Slack | Post message to channel; DM user; interactive approval prompt | Notifications and approval gates |
| Comms | Microsoft Teams | Post card/message; notify channel | Notifications and approval gates |
| Comms | Email (SMTP/built-in) | Send notification; send reporter feedback | User notification where chat tools aren't used |

**Connectors vs actions vs jobs.** A *connector* runs on a schedule and creates alerts/cases from an external source — the phishing mailbox connector in Section 8 is the canonical example. An *action* runs inside a playbook when a step calls it. A *job* runs on a schedule for housekeeping — syncing a watchlist, expiring stale data. Confusing connectors with actions is a common design error: if data must *arrive* continuously, it's a connector; if a playbook needs it *on demand*, it's an action.

**Custom integrations.** When the catalog lacks what you need, SecOps provides an IDE for building integrations in Python **(verify current tooling)**. They are real software — credential management, error handling, tests, an owner. Prefer marketplace integrations; vendor-maintained actions survive API changes better than your fork.

**Remote agents** execute actions inside your network for systems Google's cloud cannot reach — on-premises AD, internal ticketing, segmented OT **(verify current naming and deployment model)**. Design for their failure: if the agent is down, playbooks must fail loudly, not close cases as if containment happened.

**Credential hygiene.** Use least-privilege service accounts per integration (a purge-capable mailbox account is a high-value target), store secrets in the platform credential store, calendar expiry, and alert on auth failures — expired credentials are the most common cause of silent playbook failure.

## 5. Human-in-the-loop

Automation decides *how fast*; humans decide *whether*. SecOps supports the human side with three mechanisms:

- **Manual actions** — integration actions run ad hoc from the case, keeping one-off response inside the case record.
- **Approval gates** — the workflow pauses for an authorised analyst to approve or reject the next step, evidence in view. Destructive steps sit behind gates: isolating a server, disabling an executive's account, estate-wide purge.
- **"Ask a question" / multi-choice steps** — structured questions ("Did you click? Yes / No / Not sure") whose answers branch logic and land on the wall as data, unlike free-text chat replies nobody files.

Every gate needs a **timeout with a safe default**: for workstation isolation during active encryption, "proceed and escalate"; for an email purge, "hold and re-notify". Decide per gate, write it in the playbook, and never let a timeout silently mean "approve" for irreversible actions.

The governing principle, worth printing on the SOC wall:

> **Automate enrichment fully, automate containment conditionally, never automate irreversible deletion without approval.**

Enrichment (lookups, context, scoping searches) is read-only: run it always, immediately, without asking. Containment (isolate, disable, revoke) is reversible but disruptive: automate it when confidence is high and the target class is low-risk (a workstation with a ransomware precursor), gate it when either is doubtful (a server, a privileged account). Irreversible actions (permanent deletion, wiping) always wait for a human. Section 7 applies this principle pattern by pattern.

> **Interview angle:** "Which SOAR actions would you fully automate, and which would you gate?" — Enrichment fully: it is read-only and every second saved compounds. Containment conditionally: auto-isolate workstations on high-confidence ransomware signals, gate servers and privileged accounts. Irreversible deletion never without approval. State the timeout default for every gate.

## 6. SLAs and timers

**SLA definitions** attach timers to cases by priority **(verify current configuration model)** — for example, critical acknowledged in 15 minutes and contained in 1 hour; medium acknowledged in 4 hours. Two timer types: **response SLA** (time to first meaningful action) and **resolution SLA** (time to closure with a reason).

**Pause conditions** stop the clock when the ball is legitimately elsewhere — waiting on a user, a vendor, business approval — as explicit states, not analyst discretion, or reporting becomes fiction. **Breach escalation** acts as timers approach limits: notify the queue lead at 75%, page the duty manager at breach, raise priority. Automate the watching.

SLAs discipline design: if approval latency breaches the containment SLA, fix staffing or gating (Section 5), not the SLA. Set timers from measured baselines and review breaches weekly.

## 7. Playbook design patterns

Three patterns cover most of a SOC's response volume. Each is specified the same way: flow, entities, decision points, approval gate, close criteria. They are the starter set from the implementation roadmap, designed to be built in this order: enrichment first (it makes everything else faster), then the three response patterns.

### 7.1 Pattern A: Phishing triage

**Trigger:** user-reported email (mailbox connector) or email-gateway alert. **Entities:** sender address/domain, URLs, attachment hashes, recipients, message ID.

```mermaid
flowchart TD
    A[Reported email ingested] --> B[Extract entities:<br/>sender, URLs, hashes, recipients]
    B --> C[Enrich: VT/GTI verdicts,<br/>Mandiant context, auth headers]
    C --> D{Verdict score}
    D -->|Benign| E[Notify reporter:<br/>legitimate mail] --> Z[Close: benign]
    D -->|Suspicious| F[Analyst review<br/>with evidence view]
    D -->|Malicious| G[Search estate:<br/>all recipients, clicks]
    F -->|Confirmed malicious| G
    F -->|Benign| E
    G --> H{Approval gate:<br/>purge + block}
    H -->|Approved| I[Purge messages,<br/>block sender/URL]
    I --> J{Any clicks?}
    J -->|Yes| K[Identity pattern:<br/>reset creds, revoke sessions]
    J -->|No| L[Notify reporter + recipients]
    K --> L
    L --> M[Close: true positive<br/>+ metrics]
```

**Decision points:** the verdict score (Section 8 defines the table), the analyst's confirmation on suspicious mail, and the click check that escalates into the identity pattern. **Approval gate:** before purge and block — purging legitimate mail estate-wide is the classic SOAR own-goal. **Close criteria:** verdict recorded, all copies purged or confirmed absent, clickers handled, reporter notified.

### 7.2 Pattern B: Malware containment

**Trigger:** EDR detection or high-confidence YARA-L rule (shadow-copy deletion, LSASS access, TI hash match). **Entities:** host, user, process tree, file hashes, destination IPs/domains.

```mermaid
flowchart TD
    A[EDR / SIEM detection] --> B[Enrich: host criticality,<br/>user context, hash verdicts]
    B --> C{Confidence +<br/>host class}
    C -->|High + workstation| D[Auto-isolate host<br/>via EDR]
    C -->|Server or uncertain| E{Approval gate}
    E -->|Approved| D
    E -->|Rejected| F[Analyst-led<br/>investigation]
    D --> G[Scope: other hosts<br/>with same hash/IOC]
    G --> H[Collect triage package;<br/>disable user if creds involved]
    H --> I{Eradication<br/>confirmed?}
    I -->|Yes| J[Release isolation,<br/>close with root cause]
    I -->|No| F
```

**Decision points:** the confidence/host-class fork is Section 5's principle made concrete — a wrong workstation isolation costs one user's afternoon; a wrong server isolation costs a business service. **Approval gate:** server isolation, user disablement. **Close criteria:** host cleaned or rebuilt, scoping negative, entry vector identified or explicitly unknown.

### 7.3 Pattern C: Identity compromise

**Trigger:** brute-force-then-success, spray-then-success, impossible travel with corroboration, MFA fatigue with approval, privileged group add. **Entities:** user account, source IPs, devices, sessions, mailbox rules, MFA methods.

```mermaid
flowchart TD
    A[Identity detection] --> B[Enrich: recent logons,<br/>devices, risk, privileges]
    B --> C{Compromise<br/>likely?}
    C -->|Unlikely| D[User check-in<br/>multi-choice step] --> E{User confirms<br/>activity?}
    E -->|Yes| F[Close: benign TP<br/>+ tuning note]
    E -->|No / no reply| G
    C -->|Likely| G{Approval gate:<br/>revoke + reset}
    G -->|Approved| H[Revoke sessions,<br/>force password reset]
    H --> I[Check persistence:<br/>MFA methods, mailbox rules,<br/>group memberships]
    I --> J[Remove attacker<br/>persistence]
    J --> K[Notify user + manager;<br/>close with root cause]
```

**Decision points:** the likelihood fork (risk score, privilege, corroborating signals) and the user check-in, which resolves most impossible-travel noise without a reset. **Approval gate:** session revocation and password reset for privileged or executive accounts; standard accounts may auto-reset on high confidence. **Close criteria:** sessions revoked, password changed, persistence checks clean, user confirmed back in control.

### 7.4 Cross-patterns

Five habits separate playbooks that survive production from demo-ware:

- **Enrichment-first.** Gather context before any decision; it is risk-free and makes every later branch smarter.
- **Idempotent actions.** Running a step twice must be safe (isolate an isolated host, purge a purged message). Playbooks retry and triggers double-fire — design for it.
- **Failure branches.** Every call can fail (timeout, auth, rate limit): retry with backoff, fall back to a manual case task, notify the owner. A playbook stopping silently mid-containment is worse than none.
- **Dedup before notify.** Check prior notification before sending again; spam trains users to ignore the SOC.
- **Auto-close known-benign with an audit trail.** Close agreed-benign cases automatically, but record verdict, evidence, and the rule that fired on the wall, and QA-sample the closures (Section 10).


## 8. Worked walkthrough: phishing, end to end

A user reports a suspicious email with the phish-report button at 09:12. Here is the case that results, step by step. Times are illustrative for a tuned deployment; the sequence and the automated/manual split are the point.

**Ingest.** The mailbox connector polls the reporting mailbox (Gmail or Microsoft 365) and creates an alert from the reported message, preserving the original headers and attachments. A case opens in the phishing queue; the phishing playbook triggers. Entities are extracted automatically: sender address and domain, reply-to, subject, URLs (including rewritten gateway links, unwrapped where possible), attachment names and hashes, the reporting user, and the message ID.

**Enrich.** Parallel branches run: VT/GTI reports for each URL, domain, and hash; Mandiant context; header authentication results (SPF, DKIM, DMARC); sender reputation and domain age; a SIEM search for other recipients. Suspicious items go to sandbox detonation if licensed **(verify current availability)**. Results land as one verdict view — one screen, not six tabs.

**Verdict.** The playbook scores the evidence. A starting table — tune the weights to your environment and your gateway's reliability:

| Signal | Points |
|---|---|
| Attachment hash malicious in VT/GTI (multiple engines) | +50 |
| URL/domain malicious in VT/GTI or Mandiant-attributed | +40 |
| DMARC fail with lookalike sender domain | +25 |
| Sender domain registered < 30 days | +15 |
| URL detonation: credential-harvest page | +40 |
| SPF/DKIM/DMARC all pass, aligned, known sender | −30 |
| Attachment hash known-good (signed, prevalent) | −20 |

| Total score | Verdict | Route |
|---|---|---|
| ≥ 60 | Malicious | Containment path (approval-gated) |
| 25–59 | Suspicious | Analyst review with evidence view |
| < 25 | Benign | Notify reporter, auto-close with audit trail |

**Contain.** The playbook scopes first: a mailbox search finds every recipient (same message ID, then sender + subject pattern), and a UDM search over proxy/DNS logs (`NETWORK_HTTP`, `NETWORK_DNS`) checks who clicked. Then the approval gate: the analyst sees the verdict, recipient count, and click evidence. On approval, the message is purged estate-wide, sender and URL blocked at the gateway, and clickers hand off to the identity pattern — sessions revoked, resets forced, mailbox rules and MFA methods checked.

**Notify and close.** The reporter gets feedback ("a real phish — removed; thank you"), clickers get targeted guidance, and the case closes as a true positive with verdict score, purge count, and click count recorded.

**Mock case timeline:**

| Step | Automated or manual | Time from report |
|---|---|---|
| Connector ingests reported mail, case created | Automated | 0:02 |
| Entity extraction (sender, URLs, hashes, recipients) | Automated | 0:03 |
| VT/GTI + Mandiant enrichment, auth-header checks | Automated | 0:05 |
| Verdict score computed: 85 → malicious | Automated | 0:05 |
| Estate search: 34 recipients found | Automated | 0:07 |
| Click check via UDM search: 2 users clicked | Automated | 0:09 |
| Analyst reviews evidence view, approves purge + block | Manual (approval gate) | 0:14 |
| Purge across 34 mailboxes; sender/URL blocked | Automated | 0:17 |
| Identity pattern: sessions revoked, resets forced for 2 users | Automated after gate | 0:20 |
| Reporter + clicker notifications sent | Automated | 0:21 |
| Case closed: true positive, metrics recorded | Automated (analyst confirms) | 0:22 |

Worked manually, this case typically takes 45–90 minutes and still misses recipients. The playbook's win is completeness and consistency — the same verdict logic at 09:12 and 03:00 — not just speed.

> **Interview angle:** "Walk me through automating phishing response." — Connector ingest, entity extraction, parallel enrichment (VT/GTI, Mandiant, auth headers), a scored verdict with thresholds, estate-wide scoping including click evidence from SIEM logs, an approval gate before purge, identity hand-off for clickers, reporter feedback, and closure with metrics. Name what stays manual: the purge approval.

## 9. Unified SIEM + SOAR workflows

The unified model pays off when detection and response are designed together, not merely connected.

**Outcome variables drive playbooks.** YARA-L `outcome` variables become case fields that triggers and branches read: auto-contain when `$risk_score >= 90` on a standard account, analyst review at mid-range, enrich-and-close when the rule marks the pattern known-benign. Design outcomes with the playbook author in the room — fields a playbook needs should be computed by the rule, not re-derived later.

**Closure reasons feed rule tuning.** Aggregate them weekly: high-FP rules go to detection engineering with case links attached; benign-TP clusters become reference-list exclusions with owners and expiry; slow true positives become playbook improvements. This loop only works if closure discipline (Section 2) holds.

**Detection-to-response mapping.** Each rule in our [Google SecOps rule pack](../../rules/google-secops.md) maps to a playbook. Building this table for your own rules is the fastest way to find detections with no response plan:

| Rule (pack #) | Playbook | Automation posture |
|---|---|---|
| 1. Brute force → success | Identity compromise | Gate revoke/reset; auto for standard accounts at high confidence |
| 2. Password spraying | Identity compromise (contributor) | Enrich + watch; page only on spray-then-success variant |
| 3. Impossible travel | Identity compromise | User check-in first; escalate on no/negative reply |
| 4. MFA fatigue | Identity compromise | Gate; user contact in parallel |
| 5. LSASS access | Malware containment | Auto-isolate workstation; gate server |
| 6. Shadow-copy deletion | Malware containment (ransomware precursor) | Auto-isolate workstation immediately; gate server |
| 7. Audit log cleared | Malware containment (host investigation) | Enrich + scope first; isolate on corroboration |
| 8. Privileged group add | Identity compromise (privileged) | Gate always; verify change ticket automatically |
| 9. DNS tunnelling | Malware containment (network) | Enrich + scope; block domain gated |
| 10. Beaconing, rare destination | IOC/malware investigation | Enrichment + analyst review; containment on confirmation |
| 11. Mailbox forwarding rule | Identity compromise (BEC) | Gate rule removal + reset; check sent mail |
| 12. Large outbound transfer | Malware containment (exfiltration) | Enrich + scope destinations; gate host isolation |
| 13. TI indicator match | IOC match | Confirm allowed vs blocked; contain on follow-on activity |
| 14. Risk accumulation | Enrichment / triage | No containment; weekly risk review, contributor only |

Rule 14 and rule 2's spraying-only form are *contributors*: their "playbook" is enrichment and the weekly risk review, not containment. Forcing every rule into a response playbook misunderstands risk-based alerting.

## 10. SOAR metrics

Measure SOAR like a system, not a vibe. Six metrics cover most of it:

- **MTTR by playbook** — creation to containment (and to closure), per playbook and priority. Aggregates hide the one broken pattern.
- **Automation rate** — share of steps completed without analyst touch, per playbook. A falling rate signals a broken integration or a manual workaround.
- **Analyst time saved** — measure manual handling time on sampled cases (refreshed quarterly), multiply by automated volume, and report the method with the number. Without a method, it is marketing.
- **Approval latency** — gate firing to decision; usually the largest part of containment time, and a staffing number, not a technology one.
- **Playbook failure rate** — errored runs by playbook and action. Above low single digits, fix engineering before widening triggers.
- **Auto-close accuracy** — QA-sample 5–10% of auto-closures weekly; track the overturn rate. This is what makes auto-close trustworthy.

Review these alongside SIEM metrics (precision per rule, alert-to-case ratio) — SOAR metrics alone optimise the handling of noise.

## 11. Pitfalls

- **Over-automation.** Automating at a confidence the detection has not earned; symptom: analysts reversing containment. Earn automation in stages — enrichment, gated containment, conditional automation — on measured precision.
- **Brittle integrations.** APIs change, tokens expire, rate limits bite — at 03:00, during the incident. Failure branches, expiry alerting, health checks, manual fallback tasks.
- **Grouping errors.** Over-grouping hides incidents; under-grouping splits them across analysts. Exclude shared entities (NAT IPs, service accounts) from grouping keys; track merge/split rates.
- **No failure branches.** The happy path works in the demo. Every condition gets an else, every action a failure route, every gate a timeout default; test by breaking things in simulation.
- **No version control.** Live console edits with no review or rollback. Export playbooks/blocks to Git **(verify current export/API options)**, review like code, rehearse rollback.
- **Notification spam.** Dedup-before-notify, one notification per state change, quiet-hours logic for non-urgent messages.
- **Unowned playbooks.** Every playbook and integration gets a named owner and review date, like reference lists.

## 12. Gemini features

Google has been adding Gemini assistance to SecOps — case summarisation, natural-language search, and playbook/rule drafting help among the announced directions **(verify current: features, naming, and availability by package and region change quickly)**. Treat generated summaries as drafts to verify against the case evidence, and generated playbook logic with the same review rigour as any other production code (Section 3). The durable skills in this guide — grouping design, approval discipline, failure branches, metrics — remain yours to own regardless of how much drafting assistance the platform offers.

## Summary

SecOps SOAR works when detection and response are one design: YARA-L outcome variables route cases, grouping turns alerts into workable incidents, enrichment runs instantly and fully automatically, containment runs conditionally behind approval gates with safe timeout defaults, and closure reasons feed rule tuning. Build in order — universal enrichment, then phishing, malware containment, and identity compromise — measure MTTR, automation rate, approval latency, and failure rate per playbook, and let the metrics, not enthusiasm, decide what gets automated next.

**Things that change** (re-verify before building): product and feature naming (SecOps SOAR, Siemplify-era terms), grouping controls, playbook simulator and views/widgets naming, placeholder syntax, marketplace integration names and action sets, remote-agent deployment model, SLA configuration, custom-integration IDE tooling, Gemini feature availability, and package entitlements. Last verified: 2026-12.

## Further reading

- Google Cloud documentation: Google Security Operations (SecOps) — SOAR case management, playbooks, and integrations. Start from the SecOps documentation hub at cloud.google.com and follow the SOAR sections **(verify current URLs)**.
- Google SecOps integration/marketplace documentation for the specific integrations in Section 4 (VirusTotal/GTI, CrowdStrike, Okta, Microsoft 365, ServiceNow).
- The companion guide in this repo: [Google SecOps](google-secops.md) — UDM, YARA-L, outcome variables, and risk-based alerting behind the detections this guide responds to.
- This repo's rule pack: [Google SecOps rules](../../rules/google-secops.md) — the 14 detections mapped to playbooks in Section 9.
