# DESIGN — SIEM Platforms section (Google SecOps, IBM QRadar, FortiSIEM, Wazuh)

> Working design doc for Muse (builder) and Rizwan (owner). Written 2026-12-09 by Claude.
> Status: **proposal**. Delete this file (or move it out of `guides/`) once the section ships, since it's internal planning and not reader content.
> Inputs: Rizwan's brief (2026-12-09), the current `guides/google-secops-implementation.md` (~4,900 words), `rules/google-secops.md` (14 rules), and `guides/google-secops-claude-notes.md` (merge notes and the YARA-L fix list in §10).

---

## 0. Design principles

1. **One section, comparable parts.** Every platform guide uses the same template and headings, so a reader can open two side by side and compare the same topic in each.
2. **Same use cases, four dialects.** Worked examples reuse detections that already exist in our platform-neutral packs. The reader sees one idea written four ways, which is the series' core teaching point: *the detection is the idea; the query is just spelling* (guide 07).
3. **Bridge, don't repeat.** Guides 02–08 already teach parsing, normalization, rule lifecycle and use cases. The shared sub-guide maps those concepts onto each platform's vocabulary and does not re-teach them.
4. **Honest and dated.** Vendor facts that change (names, licensing, versions, feature status) get a `(verify current)` tag and appear in one accuracy register (§7). No prices. No vendor-bashing. Each platform gets "where it shines" and "where it hurts".
5. **Testable where possible.** Wazuh is free and runs in Docker, so its examples are tested with `wazuh-logtest` and ship with sample logs. For the commercial platforms we say clearly which examples were validated in a console and which are syntax-reviewed only.

---

## 1. Section architecture

### 1.1 File layout

```
guides/
  siem-platforms/
    README.md                 # Section index, how to choose a platform, comparison matrix, Rosetta-stone terms table
    00-common-concepts.md     # Shared sub-sections (cross-platform bridge)
    google-secops.md          # MIGRATED from guides/google-secops-implementation.md and merged with the notes
    google-secops-soar.md     # NEW: SOAR deep-dive (the expansion Rizwan asked for)
    ibm-qradar.md             # NEW
    fortisiem.md              # NEW
    wazuh.md                  # NEW
    assets/                   # Optional diagrams (Mermaid inline preferred; PNG only if needed)
  google-secops-implementation.md   # STUB: 5 lines, "moved to siem-platforms/google-secops.md"
rules/
  google-secops.md            # Stays (fixes applied)
  ibm-qradar.md               # NEW dialect pack
  fortisiem.md                # NEW dialect pack
  wazuh.md                    # NEW dialect pack (XML; tested)
tests/wazuh/                  # Optional: sample logs and expected rule IDs for wazuh-logtest
```

Why SecOps gets two files: the current guide is already ~4,900 words. Merging the notes and adding a full SOAR section would push it past 9,000, well beyond the 4,000–6,000 target. A separate `google-secops-soar.md` keeps both readable. The SOAR section of `google-secops.md` (template §13) becomes a ~400-word summary that links to it. QRadar SOAR, FortiSIEM automation and Wazuh active response stay inline in their own guides, because there's less to say about them.

### 1.2 The shared sub-guide (`00-common-concepts.md`, 2,500–3,500 words)

| Sub-section | Content | Bridges to |
|---|---|---|
| **A. Ingestion patterns** | The four delivery patterns (agent, syslog/collector, API pull, cloud-native feed), and how each platform implements each. One table: rows = source category (Windows, Linux, firewall, cloud IaaS, SaaS/IdP, EDR, email), columns = platform mechanism. Includes buffering and loss, time sync, and "silent source" monitoring. | Guides 05, 06 |
| **B. Parsing and normalization** | One raw Windows 4625 event shown four ways after parsing: UDM, QRadar normalized fields plus QID, FortiSIEM `eventType` plus attributes, Wazuh decoded `win.*` fields. Also covers custom-parser escape hatches (parser extensions, DSM Editor, FortiSIEM XML parser, Wazuh decoders). | Guides 03, 04 |
| **C. Detection engineering lifecycle** | Idea → data check → write → test → shadow/silent mode → tune → promote → review. What "test" and "silent mode" mean in each product (YARA-L test run and alerting-off rules; QRadar rule test plus disabling the offense action; FortiSIEM rule test and Incident Explorer; `wazuh-logtest` and `level 0`/no-alert rules). Detection-as-code options per platform (verify current for APIs). | Guide 07 |
| **D. MITRE ATT&CK coverage method** | How each platform tags rules (SecOps rule meta; QRadar Use Case Manager app, verify current; FortiSIEM technique tags on rules; Wazuh `<mitre><id>`). One method for all: pin the ATT&CK version, map from the rule packs, generate a Navigator layer (the notes' §7.3 script → `tools/attack_layer.py`), and treat coverage as "data + rule + tested", not "rule exists". | Rule packs, RULES_INDEX |
| **E. SOC metrics** | The 10 metrics from the notes' §7.2 (MTTD, MTTR, alert-to-incident ratio, FP rate per rule, source health, coverage %, and so on), with where each number comes from in each platform. | Guide 01 |

### 1.3 Terminology Rosetta stone (goes in `siem-platforms/README.md`)

This is the single most useful table for an interview candidate switching between tools. Draft:

| Concept | Google SecOps | IBM QRadar | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Normalized data model | UDM | Normalized event fields + QID map | Event attributes + `eventType` (CMDB-aware) | Decoded fields (`data.*`, `win.*`); ECS-like in indexer, no single enforced model |
| Parser | Parser (CBN) / parser extension | DSM (+ DSM Editor) | Event parser (XML) | Decoder (XML) |
| Data source object | Log type + feed/forwarder | Log source (Log Source Management app) | Device in CMDB / reporting IP | Agent / agentless syslog source |
| Correlation rule | YARA-L rule (single/multi-event) | CRE rule + building block | Rule (subpatterns) | Rule (XML) with `if_sid` / `frequency` |
| Alert container | Detection → alert → **case** (SOAR) | **Offense** | **Incident** | Alert (indexer document); no native case object |
| Watchlist / lookup | Reference list / data table | Reference set / map / map of sets / table | Watch list / CMDB group / lookup table | CDB list |
| Query language | UDM search / YARA-L search (verify current naming) | AQL | Analytics search (GUI + filters) | DQL/Lucene in dashboard; OpenSearch query DSL |
| Behaviour analytics | Risk analytics / UEBA (verify current) | UBA app (verify current status) | FortiSIEM UEBA (agent-based) | None native; via rules + external tools |
| SOAR | Google SecOps SOAR (Siemplify heritage) | IBM QRadar SOAR (Resilient heritage) | FortiSOAR (separate product) + built-in remediation | Active response + integrations (Shuffle, etc.) |

### 1.4 Decision: where do the rule packs live?

**Recommendation: keep `rules/google-secops.md` where it is, and add the new dialect packs under `rules/`. Don't move packs into the section.**

Reasons:
- **Repo convention.** `rules/` = detections, `guides/` = explanations. README, RULES_INDEX and the Sigma folder all assume that split. Moving one pack into a guide folder would make it the only exception.
- **Stable links.** `rules/google-secops.md` is already linked from README, RULES_INDEX and probably from outside the repo (LinkedIn posts and so on). GitHub has no redirects.
- **Different reading modes.** Guides are read from start to finish; packs are looked up. Each platform guide shows its **3 worked examples inline**, fully explained, and links to its pack for the rest.

**Rule-count decision for Rizwan (flag):** today's "151" = 137 platform-neutral + 14 SecOps translations. Adding three dialect packs at about 10 rules each would make it ~181, but those are translations, not new detections. **I recommend reporting the two separately:** "137 explained detections + N platform implementations across 4 SIEMs". It's more honest, and it reads better in an interview. This changes the README headline, so Rizwan decides.

Dialect pack size: **10 rules each** for QRadar, FortiSIEM and Wazuh, chosen from the 14 SecOps use cases so that all four packs cover the same use cases where the platform supports them. Where a platform can't do a use case well (for example, impossible travel in Wazuh without geo enrichment), say so in a "Not a good fit here" note instead of forcing it.

---

## 2. Common template (every platform guide uses these headings in this order)

Each guide opens with a 3-line **"At a glance"** box (deployment, data model, detection language) and a **"Where it shines / where it hurts"** pair. It closes with a summary and "Further reading" (vendor docs only).

| # | Heading | Must contain | Target words |
|---|---|---|---|
| 1 | Architecture & deployment models | Component diagram (Mermaid), data flow, deployment options (SaaS / on-prem / hybrid / all-in-one vs distributed), HA, sizing drivers | 450 |
| 2 | Licensing & cost model | *How* it's metered (EPS, FPM, devices, GB/day, per-asset, free), what drives cost, cost traps. No prices. Every claim tagged (verify current) | 250 |
| 3 | Integration mechanisms | Table by source category (Windows, Linux, network/firewall, cloud, SaaS/IdP, EDR, email): mechanism, protocol, gotchas | 450 |
| 4 | Parsing & normalization | The data model, the 4625 example (cross-ref common concepts B), custom-parser workflow, parser testing | 450 |
| 5 | Detection language | Language anatomy, rule types, **3 worked example rules** (§5 of this doc): rule, line-by-line explanation, ATT&CK, FPs, tuning knobs | 1,100 |
| 6 | Correlation & alert/offense/incident management | How alerts group, scoring (magnitude/severity/risk), dedup, lifecycle states | 350 |
| 7 | Threat intelligence | Built-in feeds, custom IOC lists, matching patterns, IOC expiry | 300 |
| 8 | UEBA / analytics | What exists, how it scores, honest limits | 250 |
| 9 | Threat hunting | Query language for hunting, 3 example hunt queries, saving hunts as rules | 350 |
| 10 | Dashboards & reporting | Native options, the 5 dashboards a SOC needs, compliance reports | 250 |
| 11 | SOAR / automation | Native or adjacent SOAR, one automation example (SecOps: summary + link to SOAR guide) | 300 |
| 12 | **Worked investigation walkthrough** | The shared scenario (§5.3) worked in this platform's UI, step by step | 500 |
| 13 | Implementation roadmap | Phased plan in weeks, same phase names across platforms (see below) | 350 |
| 14 | Tuning & pitfalls | Top 8 pitfalls, each with symptom → cause → fix | 300 |
| 15 | Migration notes | Moving *to* this platform from the other three: what translates, what doesn't | 250 |
| — | **Interview-angle callouts** | 4–6 per guide, inline, formatted as `> **Interview angle:** <question> — <crisp answer>` | (in the totals above) |

**Total target: 4,500–6,000 words per platform guide.**

**Standard roadmap phases** (keep the same names so the guides compare):
- Phase 0, Week 0: decisions that are expensive to change (tenancy, retention, naming, RBAC)
- Phase 1, Weeks 1–2: foundations and priority ingestion
- Phase 2, Weeks 3–4: parsing validation and use-case mapping
- Phase 3, Weeks 5–6: detection hardening, TI and UEBA baseline
- Phase 4, Weeks 7–8: response, automation and reporting

This also settles the notes' finding 11 (8 weeks vs 6). Use **8 weeks everywhere**, with a note that a small estate can compress Phases 3–4 into Weeks 5–6.

---

## 3. Platform-specific must-cover concepts

Each item lists the concept and **the angle to take**, so the guide teaches rather than lists features.

### 3.1 IBM QRadar (`ibm-qradar.md`)

| Concept | Angle |
|---|---|
| **Product status (lead with this)** | IBM sold the QRadar **SaaS** assets to Palo Alto Networks (announced May 2024, closed 2024; SaaS customers offered migration to Cortex XSIAM). IBM kept and continues **QRadar SIEM on-prem/software** and **QRadar SOAR**. The 2023 "QRadar Suite" branding (Log Insights, EDR/XDR, etc.) has partly unwound. **Every bit of this is (verify current)**; check IBM's lifecycle pages before publishing. The guide targets **QRadar SIEM 7.5.x on-prem**. |
| Components | Console, Event Collector (EC), **Event Processor (EP)**, **Flow Processor/Collector (QFlow)**, Data Node, App Host, Managed Hosts. Explain the pipeline: EC parses and coalesces → EP runs the CRE and stores to Ariel → Console. |
| Deployment | All-in-one (lab/SMB) vs distributed (EP per site/region, Data Nodes for retention, App Host to protect the console). HA pairs. Sizing driven by EPS/FPM and retention. |
| **DSMs & Log Source Management** | DSM = parser + QID mapping. Auto-discovery and its traps (duplicate or unknown log sources, "SIM Generic"). LSM app for bulk management. **DSM Editor** for custom properties and overrides. Log source extensions (LSX, legacy). Protocols: syslog, WinCollect (agent), JDBC, REST/Universal Cloud REST API, Amazon/Azure protocols. |
| QID and categories | QID map → high- and low-level categories. That's how rules stay vendor-neutral. This is QRadar's "normalization". |
| Custom properties | Extracting fields the DSM didn't. Optimizing ("parse at ingest") vs not, and the performance cost. |
| **AQL deep dive** | Anatomy (`SELECT … FROM events/flows WHERE … GROUP BY … LAST 24 HOURS`), key functions (`QIDNAME`, `LOGSOURCENAME`, `CATEGORYNAME`, `INCIDR`, `REFERENCESETCONTAINS`, `DATEFORMAT`, `UNIQUECOUNT`), `GROUP BY`/`HAVING`, flows vs events, performance (time-bound first, indexed properties), saved searches → reports. 6–8 example queries. |
| **CRE rules & building blocks** | Event, flow, common and offense rules. Tests (stateful, sequence, threshold). Building blocks as reusable "macros". Rule responses (create/contribute to offense, add to reference set, notify). |
| **Offenses & offense tuning** | Offense indexing field ("index on source IP" vs username): the most important and most misunderstood design choice. Magnitude = relevance + severity + credibility. Offense chaining, closing reasons, "noisy offense" tuning workflow, tuning via building blocks (e.g. BB:HostDefinition, BB:FalsePositive) and network hierarchy. |
| **Network hierarchy** | Why it matters (local vs remote, rule accuracy, offense naming). The first thing to get right. |
| **Reference data** | Sets, maps, maps of sets, tables. TTL/expiry, population by rule response or API, use in rules and AQL. |
| TI | Threat Intelligence app / STIX-TAXII feeds, X-Force (verify current), reference-set-based IOC matching. |
| **QRadar Advisor with Watson / UBA** | Advisor with Watson: **reached end of support; verify current status and say so plainly**. UBA app: risk scoring per user, ML add-on, model status (verify current). |
| **QRadar Network Insights (QNI)** | Deep packet inspection appliance enriching flows (file hashes, TLS, DNS). When it's worth it. |
| App framework / App Exchange | Use Case Manager (ATT&CK mapping), Pulse dashboards, Log Source Management, DSM apps. App Host offloads the console. |
| **QRadar SOAR (Resilient heritage)** | Cases (incidents), playbooks (the newer playbook designer vs legacy rules + workflows, verify current), functions, integrations via App Host, breach-notification/privacy module. QRadar → SOAR escalation of offenses. |
| **EPS licensing pitfalls** | EPS/FPM license pools, burst handling and the overflow buffer, events dropped or queued when over license, coalescing, filtering at source vs paying for noise, per-log-source "events of interest". (verify current: IBM licensing has moved toward RU/MVS-style models.) |
| Interview angles | "Offense vs event vs flow", "What does magnitude mean", "How do you tune a noisy offense without disabling the rule", "Why does the network hierarchy matter". |

### 3.2 FortiSIEM (`fortisiem.md`)

| Concept | Angle |
|---|---|
| **Architecture** | **Supervisor** (GUI, CMDB, rule engine coordination), **Workers** (scale-out parsing/analytics/query), **Collectors** (remote sites/tenants: collect, parse, buffer, forward), **Agents** (Windows/Linux). Event storage backends: **ClickHouse** (current default for new deployments in 6.x/7.x), EventDB (NFS), Elasticsearch/OpenSearch (verify current per version). Versions: **7.x line (verify current minor)**. FortiSIEM Cloud/SaaS option (verify current). |
| **CMDB & discovery** | FortiSIEM's differentiator: discovery over SNMP/WMI/SSH/API builds an asset and topology CMDB, so rules can reference device type, criticality and business service. Explain credentials, discovery schedules and why CMDB quality drives detection quality. |
| Collection | Syslog, Windows/Linux agents (monitoring templates), WMI/OMI pull, API pulls (cloud/SaaS), NetFlow/sFlow, performance and availability monitoring (also an availability/performance monitor, not only a SIEM). |
| **Event parsing (`ph*`)** | XML parsers: `patternDefinitions`, `parsingInstructions`, `collectFieldsByRegex`, `collectAndSetAttrByKeyValuePair`, `setEventAttribute`, `when` tests; **`ph*` system attributes and functions** (`phRecvTime`, `phEventCategory`, `phCustId`; function names to verify). **`eventType`** (e.g. `Win-Security-4625`) as the normalization key, plus event-type groups. Parser test tool in the GUI. |
| **Rules & incidents** | Rule = one or more **subpatterns** (filter + aggregation + group-by + time window) combined with AND / FOLLOWED_BY / NOT (sequence). Incident attributes, severity, clear conditions (auto-clear when the condition stops). Incident lifecycle and notification policies. |
| Rule types to teach | Threshold/aggregation, sequence (A followed by B), absence ("expected event missing"), baseline/statistical (profile-based), CMDB-condition rules. |
| **UEBA** | FortiSIEM UEBA (from the ZoneFox lineage): agent telemetry plus ML on user/host behaviour, anomaly → incident. Licensing is separate (verify current). Honest limits. |
| **FortiGuard TI** | FortiGuard IOC service integration (malware IPs/domains/URLs/hashes), plus custom threat feeds (STIX/TAXII, CSV) into watch lists. Matching in rules and at ingest. |
| Dashboards & reporting | Dashboards, the business-service view, and **compliance report packs** (PCI, HIPAA, ISO and so on): a real selling point to cover. |
| **Multi-tenancy / MSSP** | Service Provider vs Enterprise editions, organizations, per-org collectors, rule and report scoping, per-tenant CMDB. FortiSIEM is popular with MSSPs; explain why. |
| Automation | Built-in remediation scripts (block IP on FortiGate, disable AD user), notification policies, ticketing; **FortiSOAR** as the separate full SOAR. Fabric integration with FortiGate/FortiEDR/FortiNAC. |
| **Licensing** | Subscription by **devices/agents + EPS** (verify current); separate UEBA/agent licensing; collector licensing. Trap: discovery adds devices → license consumption grows. |
| Interview angles | "Why does CMDB matter for detection", "Supervisor vs Worker vs Collector", "How would you onboard a new MSSP tenant", "How does an incident auto-clear". |

### 3.3 Wazuh (`wazuh.md`)

| Concept | Angle |
|---|---|
| **Positioning** | Free, open source (GPLv2), XDR/SIEM with an endpoint-agent-first design (OSSEC heritage). Commercial Wazuh Cloud and support exist. Honest framing: excellent for host telemetry, FIM, compliance and labs; network/cloud-scale analytics need more engineering. **Version: 4.x current (verify the latest minor); 5.0 has been on the roadmap. Don't claim 5.x features unless released (verify current).** |
| **Architecture** | **Agent** → **Manager/server** (`wazuh-remoted`, `wazuh-analysisd`, `wazuh-authd`, `wazuh-modulesd`, API) → **Filebeat** → **Wazuh indexer** (OpenSearch fork) → **Wazuh dashboard** (OpenSearch Dashboards fork). Agentless and syslog collection. Single-node vs multi-node. |
| **Clustering** | Manager cluster (master + workers, agent load balancing through an LB), indexer cluster (shards, replicas, ISM retention). Sizing rules of thumb (verify current). |
| **Decoders (XML)** | Parent/child decoders, `prematch`, `regex`, `order`, `<plugin_decoder>` (JSON_Decoder), `local_decoder.xml`. Teach by decoding a custom app log end to end. |
| **Rules (XML)** | `id`/`level`, `if_sid`, `if_group`, `if_matched_sid`, `frequency` + `timeframe`, `same_srcip`/`same_user`/`same_field` (verify exact tag names for the target version), `field` with PCRE2, `<mitre><id>`, `<group>`. Custom rule ID range 100000–120000. `local_rules.xml` and overwriting (`overwrite="yes"`). **Levels**: what 0, 3, 7, 10, 12 and 15 mean in practice. |
| **CDB lists** | Key:value lists compiled by the manager. `<list field="…" lookup="match_key|not_match_key|address_match_key|…">`. IOC lists and allowlists. Refresh workflow (restart/compile, verify current). |
| `wazuh-logtest` | The testing loop (paste log → decoder → rule → alert). Core to the "testable" promise. |
| **FIM** | `syscheck`: scheduled vs realtime vs **who-data** (auditd/Windows SACL), registry monitoring, noise control (`ignore`, `nodiff`), ransomware use (mass changes). |
| **SCA** | CIS-based policy checks, custom SCA YAML policies, scores, compliance mapping. |
| **Vulnerability detection** | Reworked in **4.8** (indexer-based, new feed source; verify current). Inventory (syscollector) → CVE matching. Limits: package-based, not a scanner. |
| **MITRE mapping** | Rule `<mitre>` tags → MITRE dashboard module. Coverage caveat: tags ≠ tested coverage. |
| **Active response** | Scripts (`firewall-drop`, `host-deny`, `disable-account`, custom), `<active-response>` blocks with `rules_id`/`level` and `timeout`, stateful vs stateless. Safety: allowlists, never auto-block on low-fidelity rules, self-DoS risk. |
| **Integrations** | `integratord`: VirusTotal (FIM hash lookups; API quota caveat), Slack, PagerDuty, custom webhook scripts. **Shuffle** (open-source SOAR) and TheHive/Cortex for cases. Sysmon on Windows, auditd on Linux, cloud modules (AWS, Azure, GCP, Office 365, GitHub). |
| **Tuning noise** | Level-0 suppression rules, `if_sid` child overrides, alert-level thresholds (`log_alert_level`), email alert flood control, indexing only alerts vs archives (`logall_json`) and the storage cost. |
| Interview angles | "Decoder vs rule", "How do you write a correlation in Wazuh", "What is who-data FIM", "Risks of active response". |

### 3.4 Google SecOps SOAR expansion (`google-secops-soar.md`, 4,000–5,000 words)

Build on the notes' §8 "SOAR playbook starter set". Structure:

1. **SOAR in SecOps: the unified model.** SIEM detections → alerts → **cases** (grouping logic), the shared entity model, one console. Siemplify heritage (acquired 2022) and why the terms still appear (verify current naming).
2. **Case management lifecycle.** Ingest → group (alert grouping rules, case merging) → triage (priority, assignment, queues) → investigate (entity explorer, timeline, insights, wall) → respond → close (closure reasons, root cause, which feed metrics). Environments for multi-tenancy/MSSP. Roles and SOC queues.
3. **Playbook building blocks.** Triggers, actions, conditions/flow, **blocks** (reusable sub-playbooks), playbook views/widgets, placeholders/expressions, playbook simulator/testing (verify current naming).
4. **Integrations and actions catalog.** Marketplace integrations, a table by category (TI: VirusTotal/GTI, Mandiant; EDR: CrowdStrike/SentinelOne/Defender; IdP: Okta/Entra; email: Gmail/Exchange/M365; ticketing: ServiceNow/Jira; comms: Slack/Teams/email), with 2–3 key actions each. Custom integrations in the IDE (Python), connectors vs actions vs jobs, **remote agents** for on-prem reach.
5. **Human-in-the-loop.** Manual actions, approval gates before destructive steps (isolate host, disable user, purge email), "ask a question"/multi-choice steps, timeouts with a safe default. Principle: *automate enrichment fully, automate containment conditionally, never automate irreversible deletion without approval.*
6. **SLAs and timers.** Case/alert SLA definitions by priority, pause conditions, breach escalations, how SLAs feed metrics.
7. **Playbook design patterns.** (a) **Phishing triage**, (b) **malware containment**, (c) **identity compromise**. Each gets a flow diagram (Mermaid), entities, decision points, approval gate, close criteria. Cross-patterns: enrichment-first, idempotent actions, failure branches, dedup before notify, "auto-close known-benign with an audit trail".
8. **Worked walkthrough: phishing, end to end.** User-reported email ingested (Gmail/M365 mailbox connector) → entity extraction (sender, URLs, attachments' hashes, recipients) → enrich (VirusTotal/GTI verdicts, Mandiant intel, URL detonation/sandbox if licensed, sender reputation and authentication headers) → **verdict logic** (score table: malicious / suspicious / benign, with thresholds) → contain (search and purge across mailboxes **after analyst approval**, block sender/domain, reset creds if someone clicked, using SIEM UDM search for click/proxy evidence) → notify the reporter → close with reason and metrics. Include a mock case timeline and which steps are automated vs manual.
9. **Unified SIEM+SOAR workflows.** YARA-L outcome variables → alert fields → playbook branching (risk score drives route). Feedback loop: case closure reason → rule tuning queue. Detection-to-response mapping table for our 14 SecOps rules (which playbook each triggers).
10. **SOAR metrics.** MTTR by playbook, automation rate, analyst time saved (method, not made-up numbers), approval latency, playbook failure rate, auto-close accuracy (sampled QA).
11. **Pitfalls.** Over-automation, brittle integrations (API changes and credential expiry), alert grouping too aggressive or too loose, playbooks without failure branches, no version control.
12. **Gemini features** (case summaries, playbook assistance): one short, clearly flagged paragraph (verify current; availability by package).

---

## 4. Comparison matrix (draft for `siem-platforms/README.md`)

Rules for this table: describe, don't rank. Each cell is a fact or a tendency, and fast-changing cells carry †. Pair it with a "How to choose" decision guide (questions about deployment constraints, team skills, budget model, MSSP needs, cloud vs on-prem estate), not a winner.

| Dimension | Google SecOps | IBM QRadar (SIEM on-prem) | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Deployment | Cloud-native SaaS only; forwarders on-prem | On-prem software/appliances, all-in-one or distributed; SaaS divested to Palo Alto† | On-prem VM/appliance, cloud-hosted, or FortiSIEM Cloud†; Supervisor/Worker/Collector | Self-hosted (on-prem/cloud, Docker/K8s), or Wazuh Cloud |
| Data model | UDM: strict, entity-centric (principal/target) | Normalized fields + QID categories; custom properties | `eventType` + attributes, enriched from CMDB | Decoded fields; no single enforced schema |
| Detection language | YARA-L 2.0 (declarative, multi-event) | CRE rule wizard + building blocks; AQL for search | GUI rules with subpatterns (threshold, sequence, absence) | XML rules (`if_sid`, `frequency`), PCRE2 |
| Search/hunt | UDM search; fast over long retention | AQL (powerful; performance depends on time range and indexes) | Analytics search (GUI filters, group-by) | OpenSearch DQL/Lucene; dashboards |
| Threat intel | Google Threat Intelligence (Mandiant + VirusTotal)†, ATI curated rules | X-Force†, STIX/TAXII via app, reference sets | FortiGuard IOC service†, custom feeds | CDB lists, VirusTotal integration, MISP via integration |
| UEBA | Risk analytics / curated UEBA† | UBA app† | FortiSIEM UEBA (agent-based, separately licensed†) | Not native; build with rules or add-ons |
| SOAR | Integrated SecOps SOAR (Siemplify) | IBM QRadar SOAR (Resilient), separate product | FortiSOAR (separate) + built-in remediation | Active response + Shuffle/TheHive (open source) |
| Multi-tenancy | Environments/data RBAC† | Domains + tenants | Strong native MSSP/multi-org | Basic (groups, RBAC, index patterns); MSSP needs engineering |
| Cost model | Subscription by package; ingestion- or asset-based models vary by contract† | EPS/FPM-based licensing, model evolving† | Devices + EPS subscription† | Free software; costs are infrastructure + people (+ optional support/cloud) |
| Best-fit org | Cloud-forward orgs with high volume and long retention; Google Cloud/Workspace estates | Established enterprises/regulated sectors with existing QRadar investment and on-prem requirements | Fortinet-heavy estates, MSSPs, orgs wanting SIEM + availability monitoring + CMDB | SMBs, labs, education, budget-constrained teams, host-centric compliance (FIM/SCA) |
| Learning curve | Medium: UDM roles and YARA-L take practice | Medium–high: many components, offense tuning is an art | Medium: GUI-driven, CMDB concepts are new to many | Low to start, high to scale (XML at volume, indexer ops) |
| Lab-friendliness | Needs a tenant (no free self-host) | Community Edition exists for labs† | Trial/eval only† | Excellent: free, Docker single-node |

---

## 5. Examples plan

### 5.1 Three shared use cases, four dialects

Chosen because each one shows a *different* capability of each engine (sequence correlation, single-event process detection, list/TI lookup), and each already exists in our generic packs:

| # | Use case | Generic source | ATT&CK | What it showcases per dialect |
|---|---|---|---|---|
| **U1** | Brute force followed by successful logon | `rules/windows.md` #1 (+ `rules/linux.md` #1 for Wazuh's SSH variant), `sigma/windows/win_brute_force_logon_succeeded.yml`, `rules/google-secops.md` #1 | T1110.001 | **Multi-event/sequence correlation.** YARA-L: two event vars, `match` over user+IP, `#fail >= 10` (apply fix 8). QRadar: building block for N failures + sequence/"followed by" rule test, offense indexed on source IP; plus an AQL hunting version. FortiSIEM: two subpatterns (failures aggregated by user+srcIp, then success) joined with FOLLOWED_BY. Wazuh: `frequency`/`timeframe` composite on the failed-logon parent SID, then a success rule using `if_matched_sid` + `same_srcip`. **Tested with logtest.** |
| **U2** | Shadow-copy deletion (ransomware precursor) | `rules/edr-ransomware.md` #1, `rules/google-secops.md` #6 (**fixed per notes §10.1 / §3.7(c)**) | T1490 | **Single-event process/command-line detection.** YARA-L on `target.process.command_line`. QRadar: event rule on Sysmon/4688 with a custom property for the command line (shows custom-property extraction). FortiSIEM: rule on process-creation `eventType` with command-line regex. Wazuh: Sysmon EID 1 child rule with a `field name="win.eventdata.commandLine"` PCRE2 match. |
| **U3** | Outbound connection to a known-bad IP (TI match) | `rules/firewall-network.md` #4, `rules/google-secops.md` #13 (**replaced per notes §10.5** with an entity-graph IOC join) | T1071 / TA0011 (pick and pin) | **Lookup/TI mechanism.** SecOps: entity-graph IOC join (notes §4.3). QRadar: reference set populated from a feed + `REFERENCESETCONTAINS`/rule test, with TTL. FortiSIEM: FortiGuard IOC / watch list match. Wazuh: **CDB list** with `address_match_key` on firewall-decoded `dstip`. |

Each worked example in the guide follows this format: rule → line-by-line walkthrough → sample input event → expected alert → FPs → tuning knobs → "same rule in the other three platforms" links.

**Validation status line** under every example (mandatory): `Validated: wazuh-logtest 4.x.y` / `Syntax-reviewed, not console-tested (verify in your environment)`. Never imply testing we didn't do.

### 5.2 Dialect packs (10 rules each) — suggested set

U1–U3, plus: password spraying (T1110.003), MFA fatigue (T1621), LSASS access (T1003.001), audit log cleared (T1070.001), privileged group add (T1098), DNS tunnelling (T1071.004), large outbound transfer (T1048). Wazuh may swap MFA fatigue (needs an IdP integration) for SSH authorized_keys modification (FIM showcase, `rules/linux.md` #6). Note any swaps.

### 5.3 Worked investigation walkthrough: one scenario, four tools

**Scenario "Night Shift":** 02:10, RDP/VPN brute force against `svc-backup` → success from a foreign IP → LSASS access on the host → `vssadmin delete shadows` → outbound connection to an IP on the TI list. That fires U1, an LSASS rule, U2 and U3 in order.

Each platform guide walks the same story in its own UI: where the alert/offense/incident appears, how events group (SecOps case / QRadar offense indexed on source IP / FortiSIEM incident / Wazuh alerts by `agent.name` with no case object, so we show TheHive or Shuffle), pivots (user → host → process → network), the hunting query used to scope, containment options, closure and lessons. Readers see the same incident in four tools, which also gives the comparison matrix concrete evidence.

The SecOps SOAR guide uses the **phishing** walkthrough instead (§3.4 item 8), because it's the canonical SOAR story and it adds coverage rather than repeating "Night Shift".

---

## 6. Execution order and effort

Effort is in focused Muse build sessions (~2–3 hours each), including the self-review pass.

| Step | Deliverable | Words | Effort | Notes |
|---|---|---|---|---|
| **1. Structure + migration** | Create `guides/siem-platforms/`; `git mv` the SecOps guide → `google-secops.md`; stub at the old path; README placeholder index; update root README (guide 09 → "SIEM Platforms" section) and `guides/start-here.md` links; retitle sub-headings to the template (§2) without rewriting content yet | — | 1 session | Use `git mv` to keep history. Run a link check (`lychee` or grep for `google-secops-implementation`). |
| **2. Common concepts** | `00-common-concepts.md` + Rosetta-stone table | 2,500–3,500 | 1.5 sessions | Write this early: it fixes the vocabulary the platform guides use. |
| **3. Wazuh** | `wazuh.md` + `rules/wazuh.md` + `tests/wazuh/` fixtures | 5,000–6,000 | 3 sessions | First because it's free and testable: stand up the Docker single-node, run every rule through `wazuh-logtest`, and record the version. This sets the quality bar. |
| **4. QRadar** | `ibm-qradar.md` + `rules/ibm-qradar.md` | 5,000–6,000 | 3 sessions | Research product status first (§7). Community Edition for any hands-on validation if feasible; otherwise mark syntax-reviewed. |
| **5. FortiSIEM** | `fortisiem.md` + `rules/fortisiem.md` | 4,500–5,500 | 3 sessions | Least public detail on rule XML; lean on Fortinet docs (docs.fortinet.com) and flag version per claim. |
| **6. SecOps SOAR + YARA-L fixes + SecOps merge** | Apply notes §10 fixes 1–10 to `rules/google-secops.md`; merge notes into `google-secops.md` per the notes' "Merge notes"; write `google-secops-soar.md` | SIEM guide ~6,000; SOAR guide 4,000–5,000 | 3.5 sessions | Do the rule fixes first, since they're correctness bugs in a published pack. **Consider pulling fixes 1–5 forward to step 1**: they're small and already wrong in public. |
| **7. Matrix + cross-links + polish** | Section README (index, how to choose, matrix, Rosetta stone); "same rule in other platforms" links; RULES_INDEX + README counts (per Rizwan's count decision); CHANGELOG; delete or relocate `google-secops-claude-notes.md` and this DESIGN.md | 2,000–2,500 | 1.5 sessions | Write the matrix last, from what the guides actually say. |
| **8. Accuracy pass** | Walk the §7 register; resolve or tag every item; date-stamp "Last verified: YYYY-MM" in each guide header | — | 1 session | Ideally Claude reviews this independently of the builder. |

**Total ≈ 17–18 sessions, ~35,000–40,000 new or reworked words.** Natural release points: after step 3 (section + Wazuh) and after step 7. Shipping in two PRs keeps reviews manageable.

Review protocol: after each platform guide, Claude does a correctness review against the template checklist (§2) and the accuracy register before Muse moves on.

---

## 7. Accuracy register (verify-current items)

Tag inline as `(verify current)`, and list them again in a "Things that change" box at the end of each guide with a "Last verified" date. Never state prices. Where unsure, link to vendor docs instead of asserting.

| Platform | Item | What we believe (as of mid/late 2026) | Confidence |
|---|---|---|---|
| QRadar | Ownership/product line | QRadar SaaS assets sold to Palo Alto Networks (2024); IBM retains on-prem QRadar SIEM and QRadar SOAR; migration offers to Cortex XSIAM | High on the 2024 deal; **low on current roadmap/support dates** |
| QRadar | "QRadar Suite" branding | Introduced 2023 (Log Insights, unified analyst experience); partly superseded after the divestiture | Medium/low |
| QRadar | Versions | 7.5.0 with Update Packages | Medium; check the latest UP |
| QRadar | Advisor with Watson | Reached end of support | Medium; confirm the date |
| QRadar | UBA, QNI, Use Case Manager, X-Force feed | Exist as apps/features; status may have changed | Low/medium |
| QRadar | Licensing | EPS/FPM historically; IBM moving to other metrics | Low; describe *mechanics*, not current SKUs |
| QRadar | Community Edition | Free limited edition for labs | Medium; check availability |
| FortiSIEM | Version line | 7.x current | Medium; check the latest minor |
| FortiSIEM | Storage backend | ClickHouse default for new installs (since 6.5–7.x) | Medium |
| FortiSIEM | UEBA | Agent-based, ZoneFox-derived, separately licensed | Medium |
| FortiSIEM | Licensing | Devices + EPS subscriptions; agents/UEBA separate | Medium/low |
| FortiSIEM | Parser XML function names, `ph*` attribute names | From docs; exact spellings vary | Verify every one against the docs/parser test tool |
| FortiSIEM | AI assistant features | Fortinet has been adding GenAI (FortiAI) across products | Low; one sentence max, flagged |
| Wazuh | Version | 4.x current; 5.0 on roadmap | **Do not claim 5.x features unless released**; record the exact tested version |
| Wazuh | Vulnerability detection | Reworked in 4.8 (indexer-based, new CTI feed) | Medium/high |
| Wazuh | Rule tag names (`same_srcip` vs newer `same_source_ip`-style variants) | Changed over versions | Verify with logtest on the tested version |
| Wazuh | Base rule SIDs (Windows/Sysmon/sshd parents) | Ruleset IDs drift | Look them up in the installed ruleset; never hardcode from memory |
| SecOps | All items in notes §9 (naming, packages, retention, forwarder, ingestion API, YARA-L features, dashboards, UEBA, Gemini, field paths, ATT&CK IDs) | — | Carry over verbatim |
| SecOps SOAR | Feature names (playbook simulator, blocks, views, remote agent, environments, approval mechanics), Siemplify-era terms in UI | Naming has been converging with the SIEM side | Medium/low; verify in the console/docs |
| All | ATT&CK IDs | Pin one ATT&CK version for the section (e.g. v16/v17, whichever is current at build) | State the version in the section README |

---

## 8. Open decisions for Rizwan

1. **Rule count headline:** report "137 detections + N platform implementations" (recommended) or keep a single combined number.
2. **SecOps split:** approve `google-secops.md` + `google-secops-soar.md` (recommended) vs one long guide.
3. **Notes file:** delete `guides/google-secops-claude-notes.md` from the public tree after merge (recommended), or keep it as an `internal/` appendix.
4. **Pull the YARA-L correctness fixes (notes §10, 1–5) forward** into a small PR now, before the section build (recommended).

---

## Relay to Rizwan (4 lines)

1. Design is ready: one `guides/siem-platforms/` section with an index + comparison matrix, a shared concepts guide, and one guide each for Google SecOps, QRadar, FortiSIEM and Wazuh, all on the same 15-heading template so they compare side by side.
2. Same three detections (brute-force→success, shadow-copy deletion, TI IP match) in all four dialects, plus one shared "Night Shift" incident investigated in each tool; SecOps SOAR gets its own deep-dive with an end-to-end phishing playbook.
3. Build order: structure and migration → Wazuh (free, so fully tested) → QRadar → FortiSIEM → SecOps SOAR and the YARA-L fixes → matrix and cross-links; about 17 build sessions and roughly 35–40k words, shipped in two PRs.
4. Four decisions needed from you: rule-count headline (recommend "137 + platform implementations"), splitting the SecOps SOAR guide out, removing the internal notes file, and fast-tracking the five YARA-L bug fixes now.
