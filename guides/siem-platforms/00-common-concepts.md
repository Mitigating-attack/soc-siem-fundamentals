# SIEM Platforms — Common Concepts

> The shared sub-guide of the [SIEM Platforms](README.md) section. Guides 02–08 teach the vendor-neutral concepts (parsing, normalization, integration, detection lifecycle). This guide maps those concepts onto the four platforms' vocabularies — [Google SecOps](google-secops.md), [IBM QRadar](ibm-qradar.md), [FortiSIEM](fortisiem.md), [Wazuh](wazuh.md) — so the platform guides can stay comparable instead of re-teaching fundamentals four times.
>
> **Last verified: 2026-12.** Product details tagged **(verify current)** drift; check vendor docs before building on them.

## A. Ingestion patterns

Every SIEM receives data through the same four delivery patterns. Platforms differ in *which* pattern they favour per source, not in the patterns themselves.

| Pattern | How it works | Strengths | Weaknesses |
|---|---|---|---|
| **Agent** | Software on the host reads local logs/telemetry and forwards | Richest host context; local filtering; buffering | Agent lifecycle (deploy, update, health) is yours |
| **Syslog / collector** | Devices push syslog (or a collector pulls WMI/SSH) to a receiving tier | Works for anything that can emit syslog; no per-host agent | UDP loss; thin context; format chaos |
| **API pull** | SIEM polls the source's API on a schedule | No agent; vendor-maintained schemas | Polling latency; credential expiry; pagination/permission drift |
| **Cloud-native feed** | Source streams to a cloud sink the SIEM consumes (Pub/Sub, Event Hubs, S3/SQS, Firehose) | Near-real-time at scale; managed | Cloud-specific plumbing; org-scope mistakes |

How each platform implements each pattern, by source category:

| Source | Google SecOps | IBM QRadar | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Windows | Bindplane agent (Event Log channels) | WinCollect agent (or agentless WMI) | Windows agent (monitoring templates) | Wazuh agent (eventchannel) |
| Linux | Bindplane agent (files/journald) or syslog→gateway | Syslog / rsyslog to EC | Linux agent or syslog→collector | Wazuh agent (logcollector) or syslog |
| Firewall / network | Syslog→gateway (TCP/TLS) | Syslog→EC; QFlow for flows | Syslog→collector; NetFlow/sFlow | Syslog→manager (agentless) |
| Cloud IaaS audit | Native GCP; S3/SQS (AWS), Event Hub (Azure) feeds | Cloud protocols / Universal Cloud REST API | API pulls (AWS/Azure/GCP) | Cloud modules (AWS/Azure/GCP) |
| SaaS / IdP | Feeds (Entra, Okta, Workspace…) | REST API protocols / apps | API pulls | Office 365 / GitHub modules; API integrations |
| EDR | Streaming API / bucket export feeds | DSM + API/syslog protocols | API/syslog; FortiEDR native | Agent + Sysmon; integrations |
| Email | M365/Workspace feeds, gateway APIs | DSMs via API/syslog | API pulls | Modules/integrations (verify current) |

**Buffering and loss.** Every hop needs a queue with a disk budget: *peak EPS × avg event size × tolerable outage × 1.5*. UDP syslog has no delivery feedback — prefer TCP+TLS end to end, and treat UDP sources as lossy by design. **Time sync** is a detection dependency: correlation windows assume clocks agree; NTP everywhere, and monitor event-time vs ingest-time lag per source. **Silent-source monitoring** closes the loop: alert when a critical source stops (zero events beyond its expected silence) — a dead feed is a blind spot, and blind spots are where attackers live. Each platform guide (§3) gives its concrete mechanisms and failure modes.

> **Interview angle:** "Agent vs syslog — which do you prefer for Windows servers?" — Agent: richer context (channel selection, event-ID filtering at source), local buffering, health reporting. Syslog forwarders on Windows (via third-party shippers) work but add a translation layer and lose event structure. Either way, monitor silence.

## B. Parsing and normalization — one event, four ways

Take one raw event: a failed Windows logon (Event ID 4625) for `svc-backup` from `203.0.113.9`. After parsing, the *same facts* land in four different shapes:

| Fact | Google SecOps (UDM) | IBM QRadar | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Event kind | `metadata.event_type = "USER_LOGIN"` | QID for "Windows Security 4625" → category *Authentication* | `eventType = "Win-Security-4625"` | Decoded by `windows` decoder; rule group `windows,authentication_failed` |
| Account | `target.user.userid = "svc-backup"` | Normalized *Username* (+ custom property if needed) | `user` attribute | `win.eventdata.targetUserName` |
| Source IP | `principal.ip = "203.0.113.9"` | *Source IP* | `srcIpAddr` | `win.eventdata.ipAddress` |
| Result | `security_result.action = "BLOCK"` | Low-level category (failure) | `eventType` implies failure | Rule level/group implies failure |
| Host | `target.hostname` | *Log Source* / hostname | CMDB device (reporting IP → asset) | `agent.name` / `win.system.computer` |
| Vendor ID kept? | `metadata.product_event_type = "4625"` | QID + payload retained | `eventType` encodes it | `win.system.eventID = "4625"` |

The lesson: normalization is a *mapping discipline*, not a product feature. Each platform gives you a model (strict UDM; QID categories + normalized fields; `eventType` + attributes enriched from CMDB; decoded fields with no single enforced schema) and an escape hatch when the default mapping misses a field:

| Platform | Parser | Escape hatch | Testing |
|---|---|---|---|
| SecOps | CBN parser | Parser extension (preferred) → custom parser | Parser editor + sample sets |
| QRadar | DSM (parser + QID map) | DSM Editor custom properties; LSX (legacy) | DSM Editor test payloads |
| FortiSIEM | XML event parser | Custom parser XML (`collectFieldsByRegex` etc.) | GUI parser test tool |
| Wazuh | XML decoder | `local_decoder.xml` child decoders | `wazuh-logtest` |

House rules (guides 03–04) apply everywhere: **parsing before normalization** (cut fields faithfully, then map semantics); **preserve the raw event**; **map semantics, not names** (the actor's IP, not "an IP in the log"). A parser that mis-maps produces detections that fire on the wrong entity — worse than no detection.

## C. Detection engineering lifecycle

One lifecycle, four toolboxes. The stages: **idea → data check → write → test → shadow/silent → tune → promote → review.**

| Stage | SecOps | QRadar | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Data check | UDM search field-completeness | AQL `SELECT` counts / Log Activity | Analytics search | Dashboard search (DQL) |
| Write | YARA-L editor | CRE rule wizard + building blocks | Rule editor (subpatterns) | XML in `local_rules.xml` |
| Test | Editor test run | Rule test (historical search) | Rule test / Incident Explorer | `wazuh-logtest` |
| Shadow / silent | Live rule, alerting off; retrohunt | Rule enabled, offense action off / building-block only | Rule in test mode (verify current) | `level 0` / no-alert rules; `log_alert_level` |
| Tune | Reference lists, exclusions | Building blocks, reference sets, offense tuning | Watch lists, rule conditions, clear conditions | Child-rule overrides, CDB lists, level changes |
| Promote | Enable alerting | Enable offense creation | Enable incident creation + notifications | Raise level / enable alerting |
| Review | Precision from case dispositions | Offense close reasons | Incident outcomes | Alert review in dashboard |

**Detection-as-code** maturity differs (verify current APIs): SecOps rules deploy via API from `.yaral` files; Wazuh rules/decoders are files by nature (Git-friendly, restart to apply); QRadar rules export/import via content management tooling; FortiSIEM rules export as XML packages. Whatever the mechanism: rules in Git, peer review before production, a benign-trigger positive test per rule, and re-test after parser changes. A rule that has never fired on a known positive is a hope, not a control.

> **Interview angle:** "How do you roll out a new detection safely?" — Data check (fields populated?), write, test on samples/history, shadow mode measuring precision, tune with structured exclusions (owner + expiry), promote, then review precision monthly. Same answer in every SIEM; only the buttons differ.

## D. MITRE ATT&CK coverage method

Each platform tags rules differently — SecOps `meta.mitre_attack_technique`; QRadar via the Use Case Manager app (verify current); FortiSIEM technique tags on rules; Wazuh `<mitre><id>` in rule XML — but the *method* should be one:

1. **Pin the ATT&CK version** for the section — this repo pins **ATT&CK v20** (stated in the [section index](README.md); ATT&CK releases ~2×/year and IDs move — v20 renumbered the defense-impairment family, e.g. T1070.001 → T1685.005).
2. **Map from the rule packs.** Every rule in `rules/*.md` carries a `**MITRE ATT&CK:**` line; `python3 tools/attack_layer.py .` generates a Navigator layer (documented coverage).
3. **Count only tested coverage.** A technique is "covered" when data flows, a rule is live, *and* its benign-trigger test passes. Rule-exists ≠ covered.
4. **Diff documented vs deployed.** Export live rules per platform, aggregate the same way; the gap is your deployment backlog. Compare against a threat-informed priority list (techniques your relevant actors use) for the real gap list.

## E. SOC metrics

Ten metrics, defined once (full definitions in the [SecOps guide §10](google-secops.md#10-dashboards--reporting)); where each number comes from per platform:

| Metric | SecOps | QRadar | FortiSIEM | Wazuh |
|---|---|---|---|---|
| MTTD/MTTA/MTTC | Case timestamps (SOAR) | Offense created/assigned/closed + SOAR cases | Incident lifecycle timestamps | Alert time + external case tool (TheHive) |
| Rule precision | Case dispositions per rule | Offense close reasons per rule | Incident outcomes per rule | Alert sampling (manual) |
| Source health | Ingestion metrics / Cloud Monitoring | Log source health / DSM errors | Collector/device status, CMDB | Agent status API, `wazuh-modulesd` stats |
| Parser quality | Normalisation success rate | "Stored/unknown" event ratio, SIM Generic count | Parser error reports (verify current) | Decoder match rates via logtest sampling |
| Coverage % | Navigator layer from live rules | Use Case Manager ATT&CK view | Rule technique tags | MITRE module (tags ≠ tested) |
| Automation rate | SOAR playbook metrics | QRadar SOAR metrics | Remediation/notification stats | Active-response execution logs |

The discipline matters more than the tooling: pick few metrics, define them once ("detected" = first alert time? first event time?), publish definitions next to dashboards, and never change a definition silently.

## Summary

Four platforms, one job: get trustworthy data in (§A), map it into a model you can reason about (§B), run detections through a disciplined lifecycle (§C), prove coverage honestly (§D), and measure the operation (§E). The platform guides now show how each product implements — and where each one bends — these shared concepts.
