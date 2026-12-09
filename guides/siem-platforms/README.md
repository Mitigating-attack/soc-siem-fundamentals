# SIEM Platforms — Implementation Guides

> One section, four platforms, one template. Each guide covers the same 15 headings — architecture, licensing, integration, parsing, detection language, correlation, threat intelligence, UEBA, hunting, dashboards, SOAR, a worked investigation, roadmap, pitfalls, migration — so you can open two guides side by side and compare the same topic in each. The same three detections (brute-force→success, shadow-copy deletion, TI IP match) are worked in all four dialects, and one shared incident ("Night Shift") is investigated in each tool. The detection is the idea; the query is just spelling.
>
> **Last verified: 2026-12.** ATT&CK mappings pin **ATT&CK v20** (the version the Sigma pack uses — e.g. T1070.001 → T1685.005, T1562.001/.002 → T1685/T1685.001). Cells and claims tagged † / (verify current) drift; check vendor docs.
>
> **"Night Shift" — canonical facts (all four guides use these):** attacker 203.0.113.9 · target `SRV-BACKUP01` (backup server, internal 10.0.5.23) · 14 failed logons for `svc-backup` 02:10–02:13, success 02:13 · U1 detection 02:14 · LSASS access 02:16 · U2 shadow-copy deletion 02:17 · U3 TI egress 02:19 (TI domain resolving to 203.0.113.66). Platform sections may add tool-specific scoping detail, but these values do not change between guides.

## The guides

| Guide | Platform in one line | Rule pack |
|---|---|---|
| [Common concepts](00-common-concepts.md) | The shared bridge: ingestion patterns, one event in four models, detection lifecycle, coverage method, metrics | — |
| [Google SecOps](google-secops.md) | Cloud-native SIEM+SOAR; UDM + YARA-L; Mandiant/VirusTotal intelligence | [YARA-L pack](../../rules/google-secops.md) (14) |
| [Google SecOps SOAR](google-secops-soar.md) | Case management, playbooks, approvals — with an end-to-end phishing walkthrough | — |
| [IBM QRadar](ibm-qradar.md) | On-prem enterprise SIEM; DSMs/QIDs, CRE rules, offenses, AQL | [QRadar pack](../../rules/ibm-qradar.md) (10) |
| [FortiSIEM](fortisiem.md) | CMDB-aware SIEM; collectors, subpattern rules, MSSP multi-tenancy | [FortiSIEM pack](../../rules/fortisiem.md) (10) |
| [Wazuh](wazuh.md) | Free open-source XDR/SIEM; agent-first, XML decoders/rules, FIM/SCA | [Wazuh pack](../../rules/wazuh.md) (10) |

**How the counts work:** the repo's **137 explained detections** are platform-neutral ideas (Windows, Linux, identity, network, email, EDR packs). The four dialect packs are **platform implementations** of those ideas — translations, not new detections — so we report them separately rather than inflating the headline.

## Terminology Rosetta stone

The single most useful table for switching tools (or interviewing across them):

| Concept | Google SecOps | IBM QRadar | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Normalized data model | UDM | Normalized fields + QID map | Event attributes + `eventType` (CMDB-aware) | Decoded fields (`data.*`, `win.*`); no single enforced model |
| Parser | Parser (CBN) / parser extension | DSM (+ DSM Editor) | Event parser (XML) | Decoder (XML) |
| Data source object | Log type + feed/forwarder | Log source | Device in CMDB / reporting IP | Agent / agentless syslog source |
| Correlation rule | YARA-L rule | CRE rule + building block | Rule (subpatterns) | Rule (XML) with `if_sid`/`frequency` |
| Alert container | Detection → alert → **case** | **Offense** | **Incident** | Alert document; no native case object |
| Watchlist / lookup | Reference list / data table | Reference set / map / table | Watch list / CMDB group / lookup table | CDB list |
| Query language | UDM search | AQL | Analytics search | DQL/Lucene; OpenSearch DSL |
| Behaviour analytics | Risk analytics / UEBA † | UBA app † | FortiSIEM UEBA (agent-based) | None native; rules + add-ons |
| SOAR | SecOps SOAR (Siemplify heritage) | QRadar SOAR (Resilient heritage) | FortiSOAR (separate) + built-in remediation | Active response + Shuffle/TheHive |

## Comparison matrix

Describe, don't rank: each cell is a fact or a tendency; † marks fast-changing cells.

| Dimension | Google SecOps | IBM QRadar (on-prem) | FortiSIEM | Wazuh |
|---|---|---|---|---|
| Deployment | Cloud SaaS only; forwarders on-prem | On-prem software/appliances; SaaS divested to Palo Alto † | On-prem VM/appliance, cloud-hosted, or FortiSIEM Cloud † | Self-hosted (Docker/K8s) or Wazuh Cloud |
| Data model | UDM: strict, entity-centric | Normalized fields + QID categories | `eventType` + attributes, CMDB-enriched | Decoded fields; no enforced schema |
| Detection language | YARA-L 2.0 (multi-event) | CRE wizard + building blocks; AQL search | GUI subpattern rules (threshold/sequence/absence) | XML rules, PCRE2 |
| Search/hunt | UDM search; fast over long retention | AQL (powerful; range/index dependent) | Analytics search (GUI) | OpenSearch DQL/Lucene |
| Threat intel | Google Threat Intelligence (Mandiant + VT) †, ATI | X-Force †, STIX/TAXII app, reference sets | FortiGuard IOC service †, custom feeds | CDB lists, VT integration, MISP |
| UEBA | Risk analytics / curated UEBA † | UBA app † | Agent-based UEBA (separate licence †) | Not native |
| SOAR | Integrated SecOps SOAR | QRadar SOAR (separate product) | FortiSOAR (separate) + remediation | Active response + open-source SOAR |
| Multi-tenancy | Environments / data RBAC † | Domains + tenants | Strong native MSSP/multi-org | Basic; MSSP needs engineering |
| Cost model | Subscription by package; metering varies † | EPS/FPM-based, evolving † | Devices + EPS subscription † | Free software; infra + people (+ optional support) |
| Best-fit org | Cloud-forward, high volume, long retention | Established/regulated estates with QRadar investment | Fortinet estates, MSSPs, SIEM+monitoring in one | SMBs, labs, education, host-centric compliance |
| Learning curve | Medium (UDM roles, YARA-L) | Medium–high (offense tuning is an art) | Medium (GUI; CMDB concepts) | Low to start, high to scale |
| Lab-friendliness | Needs a tenant | Community Edition † | Trial/eval only † | Excellent: free Docker single-node |

## How to choose

No winner — answer these questions and the matrix narrows itself:

1. **Deployment constraints:** must data stay on-prem (regulated, OT, residency)? → QRadar/FortiSIEM/Wazuh. Cloud-first estate? → SecOps.
2. **Budget model:** licence budget vs people budget? Wazuh trades licence cost for engineering time; commercial platforms trade the reverse.
3. **Estate gravity:** Fortinet-heavy network → FortiSIEM's Fabric/CMDB pays off. Google Workspace/GCP-heavy → SecOps native feeds. Existing QRadar skills/licences → QRadar.
4. **MSSP/multi-tenant:** FortiSIEM is built for it; SecOps environments and QRadar domains work; Wazuh needs engineering.
5. **Host telemetry depth:** FIM/SCA/compliance on endpoints is Wazuh's home turf; network-scale analytics at very high EPS favour the commercial engines or SecOps' cloud scale.
6. **Team skills:** XML-and-Linux team → Wazuh feels native. Analysts who live in GUIs → FortiSIEM/QRadar. Detection engineers who write code → YARA-L or Wazuh XML both reward it.

## Reading order

New to the section: [Common concepts](00-common-concepts.md) first, then the platform you run (or want to learn), then skim the other three §5 worked examples to see the same detections in other dialects. Interview prep: the Rosetta stone above + each guide's "Interview angle" callouts + the [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook).
