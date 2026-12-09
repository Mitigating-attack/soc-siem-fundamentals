# IBM QRadar SIEM — Platform Guide

> Part of the SIEM Platforms section of SOC & SIEM Fundamentals. Companion rule pack: [rules/ibm-qradar.md](../../rules/ibm-qradar.md) (Part 18). Shared concepts: [00-common-concepts.md](00-common-concepts.md). Compare side by side with [Google SecOps](google-secops.md), [FortiSIEM](fortisiem.md), and [Wazuh](wazuh.md) — same headings, same three worked detections, four dialects.
>
> **Last verified: 2026-12.** Vendor facts that move (ownership, licensing, app status, versions) are tagged `(verify current)` inline and collected in the "Things that change" box at the end. No prices are stated.

## At a glance

- **Deployment:** on-premises software/appliances you run — all-in-one for labs/small estates, distributed Console/Event Collector/Event Processor/Data Node/App Host for production. IBM no longer operates a QRadar SaaS edition (§1).
- **Data model:** normalized event/flow fields plus a **QID map** into high- and low-level categories. Parsing by **DSMs**; custom fields via custom properties in the DSM Editor.
- **Detection language:** **CRE rules** built from tests and reusable **building blocks**, producing **offenses**; **AQL** for search, hunting, dashboards, reports.

## Where it shines / where it hurts

**Where it shines.** The offense model is genuinely good triage design: many events chain into one offense indexed on a single entity, scored by magnitude, so analysts work incidents rather than alerts. Building blocks make logic reusable and auditable — define "failed logon" once, reference it in fifty rules. AQL is a capable SQL-like language over events *and* flows, and the flow side (QFlow, QRadar Network Insights) gives network visibility log-only SIEMs lack. Deep DSM coverage and a mature app ecosystem (Use Case Manager, Pulse, Log Source Management) suit large, regulated, on-premises estates.

**Where it hurts.** Two decades of architecture: many component types, a wizard-driven rule model that resists detection-as-code, tuning that lives in building blocks and indexing choices rather than version-controlled files. EPS/FPM licensing punishes noisy sources and makes bursts an operational risk. Unoptimized custom properties are an easy performance trap. And the product line is in transition: the SaaS business was sold, suite components have end-of-life dates, and roadmap claims need checking against IBM's lifecycle pages (verify current).

> **Interview angle:** "What is an offense, and how is it different from an alert?" — An offense is QRadar's incident container: rule responses contribute events/flows to a single offense indexed on one field (e.g. source IP), scored by magnitude (relevance + severity + credibility). You triage offenses, not rule firings; the rule decides *what* is suspicious, the indexing decides *how it groups*.

## 1. Architecture & deployment models

### Product status — read this first

**Palo Alto Networks completed its acquisition of IBM's QRadar SaaS assets on 4 September 2024** (IBM dates the divestiture 5 September 2024). The acquired SaaS products — QRadar on Cloud, QRadar Suite Cloud-Native SIEM, QRadar Suite SOAR / SOAR on Cloud, Log Insights, and later-listed QRadar Suite EDR/XDR, X-Force Threat Intelligence, and QRadar Advisor with Watson — were given end-of-life dates of **14 April 2026** (first group) and **31 August 2026** (second group) in Palo Alto Networks' end-of-life summary, with Cortex XSIAM as the offered migration path for eligible customers. **IBM retained the on-premises products: QRadar SIEM and QRadar SOAR**, stating on-premises customers continue to receive features, security/critical fixes, and connector updates; the Palo Alto Networks notice explicitly does not affect IBM QRadar on-premise products or SKUs.

This guide targets **QRadar SIEM 7.5.x on-premises**, patched via update packages. A 7.6.0 release has been reported as generally available in 2026 (verify current); the concepts here (DSMs, QID, CRE, offenses, AQL, reference data) carry across, but check IBM lifecycle pages for the current release, support cycle, and component retirements — some adjacent on-premises components (Incident Forensics, Log Manager, Network Packet Capture) have end-of-support announcements (verify current). The 2023 "QRadar Suite" branding has partly unwound; treat suite-era names as historical unless current IBM docs confirm them (verify current).

### Components and pipeline

- **Console** — UI, offense management, rules/apps, reporting.
- **Event Collector (EC)** — receives events, parses with DSMs, normalizes, **coalesces** repetitive events, forwards to an Event Processor. Collectors sit near sources and buffer through outages.
- **Event Processor (EP)** — stores events in **Ariel**, runs the **Custom Rules Engine (CRE)**, creates offenses.
- **Flow Processor / QFlow Collector** — NetFlow/IPFIX/sFlow and QFlow records; stores flows, runs flow/common rules. **QRadar Network Insights (QNI)** feeds enriched flows (§8).
- **Data Node** — extra Ariel storage on an EP for retention without extra correlation capacity.
- **App Host** — runs apps (Use Case Manager, Pulse, UBA) off the Console.
- **Managed Hosts** — umbrella term for EC/EP/Flow/Data Node/App Host; **domains/tenants** scope multi-tenant deployments (verify current edition requirements).

```mermaid
flowchart LR
    subgraph Sources
        WIN[Windows / WinCollect]
        LIN[Linux / syslog]
        NET[Firewalls / network]
        CLOUD[Cloud & SaaS APIs]
        FLOW[NetFlow / QFlow / QNI]
    end
    WIN --> EC[Event Collector<br/>DSM parse · coalesce]
    LIN --> EC
    NET --> EC
    CLOUD --> EC
    EC --> EP[Event Processor<br/>Ariel · CRE rules]
    FLOW --> FP[Flow Processor<br/>Ariel flows]
    EP --> CON[Console<br/>Offenses · Search · Reports]
    FP --> CON
    EP --- DN[Data Node<br/>retention]
    CON --- AH[App Host<br/>apps]
    CON --> SOAR[QRadar SOAR<br/>cases & playbooks]
```

Collectors parse and coalesce, processors store and correlate, the Console presents. Events and flows are separate Ariel tables (`events`, `flows`) — a distinction that matters in rules (§5) and AQL (§9).

### Deployment, HA, sizing

**All-in-one** (Console+EC+EP+flows on one host) suits labs and small estates; a free Community Edition has existed for labs (verify current). **Distributed** — ECs per site, EPs for correlation, Data Nodes for retention, App Host once apps matter — is the production shape. **HA** uses primary/secondary pairs with replication and virtual-IP failover for Console and managed hosts; design collector buffering so processor outages queue rather than drop (verify current mechanics). Sizing drivers: licensed EPS/FPM (§2), retention (Ariel GB/day × days), correlation load (stateful/sequence rules cost more), search load, app load. Size on *peak* EPS with headroom, not average.

## 2. Licensing & cost model

QRadar SIEM has historically been licensed by **events per second (EPS)** and **flows per minute (FPM)**, with pools allocated across processors; IBM has moved parts of its portfolio toward other metrics (e.g. per-server/MVS-style models) (verify current model/SKUs). Mechanics, not prices:

- **EPS is a rate, not a volume.** A source quiet all month that screams during an incident consumes the same pool as your best source. Know peak-to-average per source.
- **Burst/overflow.** QRadar has buffered over-license bursts in an overflow queue; sustained over-license ingestion queues/drops events — and dropped events are dropped detections (verify current behaviour for your version/license). Track "dropped due to licensing" as a SOC health metric.
- **Coalescing.** The EC coalesces repetitive identical events into one stored event with a count, easing EPS/storage — but naive count rules can miss burst shape if they count stored events instead of the count field. Know which rules are coalescing-sensitive.
- **Filter at source.** The cheapest EPS is the event never sent: Windows audit-policy tuning, firewall log discipline, health-check noise dropped at source/collector.
- **Flows license separately (FPM).** Full NetFlow from every core switch is a licensing decision; sample deliberately.
- **Add-ons separate.** QNI, UBA, SOAR, some apps carry own licensing (verify current); budget App Host capacity too.

> **Interview angle:** "EPS keeps overflowing during incidents — what do you do?" — Measure per-source peak vs average, fix noisy sources at origin, coalesce/filter health-check noise, confirm count rules handle coalescing, then discuss uplift with data showing whether events queued or dropped (verify current overflow behaviour).

## 3. Integration mechanisms

Data onboards as **log sources**: each binds a source identity to a **DSM** (how to parse) and a **protocol** (how to collect). The **Log Source Management (LSM) app** is the bulk-management surface; auto-discovery can create sources from traffic — convenient and dangerous (duplicates, "SIM Generic" unknowns that parse nothing). Onboard deliberately: create source, confirm parsing in Log Activity, then enable rules.

| Source category | Mechanism / protocol | Gotchas |
|---|---|---|
| Windows (Security, Sysmon, PowerShell) | **WinCollect** agent (Console-managed) or agentless polling (verify current); Windows DSMs | Fleet config drift; subscribe deliberately to Sysmon/Operational, PowerShell/Operational; 4688 command-line capture needs policy or U2 has nothing to match |
| Linux / Unix | rsyslog/syslog-ng → syslog (TCP preferred); auditd forwarding | UDP loss under load; clock skew breaks sequence rules; auditd verbosity vs EPS |
| Firewalls / network | Syslog (TCP/TLS where supported), vendor DSMs; flows to Flow Processor | NAT-log EPS; FPM licensing; keep both event and flow views |
| Cloud IaaS | Cloud/API protocols (AWS, Azure families, REST polling) (verify current names) | API throttling/latency; polling-identity credential lifecycle; region gaps |
| SaaS / IdP (Entra ID, Okta, M365) | **Universal Cloud REST API** / vendor REST protocols + DSMs | Token expiry silently stops ingestion — monitor last-event time; pagination gaps |
| EDR | Vendor DSM + syslog/API | Detections vs raw telemetry — choose; process/command-line field naming varies (matters for U2) |
| Email / proxy / DNS | Syslog/API + DSMs | URL/domain often need custom properties; DNS volume — tier retention |
| Databases / apps | **JDBC** polling, syslog, file forwarding, REST | Poll interval vs detection latency; no-DSM apps need custom work (§4) |
| Custom sources | **Universal DSM** + DSM Editor properties; LSX is the legacy path | DSM Editor is the maintainable route (verify current guidance) |

Two standing rules: **silent-source monitoring** (dashboard last-event-received per critical source; silence is an outage until proven otherwise) and **time discipline** (sequence rules and offense chaining assume NTP-synced sources; a fast domain controller corrupts U1 in ways that look like rule bugs).

## 4. Parsing & normalization

### DSMs, QID map, categories

A **DSM (Device Support Module)** is the parser package for a source type: it extracts normalized fields (IPs, ports, username, category, magnitude inputs) and maps each event type to a **QID** in the **QID map**. Each QID belongs to a **low-level category**, rolling up to a **high-level category** (exact names vary by DSM/version — verify in your console). This taxonomy is QRadar's normalization: rules and AQL test *categories* ("any authentication failure") instead of vendor codes, so detections survive vendor swaps. It is less strict than SecOps' UDM (no principal/target entity model), more opinionated than Wazuh's decoded fields.

Payloads matching no DSM mapping land as **unknown/stored** events ("SIM Generic"/unknown QID): searchable by payload, invisible to category rules. Unknown-rate per log source is a parsing-health metric — vendor format changes show up there first.

### The 4625 example

A Windows 4625 via WinCollect parses to normalized `username`, `sourceip`, a failed-logon QID name, an authentication-failure category, raw payload retained — in AQL: `QIDNAME(qid)`, `CATEGORYNAME(category)`, `LOGSOURCENAME(logsourceid)`. Same event elsewhere: UDM `USER_LOGIN`+`BLOCK` (SecOps), `Win-Security-4625` (FortiSIEM), `win.*` fields (Wazuh). See [00-common-concepts.md](00-common-concepts.md) §B.

### Custom properties and the DSM Editor

Fields the DSM misses become **custom event/flow properties** in the **DSM Editor**: pick payloads, write a regex (or key-value/JSON extraction), test, deploy. The critical choice is **optimization**: **optimized** properties parse at ingest into stored fields — fast, rule-usable, but cost ingest CPU/storage and only help new events; **non-optimized** properties extract at search time — free and retroactive, but slow at scale. Prototype non-optimized; promote to optimized once production rules/hunts depend on it; never put payload regex in a high-volume rule test unmeasured. U2 (§5) walks one through.

### Network hierarchy — before rules

The **network hierarchy** declares which ranges are local and how they nest (LAN, DMZ, VPN pools, VPCs, OT). Local-vs-remote tests, flow direction (`L2R`/`R2L`), offense naming, and magnitude context derive from it. A wrong hierarchy calls your VPN pool "external attacker" and treats DMZ→LAN as internet traffic. Build from IPAM, review on network change, treat as detection content.

> **Interview angle:** "Why does the network hierarchy matter?" — Local/remote, flow direction, many default tests and offense names derive from it. A stale hierarchy mislabels traffic and makes "external source" tests meaningless; it's the first thing to validate in a health check.
