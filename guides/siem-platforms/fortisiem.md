# FortiSIEM Platform Guide

> Part of the SIEM Platforms section of SOC & SIEM Fundamentals. This guide explains how FortiSIEM works — Supervisor/Worker/Collector architecture, CMDB-first design, XML parsers, subpattern rules and incidents — and shows the section's three shared detections (brute force → success, shadow-copy deletion, TI IP match) written the FortiSIEM way. Companion pack: [FortiSIEM rules](../../rules/fortisiem.md).

**Last verified: 2026-12** (against Fortinet's FortiSIEM 7.6.x documentation at docs.fortinet.com). Fast-changing items are tagged *(verify current)* and collected in "Things that change".

**At a glance**

- **Deployment:** on-premises virtual/hardware appliances (Supervisor, Workers, Collectors), public-cloud VMs, or FortiSIEM Cloud SaaS *(verify current)*.
- **Data model:** parsed event attributes plus an `eventType` normalization key, enriched at ingest from a discovered CMDB of devices and business services.
- **Detection language:** GUI-built rules of one or more **subpatterns** (filter + aggregation + group-by + time window) combined with AND / FOLLOWED_BY / NOT; matches generate **incidents**.

**Where it shines.** FortiSIEM is a SIEM and an availability/performance monitor in one system. Its differentiator is the CMDB: discovery builds an inventory of devices, topology and business services, so a rule can ask not just "what happened?" but "on what kind of device, at what criticality, owned by which business service?" Native multi-tenancy (Service Provider edition) makes it popular with MSSPs, and Fortinet estates get Security Fabric integration without extra plumbing.

**Where it hurts.** The CMDB is a dependency: stale discovery quietly degrades detection quality, because rules trust it. The GUI-first rule model is harder to version-control than a text detection language. Parser/rule XML is less publicly documented than some rivals', so custom parser work leans on the test tool and Fortinet's specification. Licensing counts managed devices as well as EPS, so discovery can grow the bill before the value (§2).

## 1. Architecture & deployment models

FortiSIEM has four node types *(verify current)*:

- **Supervisor** — the brain and front door: web GUI, CMDB, users/roles, rule and report definitions, incident management, cluster coordination. Analysts live here.
- **Workers** — scale-out nodes sharing parsing, analytics, rule evaluation and query load. In ClickHouse deployments Workers also take ClickHouse Keeper/Data/Query roles.
- **Collectors** — site/tenant workhorses. A Collector sits near the sources, receives syslog and agent traffic, runs discovery and performance-monitoring jobs, parses and compresses events, buffers them if the uplink drops, and forwards them securely to the cluster. In multi-tenant installs each organization typically has its own Collector(s), which also enforces tenant separation at ingest.
- **Agents** — Windows/Linux endpoint agents collecting local logs and files, running monitoring templates, and feeding UEBA telemetry (§8). Agentless WMI/OMI, SSH or SNMP pull from a Collector is the alternative.

```mermaid
flowchart LR
    subgraph Sources
        WIN[Windows: agents / WMI]
        LIN[Linux: agents / syslog / SSH]
        NET[Network: syslog / NetFlow / SNMP]
        CLOUD[Cloud & SaaS: API pulls]
    end
    COL[Collector<br/>discovery, parsing, buffering]
    subgraph Core["Central cluster (one data centre)"]
        SUP[Supervisor<br/>GUI, CMDB, rules, incidents]
        WRK[Workers<br/>parsing, analytics, storage]
    end
    WIN --> COL
    LIN --> COL
    NET --> COL
    CLOUD --> COL
    COL -->|compressed secure upload| WRK
    SUP <--> WRK
    SUP --> GUI[Analyst GUI / Incident Explorer]
```

**Deployment shapes.** Small estates: **all-in-one** Supervisor. Larger: **cluster** (Workers sized to EPS/retention, Collectors per site/tenant). Install-time choice of **Enterprise** vs **Service Provider** (multi-tenant) is expensive to revisit — a Phase 0 decision (§13).

**Event storage.** The online event database in 7.x *(verify current)*:

| Backend | Status | Notes |
|---|---|---|
| **ClickHouse** | Recommended; current default for new installs | Columnar; design shard count for lifetime peak EPS; replicas give node-failure resilience (2 = survives one node loss) |
| EventDB on local disk | Supported | Simpler small installs |
| EventDB on NFS | Supported; also the archive tier | Fortinet guidance: prefer growing ClickHouse over adding NFS archive where possible |
| Elasticsearch | Supported | External cluster you operate *(verify current posture)* |

Archive storage (EventDB on NFS/HDFS) holds older events. Sizing drivers: EPS, retention, query concurrency — and **shard count is design-for-the-future** (re-sharding later is painful).

**Versions.** Current line: **7.x**; documentation at verification is **7.6.1** *(verify current minor)*. Content updates (parsers, rules) ship separately — check both numbers when a parser "doesn't exist". **FortiSIEM Cloud** is the SaaS form (Fortinet hosts Supervisor/Workers; you deploy Collectors/agents; licensing by compute/storage units, §2) *(verify current)* — same detection model, so treated here as a deployment option. Supervisor HA has manual and automated variants *(verify current)*; keep Supervisor, Workers, Keepers and storage in one data centre on a high-performance LAN, Collectors at the sites.

> **Interview angle:** "Supervisor vs Worker vs Collector?" — Supervisor = GUI, CMDB, coordination; Workers = scale-out parsing/analytics/storage; Collectors = site-local collection, discovery, monitoring and buffered forwarding. Place each function on the right node and most sizing questions answer themselves.

## 2. Licensing & cost model

No prices — but *how* FortiSIEM is metered decides what surprises you later. Every claim here is *(verify current)*.

Licensing is **not based on storage**: store and query what your hardware holds. The metered quantities are *(verify current)*:

- **Devices** — devices FortiSIEM monitors or receives logs from. The CMDB can hold unlimited devices, but only licensed ones are "Managed"; the rest are "Unmanaged" and unmonitored.
- **Aggregate EPS** — events per second across all entry nodes, calculated over a rolling 3-minute window and allocated dynamically by the Supervisor; each Collector keeps a guaranteed EPS floor.
- **Agents and UEBA** — licensed add-ons; an agent licence typically requires a device/endpoint licence underneath.
- **IOC service** — the FortiGuard IOC feed (§7) is a subscription add-on.

Newer models sit alongside classic device+EPS: **GB-per-day** subscription, **FortiSIEM Cloud** by compute units plus storage, and **MSSP pay-as-you-go** billed in arrears on devices/agents/UEBA *(verify current; models are mutually exclusive)*.

**The discovery trap:** point discovery at a /16 and it finds printers, forgotten VMs and test boxes. Every device you then *manage* consumes device licence; every chatty source consumes EPS. Over-licence discoveries land as Unmanaged rather than breaking anything — but the lesson stands: **discover broadly, manage deliberately** (§13). Second trap: performance-monitoring jobs and verbose debug logging can dwarf security events in EPS. Measure EPS by source category in week one and filter noise at the source or Collector.

## 3. Integration mechanisms

FortiSIEM collects four ways — syslog push, agent, agentless pull (WMI/OMI, SSH, SNMP, JDBC, API) and flow — and because it is also a performance monitor, collection includes availability/performance polling alongside security logs.

| Source category | Mechanism | Notes / gotchas |
|---|---|---|
| Windows | Windows agent, or agentless WMI/OMI pull from a Collector | Agent runs monitoring templates (event logs, services, FIM, UEBA); WMI needs credentials and reachability |
| Linux/Unix | Linux agent, rsyslog/syslog forwarding, SSH pull for metrics | Preserve original timestamps/hostnames in forwarding templates |
| Network & firewall | Syslog, SNMP traps/polling, NetFlow/sFlow/J-Flow | FortiGate integrates natively (syslog + Fabric); UDP syslog loses events under burst — use TCP/TLS or a local Collector buffer |
| Cloud IaaS | API pulls (CloudTrail, Activity Log, etc.) | Pull intervals add detection latency; watch API quotas |
| SaaS / IdP | API pulls (M365, Entra ID, Okta audit/sign-in logs) | Token expiry silently stops collection — monitor source health |
| EDR | Syslog/API forwarding; FortiEDR via Fabric | Detections and raw telemetry are different feeds; choose deliberately |
| Email security | Syslog/API from gateways and mail platforms | Message-trace data is high-volume; scope before ingesting |
| Databases / apps | JDBC pulls, file collection, custom syslog | App logs need custom parsers (§4) more often than infrastructure logs |

**Agents and monitoring templates.** A *monitoring template* defines what an agent watches (event channels, services, processes, FIM targets, counters) and is assigned to device groups — so a server in the wrong CMDB group quietly misses the events your rules expect.

**Agentless vs agent.** Pulls (WMI/OMI, SSH, SNMP) deploy fast but poll: minutes-level latency, credential sprawl. Agents push and buffer locally. **Flows** land as traffic-flow events (`phEventCategory` = 4) feeding security rules and performance views; sample deliberately — flow volume is the classic EPS surprise. **Availability/performance monitoring** means "the log source died" and "the service died" arrive in one console (scope triage queues accordingly, §6). Close the loop with **source-health monitoring**: an absence rule (§5) alerting when a critical source stops sending.

## 4. Parsing & normalization

Normalization has two layers: every event is parsed into **event attributes** (`user`, `srcIpAddr`, `hostName`, `deviceTime`, …), and the parser stamps an **`eventType`** — the normalization key rules match on. A Windows failed logon becomes `eventType = Win-Security-4625` *(verify the exact string in your tenant's Event Types list; naming follows this vendor-channel-ID pattern)* with attributes for account, source IP, logon type and failure reason. Event types also sit in **event-type groups** (e.g. all authentication failures), so a rule can match "any logon failure" across vendors by group instead of enumerating forty eventTypes — FortiSIEM's answer to vendor-neutral rules.

**System attributes (`ph*`)** are stamped on every event. The three you will meet constantly (spellings verified against the 7.6 Event Data Model):

| Attribute | Meaning |
|---|---|
| `phRecvTime` | Epoch seconds when the parser ingested the event (NTP-based). **Analytics use this time**, not the device clock |
| `phCustId` | Organization/tenant ID; `1` in Enterprise installs, per-tenant in Service Provider installs |
| `phEventCategory` | 0 = external device events, 1 = incidents, 2 = audit, 3 = system, 4 = traffic flow, 5 = internal health, 6 = performance/availability/change |

Base attributes also include `eventId`, `eventType`, `eventName`, `eventSeverity` (0–10) and `eventSeverityCat`. Because analytics run on `phRecvTime`, **NTP discipline is a detection-correctness issue**: a Collector clock five minutes fast smears every time-windowed rule touching its events.

**The 4625 example.** After parsing, the attributes a rule author uses:

```text
eventType       = Win-Security-4625   (verify current string)
user            = svc-backup
srcIpAddr       = 203.0.113.9
hostName        = SRV-BACKUP01
logonType       = 3                   (network logon)
phRecvTime      = <ingest epoch>
phCustId        = 1
phEventCategory = 0
```

Next, the event is **enriched from the CMDB** — host type, criticality, owner, business service — available to rules without a hand-maintained lookup table.

**CMDB & discovery.** Discovery jobs run from Collectors/Supervisor over **SNMP, WMI/OMI, SSH and vendor APIs** using stored **access credentials**, on schedules you define. Discovery populates identity (hostname, IPs, MACs), hardware/software inventory, interfaces, services, topology, and — with your curation — business-service membership and criticality. Three rules:

1. **Credentials are privileged.** Dedicated, least-privilege, rotated service accounts per protocol/segment; never a domain admin "to make it work". Audit who can view stored credentials.
2. **Schedules are a freshness dial.** Daily for server subnets, weekly for user subnets; also review first-seen log sources so undiscovered devices sending logs are visible immediately.
3. **CMDB quality *is* detection quality.** A rule firing "on a critical server" reads criticality from the CMDB; misclassify a domain controller and it misfires both ways. Budget a Phase 2 CMDB sprint (§13): type overrides, duplicate merges, business-service mapping, criticality sign-off.

> **Interview angle:** "Why does CMDB matter for detection?" — Rules can condition on device type, criticality and business service, not just event fields: "10 failures anywhere" becomes "10 failures against a tier-1 identity server" — different severity, different queue. The cost: detections inherit your inventory's accuracy.

**Custom parsers (XML).** When no built-in parser fits, you write or clone an XML parser (structure verified against the 7.6 parser specification):

- `<patternDefinitions>` — named regex building blocks (yours plus built-in `gPat*` patterns).
- `<eventFormatRecognizer>` — regex a log must match for this parser to claim it. Parsers are tried top-to-bottom in **Admin > Device Support > Parsers**, so recognizer specificity and order matter.
- `<parsingInstructions>` — extraction logic: `switch`/`case`/`when` branching, collect-and-set functions, `setEventAttribute` assignments.

Workhorses: `collectFieldsByRegex`, `collectFieldsByKeyValuePair` / `collectAndSetAttrByKeyValuePair` (key=value via `attrKeyMap`), positional/CSV/JSON/XPath variants, and `setEventAttribute` (including `eventType`, often via `<when test="...">`).

```xml
<patternDefinitions>
  <pattern name="patUser"><![CDATA[[A-Za-z0-9._\-\\]+]]></pattern>
</patternDefinitions>
<eventFormatRecognizer><![CDATA[MyApp auth failure]]></eventFormatRecognizer>
<parsingInstructions>
  <collectFieldsByRegex src="$_rawmsg">
    <regex><![CDATA[user=<user:patUser> src=<srcIpAddr:gPatIpAddr>]]></regex>
  </collectFieldsByRegex>
  <when test="$user != ''">
    <setEventAttribute attr="eventType">MyApp-Auth-Failure</setEventAttribute>
  </when>
</parsingInstructions>
```

The GUI **parser test tool** shows parsed attributes for sample logs before deployment — use it for every change, including edge cases (missing fields, IPv6, quoted values). Then validate end-to-end through a Collector and a test rule. Parser changes are detection changes; review them that way.

## 5. Detection language

A **rule** is built from one or more **subpatterns**. Each subpattern is a self-contained query:

- a **filter** (eventType or event-type group, plus attribute conditions — equality, regex, list membership, CMDB conditions);
- an **aggregation** (count, distinct count, sum, average);
- a **group-by** (attributes defining one correlation bucket, e.g. user + source IP);
- a **time window** (documented minimum interval 120 seconds *(verify current)*).

Subpatterns combine with relationship operators:

| Operator | Meaning | Typical use |
|---|---|---|
| `AND` | Both match within the rule window | Failures *and* a lockout |
| `FOLLOWED_BY` | A matches, then B after it | Failure burst → success (U1) |
| `NOT` / `AND-NOT` | A matches, B does not | Success with no preceding MFA event |
| `NOT_FOLLOWED_BY` | A matches, B does not occur after it | Job started, never completed |

On match, the rule generates an **incident** (§6) with subpattern attributes copied in for the analyst. Rules support **exceptions**, **clear conditions** and **rule test** previews. FortiSIEM ships hundreds of system rules *(verify current count)* — clone and tune them; they are starting points, not a finished programme.

**Rule types:** **threshold** (count ≥ N per group-by); **sequence** (A FOLLOWED_BY B); **absence** (expected event missing); **baseline/statistical** profile rules *(verify current)*; **CMDB-condition** rules (filter on type/criticality/business service, or "device not in CMDB").

The three worked examples are the section's shared use cases. Each gives a precise subpattern specification (rules are GUI-built; any XML shape shown is **illustrative — verify current**), sample event, expected incident, false positives and tuning. Full pack: [rules/fortisiem.md](../../rules/fortisiem.md).

### U1. Brute force followed by successful logon

**Detects:** ≥10 failed logons for one user from one source IP in 10 minutes, followed by a success for the same user/source. **MITRE:** T1110.001. (Windows pack Rule 1; SecOps pack Rule 1.)

**Subpattern spec:**

- **A (failure burst):** filter `eventType IN (logon-failure group)` (`Win-Security-4625`); group by `user`, `srcIpAddr`; `COUNT >= 10`; window 10m.
- **B (success):** filter `eventType IN (logon-success group)` (`Win-Security-4624`); group by `user`, `srcIpAddr`; `COUNT >= 1`.
- **Relationship:** A `FOLLOWED_BY` B on shared keys (`user`, `srcIpAddr`) within 10m. Incident: High; copy `user`, `srcIpAddr`, `hostName`.

```xml
<!-- Illustrative export shape only (verify current); the GUI spec above is the definition. -->
<rule name="U1-BruteForce-Then-Success">
  <subpattern id="A" eventTypeGroup="LogonFailure" groupBy="user,srcIpAddr" aggregate="COUNT>=10" window="10m"/>
  <subpattern id="B" eventTypeGroup="LogonSuccess" groupBy="user,srcIpAddr" aggregate="COUNT>=1"/>
  <relationship type="FOLLOWED_BY" from="A" to="B" within="10m"/>
</rule>
```

**Why the group-by is the rule:** it forces burst and success to be the same actor against the same account. Drop `srcIpAddr` for the distributed variant (many sources, one account) as a second, higher-threshold rule.

**Sample events:** fourteen `Win-Security-4625`, `user=svc-backup`, `srcIpAddr=203.0.113.9`, `hostName=SRV-BACKUP01`, 02:10–02:13; then one `Win-Security-4624`, same user/source, 02:13, logon type 3. **Expected incident:** "Brute force followed by successful logon — svc-backup from 203.0.113.9", High, target SRV-BACKUP01, triggering events attached.

**False positives:** stale credentials, expired service-account passwords, NAT/VPN egress. **Tuning:** exception/higher threshold for service accounts; require logon type 3/10; lower severity for known egress, raise for external; lower threshold for privileged accounts.

**Validation:** Syntax-reviewed, not console-tested. Rule-test against replayed 4625/4624 samples before activation.

### U2. Shadow-copy deletion (ransomware precursor)

**Detects:** a process-creation event whose command line deletes volume shadow copies. **MITRE:** T1490. (EDR pack Rule 1; SecOps pack Rule 6.)

**Subpattern spec:**

- **A (single-event):** filter `eventType IN (process-creation group)` (Windows 4688 or Sysmon 1 as parsed — *verify current strings*); command-line attribute matches regex (case-insensitive) `(vssadmin(\.exe)?\s+delete\s+shadows|vssadmin(\.exe)?\s+resize\s+shadowstorage|wmic(\.exe)?\s+.*shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|backup)|bcdedit(\.exe)?.*recoveryenabled\s+no)`; group by `hostName`, `user`; `COUNT >= 1`; window 5m.
- **Incident:** Critical; copy host, user, process and full command line; attach response (§11) only after the allowlist is proven.

**Sample event:** process creation on SRV-BACKUP01, `user=svc-backup`, parent `cmd.exe`, command line `vssadmin.exe delete shadows /all /quiet`, 02:17. **Expected incident:** "Shadow copy deletion — SRV-BACKUP01", Critical.

**False positives:** backup software rotating snapshots. Allowlist by **signed parent process + service account + host role**, never command string alone. **Tuning:** CMDB device-group exception for the backup agent; pair with a host-isolation runbook — this rule's value is minutes.

**Validation:** Syntax-reviewed, not console-tested. Confirm your parser populates the command-line attribute (4688 needs command-line auditing; Sysmon 1 carries it natively) — a rule on an empty attribute fails silently.

### U3. Outbound connection to a threat-intelligence IP

**Detects:** an internal host connecting to a destination IP on a TI list (FortiGuard IOC or custom watch list, §7). **MITRE:** T1071. (Firewall pack Rule 4; SecOps pack Rule 13.)

**Subpattern spec:**

- **A:** filter `eventType IN (network-connection / firewall-allow group)` or traffic-flow events; `destIpAddr IN watch list TI-Malware-IPs`; group by source host, `destIpAddr`; `COUNT >= 1`; window 5m.
- **Incident:** High (Critical on CMDB-critical hosts); copy host, destination IP/port, feed source/confidence where carried.

**Sample event:** FortiGate allow, SRV-BACKUP01 (10.0.5.23) → 203.0.113.66:443, 02:19; the IP is in `TI-Malware-IPs` from FortiGuard IOC. **Expected incident:** "Connection to known-bad IP 203.0.113.66 — SRV-BACKUP01", flow events attached.

**False positives:** stale indicators, shared CDN/cloud IPs. **Tuning:** confidence-tier and expire entries (§7); exception for scanner egress; variant counting distinct hosts per bad IP (many → feed error; one repeatedly → C2); retrohunt on new indicators.

**Validation:** Syntax-reviewed, not console-tested. Verify the watch-list name and the destination-IP attribute your firewall parser populates in Analytics before enabling.

> **Interview angle:** "How do you write a sequence detection in FortiSIEM?" — Two subpatterns: the first aggregates the precursor (filter + group-by + threshold + window), the second matches the outcome, joined with FOLLOWED_BY on shared group-by keys. The group-by keys are the correlation; the operator is just the ordering.

## 6. Correlation & alert/offense/incident management

FortiSIEM's alert container is the **incident**: title, severity, category (Security, Availability, Performance, Change, Other — `phIncidentCategory` *(verify current)*), target, first/last-seen, match count, triggering events. The **Incident Explorer** is the analyst queue; opening an incident shows its events, CMDB context and related incidents.

**Grouping/dedup.** Repeated matches update the existing incident (count/last-seen advance) — one incident with 400 events, not 400 incidents. Group identity rules by user+source, host rules by host.

**Severity** comes from the rule and can escalate with CMDB criticality — base it on detection confidence and let criticality escalate, rather than duplicating rules per tier.

**Lifecycle and auto-clear.** Incidents stay Active until cleared manually (True/False Positive resolution), by the system, or **automatically via clear conditions** ("rule silent for N minutes", "recovery event occurred"). Auto-clear suits availability incidents and endangers security ones — a brute-force incident clearing because the attacker paused must still have been *seen*. Security rules: manual/long-silence clear. Suppressing "cleared" notifications is separate; without it, auto-clear becomes an email flood.

**Notification/automation policies** route incidents to email, SNMP, ticketing and chat *(verify current channels)* by rule, severity, organization and time. Page on severity+confidence; ticket the rest; include the incident link and target. Case management *(verify current)* groups multi-incident stories like §12. **Tuning loop:** weekly, classify top rules via the resolution field, tune the *rule*, re-test. Mass-clearing without rule changes teaches the system nothing.

## 7. Threat intelligence

Built-in TI is the **FortiGuard IOC service** *(verify current packaging)*: a subscription feed of malware IPs, domains, URLs and hashes, downloaded on schedule (incremental or full) and matched in real time via rules and retrospectively via reports. Out-of-the-box external sources have included Emerging Threats, SANS, Zeus, Malware Domain lists and commercial platforms (ThreatStream, ThreatConnect, TruSTAR) *(verify current list)*.

**Custom feeds** use the same machinery: any **CSV** or **STIX/TAXII** (1.x/2.0) source ingests on schedule into **watch lists** — named IP/domain/hash/string lists that rules test with an "in watch list" condition (U3) and Analytics can filter on. Keep TI lists and allowlists as separate named objects with separate owners; merged lists make audits miserable.

**Matching patterns:** (1) **real-time rule match** (paging path); (2) **retrospective search** for prior contact when indicators land (cheap — storage is unmetered); (3) **enrichment** with feed source/confidence *(verify current)*.

**Expiry and confidence are the whole game.** Set per-feed expiry (30–90 days for IPs/domains), tier lists by confidence (high → paging; low → hunt only), review top-matching indicators monthly, and record provenance so analysts can answer "says who?" from the incident.

> **Interview angle:** "A TI rule fires on a CDN address. What now?" — Treat it as a feed-quality incident: check indicator age/confidence, count distinct internal hosts (many = shared infrastructure), expire or down-tier the entry — and keep the host investigation open until the *host's* behaviour is explained. Never just delete the indicator and close the ticket.

## 8. UEBA / analytics

FortiSIEM UEBA adds behaviour analytics over agent telemetry and identity events. Its lineage is **ZoneFox** (acquired by Fortinet); it is **agent-based** — the Windows agent's process, file, network and logon telemetry is the rich input — and **separately licensed** *(verify current)*. Models build per-user/per-device baselines, raise anomaly incidents, and accumulate **risk scores** for users and devices that rules and incident views can reference.

Use it as a risk signal, not a pager:

- **Contributor, not page.** Route anomalies into risk accumulation and weekly top-risk review; let U1–U3-class rules page. Anomaly + rule incident on the same user/host is the strong shape.
- **Baseline period.** Models need weeks of normal behaviour; expect onboarding noise. Model service accounts separately — a backup account's "behaviour" is a cron schedule.
- **Honest limits.** UEBA sees agent/identity data only. Report agent coverage alongside findings; gaps are blind spots.

Use profile rules (§5) for explainable baselines, UEBA for per-entity behaviour. When they disagree, believe the rule's evidence.

## 9. Threat hunting

Hunting happens in **Analytics**: attribute/eventType filters, time ranges, group-by aggregations, drill-down to raw events — a filter-and-aggregate model, not a free-text language. Saved hunts graduate into rules by rebuilding the logic as subpatterns.

Three hunts mapped to this guide's detections:

1. **"Who else did the attacker touch?"** Filter `srcIpAddr = 203.0.113.9`, 7 days, all eventTypes; group by `user`, `hostName`. Scopes U1. Then pivot: same `user`, all sources — did svc-backup appear from anywhere else?
2. **"Ransomware precursors this week."** Process-creation eventTypes; command line contains `vssadmin` OR `shadowcopy` OR `wbadmin delete`; group by `hostName`, `user`. U2 as a hunt — run it *before* enabling U2 to find your backup software's footprint and build the allowlist from evidence.
3. **"Rare external destinations."** Flow/firewall-allow events, external destination; group by `destIpAddr` with distinct-host count = 1 and ≥20 connections/24h; sort by bytes out. Rare + repeated + one host is the beaconing shape; cross-check survivors against watch lists and CMDB business services.

Discipline: hypothesis first (named ATT&CK technique), time-box, save the search with its rationale, promote confirmed hunts through the §5 lifecycle. FortiSIEM-specific: hunt on trusted `phRecvTime` ranges and use CMDB filters — "tier-1 servers only" is a dimension most SIEMs make you rebuild with lookup tables.

## 10. Dashboards & reporting

Dashboards combine security, availability and performance widgets; the **business-service view** rolls health up to services the business recognizes. The five dashboards every SOC needs:

1. **SOC operations:** active incidents by severity/category/organization, top rules, time-to-clear, unassigned incidents past SLA.
2. **Source health:** events per source category, silent sources, Collector/agent health, EPS vs licence headroom.
3. **Identity risk:** top users by failed logons, U1 incidents, UEBA top-risk users/devices.
4. **CMDB & coverage:** managed vs unmanaged devices, discovery freshness, devices by type/criticality.
5. **Business service:** per-service incident/availability roll-up for stakeholders.

**Compliance reporting** is a genuine strength: packs map data to **PCI DSS, HIPAA, ISO 27001, SOX, GDPR** *(verify current)*. With storage unmetered, 12 months searchable is a hardware decision. Cautions: reports show zero violations for un-onboarded systems (pair with coverage evidence); review packs annually.

> **Interview angle:** "How do you prove log coverage to an auditor?" — Not with the compliance report alone: pair it with source-health (every in-scope device sending, none silent), the CMDB managed list reconciled to the asset inventory, and retention evidence. Coverage is a chain: inventory → collection → parsing → retention → report.

## 11. SOAR / automation

Two tiers. **Built-in remediation:** **remediation scripts** — block an IP on a FortiGate, disable an AD user, shut a switch port *(verify current catalogue)* — plus ticketing/paging policies (§6). **FortiSOAR** is the separate full SOAR; FortiSIEM escalates incidents to it two-way *(verify current)*. The Security Fabric ties in FortiGate/FortiEDR/FortiNAC (compromised host → NAC quarantine).

Standing principle: **automate enrichment fully, containment conditionally, irreversible actions only with approval.**

- **Enrichment (always):** on incident creation attach CMDB context, TI verdicts, recent user/host activity. No analyst should spend ten minutes collecting facts the SIEM already has.
- **Conditional containment (guardrailed):** U3 → block destination IP on FortiGate for 24h + ticket; U1 → force password reset/session revoke + page. Guardrails: allowlist checks (never block own egress, never disable break-glass accounts), time-boxed actions with auto-expiry, per-playbook kill switch.
- **Approval-gated:** host isolation, disabling privileged accounts, mass revocation. The incident proposes; an analyst approves in one click; action and approver are logged.

**U2 response shape:** Critical incident → enrichment (criticality, users, process tree) → isolation proposed; analyst approves (or immediate, if allowlist maturity justifies it) → IR ticket → manual closure, auto-clear disabled. Every action writes back to the incident timeline.

## 12. Worked investigation walkthrough

**"Night Shift"** (shared across this section): 02:10, external brute force against `svc-backup` → success → LSASS access → `vssadmin delete shadows` → TI-listed IP. In FortiSIEM it arrives as an incident cluster.

**02:14 — U1 fires.** Incident Explorer: "Brute force followed by successful logon — svc-backup from 203.0.113.9", High, target SRV-BACKUP01. Triggering events: fourteen `Win-Security-4625` (02:10–02:13), one `Win-Security-4624` (02:13, type 3). The incident header carries CMDB context: SRV-BACKUP01 is the Windows backup server, criticality High, business service "Backup". Temperature changes immediately — a service account that should never log on from the internet just did, on a tier-1 host.

**First pivots.** `srcIpAddr = 203.0.113.9`, 7 days: only svc-backup, only SRV-BACKUP01 — targeted, not a spray. `user = svc-backup`: normal is a nightly internal backup job; tonight's external type-3 logon is a first. Then SRV-BACKUP01 since 02:14.

**02:16 — LSASS incident.** The host pivot answers: process access against `lsass.exe` by an unsigned binary in a temp folder (pack Rule 6). Second incident, Critical. The analyst groups both into a case ("SRV-BACKUP01 possible compromise") and pages on-call — credential dumping after a brute-forced service account is confirmed-compromise pattern until proven otherwise.

**02:17 — U2 fires.** "Shadow copy deletion — SRV-BACKUP01", Critical, `vssadmin.exe delete shadows /all /quiet`, parent `cmd.exe`. The policy proposes isolation; the analyst approves. FortiEDR/Fabric isolates SRV-BACKUP01 (management channel retained); the FortiGate blocks 203.0.113.9. `svc-backup` is disabled in AD and its sessions revoked — tonight's backup failure is an acceptable cost.

**02:19 — U3 fires.** The outbound connection beat isolation. Scoping (`destIpAddr = 203.0.113.66`, 30 days): only SRV-BACKUP01, only tonight; flows show the TI connection plus small DNS queries, no large transfer. Still, the host is rebuilt — LSASS access makes every credential that touched it suspect.

**Eradication & closure.** SRV-BACKUP01 stays isolated for imaging; `svc-backup` and all cached credentials rotate; DCs checked for svc-backup logons elsewhere (none — one host, minutes, not the domain). The backup service moves to a new account restricted to network logon from the backup server only, and U1 gains a CMDB-aware variant: any network logon by a backup-service account from a non-backup host is Critical on first occurrence. Incidents close manually as True Positive; the case closes after the rebuilt SRV-BACKUP01 returns with healthy agents and a clean week. Lessons: service accounts need logon restrictions; the LSASS allowlist worked; the TI feed earned its keep.

## 13. Implementation roadmap

Eight weeks, same phase names as every guide in this section. Small estates may compress Phases 3–4 into Weeks 5–6; MSSP builds should not.

- **Phase 0, Week 0 — Expensive-to-change decisions.** Enterprise vs Service Provider; storage backend (ClickHouse shards/replicas for lifetime EPS); retention; organization structure; naming for rules/watch lists/device groups; RBAC (who edits rules, parsers, credentials); NTP design. Exit: one-page design record signed by SOC lead and infrastructure owner.
- **Phase 1, Weeks 1–2 — Foundations and priority ingestion.** Deploy nodes; ingest identity, DCs, firewalls/VPN, EDR (the U1–U3 sources); discovery on server subnets; source-health monitoring from day one. Exit: priority events parsed with correct `eventType`s.
- **Phase 2, Weeks 3–4 — Parsing validation and use-case mapping.** Validate parsers per priority source (sample-event checks for every eventType the rules need); custom parsers for top app logs via the test tool. CMDB sprint: type overrides, criticality sign-off, business services, managed/unmanaged vs licence. Map the 10 pack rules to your eventTypes; enable in shadow. Exit: every rule's filters match real events in rule-test.
- **Phase 3, Weeks 5–6 — Detection hardening, TI, UEBA baseline.** Promote rules in severity order (U2, U1, U3 first); tune from shadow evidence. FortiGuard IOC + one custom feed; tiered watch lists; full-retention retrohunt. UEBA pilot agents deployed. Exit: paging rules live with measured FP rates.
- **Phase 4, Weeks 7–8 — Response, automation, reporting.** Notification/automation policies; block-IP and disable-user remediation with approval gates; FortiSOAR if licensed. Five dashboards (§10); scheduled compliance reports; tabletop on §12. Exit: an on-call analyst works a U1 incident page-to-closure without tribal knowledge.

## 14. Tuning & pitfalls

Symptom → cause → fix:

1. **Wrong severity (or silence) for key servers.** → CMDB criticality/type wrong. → Fix discovery/overrides (§4); weekly CMDB-completeness report. Never fix by editing thresholds per host.
2. **EPS licence exhausted by noise.** → Performance jobs, debug logs, flow volume. → Measure EPS by category; filter at source/Collector; sample flows.
3. **Rule silently never fires.** → Parser doesn't populate the tested attribute (classic: 4688 command line without auditing), or `eventType` string differs. → Inspect one real event in Analytics, then rule-test; check content-update level.
4. **Incidents auto-clear unseen.** → Clear conditions tuned like availability rules. → Security rules: manual/long-silence clear; suppress clear-notifications separately.
5. **Discovery manages chaos.** → Broad discovery promoted wholesale; licence eaten by printers. → Discover broadly, manage deliberately (§2).
6. **Time-windowed rules smear.** → Clock drift; analytics use `phRecvTime`. → NTP everywhere; monitor Collector offset; investigate `deviceTime`/`phRecvTime` divergence.
7. **TI rule pages on a CDN.** → Stale/shared indicator in a paging list. → Confidence-tier, expire, count distinct hosts (§7).
8. **Tenant data visible across organizations.** → Collector→org mapping or scoping error. → Test with per-tenant analyst accounts after every structural change; treat `phCustId` filtering as a security control.

Tuning law: when a rule misbehaves, suspect (in order) the CMDB, the parser, the group-by keys, and only then the threshold. Most "threshold problems" are identity problems wearing a number.

> **Interview angle:** "How would you onboard a new MSSP tenant?" — Create the organization, assign its Collector, discover with tenant-scoped credentials, apply the standard rule/report pack scoped to the org, prove with a tenant analyst login that no other org's data is visible, and baseline EPS against the tenant licence before go-live.

## 15. Migration notes

Moving **to** FortiSIEM from the other platforms in this section:

- **From Google SecOps:** `match` variables → group-bys; `condition` counts → aggregations; joins → FOLLOWED_BY; reference lists → watch lists. UDM paths and entity-graph TI joins don't translate; retention becomes your hardware decision (Phase 0).
- **From QRadar:** closest model — building blocks ≈ subpattern filters; offense ≈ incident (re-decide grouping keys); reference sets ≈ watch lists; AQL → Analytics searches; network hierarchy → discovered CMDB groups.
- **From Wazuh:** decoders → XML parsers; `frequency`/`if_matched_sid` → aggregations/FOLLOWED_BY; CDB lists → watch lists; active response → remediation scripts. Check FIM/SCA parity against agent licensing.

What never translates: thresholds. Re-baseline every number in shadow mode (Phases 2–3) — a migrated rule with old thresholds is a new rule with untested assumptions.

## Summary

FortiSIEM's bet: a SIEM should know what things *are*, not just what they *did*. Supervisor/Worker/Collector scales to MSSP; XML parsers stamp `eventType` plus `ph*` attributes that subpattern rules turn into incidents; the discovered CMDB flows into filters, severity and triage. The risk mirrors the bet — detections inherit CMDB/parser quality, and licensing punishes unmanaged discovery. Build in §13 order and U1–U3 plus the 10-rule pack give a paging-ready core within a month.

## Things that change

Last verified: **2026-12** against FortiSIEM 7.6.x documentation. Re-verify before relying on: current minor (7.6.1 at verification); storage-backend posture (especially Elasticsearch); FortiSIEM Cloud packaging/FCU licensing; licensing models and agent/UEBA/IOC inclusions; UEBA features; built-in TI source list; compliance pack list; remediation script catalogue; Supervisor HA behaviour; exact `eventType` strings and attribute names in your tenant (Admin > Device Support > Event Types; Event Data Model); rule XML export schema (snippets here are illustrative); minimum rule interval and profile-rule types.

## Further reading

Vendor documentation only (docs.fortinet.com):

- FortiSIEM documentation hub — https://docs.fortinet.com/product/fortisiem/7.6
- User Guide (rules, incidents, Analytics, parsers) — https://docs.fortinet.com/document/fortisiem/7.6.1/user-guide/187453
- Collect and Set Functions (parser reference) — https://docs.Fortinet.com/document/fortisiem/7.6.0/user-guide/956470
- Base Event Data Model (`ph*` attributes) — https://docs.fortinet.com/document/fortisiem/7.6.0/fortisiem-event-data-model/649866
- Key Concepts (licensing, multi-tenancy) — https://docs.fortinet.com/document/fortisiem/7.6.0/user-guide/870556
- Reference Architecture Using ClickHouse — https://docs.fortinet.com/document/fortisiem/7.2.0/fortisiem-reference-architecture-using-clickhouse/436964/enterprise
- External Systems Configuration Guide — https://docs2.fortinet.com/document/fortisiem/7.1.6/external-systems-configuration-guide/742954/linux-server

Companion files: [FortiSIEM rule pack](../../rules/fortisiem.md) · [Windows rules](../../rules/windows.md) · [Firewall & Network rules](../../rules/firewall-network.md)
